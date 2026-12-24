use super::*;

pub(super) fn web_dir() -> String {
    std::env::var("FOILGW_WEB").unwrap_or_else(|_| "/usr/share/foilgateway/web".into())
}

pub(super) fn asset(name: &str, built_in: &'static str) -> Vec<u8> {
    std::fs::read(format!("{}/{name}", web_dir())).unwrap_or_else(|_| built_in.as_bytes().to_vec())
}

pub(super) fn board_model() -> String {
    for path in ["/sys/firmware/devicetree/base/model", "/proc/device-tree/model"] {
        if let Ok(raw) = std::fs::read(path) {
            let s = String::from_utf8_lossy(&raw);
            let t = s.trim_end_matches('\0').trim();
            if !t.is_empty() {
                return t.to_string();
            }
        }
    }
    String::new()
}

pub(super) fn web_file(rel: &str, built_in: &'static str) -> Option<Vec<u8>> {
    if rel.is_empty() || rel.contains("..") || rel.starts_with('/') || rel.contains('\\') {
        return None;
    }
    match std::fs::read(format!("{}/{rel}", web_dir())) {
        Ok(b) => Some(b),
        Err(_) if !built_in.is_empty() => Some(built_in.as_bytes().to_vec()),
        Err(_) => None,
    }
}

pub(super) fn read_by(s: &mut rustls::StreamOwned<rustls::ServerConnection, TcpStream>, chunk: &mut [u8], by: Instant) -> Result<usize, String> {
    let left = by.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err("request took too long".into());
    }
    s.sock.set_read_timeout(Some(left.min(Duration::from_secs(15)))).ok();
    s.read(chunk).map_err(|e| e.to_string())
}

pub(super) const IDLE_SECS: u64 = 5;
const MAX_PER_CONN: u32 = 100;

pub(super) fn handle(app: &Arc<App>, tls: Arc<rustls::ServerConfig>, tcp: TcpStream) -> Result<(), String> {
    tcp.set_read_timeout(Some(Duration::from_secs(15))).ok();
    tcp.set_write_timeout(Some(Duration::from_secs(30))).ok();
    let ip = peer_ip(&tcp);
    let (local, local_port) = match tcp.local_addr() {
        Ok(a) => (match a.ip() {
            IpAddr::V6(v) => v.to_ipv4_mapped().map(|x| x.to_string()).unwrap_or(v.to_string()),
            ip => ip.to_string(),
        }, a.port()),
        Err(_) => (String::new(), 0),
    };
    let conn = rustls::ServerConnection::new(tls).map_err(|e| e.to_string())?;
    let mut s = rustls::StreamOwned::new(conn, tcp);
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut served = 0u32;
    loop {
        if served > 0 && buf.is_empty() {
            let idle_from = Instant::now();
            let _idle = Idle::start(&ip);
            loop {
                if shed_since(&ip, idle_from) || idle_from.elapsed() >= Duration::from_secs(IDLE_SECS) {
                    s.conn.send_close_notify();
                    let _ = s.flush();
                    return Ok(());
                }
                s.sock.set_read_timeout(Some(Duration::from_millis(250))).ok();
                match s.read(&mut chunk) {
                    Ok(0) => return Ok(()),
                    Ok(n) => {
                        buf.extend_from_slice(&chunk[..n]);
                        break;
                    }
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => continue,
                    Err(_) => return Ok(()),
                }
            }
        }
        let head_by = Instant::now() + Duration::from_secs(HEAD_SECS);
        let head_end = loop {
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break i;
            }
            if buf.len() > 32 * 1024 {
                return Ok(());
            }
            let n = match read_by(&mut s, &mut chunk, head_by) {
                Ok(n) => n,
                Err(e) => return Err(e),
            };
            if n == 0 {
                return Ok(());
            }
            buf.extend_from_slice(&chunk[..n]);
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
        let mut lines = head.lines();
        let mut first = lines.next().unwrap_or("").split_whitespace();
        let method = first.next().unwrap_or("").to_string();
        let target = first.next().unwrap_or("/").to_string();
        let version = first.next().unwrap_or("").to_string();
        let headers: HashMap<String, String> = lines.filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string())).collect();
        let len: usize = headers.get("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
        if len > 8 * 1024 * 1024 {
            return Ok(());
        }
        let mut body = buf.split_off(head_end + 4);
        buf.clear();
        let body_by = Instant::now() + Duration::from_secs(HEAD_SECS + (len / (32 * 1024)) as u64);
        while body.len() < len {
            let n = read_by(&mut s, &mut chunk, body_by)?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }
        if body.len() > len {
            buf = body.split_off(len);
        }
        let (path, qs) = target.split_once('?').unwrap_or((&target, ""));
        let query: HashMap<String, String> = qs.split('&').filter_map(|kv| kv.split_once('=')).map(|(k, v)| (k.to_string(), unescape(v))).collect();
        let versioned = path.starts_with("/s/") && query.contains_key("v");
        let gzip_ok = headers.get("accept-encoding").is_some_and(|v| v.split(',').any(|e| e.trim().starts_with("gzip")));
        served += 1;
        let keep = keep_open(&method, path, &version, headers.get("connection").map(|s| s.as_str())) && served < MAX_PER_CONN && room_to_idle(&ip);
        let req = Req { method, path: path.to_string(), query, headers, body, ip: ip.clone(), local: local.clone(), local_port };
        let r = if req.method == "GET" && req.path == "/api/events" {
            match auth_for_sse(app, &req) {
                Ok(user) => {
                    if let Some(_guard) = health::acquire_sse_slot() {
                        s.sock.set_write_timeout(Some(Duration::from_secs(10))).ok();
                        let _ = health::stream_events_http(app, &user, &mut s);
                        s.conn.send_close_notify();
                        let _ = s.flush();
                        return Ok(());
                    } else {
                        resp(429, "application/json", json!({"error": "Too many live event streams are open."}).to_string())
                    }
                }
                Err(e) => e,
            }
        } else {
            route(app, &req)
        };
        let reason = match r.status {
            200 => "OK",
            303 => "See Other",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            _ => "Error",
        };
        let packed = if gzip_ok && r.status == 200 { gzip_for(&req.path, versioned, &r.kind, &r.body) } else { None };
        let payload: &[u8] = packed.as_deref().unwrap_or(&r.body);
        let cache = if versioned && r.status == 200 { "public, max-age=31536000, immutable" } else { "no-store" };
        let mut out = format!(
            "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: {}\r\nCache-Control: {cache}\r\n{}X-Frame-Options: DENY\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nStrict-Transport-Security: max-age=86400\r\nContent-Security-Policy: default-src 'self'; connect-src 'self' https://foilgateway.local:* https://192.168.30.1:* https://172.31.250.1:* https://10.250.30.1:* https://169.254.42.1:*; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'\r\n",
            r.status,
            r.kind,
            payload.len(),
            if keep { "keep-alive" } else { "close" },
            if packed.is_some() { "Content-Encoding: gzip\r\nVary: Accept-Encoding\r\n" } else { "" },
        );
        for e in &r.extra {
            out += e;
            out += "\r\n";
        }
        out += "\r\n";
        s.write_all(out.as_bytes()).map_err(|e| e.to_string())?;
        s.write_all(payload).map_err(|e| e.to_string())?;
        if !keep {
            s.conn.send_close_notify();
            let _ = s.flush();
            return Ok(());
        }
        s.flush().map_err(|e| e.to_string())?;
    }
}

pub(super) fn keep_open(method: &str, path: &str, version: &str, connection: Option<&str>) -> bool {
    method == "GET" && version == "HTTP/1.1" && path != "/api/confirm" && !connection.is_some_and(|c| c.eq_ignore_ascii_case("close"))
}

fn compressible(kind: &str) -> bool {
    kind.starts_with("text/") || kind.starts_with("application/javascript") || kind.starts_with("application/json") || kind.starts_with("image/svg")
}

pub(super) fn gzip_for(path: &str, versioned: bool, kind: &str, body: &[u8]) -> Option<Vec<u8>> {
    use std::io::Write as _;
    if body.len() < 1024 || !compressible(kind) {
        return None;
    }
    static PACKED: std::sync::Mutex<Option<HashMap<(String, u64), Arc<Vec<u8>>>>> = std::sync::Mutex::new(None);
    let key = (path.to_string(), fnv(body));
    if versioned {
        if let Some(v) = PACKED.lock().ok().and_then(|g| g.as_ref().and_then(|m| m.get(&key).cloned())) {
            return Some(v.as_ref().clone());
        }
    }
    let level = if versioned { flate2::Compression::best() } else { flate2::Compression::fast() };
    let mut e = flate2::write::GzEncoder::new(Vec::with_capacity(body.len() / 3), level);
    e.write_all(body).ok()?;
    let out = e.finish().ok()?;
    if versioned {
        if let Ok(mut g) = PACKED.lock() {
            let m = g.get_or_insert_with(HashMap::new);
            if m.len() > 32 {
                m.clear();
            }
            m.insert(key, Arc::new(out.clone()));
        }
    }
    Some(out)
}

pub(super) fn fnv(b: &[u8]) -> u64 {
    b.iter().fold(0xcbf29ce484222325u64, |h, &x| (h ^ x as u64).wrapping_mul(0x100000001b3))
}

pub(super) fn asset_tag(name: &str, built_in: &'static str) -> String {
    static TAGS: std::sync::Mutex<Option<HashMap<String, (u64, Option<std::time::SystemTime>, String)>>> = std::sync::Mutex::new(None);
    let md = std::fs::metadata(format!("{}/{name}", web_dir())).ok();
    let stamp = (md.as_ref().map(|m| m.len()).unwrap_or(built_in.len() as u64), md.as_ref().and_then(|m| m.modified().ok()));
    if let Some((l, m, t)) = TAGS.lock().ok().and_then(|g| g.as_ref().and_then(|x| x.get(name).cloned())) {
        if (l, m) == stamp {
            return t;
        }
    }
    let tag = format!("{:012x}", fnv(&asset(name, built_in)) & 0xffff_ffff_ffff);
    if let Ok(mut g) = TAGS.lock() {
        g.get_or_insert_with(HashMap::new).insert(name.to_string(), (stamp.0, stamp.1, tag.clone()));
    }
    tag
}

pub(super) fn unescape(v: &str) -> String {
    let b = v.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                if let Ok(x) = u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16) {
                    out.push(x);
                    i += 2;
                } else {
                    out.push(b'%');
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(super) fn cookie(req: &Req) -> String {
    req.headers.get("cookie").and_then(|c| c.split(';').find_map(|kv| kv.trim().strip_prefix("fg_session=").map(String::from))).unwrap_or_default()
}

pub(super) fn session_cookie(token: &str) -> String {
    format!("Set-Cookie: fg_session={token}; Path=/; HttpOnly; Secure; SameSite=Strict")
}

pub(super) fn spa_page(path: &str) -> Option<Resp> {
    Some(match path {
        "/" => page("dashboard", "Dashboard"),
        "/devices" => page("devices", "Devices"),
        "/devices/troubleshoot" => page("devices", "Troubleshooter"),
        "/firewall" | "/firewall/audit" | "/firewall/geo" | "/firewall/white" | "/firewall/black"
        | "/firewall/rules" | "/firewall/telemetry" | "/firewall/mode" | "/firewall/presets" | "/firewall/hardening"
        | "/firewall/other" | "/firewall/coach" => {
            let title = match path {
                "/firewall/audit" => "Audit",
                "/firewall/geo" => "Geo-Blocking",
                "/firewall/white" => "Whitelist",
                "/firewall/black" => "Blacklist",
                "/firewall/rules" => "Rules as loaded",
                "/firewall/telemetry" => "Telemetry blocking",
                "/firewall/mode" => "Protection Mode",
                "/firewall/presets" => "Protection Levels",
                "/firewall/hardening" => "Hardening",
                "/firewall/other" => "Other Traffic",
                "/firewall/coach" => "Best Practices",
                _ => "Firewall",
            };
            page("firewall", title)
        }
        "/ports" => page("ports", "Ports"),
        "/ports/devices" => page("ports", "Ports per device"),
        "/log" => page("log", "Capture Log"),
        "/settings" => page("settings", "Settings"),
        "/settings/general" => page("settings", "Time and location"),
        "/settings/log" => page("settings", "Capture Log settings"),
        "/settings/account" | "/settings/users" => page("settings", "Users"),
        "/settings/notify" => page("settings", "Notifications"),
        "/settings/api" => page("settings", "API Reference"),
        "/settings/setup" => page("settings", "Setup"),
        "/settings/certs" => page("settings", "Certificates"),
        "/settings/view" => page("settings", "View"),
        "/settings/updates" | "/updates" => page("settings", "Updates"),
        "/settings/help" => page("settings", "Help"),
        "/settings/about" => page("settings", "About"),
        "/settings/modules" => page("settings", "Modules"),
        "/settings/storage" => page("settings", "Storage and Backups"),
        "/router" => page("router", "Router"),
        "/router/wan" => page("router", "Router WAN"),
        "/router/dhcp" => page("router", "Router DHCP"),
        "/router/vlans" => page("router", "Router VLANs"),
        "/router/forwards" => page("router", "Router Port Forwards"),
        "/router/vpn" => page("router", "Router VPN"),
        "/router/qos" => page("router", "Router QoS"),
        "/router/dualwan" => page("router", "Router Dual-WAN Failover"),
        "/dns" => page("dns", "DNS"),
        "/dns/log" => page("dns", "DNS Query Log"),
        "/dns/lists" => page("dns", "DNS Blocklists"),
        "/dns/upstreams" => page("dns", "DNS Upstreams"),
        "/dns/records" => page("dns", "DNS Local Records"),
        "/dns/settings" => page("dns", "DNS Settings"),
        _ => return None,
    })
}

pub(super) fn page(name: &str, title: &str) -> Resp {
    let t = String::from_utf8_lossy(&asset("page.html", PAGE)).into_owned();
    let extra = if name == "dashboard" { "<script src=\"/s/land.js\"></script>\n" } else { "" };
    let mut html = t.replace("{title}", title).replace("{name}", name).replace("{extra}", extra);
    for (file, built_in) in [("app.js", JS), ("style.css", CSS), ("land.js", LAND), ("icon.svg", ICON)] {
        html = html.replace(&format!("\"/s/{file}\""), &format!("\"/s/{file}?v={}\"", asset_tag(file, built_in)));
    }
    resp(200, "text/html; charset=utf-8", html)
}

pub(super) fn body(req: &Req) -> Value {
    serde_json::from_slice(&req.body).unwrap_or(Value::Null)
}

pub(super) fn s(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or("").trim().to_string()
}

#[cfg(test)]
mod fast_pages_tests {
    use super::*;

    #[test]
    fn only_plain_gets_keep_the_connection() {
        assert!(keep_open("GET", "/api/status", "HTTP/1.1", None));
        assert!(keep_open("GET", "/s/app.js", "HTTP/1.1", Some("keep-alive")));
        assert!(!keep_open("POST", "/api/confirm", "HTTP/1.1", None), "the change-confirm check always closes");
        assert!(!keep_open("GET", "/api/confirm", "HTTP/1.1", None));
        assert!(!keep_open("POST", "/api/dns/settings", "HTTP/1.1", None));
        assert!(!keep_open("GET", "/", "HTTP/1.0", None));
        assert!(!keep_open("GET", "/", "HTTP/1.1", Some("close")));
    }

    #[test]
    fn text_is_gzipped_and_unpacks_to_the_same_bytes() {
        use std::io::Read as _;
        let js = "function f(){return 1}\n".repeat(200);
        let z = gzip_for("/s/app.js", true, "application/javascript", js.as_bytes()).unwrap();
        assert!(z.len() * 5 < js.len());
        let mut back = String::new();
        flate2::read::GzDecoder::new(&z[..]).read_to_string(&mut back).unwrap();
        assert_eq!(back, js);
        assert_eq!(gzip_for("/s/app.js", true, "application/javascript", js.as_bytes()).unwrap(), z, "second ask served from the packed copy");
        assert!(gzip_for("/x", false, "application/json", b"{}").is_none(), "tiny answers stay plain");
        assert!(gzip_for("/s/a.png", false, "image/png", &[0u8; 4096]).is_none(), "binary stays plain");
    }

    #[test]
    fn pages_ask_for_versioned_static_files() {
        let html = String::from_utf8(page("dashboard", "Dashboard").body).unwrap();
        let tag = asset_tag("app.js", JS);
        assert!(html.contains(&format!("\"/s/app.js?v={tag}\"")), "{html}");
        assert!(html.contains("/s/style.css?v="));
        assert!(html.contains("/s/land.js?v="));
        assert_eq!(tag, asset_tag("app.js", JS), "tag is stable");
    }
}

