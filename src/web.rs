//! The HTTPS settings page. A small HTTP/1.1 server on rustls: one thread
//! per connection, one request per connection. That keeps it tiny, and it
//! means every confirm after a change is a fresh connection, which is the
//! point: it proves the browser can still get in.

use crate::app::App;
use crate::auth;
use crate::caplog::now;
use crate::config::Config;
use crate::policy::{normal_mac, parse_entry, DevicePolicy, Entry, Policy};
use crate::rules::Mode;
use crate::{geo, net};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

static OPEN: AtomicUsize = AtomicUsize::new(0);
const MAX_OPEN: usize = 64;
/// Most connections one address may hold open at once (A-10), so a few
/// slow clients can't take every worker.
const MAX_PER_IP: usize = 8;
/// Connections kept free for the safety computers, so they still reach the
/// page while other addresses hold the rest.
const SAFETY_RESERVE: usize = 4;
static PER_IP: Mutex<Option<HashMap<String, usize>>> = Mutex::new(None);
/// Whole time a request may take to send its headers (A-10). The body gets
/// one more second per 32 KiB on top. Short in tests so they run fast.
const HEAD_SECS: u64 = if cfg!(test) { 2 } else { 20 };

/// One open connection's place in OPEN and PER_IP, given back on drop so a
/// page that panics doesn't keep it for good (A-10).
struct Slot(String);
impl Slot {
    fn take(ip: &str, safety: bool) -> Option<Slot> {
        let mut m = PER_IP.lock().unwrap_or_else(|e| e.into_inner());
        let n = m.get_or_insert_with(HashMap::new).entry(ip.to_string()).or_insert(0);
        if *n >= MAX_PER_IP {
            return None;
        }
        let cap = if safety { MAX_OPEN } else { MAX_OPEN - SAFETY_RESERVE };
        if OPEN.fetch_add(1, Ordering::Relaxed) >= cap {
            OPEN.fetch_sub(1, Ordering::Relaxed);
            return None;
        }
        *n += 1;
        Some(Slot(ip.to_string()))
    }
}
impl Drop for Slot {
    fn drop(&mut self) {
        OPEN.fetch_sub(1, Ordering::Relaxed);
        let mut m = PER_IP.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(m) = m.as_mut() {
            if let Some(n) = m.get_mut(&self.0) {
                *n -= 1;
                if *n == 0 {
                    m.remove(&self.0);
                }
            }
        }
    }
}

const CSS: &str = include_str!("../assets/style.css");
const JS: &str = include_str!("../assets/app.js");
const ICON: &str = include_str!("../assets/icon.svg");
const LAND: &str = include_str!("../assets/land.js");
const PAGE: &str = include_str!("../assets/page.html");
const HELP_BUNDLE: &str = include_str!("../assets/help/bundle.json");
const MANUAL_HTML: &str = include_str!("../assets/manual.html");
const LICENSE_TXT: &str = include_str!("../assets/LICENSE");

/// Where the page files live on disk. A file there wins over the copy
/// built into the program, so the pages can be updated without a new
/// binary. FOILGW_WEB moves the folder.
fn web_dir() -> String {
    std::env::var("FOILGW_WEB").unwrap_or_else(|_| "/usr/share/foilgateway/web".into())
}

fn asset(name: &str, built_in: &'static str) -> Vec<u8> {
    std::fs::read(format!("{}/{name}", web_dir())).unwrap_or_else(|_| built_in.as_bytes().to_vec())
}

/// Board / SoC model when the kernel exposes one (Armbian / device-tree).
fn board_model() -> String {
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

/// Static file under the web folder, with a built-in fallback. Name must stay under web/.
fn web_file(rel: &str, built_in: &'static str) -> Option<Vec<u8>> {
    if rel.is_empty() || rel.contains("..") || rel.starts_with('/') || rel.contains('\\') {
        return None;
    }
    match std::fs::read(format!("{}/{rel}", web_dir())) {
        Ok(b) => Some(b),
        Err(_) if !built_in.is_empty() => Some(built_in.as_bytes().to_vec()),
        Err(_) => None,
    }
}

pub struct Req {
    pub method: String,
    pub path: String,
    pub query: HashMap<String, String>,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    pub ip: String,
    /// The address and port the browser connected to.
    pub local: String,
    pub local_port: u16,
}

pub struct Resp {
    status: u16,
    kind: &'static str,
    body: Vec<u8>,
    extra: Vec<String>,
}

fn resp(status: u16, kind: &'static str, body: impl Into<Vec<u8>>) -> Resp {
    Resp { status, kind, body: body.into(), extra: vec![] }
}

fn ok(v: Value) -> Resp {
    resp(200, "application/json", v.to_string())
}

fn bad(msg: impl std::fmt::Display) -> Resp {
    resp(400, "application/json", json!({ "error": msg.to_string() }).to_string())
}

fn download(body: Result<Vec<u8>, String>, kind: &'static str, name: &str) -> Resp {
    match body {
        Ok(b) => {
            let mut r = resp(200, kind, b);
            r.extra.push(format!("Content-Disposition: attachment; filename=\"{name}\""));
            r
        }
        Err(e) => bad(e),
    }
}

fn certs(app: &App) -> Value {
    let st = crate::certs::state(&app.dir);
    let thumb = crate::certs::ca_der(&app.dir).map(|d| crate::certs::thumbprint(&d)).unwrap_or_default();
    // The page certificate in use came from the old CA with no name limits.
    let old_issuer = st.ca_replaced > 0 && crate::certs::served_by_old_ca(&app.dir);
    json!({ "ca": st.ca, "ca_thumbprint": thumb, "server": st.server, "names": crate::certs::wanted_names(), "now": now(), "ca_replaced": st.ca_replaced, "ca_notice_seen": st.ca_notice_seen, "served_by_old_ca": old_issuer })
}

fn redirect(to: &str) -> Resp {
    let mut r = resp(303, "text/plain", "");
    r.extra.push(format!("Location: {to}"));
    r
}

/// Percent-encode a query value (unreserved and `/` stay as they are).
fn encode_query(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// A same-site path only: starts with a single '/', not '//' or a backslash, no scheme.
fn same_site_path(p: &str) -> Option<&str> {
    let p = p.trim();
    let b = p.as_bytes();
    if !p.starts_with('/') || p.starts_with("//") || b.get(1) == Some(&b'\\') {
        return None;
    }
    if b.contains(&b'\\') || p.contains("://") {
        return None;
    }
    if b.iter().any(|c| *c < 0x20 || *c == b' ' || *c == 0x7f) {
        return None;
    }
    Some(p)
}

/// The page the signer-in should return to, from this request's path and query.
fn request_next(req: &Req) -> Option<String> {
    if req.path == "/login" || req.path == "/setup" || req.path.starts_with("/api/") || req.path.starts_with("/s/") {
        return None;
    }
    same_site_path(&req.path)?;
    let mut n = req.path.clone();
    if !req.query.is_empty() {
        let mut parts: Vec<String> = req.query.iter().map(|(k, v)| format!("{}={}", encode_query(k), encode_query(v))).collect();
        parts.sort();
        n.push('?');
        n.push_str(&parts.join("&"));
    }
    same_site_path(&n).map(str::to_string)
}

/// `/login`, or `/login?next=` with a same-site path.
fn login_href(req: &Req) -> String {
    match request_next(req) {
        Some(n) => format!("/login?next={}", encode_query(&n)),
        None => "/login".into(),
    }
}

fn login_redirect(req: &Req) -> Resp {
    redirect(&login_href(req))
}

fn login_unauthorized(req: &Req) -> Resp {
    resp(401, "application/json", json!({"error": "Please sign in again.", "redirect": login_href(req)}).to_string())
}

fn cert(dir: &str) -> Result<Arc<rustls::ServerConfig>, String> {
    crate::certs::startup(dir)?;
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(crate::certs::Resolver));
    Ok(Arc::new(cfg))
}

pub fn serve(app: App) -> Result<(), String> {
    // Byte counts per connection. Off by default in the kernel, costs little.
    let acct = "/proc/sys/net/netfilter/nf_conntrack_acct";
    if std::fs::read_to_string(acct).map(|v| v.trim() != "1").unwrap_or(true) {
        let _ = std::fs::write(acct, "1");
    }
    let app = Arc::new(app);
    let tls = cert(&app.dir)?;
    // A change nobody confirmed before the stop is undone first, before
    // the settings port is read, so an unconfirmed port change goes too.
    app.undo_after_restart();
    let want = app.cfg.read().unwrap().as_ref().map(|c| c.admin_port).unwrap_or(FALLBACK_PORT);
    let want = std::env::var("FOILGW_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(want);
    let (listener, port) = match bind_settings(want) {
        Ok(l) => (l, want),
        // A busy port must not leave the gateway restarting forever with no
        // settings page: use 8443 until the owner picks a free port.
        Err(e) if want != FALLBACK_PORT => match bind_settings(FALLBACK_PORT) {
            Ok(l) => {
                if let Some(c) = app.cfg.write().unwrap().as_mut() {
                    c.admin_port = FALLBACK_PORT;
                    if !c.safety_ports.contains(&FALLBACK_PORT) {
                        c.safety_ports.push(FALLBACK_PORT);
                    }
                }
                app.log.note("alert", &format!("The settings page couldn't use port {want} ({e}), so it is on port {FALLBACK_PORT} for now. Pick a free port in Settings."));
                (l, FALLBACK_PORT)
            }
            Err(e2) => return Err(format!("can't listen on port {want} ({e}) or {FALLBACK_PORT} ({e2})")),
        },
        Err(e) => return Err(format!("can't listen on port {want}: {e}")),
    };
    crate::notify::start(&app.dir);
    app.log.note("setting", &format!("FoilGateway {} started, settings page on port {port}.", env!("CARGO_PKG_VERSION")));
    app.note_boot_hold();
    if app.cfg.read().unwrap().is_some() && !app.needs_setup() {
        // Put the saved rules back after a restart; this also lifts the
        // early boot hold once they are in (B-3).
        app.refresh_rules();
    }
    app.recover_setup();
    app.start_jobs();
    let rollback = app.cfg.read().unwrap().as_ref().map(|c| c.rollback_secs).unwrap_or(180);
    crate::updater::start_background(app.dir.clone(), rollback);
    let a = app.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_millis(500));
        if a.restart.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(1500));
            std::process::exit(0);
        }
    });
    listen_on(app, tls, listener, port)
}

/// The settings page's port when the saved one can't be used.
const FALLBACK_PORT: u16 = 8443;

/// Ports this process already serves the settings page on.
static LISTENING: Mutex<Vec<u16>> = Mutex::new(Vec::new());

fn bind_settings(port: u16) -> std::io::Result<TcpListener> {
    let l = TcpListener::bind(("::", port)).or_else(|_| TcpListener::bind(("0.0.0.0", port)))?;
    LISTENING.lock().unwrap_or_else(|e| e.into_inner()).push(port);
    Ok(l)
}

/// True when `port` is free for the settings page (or already ours).
fn port_free(port: u16) -> bool {
    if LISTENING.lock().unwrap_or_else(|e| e.into_inner()).contains(&port) {
        return true;
    }
    TcpListener::bind(("::", port)).or_else(|_| TcpListener::bind(("0.0.0.0", port))).is_ok()
}

/// Why `port` can't be the settings page's new port, if it can't.
fn port_problem(port: u64, current: u16) -> Option<String> {
    if !(1..=65535).contains(&port) || port == 22 {
        return Some("Pick a port from 1 to 65535, but not 22 (that's SSH).".into());
    }
    if port == 53 {
        return Some("Pick another port; 53 is for DNS.".into());
    }
    if port as u16 != current && !port_free(port as u16) {
        return Some(format!("Port {port} is already in use by another program on the gateway. Pick another."));
    }
    None
}

fn listen_on(app: Arc<App>, tls: Arc<rustls::ServerConfig>, l: TcpListener, port: u16) -> Result<(), String> {
    eprintln!("foilgw: settings page on https://0.0.0.0:{port}/");
    // Workers stay around and take connections off a queue. A thread per
    // connection grew the heap without bound on musl.
    let (tx, rx) = std::sync::mpsc::channel::<(TcpStream, Slot)>();
    let rx = Arc::new(Mutex::new(rx));
    let mut workers = 0;
    for s in l.incoming().flatten() {
        let ip = peer_ip(&s);
        let safety = ip.parse::<IpAddr>().is_ok_and(|a| app.cfg.read().unwrap_or_else(|e| e.into_inner()).as_ref().is_some_and(|c| c.safety_hosts.iter().any(|h| *h == a)));
        let Some(slot) = Slot::take(&ip, safety) else { continue };
        let busy = OPEN.load(Ordering::Relaxed);
        if busy > workers && workers < MAX_OPEN {
            workers += 1;
            let (app, tls, rx) = (app.clone(), tls.clone(), rx.clone());
            std::thread::spawn(move || loop {
                let next = rx.lock().unwrap_or_else(|e| e.into_inner()).recv();
                let Ok((s, slot)) = next else { return };
                // A panic in one page must not end this worker (A-10).
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handle(&app, tls.clone(), s)));
                drop(slot);
            });
        }
        let _ = tx.send((s, slot));
    }
    Ok(())
}

fn spawn_listener(app: &Arc<App>, port: u16) {
    let tls = match cert(&app.dir) {
        Ok(t) => t,
        Err(e) => return app.log.note("alert", &format!("The settings page couldn't open port {port} ({e}). The port change will be undone when its timer runs out.")),
    };
    if LISTENING.lock().unwrap_or_else(|e| e.into_inner()).contains(&port) {
        return; // Already open from an earlier change.
    }
    match bind_settings(port) {
        Ok(l) => {
            let a = app.clone();
            std::thread::spawn(move || {
                let _ = listen_on(a, tls, l, port);
            });
        }
        Err(e) => app.log.note("alert", &format!("The settings page couldn't open port {port} ({e}). The port change will be undone when its timer runs out.")),
    }
}

/// A waiting settings-port change is only kept from a page on the new
/// port, which proves the new port works.
fn port_not_kept_here(app: &App, req: &Req) -> Option<Resp> {
    let np = app.pending_port().filter(|np| *np != req.local_port)?;
    Some(ok(json!({ "kept": false, "port": np, "error": format!("To keep the port change, open the settings page on its new port ({np}).") })))
}

fn peer_ip(s: &TcpStream) -> String {
    match s.peer_addr().map(|a| a.ip()) {
        Ok(IpAddr::V6(v)) => v.to_ipv4_mapped().map(|x| x.to_string()).unwrap_or(v.to_string()),
        Ok(ip) => ip.to_string(),
        Err(_) => String::new(),
    }
}

/// One read that gives up at `by`, however slowly the client trickles in.
fn read_by(s: &mut rustls::StreamOwned<rustls::ServerConnection, TcpStream>, chunk: &mut [u8], by: Instant) -> Result<usize, String> {
    let left = by.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err("request took too long".into());
    }
    s.sock.set_read_timeout(Some(left.min(Duration::from_secs(15)))).ok();
    s.read(chunk).map_err(|e| e.to_string())
}

fn handle(app: &Arc<App>, tls: Arc<rustls::ServerConfig>, tcp: TcpStream) -> Result<(), String> {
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
    let head_by = Instant::now() + Duration::from_secs(HEAD_SECS);
    let head_end = loop {
        let n = read_by(&mut s, &mut chunk, head_by)?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if buf.len() > 32 * 1024 {
            return Ok(());
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.lines();
    let mut first = lines.next().unwrap_or("").split_whitespace();
    let method = first.next().unwrap_or("").to_string();
    let target = first.next().unwrap_or("/").to_string();
    let headers: HashMap<String, String> = lines.filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string())).collect();
    let len: usize = headers.get("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
    if len > 8 * 1024 * 1024 {
        return Ok(());
    }
    let mut body = buf[head_end + 4..].to_vec();
    let body_by = Instant::now() + Duration::from_secs(HEAD_SECS + (len / (32 * 1024)) as u64);
    while body.len() < len {
        let n = read_by(&mut s, &mut chunk, body_by)?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    let (path, qs) = target.split_once('?').unwrap_or((&target, ""));
    let query = qs.split('&').filter_map(|kv| kv.split_once('=')).map(|(k, v)| (k.to_string(), unescape(v))).collect();
    let req = Req { method, path: path.to_string(), query, headers, body, ip, local, local_port };
    let r = route(app, &req);
    let reason = match r.status {
        200 => "OK",
        303 => "See Other",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Error",
    };
    let mut out = format!(
        "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Frame-Options: DENY\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nStrict-Transport-Security: max-age=86400\r\nContent-Security-Policy: default-src 'self'; connect-src 'self' https://foilgateway.local:* https://192.168.30.1:* https://172.31.250.1:* https://10.250.30.1:* https://169.254.42.1:*; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'\r\n",
        r.status,
        r.kind,
        r.body.len()
    );
    for e in &r.extra {
        out += e;
        out += "\r\n";
    }
    out += "\r\n";
    s.write_all(out.as_bytes()).map_err(|e| e.to_string())?;
    s.write_all(&r.body).map_err(|e| e.to_string())?;
    s.conn.send_close_notify();
    let _ = s.flush();
    Ok(())
}

fn unescape(v: &str) -> String {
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

fn cookie(req: &Req) -> String {
    req.headers.get("cookie").and_then(|c| c.split(';').find_map(|kv| kv.trim().strip_prefix("fg_session=").map(String::from))).unwrap_or_default()
}

fn session_cookie(token: &str) -> String {
    format!("Set-Cookie: fg_session={token}; Path=/; HttpOnly; Secure; SameSite=Strict")
}

/// HTML shells the SPA owns. Direct load and refresh must hit these, not the
/// plain 404. Keep in sync with SUBS / nav in assets/app.js.
fn spa_page(path: &str) -> Option<Resp> {
    Some(match path {
        "/" => page("dashboard", "Dashboard"),
        "/devices" => page("devices", "Devices"),
        "/devices/troubleshoot" => page("devices", "Troubleshooter"),
        "/firewall" | "/firewall/audit" | "/firewall/geo" | "/firewall/white" | "/firewall/black"
        | "/firewall/rules" | "/firewall/mode" | "/firewall/presets" | "/firewall/hardening"
        | "/firewall/other" | "/firewall/coach" => {
            let title = match path {
                "/firewall/audit" => "Audit",
                "/firewall/geo" => "Geo-Blocking",
                "/firewall/white" => "Whitelist",
                "/firewall/black" => "Blacklist",
                "/firewall/rules" => "Rules as loaded",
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
        "/settings/updates" => page("settings", "Updates"),
        "/settings/help" => page("settings", "Help"),
        "/settings/about" => page("settings", "About"),
        _ => return None,
    })
}

fn page(name: &str, title: &str) -> Resp {
    let t = String::from_utf8_lossy(&asset("page.html", PAGE)).into_owned();
    let extra = if name == "dashboard" { "<script src=\"/s/land.js\"></script>\n" } else { "" };
    resp(200, "text/html; charset=utf-8", t.replace("{title}", title).replace("{name}", name).replace("{extra}", extra))
}

fn body(req: &Req) -> Value {
    serde_json::from_slice(&req.body).unwrap_or(Value::Null)
}

fn s(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or("").trim().to_string()
}

fn route(app: &Arc<App>, req: &Req) -> Resp {
    // Worker threads are reused: nobody owns a change until guarded() says who.
    crate::app::set_actor("", false);
    let p = req.path.as_str();
    match p {
        "/s/style.css" => return resp(200, "text/css", asset("style.css", CSS)),
        "/s/app.js" => return resp(200, "application/javascript", asset("app.js", JS)),
        "/s/icon.svg" => return resp(200, "image/svg+xml", asset("icon.svg", ICON)),
        "/s/land.js" => return resp(200, "application/javascript", asset("land.js", LAND)),
        "/s/manual.html" => return resp(200, "text/html; charset=utf-8", asset("manual.html", MANUAL_HTML)),
        "/s/LICENSE" => return resp(200, "text/plain; charset=utf-8", asset("LICENSE", LICENSE_TXT)),
        "/s/help/bundle.json" => {
            let b = web_file("help/bundle.json", HELP_BUNDLE).unwrap_or_else(|| HELP_BUNDLE.as_bytes().to_vec());
            return resp(200, "application/json; charset=utf-8", b);
        }
        p if p.starts_with("/s/help/") => {
            let name = &p["/s/help/".len()..];
            // Markdown chapters for Download Manual tooling; only known suffixes.
            if !(name.ends_with(".md") || name.ends_with(".json") || name.ends_with(".html")) {
                return resp(404, "text/plain", "not found");
            }
            let rel = format!("help/{name}");
            let built_in = if name == "bundle.json" { HELP_BUNDLE } else if name == "manual.html" { MANUAL_HTML } else { "" };
            match web_file(&rel, built_in) {
                Some(b) if !b.is_empty() || !built_in.is_empty() => {
                    let ctype = if name.ends_with(".json") {
                        "application/json; charset=utf-8"
                    } else if name.ends_with(".html") {
                        "text/html; charset=utf-8"
                    } else {
                        "text/markdown; charset=utf-8"
                    };
                    return resp(200, ctype, b);
                }
                _ => return resp(404, "text/plain", "not found"),
            }
        }
        _ => {}
    }
    // An API key in the Authorization header. A browser can't send this
    // header to another site without that site agreeing first, so key
    // requests don't need the X-FG header. Cookies are ignored for them.
    let bearer = req.headers.get("authorization").map(|v| v.trim().strip_prefix("Bearer ").unwrap_or("").trim().to_string());
    if let Some(key) = bearer {
        if !p.starts_with("/api/") || p == "/api/login" || p == "/api/logout" {
            return resp(404, "text/plain", "Not found");
        }
        if setup_open(app) || app.setup_mode() {
            return resp(503, "application/json", json!({"error": "The gateway is in setup."}).to_string());
        }
        return match app.auth.key_login(&key, &req.ip) {
            Ok(who) => guarded(app, req, who, ""),
            Err(e) if e.starts_with("Too many") => {
                app.log.auth_locked(&req.ip);
                resp(429, "application/json", json!({"error": e}).to_string())
            }
            Err(e) => {
                app.log.auth_alert("", &req.ip, &format!("A wrong API key was used from {}.", req.ip));
                resp(if e.starts_with("Too many") { 429 } else { 401 }, "application/json", json!({"error": e}).to_string())
            }
        };
    }
    // Every change needs this header. Other sites can't add it without asking first.
    if req.method == "POST" && req.headers.get("x-fg").map(String::as_str) != Some("1") {
        return resp(403, "text/plain", "missing X-FG header");
    }
    let token = cookie(req);
    // A session whose user was removed counts as signed out.
    let user = app.auth.user_for(&token).filter(|n| app.auth.who(n).is_some());

    // The reconnect check in the setup page: anything that answers will do.
    if p == "/api/ping" {
        return ok(json!({"ok": true}));
    }
    // First connect: nothing but the wizard until there's an admin and the
    // new layout has been confirmed.
    if setup_open(app) && user.is_none() {
        if let Some(r) = setup_route(app, req) {
            return r;
        }
        return if p.starts_with("/api/") { resp(401, "application/json", json!({"error": "setup", "redirect": "/setup"}).to_string()) } else { redirect("/setup") };
    }
    match p {
        "/login" => return page("login", "Sign in"),
        "/api/update-pending" if req.method == "GET" => return ok(crate::updater::pending_public(&app.dir)),
        "/api/login" if req.method == "POST" => {
            // A name and password never need more than this; a bigger body
            // is refused before any check or log line.
            if req.body.len() > 16 * 1024 {
                return bad("Wrong name or password.");
            }
            let b = body(req);
            return match app.auth.login(&s(&b, "user"), b["password"].as_str().unwrap_or(""), &req.ip) {
                Ok(t) => {
                    app.log.note("setting", &format!("{} signed in from {}.", s(&b, "user"), req.ip));
                    // A sign-in on the new build keeps a just-installed update.
                    if crate::updater::ack_pending(&app.dir) {
                        app.log.note("setting", "The update was kept (someone signed in after it).");
                    }
                    let mut r = ok(json!({"ok": true}));
                    r.extra.push(session_cookie(&t));
                    r
                }
                Err(e) => {
                    if e.starts_with("Too many") {
                        app.log.auth_locked(&req.ip);
                    } else {
                        let name = crate::auth::log_name(&s(&b, "user"));
                        let shown = if name.is_empty() { "a name that can't be a user name".to_string() } else { name.clone() };
                        app.log.auth_alert(&name, &req.ip, &format!("Failed sign-in for {shown} from {}.", req.ip));
                    }
                    let mut r = bad(&e);
                    if e.starts_with("Too many") {
                        r.status = 429;
                    }
                    r
                }
            };
        }
        _ => {}
    }
    let Some(user) = user else {
        return if p.starts_with("/api/") { login_unauthorized(req) } else { login_redirect(req) };
    };
    // Any signed-in request after a change shows the browser still gets in.
    if p == "/api/confirm" {
        if app.wizard.lock().unwrap().applied.is_some() {
            return setup_confirm(app, req);
        }
        if let Some(r) = port_not_kept_here(app, req) {
            return r;
        }
        let admin = app.auth.who(&user).is_some_and(|w| w.admin);
        return ok(json!({ "kept": app.confirm_pending_as(&req.ip, &user, admin) }));
    }
    if app.setup_mode() {
        // Running setup again changes ports and addresses: admins only.
        if !app.auth.who(&user).is_some_and(|w| w.admin) {
            if p == "/setup" {
                return resp(403, "text/plain", "An admin is running setup. Try again when it's done.");
            }
            if p.starts_with("/api/setup") {
                return resp(403, "application/json", json!({"error": "Only an admin can run setup."}).to_string());
            }
        } else if let Some(r) = setup_route(app, req) {
            return r;
        }
        match p {
            "/api/logout" => {}
            p if p.starts_with("/api/") => return resp(401, "application/json", json!({"error": "setup", "redirect": "/setup"}).to_string()),
            _ => return redirect("/setup"),
        }
    }
    if let Some(r) = spa_page(p) {
        return r;
    }
    let Some(who) = app.auth.who(&user) else { return login_unauthorized(req) };
    guarded(app, req, who, &token)
}

/// The API Reference: every route a key can use, what it needs, and what
/// it does. The page and GET /api/reference both read this list.
pub const ROUTES: &[(&str, &str, &str, &str)] = &[
    ("GET", "/api/me", "any", "Who the key or session belongs to, and what it may do."),
    ("GET", "/api/reference", "any", "This list."),
    ("POST", "/api/confirm", "any", "Keep the change just made. A change waits for this and is undone when the undo time runs out (rollback_secs in /api/status) if nobody confirms it. Only the user who made the change, or an admin, can keep it; for anyone else kept is false. The page confirms for you; an API client sends this after each change."),
    ("GET", "/api/status", "any", "Traffic path, mode, links and safety. With the Status permission also the dashboard numbers (blocked counts, memory, disk, devices in audit)."),
    ("GET", "/api/dashboard", "status", "Everything on the dashboard, including alerts not yet handled."),
    ("GET", "/api/devices", "devices", "Every device, new and waiting devices included."),
    ("GET", "/api/troubleshoot", "alerts", "What stopped a device's connections. Add ?mac=."),
    ("GET", "/api/audit", "alerts", "Connections audit mode would have blocked."),
    ("GET", "/api/firewall", "firewall_view", "Firewall mode, lists and rules."),
    ("GET", "/api/ports", "firewall_view", "Open and watched ports."),
    ("GET", "/api/log", "log", "Capture Log lines. Takes kind, q, since, sort, offset and limit."),
    ("GET", "/api/log.txt", "log", "The Capture Log as a text file. Takes the same kind, q, today, from and to filters as /api/log."),
    ("GET", "/api/speed-test", "speed_view", "The last speed test results."),
    ("GET", "/api/updates", "updates_view", "The installed version and whether a newer one is out."),
    ("POST", "/api/device", "device_actions", "Block or allow a device, rename it, or mark it seen. Send mac with policy, name or seen. Sending allow or deny lists also needs the allow list or block list permission."),
    ("POST", "/api/list", "block_list", "Add or remove a Black list entry. Send list \"black\" with add or remove set to the entry. With list \"white\" it needs the allow list permission. Adding an entry that is on the other list moves it, so that needs both permissions."),
    ("POST", "/api/allow", "allow_list", "Allow something the Troubleshooter found. With reason \"devdeny\", or when the device's own deny list would block the allowed address or port, it also needs the block list permission. Opening a port from the router side (reason \"wan\") is for admins only."),
    ("POST", "/api/alert", "handle_alerts", "Mark one alert, device, block or audit line handled. Send id. When the line has a device, address and port (or a sign-in address and user), later matches stay in the log but are not raised again. Send action \"hear\" with id to allow those alerts again."),
    ("POST", "/api/alerts/clear", "handle_alerts", "Mark several alerts handled. Send ids, up to 500. If any id isn't a dashboard alert (alert or device line), nothing is cleared. Lines with a device, address and port also stay quiet later, as with /api/alert."),
    ("POST", "/api/audit", "handle_alerts", "Mark an audit finding handled (it is not allowed, so it is blocked once Audit is off). Send action \"keep\"."),
    ("POST", "/api/ports", "handle_alerts", "Mark a port as seen. Send action \"seen\"."),
    ("POST", "/api/speed-test", "speed_run", "Run or cancel a speed test. Send action \"run\" or \"cancel\"."),
    ("POST", "/api/updates/check", "updates_check", "Ask GitHub for the latest release now."),
];

/// What a request needs from the user asking.
#[derive(Debug, PartialEq)]
enum Need {
    Anyone,
    Admin,
    All(Vec<&'static str>),
}

/// The permission map for every route. Anything not named here is for
/// admins only, so a new route can't be opened to Custom users by accident.
fn need(req: &Req) -> Need {
    use Need::*;
    let one = |p: &'static str| All(vec![p]);
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/status") | ("GET", "/api/me") | ("GET", "/api/reference") | ("POST", "/api/logout") | ("POST", "/api/confirm") | ("POST", "/api/me/password") => Anyone,
        ("GET", "/api/dashboard") => one("status"),
        ("GET", "/api/devices") => one("devices"),
        ("GET", "/api/troubleshoot") | ("GET", "/api/audit") => one("alerts"),
        ("GET", "/api/firewall") | ("GET", "/api/ports") => one("firewall_view"),
        ("GET", "/api/log") | ("GET", "/api/log.txt") => one("log"),
        ("GET", "/api/speed-test") => one("speed_view"),
        ("GET", "/api/updates") | ("GET", "/api/updates/progress") | ("POST", "/api/updates/ack") => one("updates_view"),
        ("POST", "/api/updates/check") => one("updates_check"),
        ("POST", "/api/speed-test") => one("speed_run"),
        ("POST", "/api/alert") | ("POST", "/api/alerts/clear") => one("handle_alerts"),
        // Taking an entry off a device's deny list changes a block list too.
        // Opening a port from the router side is a Ports page change, which
        // is for admins only, whichever page it comes from.
        ("POST", "/api/allow") => match s(&body(req), "reason").as_str() {
            "devdeny" => All(vec!["allow_list", "block_list"]),
            "wan" => Admin,
            _ => one("allow_list"),
        },
        ("POST", "/api/audit") => {
            if s(&body(req), "action") == "keep" { one("handle_alerts") } else { Admin }
        }
        ("POST", "/api/ports") => {
            if s(&body(req), "action") == "seen" { one("handle_alerts") } else { Admin }
        }
        ("POST", "/api/list") => match s(&body(req), "list").as_str() {
            "black" => one("block_list"),
            "white" => one("allow_list"),
            _ => Admin,
        },
        ("POST", "/api/device") => {
            let b = body(req);
            if b["forget"].as_bool() == Some(true) {
                return Admin;
            }
            let mut want = Vec::new();
            if b["name"].is_string() || !b["policy"].is_null() || b["telemetry"].is_boolean() || b["seen"].as_bool() == Some(true) {
                want.push("device_actions");
            }
            if b["allow"].is_array() {
                want.push("allow_list");
            }
            if b["deny"].is_array() {
                want.push("block_list");
            }
            if want.is_empty() { one("device_actions") } else { All(want) }
        }
        _ => Admin,
    }
}

/// Per user: when the current 10-minute window started, calls refused in
/// it, and the id of its dashboard alert.
static REFUSALS: Mutex<Option<HashMap<String, (i64, u64, i64)>>> = Mutex::new(None);
const REFUSAL_WINDOW: i64 = 600;

/// At most one dashboard alert (and one message) per user per 10 minutes;
/// later refusals in the window update its count.
fn refused_alert(app: &App, user: &str, t: i64) {
    let mut m = REFUSALS.lock().unwrap_or_else(|e| e.into_inner());
    let e = m.get_or_insert_with(HashMap::new).entry(user.to_string()).or_insert((0, 0, 0));
    if t - e.0 >= REFUSAL_WINDOW {
        *e = (t, 0, 0);
    }
    e.1 += 1;
    let text = format!("{} refused call{} from {user}. Each one is in the Capture Log.", e.1, if e.1 == 1 { "" } else { "s" });
    e.2 = app.log.refused_summary((e.2 > 0).then_some(e.2), &text);
}

/// A-17: the admin routes an API key may use: reading settings, and
/// changing protection (firewall, lists, ports, devices, Best Practices).
/// Users, keys, passwords, notifications, certificates, backups, restore,
/// updates, restart, hold and setup stay for signed-in admins.
fn key_may(req: &Req) -> bool {
    matches!(
        (req.method.as_str(), req.path.as_str()),
        ("GET", "/api/settings") | ("GET", "/api/coach") | ("GET", "/api/certs")
            | ("POST", "/api/firewall") | ("POST", "/api/coach") | ("POST", "/api/list") | ("POST", "/api/allow")
            | ("POST", "/api/audit") | ("POST", "/api/ports") | ("POST", "/api/device") | ("POST", "/api/profile")
    )
}

/// Checks the permission map, then runs the route. Refusals go in the
/// Capture Log so the owner can see who tried what.
fn guarded(app: &Arc<App>, req: &Req, who: crate::auth::Who, token: &str) -> Resp {
    let allowed = match need(req) {
        Need::Anyone => true,
        Need::Admin => who.admin || (who.via_key && key_may(req)),
        Need::All(ps) => ps.iter().all(|p| who.can(p)),
    };
    if !allowed {
        app.log.refused(&format!("{} was refused: {} {} from {}{}.", who.name, req.method, req.path, req.ip, if who.via_key { " with an API key" } else { "" }));
        refused_alert(app, &who.name, now());
        return resp(403, "application/json", json!({"error": "This user isn't allowed to do that."}).to_string());
    }
    let user = who.name.clone();
    // Changes made by this request belong to this user (see App::confirm_pending_as).
    crate::app::set_actor(&user, who.admin);
    let p = req.path.as_str();
    match (req.method.as_str(), p) {
        ("GET", "/api/me") => ok(json!({"name": who.name, "admin": who.admin, "perms": who.perms})),
        // Any web user changes their own password; an API key can't.
        ("POST", "/api/me/password") => {
            if who.via_key {
                return resp(403, "application/json", json!({"error": "An API key can't change a password. Sign in on the web."}).to_string());
            }
            match own_password(app, req, &who.name) {
                Ok(()) => {
                    app.log.note("setting", &format!("{} changed their password. Their other sign-ins were ended.", who.name));
                    ok(json!({"ok": true}))
                }
                Err(e) => bad(e),
            }
        }
        // Sessions reach this before the permission check; keys come here.
        ("POST", "/api/confirm") => port_not_kept_here(app, req).unwrap_or_else(|| ok(json!({ "kept": app.confirm_pending_as(&req.ip, &who.name, who.admin) }))),
        ("GET", "/api/reference") => ok(json!({
            "auth": "Send the key in the Authorization header: Bearer fgk_...",
            "perms": crate::auth::PERMS.iter().map(|(id, group, label)| json!({"id": id, "group": group, "label": label})).collect::<Vec<_>>(),
            "routes": ROUTES.iter().map(|(m, p, n, w)| json!({"method": m, "path": p, "needs": n, "what": w})).collect::<Vec<_>>(),
        })),
        ("GET", "/api/users") => ok(users_view(app, &user)),
        ("GET", "/api/notify") => ok(crate::notify::view()),
        ("POST", "/api/notify") => match crate::notify::change(&body(req)) {
            Ok((v, line)) => {
                app.log.note("setting", &format!("{user} {line}."));
                ok(v)
            }
            Err(e) => bad(e),
        },
        ("POST", "/api/users") => users_change(app, req, &user),
        ("POST", "/api/hold") => match s(&body(req), "action").as_str() {
            "retry" => {
                app.refresh_rules();
                ok(json!({ "held": app.held.load(std::sync::atomic::Ordering::Relaxed), "why": app.held_why.lock().unwrap().clone() }))
            }
            "open" => match app.open_hold(&user) {
                Ok(()) => ok(json!({ "held": false })),
                Err(e) => bad(e),
            },
            _ => bad("Unknown action."),
        },
        ("GET", "/api/certs") => ok(certs(app)),
        ("POST", "/api/certs") => {
            if s(&body(req), "action") == "seen" {
                return match crate::certs::notice_seen(&app.dir) {
                    Ok(()) => ok(certs(app)),
                    Err(e) => bad(e),
                };
            }
            if s(&body(req), "action") != "new" {
                return bad("Unknown action.");
            }
            match crate::certs::issue(&app.dir, crate::certs::wanted_names()) {
                Ok(_) => {
                    app.log.note("setting", &format!("New certificate for the settings page, made by {user}."));
                    ok(certs(app))
                }
                Err(e) => bad(format!("Couldn't make a new certificate: {e}")),
            }
        }
        ("GET", "/api/certs/foilgateway-ca.crt") => download(crate::certs::ca_pem(&app.dir).map(String::into_bytes), "application/x-pem-file", "foilgateway-ca.crt"),
        ("GET", "/api/certs/foilgateway-ca.cer") => download(crate::certs::ca_der(&app.dir), "application/pkix-cert", "foilgateway-ca.cer"),
        (_, "/setup") => redirect("/"),
        ("POST", "/api/restart") => restart(app, &user),
        ("POST", "/api/rollback-version") => rollback_version(app, &user),
        ("GET", "/api/updates") => updates_status(app),
        ("POST", "/api/updates/check") => updates_check(app, &user),
        ("POST", "/api/updates/install") => updates_install(app, &user),
        ("GET", "/api/updates/progress") => ok(crate::updater::progress_json()),
        ("POST", "/api/updates/ack") => updates_ack(app),
        ("POST", "/api/updates/rollback") => rollback_version(app, &user),
        ("POST", "/api/logout") => {
            app.auth.end(&token);
            let mut r = ok(json!({"ok": true}));
            r.extra.push("Set-Cookie: fg_session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict".into());
            r
        }
        ("GET", "/api/speed-test") => ok(json!(app.speed_test.snapshot())),
        ("POST", "/api/speed-test") => speed_test_change(app, req, &user),
        ("GET", "/api/status") => ok(status(app, &user)),
        ("GET", "/api/dashboard") => ok(dashboard_view(app, &user, qs(req, "map_view") == "blocked")),
        ("GET", "/api/devices") => ok(devices(app, &user, req)),
        ("POST", "/api/device") => device_change(app, req),
        ("GET", "/api/troubleshoot") => ok(troubleshoot(app, &user, req)),
        ("POST", "/api/allow") => allow_change(app, req, &who),
        ("GET", "/api/audit") => ok(audit_page(app, &user)),
        ("POST", "/api/audit") => audit_change(app, req, &user),
        ("POST", "/api/profile") => profile_change(app, req, &user),
        ("POST", "/api/alert") => {
            let b = body(req);
            match b["id"].as_i64() {
                Some(id) => {
                    if !app.log.can_handle(&[id]) {
                        return bad("That line can't be marked handled.");
                    }
                    if s(&b, "action") == "hear" {
                        let notes = app.log.quiet_notes(&[id]);
                        if !app.log.hear_again(id) {
                            return bad("Nothing to change.");
                        }
                        let what = if notes.is_empty() { "that line".into() } else { notes.join("; ") };
                        app.log.note("setting", &format!("{user} allowed alerts again for {what}."));
                        return ok(json!({ "ok": true }));
                    }
                    let n = app.log.handle_id(id);
                    let notes = app.log.quiet_notes(&[id]);
                    if notes.is_empty() {
                        if n > 0 {
                            app.log.note("setting", &format!("{user} marked a log line handled."));
                        }
                    } else {
                        app.log.note("setting", &format!("{user} stopped alerts for {}.", notes.join("; ")));
                    }
                    ok(json!({ "ok": true }))
                }
                None => bad("Which alert?"),
            }
        }
        ("POST", "/api/alerts/clear") => {
            let b = body(req);
            let ids: Vec<i64> = b["ids"].as_array().map(|a| a.iter().filter_map(Value::as_i64).collect()).unwrap_or_default();
            if ids.is_empty() || ids.len() > 500 {
                return bad("Which alerts?");
            }
            if !app.log.are_alerts(&ids) {
                return bad("Only alerts can be cleared.");
            }
            let n = app.log.handle_ids(&ids);
            let notes = app.log.quiet_notes(&ids);
            let extra = if notes.is_empty() { String::new() } else { format!(" Stopped later alerts for {}.", notes.join("; ")) };
            app.log.note("setting", &format!("{user} cleared {n} alert{} from the dashboard.{extra}", if n == 1 { "" } else { "s" }));
            ok(json!({ "ok": true, "cleared": n }))
        }
        ("GET", "/api/firewall") => ok(firewall(app, &user, req.query.contains_key("rules"))),
        ("POST", "/api/firewall") => firewall_change(app, req),
        ("GET", "/api/coach") => ok(coach_get(app, &user)),
        ("POST", "/api/coach") => coach_post(app, req),
        ("POST", "/api/list") => list_change(app, req, &who),
        ("GET", "/api/ports") => ok(ports(app, &user, req)),
        ("POST", "/api/ports") => ports_change(app, req, &user),
        ("GET", "/api/log") => {
            let off = app.tz_offset();
            let kind = qs(req, "kind");
            let (mut since, until) = date_range(req, off);
            if req.query.contains_key("today") {
                since = since.max(app.midnight());
            }
            let q = qs(req, "q");
            let focus = qn(req, "focus", 0, i64::MAX);
            let (mut rows, total) = app.log.page(&kind, &q, since, until, &qs(req, "sort"), qn(req, "offset", 0, i64::MAX), qn(req, "limit", 200, 1000));
            if focus > 0 && !rows.iter().any(|r| r.id == focus) {
                if let Some(row) = app.log.get(focus) {
                    rows.insert(0, row);
                }
            }
            let download_bytes = app.log.download_bytes(&kind, &q, since, until);
            ok(json!({ "status": status(app, &user), "rows": log_rows(app, rows), "total": total, "offset": off, "download_bytes": download_bytes }))
        }
        ("GET", "/api/log.txt") => {
            let off = app.tz_offset();
            // The same filters as the Capture Log page (kind, search, Today, dates).
            let (mut since, until) = date_range(req, off);
            if req.query.contains_key("today") {
                since = since.max(app.midnight());
            }
            let mut t = String::from("time\tkind\tcount\thandled\tline\n");
            for r in app.log.page(&qs(req, "kind"), &qs(req, "q"), since, until, "old", 0, i64::MAX).0 {
                let ports = if r.remote.is_empty() || r.ports.is_empty() { String::new() } else { format!(" [{}]", r.ports.replace(',', ", ")) };
                let domain = if r.domain.is_empty() { String::new() } else { format!(" ({})", r.domain) };
                t += &format!("{}\t{}\t{}\t{}\t{}{domain}{ports}\n", stamp(r.last + off), r.kind, r.count, if r.handled { "handled" } else { "" }, r.text);
            }
            let span = match (qs(req, "from"), qs(req, "to")) {
                (f, t) if f.is_empty() && t.is_empty() => String::new(),
                (f, t) => format!(" from {} to {}", if f.is_empty() { "the start".into() } else { f }, if t.is_empty() { "now".into() } else { t }),
            };
            app.log.note("setting", &format!("{user} downloaded the Capture Log{span}."));
            let mut r = resp(200, "text/plain; charset=utf-8", t);
            r.extra.push("Content-Disposition: attachment; filename=\"foilgateway-log.txt\"".into());
            r
        }
        ("GET", "/api/settings") => ok(settings(app, &user)),
        ("POST", "/api/settings") => settings_change(app, req, &user),
        ("GET", "/api/backup") => {
            let b = json!({ "foilgateway_backup": 1, "gateway_conf": app.cfg.read().unwrap().as_ref().map(|c| c.to_text()), "policy": *app.policy.read().unwrap() });
            let mut r = resp(200, "application/json", serde_json::to_string_pretty(&b).unwrap());
            r.extra.push("Content-Disposition: attachment; filename=\"foilgateway-settings.json\"".into());
            r
        }
        ("POST", "/api/restore") => {
            let b = body(req);
            let Some(mut pol) = Policy::from_value_migrated(b["policy"].clone()) else { return bad("That file isn't a FoilGateway settings backup.") };
            // Nothing from a backup file reaches the firewall rules unchecked.
            for n in pol.validate() {
                app.log.note("alert", &format!("Backup from {user}: {n}."));
            }
            let cfg = match b["gateway_conf"].as_str().map(Config::parse) {
                Some(Ok(c)) => Some(c),
                Some(Err(e)) => return bad(format!("The ports part of the backup is broken: {e}")),
                None => None,
            };
            if let Some(c) = &cfg {
                let cur = app.cfg.read().unwrap().as_ref().map(|o| o.admin_port);
                if let Some(e) = (cur != Some(c.admin_port)).then(|| port_problem(c.admin_port as u64, cur.unwrap_or(0))).flatten() {
                    return bad(format!("The backup's settings port can't be used: {e}"));
                }
            }
            let old_ports = app.cfg.read().unwrap().as_ref().map(|c| (c.wan.clone(), c.lan.clone()));
            let new_ports = cfg.as_ref().map(|c| (c.wan.clone(), c.lan.clone()));
            let r = app.change(cfg, pol, &format!("settings restored from a backup by {user}"));
            if let Some(p) = r.as_ref().ok().and(app.pending_port()) {
                spawn_listener(app, p);
            }
            // Different ports in the backup move the bridge too, as the
            // Ports page does (A-12).
            if let (true, Some((wan, lan))) = (r.is_ok(), &new_ports) {
                if old_ports.as_ref() != new_ports.as_ref() && crate::bridge::exists() {
                    if let Err(e) = crate::bridge::reshape(&app.dir, wan, lan) {
                        app.undo_now();
                        return bad(format!("Couldn't change the bridge ports, so the restore is undone: {e}"));
                    }
                }
            }
            done(r)
        }
        _ => resp(404, "text/plain", "Not found"),
    }
}

fn setup_route(app: &Arc<App>, req: &Req) -> Option<Resp> {
    Some(match (req.method.as_str(), req.path.as_str()) {
        (_, "/setup") => page("setup", "Setup"),
        ("GET", "/api/setup/info") => setup_info(app, req),
        ("POST", "/api/setup/state") => setup_state(app, req),
        ("POST", "/api/setup/blink") => setup_blink(app, req),
        ("POST", "/api/setup") => setup_apply(app, req),
        ("POST", "/api/setup/confirm") => setup_confirm(app, req),
        _ => return None,
    })
}

fn qs(req: &Req, k: &str) -> String {
    req.query.get(k).cloned().unwrap_or_default()
}

fn qn(req: &Req, k: &str, def: i64, max: i64) -> i64 {
    req.query.get(k).and_then(|v| v.parse::<i64>().ok()).unwrap_or(def).clamp(0, max)
}

/// Seconds since 1970 at local midnight of a YYYY-MM-DD date.
fn day_start(d: &str, offset: i64) -> Option<i64> {
    let mut it = d.splitn(3, '-').map(|x| x.parse::<i64>().ok());
    let (y, m, day) = (it.next()??, it.next()??, it.next()??);
    if !(1..=12).contains(&m) || !(1..=31).contains(&day) {
        return None;
    }
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some((era * 146097 + doe - 719468) * 86400 - offset)
}

/// from= and to= (both days included) as a span of seconds.
fn date_range(req: &Req, offset: i64) -> (i64, i64) {
    let from = day_start(&qs(req, "from"), offset).unwrap_or(0);
    let to = day_start(&qs(req, "to"), offset).map(|t| t + 86399).unwrap_or(i64::MAX);
    (from, to)
}

fn done(r: Result<u64, String>) -> Resp {
    match r {
        Ok(secs) => ok(json!({ "pending": secs > 0, "secs": secs })),
        Err(e) => bad(e),
    }
}

pub fn stamp(t: i64) -> String {
    let days = t.div_euclid(86400);
    let sec = t.rem_euclid(86400);
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}", sec / 3600, sec / 60 % 60, sec % 60)
}

fn parse_hosts(v: &Value) -> Result<Vec<String>, String> {
    let list: Vec<String> = match v {
        Value::Array(a) => a.iter().filter_map(|x| x.as_str()).map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect(),
        Value::String(t) => t.split([',', ' ', '\n']).map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect(),
        _ => vec![],
    };
    for h in &list {
        h.parse::<std::net::IpAddr>().map_err(|_| format!("{h} isn't an address like 10.10.10.42 or 2001:db8::42"))?;
    }
    Ok(list)
}

fn lan_list(v: &Value) -> Option<Vec<String>> {
    match v {
        Value::Array(a) => Some(a.iter().filter_map(|x| x.as_str()).map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()),
        Value::String(t) => Some(t.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()),
        _ => None,
    }
}

fn build_cfg(b: &Value, old: Option<&Config>) -> Result<Config, String> {
    let lan = lan_list(&b["lan"]).or(old.map(|c| c.lan.clone())).unwrap_or_default();
    let wan = if b["wan"].is_string() { s(b, "wan") } else { old.map(|c| c.wan.clone()).unwrap_or_default() };
    if lan.is_empty() {
        return Err("Pick at least one LAN port.".into());
    }
    if lan.contains(&wan) {
        return Err("A port can't be WAN and LAN at once.".into());
    }
    let safety = b["safety"].as_bool().or(old.map(|c| c.safety)).unwrap_or(true);
    let hosts = if b.get("safety_hosts").is_some() { parse_hosts(&b["safety_hosts"])? } else { old.map(|c| c.safety_hosts.iter().map(|h| h.to_string()).collect()).unwrap_or_default() };
    let port = b["admin_port"].as_u64().or_else(|| s(b, "admin_port").parse().ok()).unwrap_or(old.map(|c| c.admin_port as u64).unwrap_or(8443));
    let extra: Vec<String> = old.map(|c| c.safety_ports.iter().filter(|p| **p != 22 && **p != c.admin_port).map(|p| p.to_string()).collect()).unwrap_or_default();
    let rollback = old.map(|c| c.rollback_secs).or_else(|| std::env::var("FOILGW_ROLLBACK_SECS").ok().and_then(|v| v.parse().ok())).unwrap_or(180);
    let placement = match b["placement"].as_str() {
        Some(v) => crate::presets::Placement::parse(v).ok_or_else(|| format!("placement: expected internet_switch or router_switch, got {v}"))?,
        None => old.map(|c| c.placement).unwrap_or_default(),
    };
    // B-9: facing the internet, the page and SSH start out answering only
    // your devices. Moving to that placement closes them too.
    let internet = placement == crate::presets::Placement::InternetSwitch;
    let from = match b["admin_from"].as_str() {
        Some("lan") => "lan",
        Some(_) => "both",
        None if internet && old.map_or(true, |c| c.placement != placement) => "lan",
        None => old.map(|c| if c.admin_from_wan { "both" } else { "lan" }).unwrap_or("both"),
    };
    let text = format!(
        "lan={}\nwan={wan}\nsafety={}\nsafety_hosts={}\nsafety_ports={}\nadmin_port={port}\nadmin_from={from}\nrollback_secs={rollback}\nplacement={}\n",
        lan.join(","),
        if safety { "on" } else { "off" },
        hosts.join(","),
        extra.join(","),
        placement.conf_value(),
    );
    let mut c = Config::parse(&text).map_err(|e| match e.as_str() {
        "safety is on but safety_hosts is empty" => String::from("Add at least one computer that always keeps access, or turn safety off."),
        _ => e,
    })?;
    c.fixed = old.and_then(|o| o.fixed.clone());
    c.kept = old.map(|o| o.kept.clone()).unwrap_or_default();
    Ok(c)
}

/// 255.255.255.0 or 24.
fn prefix_of(mask: &str) -> Option<u8> {
    let m = mask.trim().trim_start_matches('/');
    if let Ok(n) = m.parse::<u8>() {
        return (1..=32).contains(&n).then_some(n);
    }
    let bits = u32::from(m.parse::<std::net::Ipv4Addr>().ok()?);
    let n = bits.leading_ones();
    (n >= 1 && bits.checked_shl(n).unwrap_or(0) == 0).then_some(n as u8)
}

/// The fixed address form: ip, mask, gateway, dns.
fn fixed_from(b: &Value) -> Result<crate::config::Fixed, String> {
    let ip: std::net::Ipv4Addr = s(b, "ip").trim().parse().map_err(|_| "The address should look like 10.10.10.5.".to_string())?;
    let prefix = prefix_of(&s(b, "mask")).ok_or("The mask should look like 255.255.255.0.")?;
    let net = |a: std::net::Ipv4Addr| u32::from(a) & (u32::MAX << (32 - prefix as u32));
    let gateway = match s(b, "gateway").trim() {
        "" => None,
        g => {
            let g: std::net::Ipv4Addr = g.parse().map_err(|_| "The gateway should look like 10.10.10.1.".to_string())?;
            if net(g) != net(ip) {
                return Err(format!("The gateway {g} isn't on the same network as {ip}/{prefix}."));
            }
            Some(g)
        }
    };
    if gateway == Some(ip) {
        return Err("The gateway can't be the gateway's own address.".into());
    }
    let mut dns = Vec::new();
    for d in s(b, "dns").split([',', ' ']).map(str::trim).filter(|d| !d.is_empty()) {
        dns.push(d.parse().map_err(|_| format!("{d} isn't a DNS server address."))?);
    }
    Ok(crate::config::Fixed { ip, prefix, gateway, dns })
}

const STEPS: [&str; 8] = ["Welcome", "Admin", "Mode", "Ports", "Settings port", "Safety", "Review", "Apply"];

/// Setup pages answer without a sign-in while nobody has one yet: on the
/// first run, and while that run's new layout waits for its confirm.
fn setup_open(app: &App) -> bool {
    !app.auth.has_users() || {
        let w = app.wizard.lock().unwrap();
        w.active && !w.created_user.is_empty()
    }
}

/// The wizard as the page sees it. The password hash stays here.
fn wizard_json(app: &App) -> Value {
    let mut w = app.wizard.lock().unwrap();
    if !w.active || w.step.is_empty() {
        let cfg = app.cfg.read().unwrap().clone();
        w.active = true;
        w.step = if app.auth.has_users() { "Mode".into() } else { "Welcome".into() };
        w.safety = cfg.as_ref().map(|c| if c.safety { "on" } else { "off" }).unwrap_or("on").into();
        w.admin_port = cfg.as_ref().map(|c| c.admin_port).unwrap_or(8443);
        w.lan = cfg.as_ref().map(|c| c.lan.clone()).unwrap_or_default();
        w.wan = cfg.as_ref().map(|c| c.wan.clone()).unwrap_or_default();
        w.safety_hosts = cfg.as_ref().map(|c| c.safety_hosts.iter().map(|h| h.to_string()).collect::<Vec<_>>().join(", ")).unwrap_or_default();
        w.new_devices = serde_json::to_value(app.policy.read().unwrap().new_devices).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default();
        if w.placement.is_empty() {
            w.placement = cfg.as_ref().map(|c| c.placement.conf_value().to_string()).unwrap_or_else(|| "router_switch".into());
        }
        if let Err(e) = crate::wizard::save(&app.dir, &w) { app.log.note("alert", &e); }
    }
    let left = app.pending.lock().unwrap().as_ref().map(|p| p.deadline.saturating_duration_since(std::time::Instant::now()).as_secs());
    let placement = if w.placement.is_empty() { "router_switch".into() } else { w.placement.clone() };
    json!({
        "step": w.step, "user": w.user, "has_password": !w.pw_hash.is_empty(), "lan": w.lan, "wan": w.wan,
        "admin_port": w.admin_port, "safety": w.safety != "off", "safety_hosts": w.safety_hosts, "new_devices": w.new_devices,
        "placement": placement,
        "applied": w.applied.as_ref().map(|a| json!({"secs": a.secs, "left": left.unwrap_or(0)})), "note": w.note,
        "first": !app.auth.has_users() || !w.created_user.is_empty(),
    })
}

fn setup_info(app: &App, req: &Req) -> Resp {
    let here = net::port_of(&req.ip);
    let ports: Vec<Value> = net::ports()
        .into_iter()
        .map(|p| {
            let (blinking, no_blink) = app.anyport.blink_state(&p.name);
            let mut v = json!(p);
            v["here"] = json!(here.as_deref() == Some(p.name.as_str()));
            v["blinking"] = json!(blinking);
            v["no_blink"] = json!(no_blink);
            v
        })
        .collect();
    // Whoever hands out addresses upstream is on the WAN side.
    let wan_guess = ports.iter().find(|p| p["default_route"] == true).or_else(|| ports.iter().find(|p| p["leased"].as_array().is_some_and(|l| !l.is_empty()))).and_then(|p| p["name"].as_str());
    let wizard = wizard_json(app);
    ok(json!({
        "ports": ports,
        "here": here,
        "client_ip": req.ip,
        "local": req.local,
        "wan_guess": wan_guess,
        "fallback_addr": app.anyport.fallback_addr().to_string(),
        "last_try": crate::anyport::SETUP_ADDR.to_string(),
        "name": crate::mdns::NAME,
        "wizard": wizard,
        "hostname": std::fs::read_to_string("/etc/hostname").unwrap_or_default().trim(),
        "port": req.local_port,
    }))
}

/// Saves what the page has so far. Checked here, so a bad value shows on
/// the step it belongs to.
fn setup_state(app: &App, req: &Req) -> Resp {
    let b = body(req);
    let mut w = app.wizard.lock().unwrap();
    if w.applied.is_some() {
        return bad("The new layout is waiting for its confirm. Wait for it, or for it to be undone.");
    }
    if b["user"].is_string() {
        let u = s(&b, "user");
        if let Err(e) = auth::check_name(&u) {
            return bad(e);
        }
        w.user = u;
    }
    if let Some(pw) = b["password"].as_str().filter(|p| !p.is_empty()) {
        if let Err(e) = auth::check_password(pw) {
            return bad(e);
        }
        match auth::hash(pw) {
            Ok(h) => w.pw_hash = h,
            Err(e) => return bad(e),
        }
    }
    if let Some(l) = lan_list(&b["lan"]) {
        w.lan = l;
    }
    if b["wan"].is_string() {
        w.wan = s(&b, "wan");
    }
    if let Some(p) = b["admin_port"].as_u64().or_else(|| s(&b, "admin_port").parse().ok()) {
        if let Some(e) = port_problem(p, req.local_port) {
            return bad(e);
        }
        w.admin_port = p as u16;
    }
    if let Some(on) = b["safety"].as_bool() {
        w.safety = if on { "on" } else { "off" }.into();
    }
    if b["safety_hosts"].is_string() {
        w.safety_hosts = s(&b, "safety_hosts");
    }
    if b["new_devices"].is_string() {
        w.new_devices = s(&b, "new_devices");
    }
    if b["placement"].is_string() {
        let p = s(&b, "placement");
        if crate::presets::Placement::parse(&p).is_none() {
            return bad("Pick Between Internet And Switch, or Between Router And Switch.");
        }
        w.placement = p;
    }
    let step = s(&b, "step");
    if STEPS.contains(&step.as_str()) {
        w.step = step;
        w.note.clear();
    }
    if let Err(e) = crate::wizard::save(&app.dir, &w) {
        return bad(e);
    }
    drop(w);
    ok(wizard_json(app))
}

fn setup_blink(app: &App, req: &Req) -> Resp {
    let name = s(&body(req), "port");
    if net::port(&name).is_none() {
        return bad("No such port.");
    }
    match app.anyport.blink(&name) {
        Ok(_) => ok(json!({"ok": true})),
        Err(e) => bad(e),
    }
}

fn setup_apply(app: &Arc<App>, req: &Req) -> Resp {
    let w = app.wizard.lock().unwrap().clone();
    if w.applied.is_some() {
        return bad("Already applied, waiting for the confirm.");
    }
    let first = !app.auth.has_users();
    if first && (w.user.is_empty() || w.pw_hash.is_empty()) {
        return bad("Go back to Admin and set a user name and password.");
    }
    let form = json!({ "lan": w.lan, "wan": w.wan, "safety": w.safety != "off", "safety_hosts": w.safety_hosts, "admin_port": w.admin_port, "placement": if w.placement.is_empty() { "router_switch".into() } else { w.placement.clone() } });
    let old = app.cfg.read().unwrap().clone();
    let cfg = match build_cfg(&form, old.as_ref()) {
        Ok(c) => c,
        Err(e) => return bad(e),
    };
    if cfg.lan.iter().chain([&cfg.wan]).any(|p| net::port(p).is_none()) {
        return bad("Pick ports this gateway has.");
    }
    let mut pol = app.policy.read().unwrap().clone();
    pol.new_devices = serde_json::from_value(json!(w.new_devices)).unwrap_or(pol.new_devices);
    let old_text = std::fs::read_to_string(&app.conf_path).ok();
    if first {
        // Mark the account as ours before it exists, so the page's heartbeat
        // isn't sent to the sign-in page in between.
        app.wizard.lock().unwrap().created_user = w.user.clone();
        if let Err(e) = app.auth.add_hashed(&w.user, &w.pw_hash) {
            app.wizard.lock().unwrap().created_user.clear();
            return bad(e);
        }
        app.log.note("setting", &format!("Admin {} created from {}.", w.user, req.ip));
    }
    match app.change(Some(cfg.clone()), pol, &format!("setup: LAN {}, WAN {}, settings port {}", cfg.lan.join(", "), cfg.wan, cfg.admin_port)) {
        Ok(secs) => {
            let mut w = app.wizard.lock().unwrap();
            w.applied = Some(crate::wizard::Applied { at: now(), secs });
            w.old_cfg = old_text;
            w.step = "Apply".into();
            w.note.clear();
            if first {
                w.created_user = w.user.clone();
            }
            if let Err(e) = crate::wizard::save(&app.dir, &w) { app.log.note("alert", &e); }
            drop(w);
            // The rules are in; now the ports go into the bridge. An undo
            // takes it apart again.
            if !crate::bridge::exists() {
                crate::bridge::mark_pending(&app.dir);
            }
            let members: Vec<String> = std::iter::once(cfg.wan.clone()).chain(cfg.lan.iter().cloned()).collect();
            let had_fallback = app.anyport.serving_fallback(&members);
            if let Err(e) = crate::bridge::up(&app.dir, &cfg.wan, &cfg.lan, &app.anyport.ours()) {
                app.undo_now();
                return bad(format!("Couldn't build the bridge, so setup is being undone: {e}"));
            }
            app.anyport.bridged(&members, had_fallback);
            app.log.note("setting", &format!("Bridge {} built: {} toward the router, {} toward your devices.", crate::bridge::NAME, cfg.wan, cfg.lan.join(", ")));
            if let Some(p) = app.pending.lock().unwrap().as_ref().and_then(|p| p.new_port) {
                spawn_listener(app, p);
            }
            ok(json!({ "pending": true, "secs": secs, "port": cfg.admin_port }))
        }
        Err(e) => {
            if first {
                // Nothing went in, so don't keep the account either.
                let _ = app.auth.remove_last(&w.user);
                app.wizard.lock().unwrap().created_user.clear();
            }
            bad(e)
        }
    }
}

/// The new layout is kept only when this comes from a browser through the
/// bridge: that is what proves the owner can still get in. Either side
/// counts, since the settings page answers on both.
fn setup_confirm(app: &Arc<App>, req: &Req) -> Resp {
    let w = app.wizard.lock().unwrap().clone();
    if w.applied.is_none() {
        let done = !w.active && !app.needs_setup();
        return ok(json!({ "kept": done, "applied": false, "wizard": if done { Value::Null } else { wizard_json(app) } }));
    }
    let Some(cfg) = app.cfg.read().unwrap().clone() else { return bad("No settings to confirm.") };
    let here = net::port_of(&req.ip);
    let left = app.pending.lock().unwrap().as_ref().map(|p| p.deadline.saturating_duration_since(std::time::Instant::now()).as_secs()).unwrap_or(0);
    // Any browser that reaches the page through the bridge proves it works,
    // from the router side as much as from a device.
    // A port left out of the bridge doesn't count; that browser would be cut off.
    let through = here.as_deref().is_none_or(|p| p == crate::bridge::NAME || p == cfg.wan || cfg.lan.iter().any(|l| l == p));
    if !crate::bridge::exists() || !through {
        return ok(json!({ "kept": false, "applied": true, "here": here, "lan": cfg.lan, "left": left }));
    }
    let here = here.unwrap_or_else(|| crate::bridge::NAME.to_string());
    if app.pending_port().is_some_and(|np| np != req.local_port) || !app.confirm_pending(&req.ip) {
        return ok(json!({ "kept": false, "applied": true, "here": here, "lan": cfg.lan, "left": 0 }));
    }
    let mut w = app.wizard.lock().unwrap();
    *w = crate::wizard::Wizard { step: "Done".into(), ..Default::default() };
    if let Err(e) = crate::wizard::save(&app.dir, &w) { app.log.note("alert", &e); }
    drop(w);
    let local = req.local.parse().ok();
    // Everything now lives on the bridge. Setup's extra addresses go,
    // except the setup DHCP address when the router hasn't given the bridge one yet.
    let br = crate::bridge::NAME.to_string();
    // Ours, or one networkd got.
    let leased = app.anyport.owned().leases.contains_key(&br) || net::bridge_port().is_some_and(|p| p.ips.iter().any(|c| !c.starts_with("169.254.") && !crate::anyport::is_fallback_cidr(c) && c.contains('.')));
    if !leased {
        app.log.note("setting", &format!("The bridge has no address from the router yet, so {} stays on it for now.", app.anyport.fallback_addr()));
    }
    // The address this browser came in on stays too, so the page keeps working.
    let setup_addr = local.is_some_and(|l| l == crate::anyport::SETUP_ADDR || crate::dhcp::is_fallback(l));
    let keep: Vec<String> = if leased && !setup_addr { vec![] } else { vec![br.clone()] };
    app.anyport.finish(&keep, &br, local.map(|l| (br.clone(), l)));
    app.anyport.resume();
    app.log.note("setting", &format!("Setup confirmed from {} on {here}.", req.ip));
    ok(json!({ "kept": true, "here": here, "port": cfg.admin_port, "kept_setup_addr": app.anyport.owned().setup.contains(&br) || local.is_some_and(crate::dhcp::is_fallback) }))
}

fn status(app: &App, user: &str) -> Value {
    let cfg = app.cfg.read().unwrap().clone();
    let (in_path, why) = app.path_state();
    let port = |n: Option<String>| n.and_then(|n| net::port_cached(&n)).map(|p| json!(p)).unwrap_or(Value::Null);
    // Work only a dashboard card needs is skipped while that card is off.
    let cards = app.policy.read().unwrap().dash_cards.clone();
    let on = |id: &str| cards.get(id).copied().unwrap_or(true);
    let (used, total) = if on("memory") { net::memory() } else { (0, 0) };
    let disk = if on("disk") { net::disk(&app.dir) } else { (0, 0) };
    let pend = app.pending.lock().unwrap().as_ref().map(|p| json!({"what": p.what, "left": p.deadline.saturating_duration_since(std::time::Instant::now()).as_secs()}));
    // Copy out and let go: tz_offset below reads the policy again, and a
    // second read waits behind any writer, which then waits on us.
    let t = now();
    let (mode, telemetry_all, new_devices, timezone, hour12, date_fmt, auditing, admin_keep_both, white_expiry) = {
        let pol = app.policy.read().unwrap();
        let auditing: Vec<Value> = pol.devices.iter().filter(|(_, d)| d.auditing(t)).map(|(m, d)| json!({ "mac": m, "label": App::device_label(d, m), "until": d.audit_until })).collect();
        (pol.mode, pol.telemetry_all, pol.devices.values().filter(|d| d.new).count(), pol.timezone.clone(), pol.hour12, pol.date_fmt.clone(), auditing, pol.admin_keep_both, pol.white_expiry)
    };
    let admin_from_wan = cfg.as_ref().map(|c| c.admin_from_wan).unwrap_or(true);
    // Nudge while settings still answer from the router side, until LAN-only or Keep Both.
    let admin_nudge = admin_from_wan && !admin_keep_both && cfg.is_some();
    let (wan_bps, lan_bps) = {
        let l = app.live.lock().unwrap();
        (l.wan_bps, l.lan_bps)
    };
    let who = app.auth.who(user);
    let sums = if on("blocked") {
        let mid = app.midnight();
        let (today, usual, alarm_today, alarm_usual) = app.log.blocked_sums(mid);
        (app.blocked_today(today), usual, alarm_today, alarm_usual)
    } else {
        (0, 0, 0, 0)
    };
    let ca_notice = who.as_ref().is_some_and(|w| w.admin) && {
        let c = crate::certs::state(&app.dir);
        c.ca_replaced > 0 && !c.ca_notice_seen
    };
    // A-29: without "status" a user or key gets the header facts (path, mode,
    // links, safety, clock), not dashboard numbers or device names.
    let sees_status = who.as_ref().is_some_and(|w| w.can("status"));
    let sees_devices = sees_status || who.as_ref().is_some_and(|w| w.can("devices") || w.can("alerts"));
    let hold = {
        let why = app.held_why.lock().unwrap().clone();
        if why.is_empty() { serde_json::Value::Null } else { json!({ "why": why, "held": app.held.load(std::sync::atomic::Ordering::Relaxed), "open_anyway": app.open_anyway.load(std::sync::atomic::Ordering::Relaxed) }) }
    };
    let mut out = json!({
        "user": user,
        "admin": who.as_ref().is_some_and(|w| w.admin),
        "perms": who.map(|w| w.perms).unwrap_or_default(),
        "version": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "board": board_model(),
        "host": std::fs::read_to_string("/etc/hostname").unwrap_or_default().trim(),
        "in_path": in_path,
        "path_note": why,
        "mode": mode,
        "auditing": auditing,
        "wan_bps": [wan_bps.0, wan_bps.1],
        "lan_bps": [lan_bps.0, lan_bps.1],
        "telemetry_all": telemetry_all,
        "wan": port(cfg.as_ref().map(|c| c.wan.clone())),
        // The first LAN port with a cable stands for all of them on the dashboard.
        "lan": port(cfg.as_ref().and_then(|c| c.lan.iter().find(|l| net::port_cached(l).is_some_and(|p| p.link)).or(c.lan.first()).cloned())),
        "wan_name": cfg.as_ref().map(|c| c.wan.clone()),
        "lan_name": cfg.as_ref().map(|c| c.lan.join(", ")),
        "lans": cfg.as_ref().map(|c| c.lan.clone()).unwrap_or_default(),
        "filtering": net::bridge_filtering(),
        "bridge": crate::bridge::exists(),
        "uptime": net::uptime_secs(),
        "daemon_uptime": app.started.elapsed().as_secs(),
        "cpu": app.live.lock().unwrap().cpu,
        "temp": net::temperature(),
        "mem_used": used,
        "mem_total": total,
        "disk_used": disk.0,
        "disk_total": disk.1,
        // One pass over the block lines for all four (C-21). The page uses
        // only blocked_today; the other three stay for API users.
        "blocked_today": sums.0,
        "blocked_usual": sums.1,
        "blocked_alarm_today": sums.2,
        "blocked_alarm_usual": sums.3,
        "alarm_quiet": app.policy.read().unwrap().alarm_quiet(now()),
        "cards": cards,
        "new_devices": new_devices,
        "pending": pend,
        "safety": cfg.as_ref().map(|c| c.safety),
        "now": now(),
        "offset": app.tz_offset(),
        "timezone": timezone,
        "hour12": hour12,
        "date_fmt": date_fmt,
        "rollback_secs": cfg.as_ref().map(|c| c.rollback_secs).unwrap_or(180),
        "admin_from": if admin_from_wan { "both" } else { "lan" },
        "admin_nudge": admin_nudge,
        // Admins only: the CA was replaced by a name-limited one (A-14).
        "ca_notice": ca_notice,
        // B-3: the rules failed to load, so bridged traffic is held shut
        // (or an admin let it through anyway).
        "hold": hold,
        "white_expiry": white_expiry,
        // Newer release already known from the last check (memory only; no GitHub call, no update confirm).
        "update_available": crate::updater::available(),
    });
    if let Some(o) = out.as_object_mut() {
        if !sees_status {
            for k in ["host", "board", "wan_bps", "lan_bps", "telemetry_all", "cpu", "mem_used", "mem_total", "disk_used", "disk_total", "blocked_today", "blocked_usual", "blocked_alarm_today", "blocked_alarm_usual", "alarm_quiet", "cards"] {
                o.remove(k);
            }
        }
        if !sees_devices {
            o.remove("auditing");
            o.remove("new_devices");
        }
    }
    out
}

fn geo_state(app: &App) -> Value {
    let on = app.policy.read().unwrap().geo;
    let (phase, done, total) = (geo::PHASE.load(Ordering::Relaxed), geo::DONE.load(Ordering::Relaxed), geo::TOTAL.load(Ordering::Relaxed));
    let m = geo::meta(std::path::Path::new(&format!("{}/geo", app.dir)));
    json!({
        "on": on,
        "loaded": app.geo.read().unwrap().loaded(),
        "phase": phase,
        "done": done,
        "total": total,
        "size_note": geo::SIZE_NOTE,
        "source": geo::SOURCE,
        "month": m.month,
        "fetched_at": m.fetched_at,
        "error": m.error,
        "next_try": geo::NEXT_TRY.load(Ordering::Relaxed),
    })
}

/// The line under a device's name. The maker shows only when the name
/// isn't already the maker's.
fn device_sub(d: &crate::policy::Device, mac: &str) -> String {
    let named = !d.name.is_empty() || !d.hostname.is_empty();
    let mut parts = Vec::new();
    if named && !d.vendor.is_empty() {
        parts.push(d.vendor.as_str());
    }
    if !d.ip.is_empty() {
        parts.push(d.ip.as_str());
    }
    parts.push(mac);
    parts.join(" · ")
}

fn device_json(app: &App, mac: &str, d: &crate::policy::Device) -> Value {
    let live = app.live.lock().unwrap();
    let rate = live.rates.get(mac).copied().unwrap_or((0.0, 0.0));
    let tot = live.totals.get(mac).copied().unwrap_or((0, 0));
    json!({
        "mac": mac, "label": App::device_label(d, mac), "sub": device_sub(d, mac), "name": d.name, "hostname": d.hostname, "ip": d.ip, "vendor": d.vendor,
        "policy": d.policy, "telemetry": d.telemetry, "allow": d.allow, "deny": d.deny,
        "first_seen": d.first_seen, "last_seen": d.last_seen, "new": d.new,
        "up_rate": rate.0, "down_rate": rate.1, "up": tot.0, "down": tot.1,
        "online": now() - d.last_seen < 120,
        "audit_until": d.audit_until, "auditing": d.auditing(now()),
    })
}

/// Colour by where the data is going, as the desktop app's map_dir does:
/// who started it would paint nearly everything as outbound. Ties and
/// missing counts fall back to who started it.
fn map_dir(bytes_in: u64, bytes_out: u64, remote_started: bool) -> &'static str {
    if bytes_in > bytes_out {
        "in"
    } else if bytes_out > bytes_in {
        "out"
    } else if remote_started {
        "in"
    } else {
        "out"
    }
}

/// One connection seen from the local device: (device, remote, dir).
/// (device label, device MAC or "", remote address, direction).
fn side<'a>(by_ip: &'a HashMap<String, (String, String)>, c: &'a net::Conn) -> (&'a str, &'a str, &'a str, &'static str) {
    let (dev, mac, remote, remote_started, bytes_in, bytes_out) = if let Some(d) = by_ip.get(&c.src) {
        (d.0.as_str(), d.1.as_str(), c.dst.as_str(), false, c.reply_bytes, c.orig_bytes)
    } else if let Some(d) = by_ip.get(&c.dst) {
        (d.0.as_str(), d.1.as_str(), c.src.as_str(), true, c.orig_bytes, c.reply_bytes)
    } else {
        (c.src.as_str(), "", c.dst.as_str(), false, c.reply_bytes, c.orig_bytes)
    };
    (dev, mac, remote, map_dir(bytes_in, bytes_out, remote_started))
}

/// Live connections through the gateway: the biggest 200 for the list,
/// and every one of them summed by place and direction for the map, so
/// the map leaves nothing out. `only` keeps one device's, by its address.
fn conns(app: &App, only: Option<&str>) -> (Vec<Value>, Value) {
    let by_ip:HashMap<String,(String,String)>=app.policy.read().unwrap().devices.iter().filter(|(_,d)|!d.ip.is_empty()).map(|(m,d)|(d.ip.clone(),(App::device_label(d,m),m.clone()))).collect();
    let own:std::collections::HashSet<String>=net::all_ports_cached().iter().flat_map(|p|p.ips.iter()).map(|c|c.split('/').next().unwrap_or("").to_string()).collect();
    let all=net::connections_cached();
    let mut list:Vec<_>=all.iter().filter(|c|!own.contains(&c.src)&&!own.contains(&c.dst)).filter(|c|only.is_none_or(|ip|c.src==ip||c.dst==ip)).collect();
    list.sort_unstable_by_key(|c|std::cmp::Reverse(c.bytes));
    let geo=app.geo.read().unwrap();let names=geo::countries();
    let rows=list.into_iter().take(200).map(|c|{
        let(dev,mac,remote,dir)=side(&by_ip,c);
        let place=remote.parse().ok().and_then(|ip|geo.locate(ip));
        let domain=app.domain_of(mac,remote);let owner=app.owner_of(remote);
        let country=place.as_ref().map(|p|names.get(p.country.as_str()).copied().unwrap_or(p.country.as_str()).to_string()).unwrap_or_default();
        let ports=[(c.proto.clone(),c.dport)];
        let desc=crate::about::describe(&crate::about::Line{device:dev,dir,remote,domain:&domain,owner:&owner,country:&country,ports:if c.dport>0{&ports}else{&[]}});
        json!({"key":format!("{} {}:{} {}:{}",c.proto,c.src,c.sport,c.dst,c.dport),"device":dev,"mac":mac,"remote":remote,"dir":dir,"proto":c.proto,"port":c.dport,"state":c.state,"bytes":c.bytes,"place":place,"domain":domain,"owner":owner,"what":crate::ports::purpose(&c.proto,c.dport),"desc":desc})
    }).collect();
    drop(geo);
    (rows,if only.is_none(){observed_map(app,false)}else{Value::Null})
}

fn observed_map(app:&App,blocked:bool)->Value {
    let records:Vec<_>=if blocked {
        app.recent.lock().unwrap().stopped_since(now()-60).into_iter().map(|l|(crate::maptraffic::Key{mac:l.key.mac,remote:l.key.remote,inbound:!l.key.outbound},0,l.count)).collect()
    }else{
        app.map_traffic.lock().unwrap().current(std::time::Instant::now()).into_iter().map(|r|(r.key,r.bytes,1)).collect()
    };
    // Bytes are counted between two polls a few seconds apart; the rate
    // per second is what the map's hover shows (C-13).
    let secs=if blocked{0.0}else{app.map_traffic.lock().unwrap().secs()};
    type Flow=(f64,f64,u64,u64,Vec<String>,Vec<String>);
    let mut flows:HashMap<(i32,i32,&str),Flow>=HashMap::new();let mut per_country:HashMap<String,u64>=HashMap::new();
    let(mut unplaced,mut unplaced_bytes)=(0u64,0u64);let total:u64=records.iter().map(|r|r.2).sum();
    let pol=app.policy.read().unwrap();let geo=app.geo.read().unwrap();let names=geo::countries();
    for(k,bytes,n)in records {
        let place=k.remote.parse().ok().and_then(|ip|geo.locate(ip));
        let Some(p)=place else{unplaced+=n;unplaced_bytes+=bytes;continue};
        let dir=if k.inbound{"in"}else{"out"};
        *per_country.entry(p.country.clone()).or_default()+=n;
        let f=flows.entry(((p.lat*10.0).round()as i32,(p.lon*10.0).round()as i32,dir)).or_insert((p.lat,p.lon,0,0,Vec::new(),Vec::new()));f.2+=bytes;f.3+=n;
        let domain=app.domain_of(&k.mac,&k.remote);let owner=app.owner_of(&k.remote);
        let dest=if !domain.is_empty(){domain}else if !owner.is_empty(){owner}else{k.remote.clone()};
        if f.4.len()<4&&!f.4.contains(&dest){f.4.push(dest);}
        let dev=pol.devices.get(&k.mac).map(|d|App::device_label(d,&k.mac)).unwrap_or_else(||if k.mac.is_empty(){"Unidentified device".into()}else{k.mac.clone()});
        if f.5.len()<4&&!f.5.contains(&dev){f.5.push(dev);}
    }
    let mut flows:Vec<_>=flows.into_iter().map(|((_,_,dir),(lat,lon,bytes,n,top,devices))|json!({"lat":lat,"lon":lon,"dir":dir,"bytes":bytes,"rate":if secs>=0.5{Some((bytes as f64/secs).round() as u64)}else{None},"n":n,"names":top,"devices":devices,"blocked":blocked})).collect();
    flows.sort_unstable_by_key(|f|std::cmp::Reverse(f["bytes"].as_u64().unwrap_or(0)+f["n"].as_u64().unwrap_or(0)));
    let mut countries:Vec<_>=per_country.into_iter().map(|(code,n)|json!({"name":names.get(code.as_str()).copied().unwrap_or(&code),"code":code,"n":n})).collect();
    countries.sort_by_key(|c|std::cmp::Reverse(c["n"].as_u64().unwrap_or(0)));
    json!({"flows":flows,"countries":countries,"total":total,"unplaced":unplaced,"unplaced_bytes":unplaced_bytes,"blocked":blocked,"window_secs":if blocked{60}else{4}})
}

/// Only what still needs the owner: not handled, and not about a device
/// already trusted, LAN-only or blocked. Newest first.
fn true_alerts(rows: Vec<crate::caplog::Row>, settled: &std::collections::HashSet<String>) -> Vec<Value> {
    let mut out: Vec<_> = rows.into_iter().filter(|r| !r.handled && (r.outcome!="unknown"||!settled.contains(&r.device)) && r.reason != "surge" && r.reason != "refused" && r.outcome!="dropped" && !(r.kind == "device" && r.reason == "port_observed")).collect();
    out.sort_by_key(|r| std::cmp::Reverse(r.last));
    out.truncate(100);
    out.into_iter()
        .map(|r| {
            let link = alert_link(&r);
            let mut v = json!(r);
            v["link"] = json!(link);
            v
        })
        .collect()
}

/// Where clicking an alert takes the owner: the dashboard with that alert
/// open in a popup, with the actions for it.
fn alert_link(r: &crate::caplog::Row) -> String {
    format!("/?alert={}", r.id)
}

fn speed_test_change(app:&Arc<App>,req:&Req,user:&str)->Resp {
    if !app.auth.who(user).is_some_and(|w|w.can("speed_run")) {return resp(403,"application/json",json!({"error":"This user isn't allowed to run or cancel a speed test."}).to_string());}
    match s(&body(req),"action").as_str() {
        "run"=>match app.speed_test.start(){Ok(())=>ok(json!(app.speed_test.snapshot())),Err(e)=>resp(409,"application/json",json!({"error":e}).to_string())},
        "cancel"=>{app.speed_test.cancel();ok(json!(app.speed_test.snapshot()))},
        _=>bad("Unknown speed-test action."),
    }
}

/// Whether something brings the daemon back after it exits: systemd sets
/// INVOCATION_ID for its services (the unit has Restart=always); another
/// supervisor can say so with FOILGW_SUPERVISED=1.
fn supervised() -> bool {
    std::env::var_os("INVOCATION_ID").is_some() || std::env::var("FOILGW_SUPERVISED").as_deref() == Ok("1")
}

/// Settings > Setup > Restart. Answers first, then saves and exits so the
/// supervisor starts a fresh one; the rules stay loaded in the kernel
/// meanwhile, only the bridge setup at start interrupts traffic.

fn updates_status(app: &Arc<App>) -> Resp {
    // Reading doesn't keep a just-installed update (A-25): a sign-in on the
    // new build does, or POST /api/updates/ack.
    ok(crate::updater::status_json(&app.dir))
}

fn updates_check(app: &Arc<App>, user: &str) -> Resp {
    if !app.auth.who(user).is_some_and(|w| w.can("updates_check")) {
        return resp(403, "application/json", json!({"error": "This user isn't allowed to check for updates."}).to_string());
    }
    match crate::updater::check_now(&app.dir) {
        Ok(s) => {
            app.log.note("setting", &format!("{user} checked for updates (latest {}).", s.latest));
            ok(crate::updater::status_json(&app.dir))
        }
        Err(e) => {
            let mut st = crate::updater::status_json(&app.dir);
            if let Some(obj) = st.as_object_mut() {
                obj.insert("error".into(), json!(e));
            }
            bad(&e)
        }
    }
}

fn updates_install(app: &Arc<App>, user: &str) -> Resp {
    if !app.auth.names().iter().any(|(n, r)| n == user && r == "admin") {
        return resp(403, "application/json", json!({"error": "Only an admin can install updates."}).to_string());
    }
    if app.pending.lock().unwrap().is_some() {
        return bad("A change is waiting to be kept. Keep it or let it go back first.");
    }
    if !supervised() {
        return bad("Nothing would start FoilGateway again here (it isn't running as its service), so nothing was changed.");
    }
    if crate::updater::progress_json()["busy"].as_bool() == Some(true) {
        return bad("An update is already in progress.");
    }
    let _ = app.policy.read().unwrap().save(&app.policy_path());
    let app = app.clone();
    let user = user.to_string();
    std::thread::spawn(move || {
        match crate::updater::install(&app.dir) {
            Ok(m) => {
                app.log.note("setting", &format!("{user} installed an update: {m}"));
                eprintln!("foilgw: {m}");
                std::thread::sleep(std::time::Duration::from_millis(500));
                std::process::exit(0);
            }
            Err(e) => {
                app.log.note("alert", &format!("Update install failed: {e}"));
            }
        }
    });
    ok(json!({"started": true}))
}

fn updates_ack(app: &Arc<App>) -> Resp {
    let cleared = crate::updater::ack_pending(&app.dir);
    ok(json!({"cleared": cleared}))
}

fn restart(app: &Arc<App>, user: &str) -> Resp {
    if !app.auth.names().iter().any(|(n, r)| n == user && r == "admin") {
        return resp(403, "application/json", json!({"error": "Only an admin can restart the gateway."}).to_string());
    }
    if app.pending.lock().unwrap().is_some() {
        return bad("A change is waiting to be kept. Keep it or let it go back first.");
    }
    if !supervised() {
        return bad("Nothing would start FoilGateway again here (it isn't running as its service), so it wasn't stopped.");
    }
    app.log.note("setting", &format!("{user} restarted FoilGateway."));
    let app = app.clone();
    std::thread::spawn(move || {
        // Long enough for this answer to reach the browser.
        std::thread::sleep(std::time::Duration::from_millis(800));
        let _ = app.policy.read().unwrap().save(&app.policy_path());
        eprintln!("foilgw: restart asked for from the settings page");
        std::process::exit(0);
    });
    ok(json!({"restarting": true}))
}

/// Settings > Setup: go back to the version kept at the last update.
fn rollback_version(app: &Arc<App>, user: &str) -> Resp {
    if !app.auth.names().iter().any(|(n, r)| n == user && r == "admin") {
        return resp(403, "application/json", json!({"error": "Only an admin can go back to the previous version."}).to_string());
    }
    let Some(prev) = crate::release::previous() else {
        return bad("No previous version is kept, so there's nothing to go back to.");
    };
    if app.pending.lock().unwrap().is_some() {
        return bad("A change is waiting to be kept. Keep it or let it go back first.");
    }
    if !supervised() {
        return bad("Nothing would start FoilGateway again here (it isn't running as its service), so nothing was changed.");
    }
    // Same slot as Check Now / Install Update: no rollback while either runs, and neither starts during it.
    let slot = match crate::updater::begin_rollback() { Ok(s) => s, Err(e) => return bad(&e) };
    let _ = app.policy.read().unwrap().save(&app.policy_path());
    // A going-back now must not be swapped again by the update's timer.
    let _ = crate::updater::ack_pending(&app.dir);
    // The swap runs before the answer, so a failure is shown, not a
    // restart that never comes (A-23). The thread holds the settings lock
    // from the swap to the exit, so nothing saves over settings put back.
    let (tx, rx) = std::sync::mpsc::channel();
    let app2 = app.clone();
    std::thread::spawn(move || {
        let _slot = slot;
        let _hold = app2.policy.write().unwrap();
        match crate::release::rollback() {
            Ok(m) => {
                eprintln!("foilgw: {m}");
                // Which accounts came back with older settings goes in the log too (A-16).
                app2.log.note("setting", &m);
                let _ = tx.send(Ok(()));
                // Time for the answer to reach the browser.
                std::thread::sleep(std::time::Duration::from_millis(800));
                std::process::exit(0);
            }
            Err(e) => {
                drop(_hold);
                let _ = tx.send(Err(e));
            }
        }
    });
    match rx.recv().unwrap_or_else(|_| Err("the swap stopped unexpectedly".into())) {
        Ok(()) => {
            app.log.note("setting", &format!("{user} went back to FoilGateway {}.", prev.version));
            ok(json!({"restarting": true, "to": prev.version}))
        }
        Err(e) => {
            app.log.note("alert", &format!("Going back to the previous version failed: {e}. Nothing was restarted."));
            bad(format!("Going back to the previous version failed: {e}. Nothing was restarted."))
        }
    }
}

fn choice_name(c: &str) -> &'static str {
    match c {
        "allow" => "Allow",
        "block_wan" => "Block Incoming",
        "block_lan" => "Block Outgoing",
        "block_both" => "Block Both",
        _ => "Same as Global",
    }
}

#[cfg(test)]
fn dashboard(app: &App, user: &str) -> Value { dashboard_view(app,user,false) }

fn dashboard_view(app: &App, user: &str, blocked: bool) -> Value {
    let (settled, online, total) = {
        let pol = app.policy.read().unwrap();
        let t = now();
        // A device the owner trusted or blocked needs no more looking at.
        let settled: std::collections::HashSet<String> = pol.devices.iter().filter(|(_, d)| matches!(d.policy, DevicePolicy::Trusted | DevicePolicy::Block | DevicePolicy::LanOnly)).map(|(m, _)| m.clone()).collect();
        (settled, pol.devices.values().filter(|d| t - d.last_seen < 600).count(), pol.devices.len())
    };
    let mut all = true_alerts(app.log.rows("device", "", now() - 7 * 86400, 200).into_iter().chain(app.log.rows("alert", "", now() - 7 * 86400, 200)).collect(), &settled);
    // M16: best-effort identification from the maker name we already know.
    {
        let pol = app.policy.read().unwrap();
        for a in &mut all {
            let mac = a["device"].as_str().unwrap_or("").to_string();
            if mac.is_empty() { continue; }
            if let Some(d) = pol.devices.get(&mac) {
                if !d.vendor.is_empty() && !d.vendor.starts_with("Private") {
                    a["guess"] = json!(format!("Likely a {} device", d.vendor));
                    a["label"] = json!(App::device_label(d, &mac));
                }
            }
        }
    }
    let (conn_list, conn_map) = conns(app, None);
    json!({
        "status": status(app, user),
        "online": online,
        "device_count": total,
        "conns": conn_list,
        "countries_now": conn_map["countries"],
        "map": if blocked {observed_map(app,true)}else{conn_map},
        "home": app.home.lock().unwrap().0.clone(),
        "alerts": all,
        "summary": app.summary(),
        "geo": geo_state(app),
    })
}

/// Lower case text a search can match a device by.
fn device_words(mac: &str, d: &crate::policy::Device) -> String {
    format!("{} {} {} {} {} {}", App::device_label(d, mac), d.name, d.hostname, d.ip, d.vendor, mac).to_lowercase()
}

fn ip_key(ip: &str) -> u32 {
    ip.parse::<std::net::Ipv4Addr>().map(u32::from).unwrap_or(u32::MAX)
}

/// One page of devices. q searches, filter is online, new, blocked or
/// trusted, sort is name, ip, seen or traffic. mac= adds that device's
/// connections and today's blocks.
fn devices(app: &App, user: &str, req: &Req) -> Value {
    let q = qs(req, "q").to_lowercase();
    let filter = qs(req, "filter");
    let sort = qs(req, "sort");
    let (offset, limit) = (qn(req, "offset", 0, i64::MAX) as usize, qn(req, "limit", 100, 500) as usize);
    let totals = app.live.lock().unwrap().totals.clone();
    let t = now();
    let (page, total, all, new_devices, picked) = {
        let pol = app.policy.read().unwrap();
        let mut list: Vec<(&String, &crate::policy::Device)> = pol
            .devices
            .iter()
            .filter(|(m, d)| q.is_empty() || device_words(m, d).contains(&q))
            .filter(|(_, d)| match filter.as_str() {
                "online" => t - d.last_seen < 120,
                "new" => d.new,
                "blocked" => matches!(d.policy, DevicePolicy::Block | DevicePolicy::LanOnly),
                "trusted" => d.policy == DevicePolicy::Trusted,
                _ => true,
            })
            .collect();
        match sort.as_str() {
            "ip" => list.sort_by_cached_key(|(_, d)| ip_key(&d.ip)),
            "seen" => list.sort_by_key(|(_, d)| std::cmp::Reverse(d.last_seen)),
            "traffic" => list.sort_by_cached_key(|(m, _)| std::cmp::Reverse(totals.get(*m).map(|x| x.0 + x.1).unwrap_or(0))),
            _ => list.sort_by_cached_key(|(m, d)| App::device_label(d, m).to_lowercase()),
        }
        let total = list.len();
        let page: Vec<(String, crate::policy::Device)> = list.into_iter().skip(offset).take(limit).map(|(m, d)| (m.clone(), d.clone())).collect();
        let picked = req.query.get("mac").and_then(|m| pol.devices.get(m).map(|d| (m.clone(), d.clone(), profiles_json(&pol, m, d))));
        (page, total, pol.devices.len(), pol.new_devices, picked)
    };
    let rows: Vec<Value> = page.iter().map(|(m, d)| device_json(app, m, d)).collect();
    let detail = picked.map(|(m, d, profiles)| {
        // Item 20: while Audit is on, name the busiest destination so far.
        let culprit = if d.auditing(t) {
            let (rows, _) = app.log.audit_list(now() - 7 * 86400, 500);
            rows.into_iter().filter(|r| r.device == m).max_by_key(|r| r.count).map(|r| {
                let what = if r.meta.port > 0 {
                    format!("{} {}/{}", r.meta.remote, r.meta.proto, r.meta.port)
                } else if !r.meta.remote.is_empty() {
                    r.meta.remote.clone()
                } else {
                    "unknown destination".into()
                };
                json!({ "what": what, "count": r.count, "remote": r.meta.remote, "proto": r.meta.proto, "port": r.meta.port, "reason": r.meta.reason, "dir": r.meta.dir })
            })
        } else {
            None
        };
        json!({
            "profiles": profiles,
            "device": device_json(app, &m, &d),
            "conns": if d.ip.is_empty() { vec![] } else { conns(app, Some(&d.ip)).0 },
            "blocked": log_rows(app, app.log.page("block", &m, app.midnight(), i64::MAX, "new", 0, 200).0.into_iter().filter(|r| r.device == m).collect()),
            "culprit": culprit,
        })
    });
    json!({ "status": status(app, user), "devices": rows, "total": total, "all": all, "offset": offset, "new_devices": new_devices, "detail": detail })
}

/// Ports that aren't a good idea to open, and why, in a few words.
pub fn port_risk(proto: &str, port: u16) -> Option<&'static str> {
    Some(match (proto, port) {
        ("tcp", 3389) => "Not recommended from outside: Remote Desktop is heavily scanned. Home-network use is fine under Normal.",
        ("tcp", 445) | ("tcp", 139) => "Not recommended: Windows file sharing, a favourite of ransomware.",
        ("udp", 137) | ("udp", 138) => "Not recommended: old Windows name service, leaks device names.",
        ("tcp", 23) => "Not recommended: Telnet sends passwords in plain text.",
        ("tcp", 21) => "Not recommended: FTP sends passwords in plain text.",
        ("tcp", 5900..=5903) => "Not recommended: VNC is often attacked and weakly protected.",
        ("tcp", 22) => "Use with care: SSH gets constant password guessing. Use keys.",
        ("udp", 1900) | ("tcp", 1900) => "Not recommended: UPnP lets devices open ports on their own.",
        ("tcp", 3306) | ("tcp", 1433) | ("tcp", 5432) | ("tcp", 27017) | ("tcp", 6379) => "Not recommended: databases shouldn't be reachable from outside their machine.",
        ("tcp", 9100) | ("tcp", 631) | ("tcp", 515) => "Not recommended: printers are easy to take over.",
        ("tcp", 80) | ("tcp", 8080) => "Use with care: plain HTTP isn't encrypted.",
        ("udp", 161) => "Not recommended: SNMP often has default passwords.",
        ("tcp", 135) => "Not recommended: Windows RPC, often attacked.",
        ("tcp", 5985) | ("tcp", 5986) => "Not recommended: remote PowerShell, a common way in.",
        _ => return None,
    })
}

fn port_name(proto: &str, port: u16) -> &'static str {
    match (proto, port) {
        ("tcp", 3389) => "Remote Desktop",
        ("tcp", 22) => "SSH",
        ("tcp", 80) => "Web (HTTP)",
        ("tcp", 443) => "Web (HTTPS)",
        ("tcp", 445) => "File sharing (SMB)",
        ("tcp", 139) | ("udp", 137) | ("udp", 138) => "NetBIOS",
        ("tcp", 21) => "FTP",
        ("tcp", 23) => "Telnet",
        ("tcp", 5900..=5903) => "VNC",
        ("udp", 1900) => "UPnP",
        ("tcp", 3306) => "MySQL",
        ("tcp", 1433) => "SQL Server",
        ("tcp", 5432) => "PostgreSQL",
        ("tcp", 27017) => "MongoDB",
        ("tcp", 6379) => "Redis",
        ("tcp", 9100) | ("tcp", 631) | ("tcp", 515) => "Printer",
        ("tcp", 8080) => "Web (alternate)",
        ("udp", 161) => "SNMP",
        ("tcp", 5985) | ("tcp", 5986) => "Remote PowerShell",
        ("udp", 53) | ("tcp", 53) => "DNS",
        _ => "",
    }
}

fn port_label(proto: &str, port: u16) -> String {
    format!("{} {port}", proto.to_uppercase())
}

fn direction(inbound: bool, outbound: bool) -> &'static str {
    match (inbound, outbound) {
        (true, true) => "Both",
        (true, false) => "Inbound",
        (false, true) => "Outbound",
        _ => "Not seen yet",
    }
}

#[derive(Default)]
struct PortRow {
    set: Option<&'static str>,
    hits: u64,
    last_seen: i64,
    from: String,
    new: bool,
    custom: bool,
    group: bool,
    outbound: bool,
    overrides: usize,
    /// Devices with their own setting for this port: (mac, their setting).
    own: Vec<(String, &'static str)>,
}

/// tab=global: one row per port, with the setting for every device.
/// tab=devices: every device matching q and show (all, own, none), sorted
/// (own first, name, ip, seen), a page at a time; open=MAC adds that
/// device's ports.
fn ports(app: &App, user: &str, req: &Req) -> Value {
    let q = qs(req, "q").to_lowercase();
    let (offset, limit) = (qn(req, "offset", 0, i64::MAX) as usize, qn(req, "limit", 100, 500) as usize);
    let devices_tab = qs(req, "tab") == "devices";
    let out = {
        let pol = app.policy.read().unwrap();
        let mut rows: std::collections::BTreeMap<(String, u16), PortRow> = Default::default();
        for i in &pol.inbound {
            let r = rows.entry((i.proto.clone(), i.port)).or_default();
            if i.mac.is_empty() {
                r.set = Some(i.choice());
                r.custom |= i.custom;
                r.group = i.on && i.group;
            } else if i.is_own() {
                r.overrides += 1;
                r.own.push((i.mac.clone(), i.choice()));
            }
            r.hits += i.hits;
            r.new |= i.new;
            if i.last_seen > r.last_seen {
                r.last_seen = i.last_seen;
                r.from = i.from.clone();
            }
        }
        for (k, t) in &pol.out_seen {
            let Some((proto, port)) = k.split_once(' ').and_then(|(a, b)| Some((a.to_string(), b.parse::<u16>().ok()?))) else { continue };
            let r = rows.entry((proto, port)).or_default();
            r.outbound = true;
            r.last_seen = r.last_seen.max(*t);
        }
        let known: Vec<Value> = rows.iter().map(|((proto, port), r)| json!({ "proto": proto, "port": port, "label": port_label(proto, *port), "name": port_name(proto, *port), "set": r.set })).collect();
        if !devices_tab {
            let list: Vec<Value> = rows
                .iter()
                .filter(|((proto, port), _)| q.is_empty() || format!("{} {}", port_label(proto, *port), port_name(proto, *port)).to_lowercase().contains(&q))
                .map(|((proto, port), r)| {
                    json!({
                        "proto": proto, "port": port, "label": port_label(proto, *port), "name": port_name(proto, *port), "risk": port_risk(proto, *port),
                        "choice": r.set.unwrap_or("default"), "set": r.set.is_some(), "custom": r.custom, "group": r.group, "new": r.new,
                        "direction": direction(r.hits > 0, r.outbound), "hits": r.hits, "last_seen": r.last_seen, "from": r.from, "overrides": r.overrides,
                        // Each device that has its own setting, so the page can link to it and offer a fix.
                        "own_devices": r.own.iter().map(|(mac, c)| json!({ "mac": mac, "label": pol.devices.get(mac).map(|d| App::device_label(d, mac)).unwrap_or_else(|| mac.clone()), "choice": c })).collect::<Vec<_>>(),
                    })
                })
                .collect();
            json!({ "tab": "global", "total": list.len(), "ports": list, "known": known, "mode": pol.mode })
        } else {
            // Every device, a page at a time; the opened one carries every
            // port with its own choice or "global".
            let global: HashMap<(&str, u16), &'static str> = pol.inbound.iter().filter(|i| i.mac.is_empty()).map(|i| ((i.proto.as_str(), i.port), i.choice())).collect();
            let mut own: HashMap<&str, Vec<&crate::policy::InPort>> = HashMap::new();
            for i in pol.inbound.iter().filter(|i| i.is_own()) {
                own.entry(i.mac.as_str()).or_default().push(i);
            }
            let show = qs(req, "show");
            let open = qs(req, "open");
            let count = |m: &str| own.get(m).map_or(0, |v| v.len());
            let mut macs: Vec<(&String, &crate::policy::Device)> = pol
                .devices
                .iter()
                .filter(|(m, _)| match show.as_str() {
                    "own" => count(m) > 0,
                    "none" => count(m) == 0,
                    _ => true,
                })
                .filter(|(m, d)| q.is_empty() || device_words(m, d).contains(&q))
                .collect();
            match qs(req, "sort").as_str() {
                "name" => macs.sort_by_cached_key(|(m, d)| App::device_label(d, m).to_lowercase()),
                "ip" => macs.sort_by_cached_key(|(_, d)| (d.ip.parse::<std::net::Ipv4Addr>().map(u32::from).unwrap_or(u32::MAX), d.ip.clone())),
                "seen" => macs.sort_by_key(|(_, d)| std::cmp::Reverse(d.last_seen)),
                _ => macs.sort_by_cached_key(|(m, d)| (count(m) == 0, App::device_label(d, m).to_lowercase())),
            }
            let total = macs.len();
            let list: Vec<Value> = macs
                .into_iter()
                .skip(offset)
                .take(limit)
                .map(|(m, d)| {
                    let shut = matches!(d.policy, DevicePolicy::Block | DevicePolicy::LanOnly).then_some(d.policy);
                    let mut v = json!({ "mac": m, "label": App::device_label(d, m), "ip": d.ip, "shut": shut, "own": count(m) });
                    if *m == open {
                        let mine: HashMap<(&str, u16), &crate::policy::InPort> = own.get(m.as_str()).map(|v| v.iter().map(|i| ((i.proto.as_str(), i.port), *i)).collect()).unwrap_or_default();
                        let ports: Vec<Value> = rows
                            .iter()
                            .map(|((proto, port), r)| {
                                let g = global.get(&(proto.as_str(), *port)).copied();
                                let mine = mine.get(&(proto.as_str(), *port));
                                json!({
                                    "proto": proto, "port": port, "label": port_label(proto, *port), "name": port_name(proto, *port), "risk": port_risk(proto, *port),
                                    "direction": direction(r.hits > 0, r.outbound), "new": r.new,
                                    "choice": mine.map_or("global", |i| i.choice()), "global": g.unwrap_or("block_wan"),
                                    "note": mine.and(g).map(|g| format!("This device's own setting is used instead of the Global setting ({}).", choice_name(g))),
                                })
                            })
                            .collect();
                        v["ports"] = json!(ports);
                    }
                    v
                })
                .collect();
            json!({ "tab": "devices", "total": total, "offset": offset, "devices": list, "known": known, "with_own": own.len(), "mode": pol.mode })
        }
    };
    let mut out = out;
    out["status"] = status(app, user);
    out
}

/// Set a port for everybody or for one device, add one by hand, or take
/// one off the list.
fn ports_change(app: &Arc<App>, req: &Req, user: &str) -> Resp {
    let b = body(req);
    let proto = s(&b, "proto").to_ascii_lowercase();
    if proto != "tcp" && proto != "udp" {
        return bad("Pick TCP or UDP.");
    }
    let Some(port) = b["port"].as_u64().or_else(|| s(&b, "port").trim().parse().ok()).filter(|p| (1..=65535).contains(p)).map(|p| p as u16) else { return bad("A port is a number from 1 to 65535.") };
    let mac = s(&b, "mac");
    let mut pol = app.policy.read().unwrap().clone();
    let base = pol.clone();
    if !mac.is_empty() && !pol.devices.contains_key(&mac) {
        return bad("No such device.");
    }
    let who = if mac.is_empty() { "every device".to_string() } else { pol.devices.get(&mac).map(|d| App::device_label(d, &mac)).unwrap_or_default() };
    let label = port_label(&proto, port);
    let global = pol.inbound.iter().find(|i| i.same(&proto, port, "")).cloned();
    let what = match s(&b, "action").as_str() {
        "add" => {
            if pol.inbound.iter().any(|i| i.same(&proto, port, &mac) && (mac.is_empty() || i.is_own())) {
                return bad("That port is on the list already.");
            }
            pol.inbound.retain(|i| !i.same(&proto, port, &mac));
            let mut e = crate::policy::InPort { proto: proto.clone(), port, mac: mac.clone(), custom: true, own: !mac.is_empty(), ..Default::default() };
            let choice = s(&b, "choice");
            if !e.set_choice(if choice.is_empty() { "allow" } else { &choice }) {
                return bad("Unknown choice.");
            }
            let shown = choice_name(e.choice());
            pol.inbound.push(e);
            format!("{label} added for {who} as {shown} by {user}")
        }
        "remove" => {
            let before = pol.inbound.len();
            pol.inbound.retain(|i| !i.same(&proto, port, &mac));
            if pol.inbound.len() == before {
                return bad("That port isn't on the list.");
            }
            format!("{label} for {who} taken off the list by {user}")
        }
        "seen" => {
            pol.inbound.iter_mut().filter(|i| i.same(&proto, port, &mac)).for_each(|i| i.new = false);
            app.install(&base, pol).ok();
            return ok(json!({"ok": true}));
        }
        "choice" => {
            let choice = s(&b, "choice");
            if mac.is_empty() && choice == "global" {
                return bad("Same as global is for one device.");
            }
            if choice != "global" && !crate::policy::CHOICES.contains(&choice.as_str()) {
                return bad("Unknown choice.");
            }
            if !pol.inbound.iter().any(|i| i.same(&proto, port, &mac)) {
                pol.inbound.push(crate::policy::InPort { proto: proto.clone(), port, mac: mac.clone(), custom: true, ..Default::default() });
            }
            let i = pol.inbound.iter_mut().find(|i| i.same(&proto, port, &mac)).unwrap();
            i.new = false;
            if choice == "global" {
                // Back to whatever everybody gets.
                i.own = false;
                i.custom = false;
                i.follow = global.is_some();
                let (on, lan_off) = global.as_ref().map(|g| (g.on, g.lan_off)).unwrap_or((false, false));
                (i.on, i.lan_off) = (on, lan_off);
            } else {
                i.set_choice(&choice);
                if !mac.is_empty() {
                    i.own = true;
                    i.follow = false;
                }
            }
            if mac.is_empty() {
                // Devices that follow everybody show the new setting.
                let (on, lan_off) = (pol.inbound.iter().find(|i| i.same(&proto, port, "")).map(|g| (g.on, g.lan_off))).unwrap_or_default();
                for d in pol.inbound.iter_mut().filter(|i| !i.mac.is_empty() && i.proto == proto && i.port == port && !i.is_own()) {
                    (d.on, d.lan_off, d.follow) = (on, lan_off, true);
                }
            }
            let note = if !mac.is_empty() && choice != "global" && global.is_some() { " (used instead of the setting for all devices)" } else { "" };
            format!("{label} set to {} for {who} by {user}{note}", choice_name(&choice))
        }
        _ => {
            // Older pages: on/off from the router side.
            let Some(on) = b["on"].as_bool() else { return bad("Say on or off.") };
            let Some(i) = pol.inbound.iter_mut().find(|i| i.same(&proto, port, &mac)) else { return bad("That port isn't on the list.") };
            i.on = on;
            i.follow = false;
            i.own = !mac.is_empty();
            i.new = false;
            format!("{label} from the router side {} for {who} by {user}", if on { "opened" } else { "shut" })
        }
    };
    done(app.change(None, pol, &what))
}

fn check_list(v: &Value) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for e in v.as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>()).unwrap_or_default() {
        let e = e.trim();
        if e.is_empty() {
            continue;
        }
        let shown = match parse_entry(e)? {
            Entry::Net(n) => n,
            Entry::Site(s) => s,
            Entry::Port(p, n) => format!("{p}/{n}"),
        };
        if !out.contains(&shown) {
            out.push(shown);
        }
    }
    Ok(out)
}

fn device_change(app: &App, req: &Req) -> Resp {
    let b = body(req);
    let Some(mac) = normal_mac(&s(&b, "mac")) else { return bad("Unknown device.") };
    let mut pol = app.policy.read().unwrap().clone();
    let base = pol.clone();
    if b["forget"].as_bool() == Some(true) {
        let gone = pol.devices.remove(&mac);
        let Some(d) = gone else { return bad("Unknown device.") };
        let label = App::device_label(&d, &mac);
        let r = app.change(None, pol, &format!("forgot {label}"));
        if r.is_ok() {
            app.log.clear_quiet_device(&mac);
        }
        return done(r);
    }
    let Some(d) = pol.devices.get_mut(&mac) else { return bad("Unknown device.") };
    let before = d.clone();
    let mut what = Vec::new();
    if b["name"].is_string() {
        let n: String = s(&b, "name").chars().filter(|c| !c.is_control()).take(48).collect();
        what.push(format!("named {} \"{n}\"", App::device_label(d, &mac)));
        d.name = n;
    }
    if let Ok(p) = serde_json::from_value::<DevicePolicy>(b["policy"].clone()) {
        what.push(format!("{} set to {}", App::device_label(d, &mac), p.label()));
        d.policy = p;
        d.new = false;
    }
    if let Some(t) = b["telemetry"].as_bool() {
        what.push(format!("telemetry {} for {}", if t { "blocked" } else { "allowed" }, App::device_label(d, &mac)));
        d.telemetry = t;
    }
    for (k, label) in [("allow", "allow list"), ("deny", "deny list")] {
        if b[k].is_array() {
            match check_list(&b[k]) {
                Ok(l) => {
                    what.push(format!("{} {label} now {} entries", App::device_label(d, &mac), l.len()));
                    if k == "allow" { d.allow = l } else { d.deny = l }
                }
                Err(e) => return bad(e),
            }
        }
    }
    if b["seen"].as_bool() == Some(true) {
        d.new = false;
        what.push(format!("{} marked as looked at", App::device_label(d, &mac)));
    }
    let policy_changed = d.policy != before.policy;
    let only_cosmetic = d.policy == before.policy && d.telemetry == before.telemetry && d.allow == before.allow && d.deny == before.deny;
    let entries: Vec<String> = d.allow.iter().chain(&d.deny).cloned().collect();
    let handled = !d.new;
    if only_cosmetic {
        // Names and the "new" flag don't change any rule.
        let r = app.install(&base, pol);
        if handled {
            app.log.handle_device(&mac);
        }
        return match r {
            Ok(_) => ok(json!({"pending": false})),
            Err(e) => bad(e),
        };
    }
    for e in &entries {
        app.warm(e);
    }
    let r = app.change(None, pol, &what.join(", "));
    if r.is_ok() && handled {
        app.log.handle_device(&mac);
    }
    if r.is_ok() && policy_changed {
        app.log.clear_quiet_device(&mac);
    }
    done(r)
}

/// Non-IP traffic by type (B-1): who sent it, how much, when, and whether
/// it is blocked. Blocked types nobody has sent yet are listed too.
fn l2_types(app: &App, pol: &crate::policy::Policy) -> Vec<Value> {
    let mut by: BTreeMap<u16, Vec<(String, crate::l2::Seen)>> = BTreeMap::new();
    for (k, s) in app.l2.lock().unwrap().seen.iter() {
        if let Some((mac, ty)) = crate::l2::split(k) {
            if crate::l2::blockable(ty) {
                by.entry(ty).or_default().push((mac.to_string(), s.clone()));
            }
        }
    }
    for t in &pol.l2_block {
        by.entry(*t).or_default();
    }
    let all = pol.mode == crate::rules::Mode::BlockAll;
    by.into_iter().map(|(ty, mut devs)| {
        devs.sort_by(|a, b| b.1.last.cmp(&a.1.last));
        let devices: Vec<Value> = devs.iter().map(|(mac, s)| json!({
            "mac": mac,
            "label": pol.devices.get(mac).map(|d| App::device_label(d, mac)).unwrap_or_else(|| mac.clone()),
            "packets": s.packets, "bytes": s.bytes, "first": s.first, "last": s.last,
        })).collect();
        json!({
            "type": ty, "label": crate::l2::label(ty),
            "blocked": all || pol.l2_block.contains(&ty), "by_mode": all,
            "packets": devs.iter().map(|d| d.1.packets).sum::<u64>(),
            "bytes": devs.iter().map(|d| d.1.bytes).sum::<u64>(),
            "last": devs.iter().map(|d| d.1.last).max().unwrap_or(0),
            "devices": devices,
        })
    }).collect()
}

fn firewall(app: &App, user: &str, with_rules: bool) -> Value {
    let pol = app.policy.read().unwrap().clone();
    let feeds = app.feeds.read().unwrap();
    let seen = app.seen.lock().unwrap();
    // Listed sites on shared servers: an address can block or allow more
    // than the site named (B-19).
    let listed: Vec<String> = pol.white.iter().chain(&pol.black).filter_map(|e| match parse_entry(e) {
        Ok(Entry::Site(s)) => Some(s),
        _ => None,
    }).collect();
    // What overrides an entry, so the page can say so and offer the fix:
    // the same entry on the other list (the Whitelist wins over the Black
    // list), or on a device's own deny list (beats the Whitelist) or allow
    // list (beats the Black list). Exact entries only.
    let overridden = |e: &str, white_list: bool| -> Vec<Value> {
        let mut v = Vec::new();
        if !white_list && pol.white.iter().any(|w| w == e) {
            v.push(json!({ "by": "white" }));
        }
        for (mac, d) in &pol.devices {
            let own = if white_list { &d.deny } else { &d.allow };
            if own.iter().any(|x| x == e) {
                v.push(json!({ "by": if white_list { "deny" } else { "allow" }, "mac": mac, "label": App::device_label(d, mac), "list": own }));
            }
        }
        v
    };
    let addr_count = |l: &Vec<String>, white_list: bool| -> Vec<Value> {
        l.iter()
            .map(|e| {
                let (n, shared) = match parse_entry(e) {
                    Ok(Entry::Site(s)) => (seen.of(&s).len(), seen.shared_with(&s, &listed)),
                    _ => (1, vec![]),
                };
                json!({ "entry": e, "addresses": n, "site": matches!(parse_entry(e), Ok(Entry::Site(_))), "shared_with": shared, "overridden_by": overridden(e, white_list) })
            })
            .collect()
    };
    let white = addr_count(&pol.white, true);
    let black = addr_count(&pol.black, false);
    drop(seen);
    let summary = app.summary();
    let cfg = app.cfg.read().unwrap().clone();
    let preset_chip = crate::presets::chip(&pol);
    let presets = crate::presets::Preset::ALL.iter().map(|p| json!({
        "id": p,
        "label": p.label(),
        "one_line": p.one_line(),
        "diff": p.diff(&pol),
        "current": matches!(pol.preset, Some(cur) if cur == *p) && preset_chip != "Custom",
    })).collect::<Vec<_>>();
    json!({
        "status": status(app, user),
        "mode": pol.mode, "telemetry_all": pol.telemetry_all, "threats": pol.threats,
        "strict_outbound": pol.strict_outbound,
        // B-2: how many ports Strict keeps open (On), or would keep (Off).
        "strict_ports": pol.strict_ports.as_ref().map(|s| s.len()).unwrap_or_else(|| pol.out_seen.keys().filter(|k| crate::policy::port_key(k).is_some()).count()),
        // B-10: Local Network Only lets DNS through only to a known server.
        "dns_known": !app.local_nets().2.is_empty(),
        "block_ipv6": pol.block_ipv6,
        "block_vpn": pol.block_vpn,
        "block_dot": pol.block_dot,
        "white_expiry": pol.white_expiry,
        "dns_proxy": pol.dns_proxy,
        "sticky_identity": pol.sticky_identity,
        "deep_detect": pol.deep_detect,
        "detection":app.detection.lock().unwrap().health(pol.deep_detect),
        "peer_filter": pol.peer_filter,
        "peer_filter_available": false,
        "l2": l2_types(app, &pol),
        "l2_block": pol.l2_block,
        "preset": pol.preset,
        "preset_chip": preset_chip,
        "presets": presets,
        // The DNS Proxy addon isn't out yet, so its switch can't stand in for it.
        "doh_warning": pol.threats || pol.block_dot,
        "rdp_external": pol.inbound.iter().any(|i| i.mac.is_empty() && i.proto == "tcp" && i.port == 3389 && i.on),
        "rdp_lan_blocked": pol.inbound.iter().any(|i| i.mac.is_empty() && i.proto == "tcp" && i.port == 3389 && i.lan_off),
        "white": white, "black": black,
        "countries": pol.countries, "all_countries": geo::countries(),
        "new_devices": pol.new_devices,
        "feeds": feeds.status.values().map(|f| {
            // used: the feature that needs this list is on, so Update now can run.
            let threat = crate::lists::THREATS.iter().any(|t| t.id == f.id);
            let used = if threat { pol.threats } else { pol.telemetry_all || pol.devices.values().any(|d| d.telemetry) };
            let mut v = json!(f);
            v["used"] = json!(used);
            v
        }).collect::<Vec<_>>(),
        "telemetry_hosts": feeds.telemetry_hosts.len(),
        "geo": geo_state(app),
        "summary": summary,
        "geo_job": app.geo_job.lock().unwrap().clone(),
        "placement": cfg.as_ref().map(|c| c.placement.conf_value()).unwrap_or("router_switch"),
        "admin_from": cfg.as_ref().map(|c| if c.admin_from_wan { "both" } else { "lan" }).unwrap_or("both"),
        // Only the Rules page asks; country sets show as a count there.
        "rules": if with_rules { cfg.as_ref().map(|c| app.ruleset_view(c)).unwrap_or_default() } else { String::new() },
    })
}

/// Whether applying a preset that prefers a LAN-only settings page would
/// switch it now: only when it answers from the router side and the owner
/// hasn't chosen Keep Both. Preview and apply both decide with this.
fn admin_goes_lan(cfg: Option<&Config>, keep_both: bool, prefers_lan: bool) -> bool {
    prefers_lan && !keep_both && cfg.is_some_and(|c| c.admin_from_wan)
}

/// The preview line for the settings page going LAN-only.
fn admin_lan_line() -> crate::presets::DiffLine {
    crate::presets::DiffLine {
        label: "Settings Reachable From".into(),
        from: "Home Network Or Router Side".into(),
        to: "Local Network Only".into(),
        why: "Devices on the router side can no longer open these pages. If you are using one now, you will lose this page and the change will undo itself. To keep both sides, press Keep Both on the notice at the top of the page first.".into(),
    }
}

fn firewall_change(app: &Arc<App>, req: &Req) -> Resp {
    let b = body(req);
    let mut pol = app.policy.read().unwrap().clone();
    let keep_both = b["admin_keep_both"].as_bool().unwrap_or(pol.admin_keep_both);
    // Preview: return old→new lines without applying. Reuses preset / mode_diff.
    if b["preview"].as_bool() == Some(true) {
        let normal_lan = crate::presets::Preset::Normal.bundle().prefer_admin_lan;
        let (mut diff, prefers_lan) = if b["leave_audit"].as_bool() == Some(true) {
            (crate::presets::Preset::Normal.diff(&pol), normal_lan)
        } else if let Some(raw) = b["preset"].as_str() {
            match crate::presets::Preset::parse(raw) {
                Some(p) => (p.diff(&pol), p.bundle().prefer_admin_lan),
                None => return bad("Unknown protection preset."),
            }
        } else if let Ok(m) = serde_json::from_value::<Mode>(b["mode"].clone()) {
            (crate::presets::mode_diff(&pol, m), m == Mode::Normal && normal_lan)
        } else {
            (Vec::new(), false)
        };
        if admin_goes_lan(app.cfg.read().unwrap().as_ref(), keep_both, prefers_lan) {
            diff.push(admin_lan_line());
        }
        return ok(json!({ "diff": diff }));
    }
    let mut what = Vec::new();
    let mut cfg_patch: Option<Config> = None;
    // Named preset apply (Leave Audit → Normal uses preset=normal; home_user still parses).
    if let Some(raw) = b["preset"].as_str() {
        let Some(p) = crate::presets::Preset::parse(raw) else {
            return bad("Unknown protection preset.");
        };
        let diff = p.diff(&pol);
        p.apply(&mut pol);
        what.push(format!("protection preset {}", p.label()));
        if !diff.is_empty() {
            what.push(format!("{} changes", diff.len()));
        }
        if p.bundle().prefer_admin_lan {
            if let Some(mut c) = app.cfg.read().unwrap().clone() {
                if admin_goes_lan(Some(&c), keep_both, true) {
                    c.admin_from_wan = false;
                    cfg_patch = Some(c);
                    what.push("settings page answers from LAN devices only".into());
                }
            }
        }
    }
    if b["leave_audit"].as_bool() == Some(true) {
        crate::presets::leave_audit(&mut pol);
        what.push("left Audit; applied Normal".into());
        if let Some(mut c) = app.cfg.read().unwrap().clone() {
            if admin_goes_lan(Some(&c), keep_both, crate::presets::Preset::Normal.bundle().prefer_admin_lan) {
                c.admin_from_wan = false;
                cfg_patch = Some(c);
                what.push("settings page answers from LAN devices only".into());
            }
        }
    }
    if let Ok(m) = serde_json::from_value::<Mode>(b["mode"].clone()) {
        match m {
            Mode::Normal => {
                // Protection Mode Normal is the lever for the Normal protection level.
                let diff = crate::presets::Preset::Normal.diff(&pol);
                crate::presets::Preset::Normal.apply(&mut pol);
                what.push("protection mode Normal".into());
                if !diff.is_empty() {
                    what.push(format!("{} changes", diff.len()));
                }
                if crate::presets::Preset::Normal.bundle().prefer_admin_lan {
                    if let Some(mut c) = app.cfg.read().unwrap().clone() {
                        if admin_goes_lan(Some(&c), keep_both, true) {
                            c.admin_from_wan = false;
                            cfg_patch = Some(c);
                            what.push("settings page answers from LAN devices only".into());
                        }
                    }
                }
            }
            other => {
                what.push(format!("protection mode {}", match other {
                    Mode::LanOnly => "Local Network Only",
                    Mode::BlockAll => "Block Everything",
                    Mode::Audit => "Audit",
                    Mode::Normal => "Normal",
                }));
                pol.mode = other;
            }
        }
    }
    if let Some(t) = b["telemetry_all"].as_bool() {
        what.push(format!("Block All Telemetry {}", if t { "On" } else { "Off" }));
        pol.telemetry_all = t;
    }
    if let Some(t) = b["threats"].as_bool() {
        what.push(format!("Threat Lists {}", if t { "On" } else { "Off" }));
        pol.threats = t;
    }
    if let Some(t) = b["strict_outbound"].as_bool() {
        what.push(format!("Strict Outbound {}", if t { "On" } else { "Off" }));
        pol.strict_outbound = t;
        pol.sync_strict();
    }
    if let Some(t) = b["block_ipv6"].as_bool() {
        what.push(format!("Block IPv6 {}", if t { "On" } else { "Off" }));
        pol.block_ipv6 = t;
    } else if let Some(through) = b["ipv6_enabled"].as_bool() {
        // Legacy coach/UI patches: through=true means Block IPv6 Off.
        let block = !through;
        what.push(format!("Block IPv6 {}", if block { "On" } else { "Off" }));
        pol.block_ipv6 = block;
    }
    if let Some(t) = b["block_vpn"].as_bool() {
        what.push(format!("Block VPN Ports {}", if t { "On" } else { "Off" }));
        pol.block_vpn = t;
    }
    if let Some(t) = b["block_dot"].as_bool() {
        what.push(format!("Block Encrypted DNS (Port 853) {}", if t { "On" } else { "Off" }));
        pol.block_dot = t;
    }
    if let Some(list) = b["l2_block"].as_array() {
        let mut want: Vec<u16> = Vec::new();
        for v in list {
            match v.as_u64() {
                Some(n) if n <= 0xffff && crate::l2::blockable(n as u16) => want.push(n as u16),
                _ => return bad(format!("{v} is not a frame type that can be blocked.")),
            }
        }
        want.sort_unstable();
        want.dedup();
        let mut old = pol.l2_block.clone();
        old.sort_unstable();
        for t in want.iter().filter(|t| !old.contains(t)) {
            what.push(format!("blocked {}", crate::l2::label(*t)));
        }
        for t in old.iter().filter(|t| !want.contains(t)) {
            what.push(format!("allowed {}", crate::l2::label(*t)));
        }
        pol.l2_block = want;
    }
    if let Some(t) = b["white_expiry"].as_bool() {
        what.push(format!("Whitelist Expiry {}", if t { "On" } else { "Off" }));
        pol.white_expiry = t;
    }
    if let Some(t) = b["dns_proxy"].as_bool() {
        what.push(format!("DNS Proxy {}", if t { "On (does nothing until the DNS Proxy addon is installed)" } else { "Off" }));
        pol.dns_proxy = t;
    }
    if let Some(t) = b["sticky_identity"].as_bool() {
        what.push(format!("Stronger Device Identity {}", if t { "On" } else { "Off" }));
        pol.sticky_identity = t;
    }
    if let Some(t) = b["deep_detect"].as_bool() {
        what.push(format!("Deeper Detection {}", if t { "On" } else { "Off" }));
        pol.deep_detect = t;
    }
    if let Some(t) = b["peer_filter"].as_bool() {
        // Bridge placements cannot enable device-to-device filtering.
        if t {
            return bad("Device-To-Device Filter is not available for your placement.");
        }
        what.push("Device-To-Device Filter Off".into());
        pol.peer_filter = false;
    }
    if let Some(t) = b["admin_keep_both"].as_bool() {
        pol.admin_keep_both = t;
        what.push(if t { "keep settings reachable from both sides".into() } else { "clear keep-both choice".into() });
    }
    if b["rdp_off"].as_bool() == Some(true) {
        if let Some(p) = pol.inbound.iter_mut().find(|i| i.mac.is_empty() && i.proto == "tcp" && i.port == 3389) {
            p.on = false;
            what.push("Remote Desktop Off".into());
        }
    }
    if let Some(from) = b["admin_from"].as_str() {
        if let Some(mut c) = app.cfg.read().unwrap().clone().or(cfg_patch.clone()) {
            c.admin_from_wan = from != "lan";
            cfg_patch = Some(c);
            what.push(format!("settings page answers {}", if from == "lan" { "from LAN devices only" } else { "from both sides" }));
        }
    }
    if let Ok(p) = serde_json::from_value::<DevicePolicy>(b["new_devices"].clone()) {
        what.push(format!("new devices get {}", p.label()));
        pol.new_devices = p;
    }
    if let Some(list) = b["countries"].as_array() {
        let known = geo::countries();
        let mut cs: Vec<String> = list.iter().filter_map(|x| x.as_str()).filter(|c| known.contains_key(c)).map(String::from).collect();
        cs.sort();
        cs.dedup();
        // Countries alone: saved now and loaded in the background, no confirm.
        if what.is_empty() {
            // B-24: an undo of the waiting change would throw these away.
            if app.pending.lock().unwrap().is_some() {
                return bad("A change is waiting for Keep. Keep it or let it be undone, then choose the countries again.");
            }
            {
                let mut live = app.policy.write().unwrap();
                live.countries = cs;
                if let Err(e) = live.save(&app.policy_path()) {
                    return bad(e);
                }
            }
            app.geo_apply();
            return ok(json!({ "pending": false, "secs": 0, "geo": true }));
        }
        what.push(format!("{} countries blocked", cs.len()));
        pol.countries = cs;
    }
    if what.is_empty() {
        return bad("Nothing to change.");
    }
    let lists_needed = pol.telemetry_all || pol.threats;
    let r = app.change(cfg_patch, pol, &what.join(", "));
    if r.is_ok() && lists_needed {
        // Fetch the lists now rather than in five minutes.
        let a = app.clone();
        std::thread::spawn(move || {
            a.update_feeds();
            a.refresh_rules();
        });
    }
    done(r)
}

fn coach_get(app: &App, user: &str) -> Value {
    let pol = app.policy.read().unwrap().clone();
    let cfg = app.cfg.read().unwrap().clone();
    let admin_from_wan = cfg.as_ref().map(|c| c.admin_from_wan).unwrap_or(true);
    json!({
        "status": status(app, user),
        "questions": crate::presets::coach_questions(&pol, admin_from_wan),
        "suggestions": crate::presets::coach_suggestions(&pol, admin_from_wan, &json!({})).into_iter().filter(|s| !pol.coach_dismissed.iter().any(|d| d == &s.id)).collect::<Vec<_>>(),
        "preset_chip": crate::presets::chip(&pol),
        "mode": pol.mode,
        "dismissed": pol.coach_dismissed.clone(),
        "placement": cfg.as_ref().map(|c| json!({
            "id": c.placement.conf_value(),
            "label": c.placement.label(),
            "plain": c.placement.plain(),
            "can_see": c.placement.can_see(),
            "cannot_see": c.placement.cannot_see(),
        })),
    })
}

fn coach_post(app: &Arc<App>, req: &Req) -> Resp {
    let b = body(req);
    let pol = app.policy.read().unwrap().clone();
    let cfg = app.cfg.read().unwrap().clone();
    let admin_from_wan = cfg.as_ref().map(|c| c.admin_from_wan).unwrap_or(true);
    let answers = b.get("answers").cloned().unwrap_or(json!({}));
    if let Some(id) = b["dismiss"].as_str() {
        // Skip changes no rule: save the note without reloading the firewall
        // or starting an undo timer.
        let mut live = app.policy.write().unwrap();
        if !live.coach_dismissed.iter().any(|d| d == id) {
            live.coach_dismissed.push(id.into());
        }
        return match live.save(&app.policy_path()) {
            Ok(()) => ok(json!({ "ok": true })),
            Err(e) => bad(e),
        };
    }
    if let Some(id) = b["accept"].as_str() {
        let suggestions = crate::presets::coach_suggestions(&pol, admin_from_wan, &answers);
        let Some(s) = suggestions.into_iter().find(|s| s.id == id) else {
            return bad("That suggestion is no longer available.");
        };
        let patch = s.patch;
        let mut pol = pol;
        let what = vec![format!("Best Practices: {}", s.title)];
        let mut cfg_patch = None;
        if let Some(raw) = patch.get("preset").and_then(|v| v.as_str()) {
            if let Some(p) = crate::presets::Preset::parse(raw) {
                p.apply(&mut pol);
                if p.bundle().prefer_admin_lan {
                    if let Some(mut c) = cfg.clone() {
                        if admin_goes_lan(Some(&c), pol.admin_keep_both, true) {
                            c.admin_from_wan = false;
                            cfg_patch = Some(c);
                        }
                    }
                }
            }
        }
        if let Some(t) = patch.get("threats").and_then(|v| v.as_bool()) { pol.threats = t; }
        if let Some(t) = patch.get("telemetry_all").and_then(|v| v.as_bool()) { pol.telemetry_all = t; }
        if let Some(t) = patch.get("block_dot").and_then(|v| v.as_bool()) { pol.block_dot = t; }
        if let Some(t) = patch.get("block_ipv6").and_then(|v| v.as_bool()) { pol.block_ipv6 = t; }
        else if let Some(through) = patch.get("ipv6_enabled").and_then(|v| v.as_bool()) { pol.block_ipv6 = !through; }
        if let Some(t) = patch.get("white_expiry").and_then(|v| v.as_bool()) { pol.white_expiry = t; }
        if let Some(t) = patch.get("block_vpn").and_then(|v| v.as_bool()) { pol.block_vpn = t; }
        if let Some(t) = patch.get("strict_outbound").and_then(|v| v.as_bool()) { pol.strict_outbound = t; pol.sync_strict(); }
        if let Some(t) = patch.get("dns_proxy").and_then(|v| v.as_bool()) { pol.dns_proxy = t; }
        if let Some(t) = patch.get("sticky_identity").and_then(|v| v.as_bool()) { pol.sticky_identity = t; }
        if let Some(t) = patch.get("deep_detect").and_then(|v| v.as_bool()) { pol.deep_detect = t; }
        if patch.get("peer_filter").and_then(|v| v.as_bool()) == Some(true) {
            return bad("Device-To-Device Filter is not available for your placement.");
        }
        pol.coach_dismissed.retain(|d| d != id);
        if patch.get("rdp_off").and_then(|v| v.as_bool()) == Some(true) {
            if let Some(p) = pol.inbound.iter_mut().find(|i| i.mac.is_empty() && i.proto == "tcp" && i.port == 3389) {
                p.on = false;
            }
        }
        if patch.get("admin_from").and_then(|v| v.as_str()) == Some("lan") {
            if let Some(mut c) = cfg.or(cfg_patch.clone()) {
                c.admin_from_wan = false;
                cfg_patch = Some(c);
            }
        }
        let lists_needed = pol.telemetry_all || pol.threats;
        let r = app.change(cfg_patch, pol, &what.join(", "));
        if r.is_ok() && lists_needed {
            let a = app.clone();
            std::thread::spawn(move || { a.update_feeds(); a.refresh_rules(); });
        }
        return done(r);
    }
    ok(json!({
        "suggestions": crate::presets::coach_suggestions(&pol, admin_from_wan, &answers).into_iter().filter(|s| !pol.coach_dismissed.iter().any(|d| d == &s.id)).collect::<Vec<_>>(),
    }))
}

fn list_change(app: &App, req: &Req, who: &crate::auth::Who) -> Resp {
    let b = body(req);
    let which = s(&b, "list");
    if which != "white" && which != "black" {
        return bad("Unknown list.");
    }
    let mut pol = app.policy.read().unwrap().clone();
    let other_name = if which == "white" { "Black list" } else { "White list" };
    
    let what = if b["add"].is_string() {
        let mut added = Vec::new();
        let mut moved: Vec<String> = Vec::new();
        for raw in s(&b, "add").split(['\n', ',', ' ']).filter(|x| !x.trim().is_empty()) {
            let e = match parse_entry(raw) {
                Ok(Entry::Net(n)) => n,
                Ok(Entry::Site(s)) => s,
                Ok(Entry::Port(..)) => return bad("Ports go on a device's own lists, not here."),
                Err(e) => return bad(e),
            };
            // One place per entry: adding to one list takes it off the other.
            let (list, other) = if which == "white" { (&mut pol.white, &mut pol.black) } else { (&mut pol.black, &mut pol.white) };
            if other.contains(&e) {
                other.retain(|x| x != &e);
                moved.push(e.clone());
            }
            if !list.contains(&e) {
                list.push(e.clone());
                added.push(e);
            }
        }
        if which == "white" {
            for e in &added {
                pol.white_until.remove(e); // hand-added = permanent
            }
        }
        for e in &added {
            app.warm(e);
        }
        if added.is_empty() {
            return bad("Already on the list.");
        }
        // Adding here would take entries off the other list, which needs that list's permission too.
        let other_perm = if which == "white" { "block_list" } else { "allow_list" };
        if !moved.is_empty() && !who.can(other_perm) {
            return resp(403, "application/json", json!({"error": format!("{} is on the {other_name}, and this user can't change that list.", moved.join(", "))}).to_string());
        }
        let off = if moved.is_empty() { String::new() } else { format!(", took {} off the {other_name}", moved.join(", ")) };
        format!("added {} to the {}{off}", added.join(", "), if which == "white" { "White list" } else { "Black list" })
    } else if b["remove"].is_string() {
        let e = s(&b, "remove");
        let list = if which == "white" { &mut pol.white } else { &mut pol.black };
        list.retain(|x| x != &e);
        if which == "white" {
            pol.white_until.remove(&e);
        }
        format!("removed {e} from the {}", if which == "white" { "White list" } else { "Black list" })
    } else {
        return bad("Nothing to change.");
    };
    let r = app.change(None, pol, &what);
    if r.is_ok() && b["add"].is_string() {
        for raw in s(&b, "add").split(['\n', ',', ' ']).filter(|x| !x.trim().is_empty()) {
            app.log.clear_quiet_remote(raw.trim());
        }
    }
    done(r)
}

fn timezones() -> Vec<String> {
    let mut out = Vec::new();
    fn walk(dir: &std::path::Path, base: &str, out: &mut Vec<String>) {
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let full = if base.is_empty() { name.clone() } else { format!("{base}/{name}") };
            if e.path().is_dir() {
                if !["posix", "right", "Etc", "SystemV"].contains(&name.as_str()) {
                    walk(&e.path(), &full, out);
                }
            } else if name.chars().next().is_some_and(|c| c.is_ascii_uppercase()) && full.contains('/') {
                out.push(full);
            }
        }
    }
    walk(std::path::Path::new("/usr/share/zoneinfo"), "", &mut out);
    out.sort();
    out.insert(0, "UTC".into());
    out
}

/// The Users page: users, who is signed in, and the permission list.
/// No password hash or key ever leaves the gateway.
fn users_view(app: &App, user: &str) -> Value {
    let perms: Vec<Value> = crate::auth::PERMS.iter().map(|(id, group, label)| json!({"id": id, "group": group, "label": label})).collect();
    json!({
        "me": user,
        "users": app.auth.list(),
        "sessions": app.auth.sessions().into_iter().map(|(i, u, ip, t)| json!({"id": i, "user": u, "ip": ip, "started": t})).collect::<Vec<_>>(),
        "perms": perms,
        "implies": crate::auth::IMPLIES,
    })
}

/// A-18/D-9: a signed-in user changes their own password: the current one,
/// and the new one typed twice. Their other sign-ins end.
fn own_password(app: &App, req: &Req, user: &str) -> Result<(), String> {
    let b = body(req);
    let new = b["password"].as_str().unwrap_or("");
    if b["again"].as_str() != Some(new) {
        return Err("The two new passwords don't match.".into());
    }
    app.auth.change_own_password(user, b["current"].as_str().unwrap_or(""), new, &req.ip, &cookie(req))
}

fn users_change(app: &Arc<App>, req: &Req, user: &str) -> Resp {
    let b = body(req);
    let name = s(&b, "name");
    let done = |line: String| {
        app.log.note("setting", &format!("{user} {line}."));
        ok(users_view(app, user))
    };
    match s(&b, "action").as_str() {
        "save" => {
            let e = crate::auth::Edit {
                old_name: s(&b, "old_name"),
                name: name.trim().to_string(),
                role: s(&b, "role"),
                perms: b["perms"].as_array().map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect()).unwrap_or_default(),
                web: b["web"].as_bool().unwrap_or(false),
                api: b["api"].as_bool().unwrap_or(false),
                password: b["password"].as_str().unwrap_or("").to_string(),
            };
            match app.auth.edit(&e) {
                Ok(line) => {
                    // A new password ends that user's other sign-ins (A-18).
                    if !e.password.is_empty() {
                        app.auth.end_sessions(&e.name, &cookie(req));
                    }
                    done(line)
                }
                Err(e) => bad(e),
            }
        }
        "remove" => {
            if name == user {
                return bad("You can't remove the user you're signed in as.");
            }
            match app.auth.remove(&name) {
                Ok(_) => done(format!("removed user {name}")),
                Err(e) => bad(e),
            }
        }
        "new_key" => match app.auth.new_key(&name) {
            Ok(key) => {
                app.log.note("setting", &format!("{user} made a new API key for {name}."));
                let mut v = users_view(app, user);
                v["key"] = json!(key);
                ok(v)
            }
            Err(e) => bad(e),
        },
        "revoke_key" => match app.auth.revoke_key(&name) {
            Ok(_) => done(format!("revoked the API key for {name}")),
            Err(e) => bad(e),
        },
        "password" => match own_password(app, req, user) {
            Ok(_) => done("changed their password".into()),
            Err(e) => bad(e),
        },
        "end_session" => {
            let id = s(&b, "id");
            if id.len() < 8 {
                return bad("Unknown session.");
            }
            app.auth.end_prefix(&id);
            done("signed out a session".into())
        }
        _ => bad("Unknown action."),
    }
}

fn settings(app: &App, user: &str) -> Value {
    let cfg = app.cfg.read().unwrap().clone();
    json!({
        "status": status(app, user),
        "release": crate::release::info(),
        "cfg": cfg.as_ref().map(|c| json!({ "lan": c.lan, "wan": c.wan, "placement": c.placement.conf_value(), "safety": c.safety, "safety_hosts": c.safety_hosts.iter().map(|h| h.to_string()).collect::<Vec<_>>(), "safety_ports": c.safety_ports, "admin_port": c.admin_port, "admin_from": if c.admin_from_wan { "both" } else { "lan" }, "rollback_secs": c.rollback_secs,
            "ip_mode": if c.fixed.is_some() { "fixed" } else { "dhcp" },
            "fixed": c.fixed.as_ref().map(|f| json!({ "ip": f.ip.to_string(), "mask": std::net::Ipv4Addr::from(u32::MAX << (32 - f.prefix as u32)).to_string(), "gateway": f.gateway.map(|g| g.to_string()).unwrap_or_default(), "dns": f.dns.iter().map(|d| d.to_string()).collect::<Vec<_>>().join(", ") })) })),
        "bridge_ips": net::bridge_port().map(|p| p.ips).unwrap_or_default(),
        "log_days": app.policy.read().unwrap().log_days,
        "log_count": app.log.page("", "", 0, i64::MAX, "old", 0, 1).1,
        "log_oldest": app.log.page("", "", 0, i64::MAX, "old", 0, 1).0.first().map(|r| r.last),
        "ports": net::ports(),
        "geo": geo_state(app),
        "timezone": app.policy.read().unwrap().timezone,
        "hour12": app.policy.read().unwrap().hour12,
        "date_fmt": app.policy.read().unwrap().date_fmt.clone(),
        "timezones": timezones(),
    })
}

fn settings_change(app: &Arc<App>, req: &Req, user: &str) -> Resp {
    let b = body(req);
    let action = s(&b, "action");
    let cfg = app.cfg.read().unwrap().clone();
    match action.as_str() {
        "ports" | "safety" | "admin_port" | "admin_from" | "placement" => {
            // Moving the WAN role can cut the gateway off from the router, so
            // the page has to unlock it first, and so does the request.
            if action == "ports" && b["wan"].is_string() && cfg.as_ref().is_some_and(|c| c.wan != s(&b, "wan")) && b["wan_unlocked"].as_bool() != Some(true) {
                return bad("The WAN port is locked. Unlock it and confirm first.");
            }
            if action == "safety" && b["safety"].as_bool() == Some(false) && b["confirm_off"].as_bool() != Some(true) {
                return bad("Turning safety off means a bad rule can lock everyone out. Tick the box to confirm.");
            }
            let c = match build_cfg(&b, cfg.as_ref()) {
                Ok(c) => c,
                Err(e) => return bad(e),
            };
            let cur = cfg.as_ref().map(|o| o.admin_port);
            if let Some(e) = (cur != Some(c.admin_port)).then(|| port_problem(c.admin_port as u64, cur.unwrap_or(0))).flatten() {
                return bad(e);
            }
            let what = match action.as_str() {
                "ports" => format!("ports: LAN {}, WAN {}", c.lan.join(", "), c.wan),
                "safety" => format!("management safety {}, always reachable from {}", if c.safety { "on" } else { "off" }, c.safety_hosts.iter().map(|h| h.to_string()).collect::<Vec<_>>().join(", ")),
                "admin_from" => format!("settings page answers {}", if c.admin_from_wan { "from both sides" } else { "from LAN devices only" }),
                "placement" => format!("placement {}", c.placement.label()),
                _ => format!("settings page moved to port {}", c.admin_port),
            };
            let pol = app.policy.read().unwrap().clone();
            let r = app.change(Some(c.clone()), pol, &what);
            if r.is_ok() && action == "admin_port" {
                spawn_listener(app, c.admin_port);
            }
            if r.is_ok() && action == "ports" && crate::bridge::exists() {
                if let Err(e) = crate::bridge::reshape(&app.dir, &c.wan, &c.lan) {
                    app.undo_now();
                    return bad(format!("Couldn't change the bridge ports, so the change is undone: {e}"));
                }
            }
            match r {
                Ok(secs) => ok(json!({ "pending": secs > 0, "secs": secs, "port": c.admin_port })),
                Err(e) => bad(e),
            }
        }
        "address" => {
            let Some(mut c) = cfg else { return bad("Finish setup first.") };
            c.fixed = match s(&b, "ip_mode").as_str() {
                "dhcp" => None,
                "fixed" => match fixed_from(&b) {
                    Ok(f) => Some(f),
                    Err(e) => return bad(e),
                },
                _ => return bad("Pick DHCP or a fixed address."),
            };
            let what = match &c.fixed {
                Some(f) => format!("gateway address fixed at {}{}", f.cidr(), f.gateway.map(|g| format!(" via {g}")).unwrap_or_default()),
                None => "gateway address from the router by DHCP".into(),
            };
            let pol = app.policy.read().unwrap().clone();
            done(app.change(Some(c), pol, &what))
        }
        "card" => {
            let id = s(&b, "id");
            let Some(on) = b["on"].as_bool() else { return bad("Say on or off.") };
            if id.is_empty() || id.len() > 32 || !id.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_') {
                return bad("Unknown card.");
            }
            let r = {
                let mut pol = app.policy.write().unwrap();
                if !pol.dash_cards.contains_key(&id) && pol.dash_cards.len() >= 64 {
                    return bad("Too many cards.");
                }
                pol.dash_cards.insert(id, on);
                pol.save(&app.policy_path())
            };
            match r {
                Ok(_) => ok(json!({"pending": false})),
                Err(e) => bad(e),
            }
        }
        "log_days" => {
            let Some(days) = b["days"].as_i64().or_else(|| s(&b, "days").parse().ok()).filter(|d| (1..=3650).contains(d)) else { return bad("Keep between 1 and 3650 days.") };
            let mut pol = app.policy.read().unwrap().clone();
            // Fewer days deletes history for good: say how much first (C-4).
            if days < pol.log_days && !b["confirm"].as_bool().unwrap_or(false) {
                let n = app.log.count_older(days);
                if n > 0 {
                    return ok(json!({"pending": false, "confirm_delete": n, "days": days}));
                }
            }
            let base = pol.clone();
            pol.log_days = days;
            let r = app.install(&base, pol);
            app.log.prune(days);
            app.log.note("setting", &format!("{user} set the Capture Log to keep {days} days."));
            match r {
                Ok(_) => ok(json!({"pending": false})),
                Err(e) => bad(e),
            }
        }
        "feed" => {
            // Turn one downloaded list (Hardening > Lists Downloaded) on or off.
            let id = s(&b, "id");
            let Some(feed) = crate::lists::TELEMETRY.iter().chain(crate::lists::THREATS).find(|f| f.id == id) else { return bad("Unknown list.") };
            let on = b["on"].as_bool().unwrap_or(false);
            let mut pol = app.policy.read().unwrap().clone();
            let base = pol.clone();
            if on {
                pol.feeds_off.remove(feed.id);
            } else {
                pol.feeds_off.insert(feed.id.to_string());
            }
            let r = app.install(&base, pol);
            app.log.note("setting", &format!("{user} turned the {} list {}.", feed.name, if on { "on" } else { "off" }));
            app.feeds_changed();
            if on {
                // Turned back on: get it now if it's due (a day or older).
                let a = app.clone();
                std::thread::spawn(move || a.update_feeds());
            }
            match r {
                Ok(_) => ok(json!({"pending": false})),
                Err(e) => bad(e),
            }
        }
        "feed_update" => {
            // Update Now for one list: download it again even if it's fresh.
            let id = s(&b, "id");
            let Some(feed) = crate::lists::TELEMETRY.iter().chain(crate::lists::THREATS).find(|f| f.id == id) else { return bad("Unknown list.") };
            let p = app.policy.read().unwrap().clone();
            if p.feeds_off.contains(feed.id) {
                return bad("Turn this list on first.");
            }
            let threat = crate::lists::THREATS.iter().any(|f| f.id == feed.id);
            let used = if threat { p.threats } else { p.telemetry_all || p.devices.values().any(|d| d.telemetry) };
            if !used {
                return bad(if threat { "Turn Threat Lists on first." } else { "Turn on Block All Telemetry, or Block Telemetry for a device, first." });
            }
            if crate::app::FEEDS_BUSY.load(std::sync::atomic::Ordering::Acquire) {
                return bad("Lists are already downloading. Try again in a minute.");
            }
            crate::app::FEED_FORCE.lock().unwrap().insert(feed.id.to_string());
            app.log.note("setting", &format!("{user} asked for a {} update.", feed.name));
            let a = app.clone();
            std::thread::spawn(move || a.update_feeds());
            ok(json!({"pending": false}))
        }
        "geo" => {
            let on = b["on"].as_bool().unwrap_or(false);
            let mut pol = app.policy.read().unwrap().clone();
            let base = pol.clone();
            pol.geo = on;
            let r = app.install(&base, pol);
            app.log.note("setting", &format!("{user} turned the location database {}.", if on { "on" } else { "off" }));
            if on {
                app.geo_now();
            } else {
                app.refresh_rules();
            }
            match r {
                Ok(_) => ok(json!({"pending": false})),
                Err(e) => bad(e),
            }
        }
        "geo_update" => {
            // Update Now: download the database again even if this month's is on disk.
            if !app.policy.read().unwrap().geo {
                return bad("Turn the location database on first.");
            }
            if crate::geo::BUSY.load(std::sync::atomic::Ordering::Acquire) {
                return bad("The location database is already downloading.");
            }
            crate::geo::FORCE.store(true, std::sync::atomic::Ordering::Release);
            app.log.note("setting", &format!("{user} asked for a location database update."));
            app.geo_now();
            ok(json!({"pending": false}))
        }
        "timezone" => {
            let tz = s(&b, "timezone");
            if !timezones().contains(&tz) {
                return bad("Unknown time zone.");
            }
            let mut pol = app.policy.read().unwrap().clone();
            let base = pol.clone();
            pol.timezone = tz.clone();
            let r = app.install(&base, pol);
            app.log.note("setting", &format!("{user} set the time zone to {tz}."));
            match r {
                Ok(_) => ok(json!({"pending": false})),
                Err(e) => bad(e),
            }
        }
        "time_prefs" => {
            let mut pol = app.policy.read().unwrap().clone();
            let base = pol.clone();
            if let Some(h) = b["hour12"].as_bool() {
                pol.hour12 = h;
            }
            if let Some(f) = b["date_fmt"].as_str() {
                if !matches!(f, "ymd" | "mdy" | "dmy") {
                    return bad("Date format must be ymd, mdy or dmy.");
                }
                pol.date_fmt = f.to_string();
            }
            let r = app.install(&base, pol);
            app.log.note("setting", &format!("{user} changed time display prefs."));
            match r {
                Ok(_) => ok(json!({"pending": false})),
                Err(e) => bad(e),
            }
        }
        "rerun_setup" => {
            if s(&b, "confirm").trim() != "YES" {
                return bad("Type YES to run setup again.");
            }
            let mut w = app.wizard.lock().unwrap();
            *w = crate::wizard::Wizard::default();
            if let Err(e) = crate::wizard::save(&app.dir, &w) { app.log.note("alert", &e); }
            drop(w);
            wizard_json(app);
            app.log.note("setting", &format!("{user} started setup again."));
            ok(json!({"redirect": "/setup"}))
        }
        _ => bad("Unknown setting."),
    }
}

// ---- 0.5.8: troubleshooter, audit, allow, profiles ----

fn reason_label(r: &str) -> &'static str {
    crate::rules::REASONS.iter().find(|x| x.0 == r).map(|x| x.1).unwrap_or("blocked")
}

/// Everything known about one block line, for every page that shows one:
/// the plain line, the name looked up, who runs the address, each port's
/// use, and which list stopped it.
pub struct BlockFacts<'a> {
    pub mac: &'a str,
    pub label: &'a str,
    pub reason: &'a str,
    pub remote: &'a str,
    /// "out" when the device started it. Blocked tries carry no byte
    /// counts, so map_dir falls back to who started it.
    pub dir: &'a str,
    pub ports: &'a [(String, u16)],
    /// The name stored with the line, if any.
    pub domain: &'a str,
}

fn block_info(app: &App, ix: &crate::about::Index, f: &BlockFacts) -> Value {
    let which = app.which_list(ix, f.reason, f.mac, f.remote);
    let mut domain = if f.domain.is_empty() { app.domain_of(f.mac, f.remote) } else { f.domain.to_string() };
    if domain.is_empty() {
        domain = which.host.clone();
    }
    let owner = app.owner_of(f.remote);
    let country = f.remote.parse().ok().and_then(|ip| app.geo.read().unwrap().locate(ip)).map(|p| geo::countries().get(p.country.as_str()).copied().unwrap_or(p.country.as_str()).to_string()).unwrap_or_default();
    let dir = map_dir(0, 0, f.dir == "in");
    let desc = crate::about::describe(&crate::about::Line { device: f.label, dir, remote: f.remote, domain: &domain, owner: &owner, country: &country, ports: f.ports });
    json!({
        "desc": desc, "domain": domain, "owner": owner, "list": which,
        "ports": f.ports.iter().map(|(p, n)| {
            let u = crate::ports::lookup(p, *n);
            json!({ "proto": p, "port": n, "what": crate::ports::purpose(p, *n), "source": u.map(|u| u.source), "iana": u.map(|u| u.iana) })
        }).collect::<Vec<_>>(),
    })
}

/// Log rows with the plain line added to blocks and audit lines.
fn log_rows(app: &App, rows: Vec<crate::caplog::Row>) -> Vec<Value> {
    // Labels are copied out so the policy lock isn't held below: block_info
    // reads the policy again, and a second read waits behind a queued writer.
    let labels: HashMap<String, (String, Value)> = app.policy.read().unwrap().devices.iter().map(|(m, d)| (m.clone(), (App::device_label(d, m), json!(d.policy)))).collect();
    let need = rows.iter().any(|r| !r.remote.is_empty());
    let ix = if need { Some(app.list_index()) } else { None };
    rows.into_iter()
        .map(|r| {
            let mut v = json!(r);
            if let Some((label, policy)) = labels.get(r.device.as_str()) {
                v["label"] = json!(label);
                v["policy"] = policy.clone();
            } else if !r.device.is_empty() {
                v["label"] = json!(r.device);
            }
            if let (Some(ix), false) = (&ix, r.remote.is_empty()) {
                let label = v["label"].as_str().unwrap_or("A device").to_string();
                let ports = crate::caplog::port_list(&r.ports);
                let info = block_info(app, ix, &BlockFacts { mac: &r.device, label: &label, reason: &r.reason, remote: &r.remote, dir: &r.dir, ports: &ports, domain: &r.domain });
                v["info"] = info;
            }
            if app.log.row_is_quiet(&r) {
                v["quiet"] = json!(true);
            }
            v
        })
        .collect()
}

/// What the owner can do about one block: a button (`allow`, with the
/// words for it) or only a pointer to the page that controls it.
fn allow_action(_pol: &crate::policy::Policy, reason: &str, proto: &str, port: u16) -> Value {
    match reason {
        // strict (B-2): a device Allow is accepted ahead of Strict Outbound.
        // Only these become Whitelist entries, so only these can expire (Whitelist Expiry).
        "devblock" | "devlan" | "telemetry" | "black" | "threat" | "country" | "strict" => json!({ "allow": "Allow This Address", "expires": true }),
        "devdeny" => json!({ "allow": "Take It Off the Deny List" }),
        // A device's own port entry wins over the one for every device, so
        // allowing it for this device works either way.
        "wan" | "lanport" if port > 0 && (proto == "tcp" || proto == "udp") => {
            json!({ "allow": if reason == "wan" { "Open This Port for This Device" } else { "Let the LAN Side Use This Port" } })
        }
        "mode" | "lanonly" => json!({ "href": "/firewall", "why": "The whole network is set to block this. Change the mode on the Firewall page." }),
        "ipv6" => json!({ "href": "/firewall", "why": "Block IPv6 is on, so all IPv6 through the gateway is stopped. Turn it off under Firewall, Hardening." }),
        _ => json!({ "why": "Nothing to allow here." }),
    }
}

/// For blocks about a port (router side, LAN side), what to do about each
/// port on the line; empty for blocks about an address.
fn port_actions(pol: &crate::policy::Policy, reason: &str, ports: &[(String, u16)]) -> Vec<Value> {
    if reason != "wan" && reason != "lanport" {
        return vec![];
    }
    ports.iter().map(|(p, n)| json!({ "proto": p, "port": n, "action": allow_action(pol, reason, p, *n) })).collect()
}

fn troubleshoot(app: &App, user: &str, req: &Req) -> Value {
    let t = now();
    let mac = qs(req, "mac");
    let pol = app.policy.read().unwrap().clone();
    let mut devs: Vec<(String, String)> = pol.devices.iter().map(|(m, d)| (App::device_label(d, m), m.clone())).collect();
    devs.sort_by_cached_key(|(l, m)| (l.to_lowercase(), m.clone()));
    let outcome=match qs(req,"outcome").as_str(){"stopped"=>"stopped","audit"=>"audit",_=>"all"};
    let lines = if mac.is_empty() { vec![] } else { app.recent.lock().unwrap().for_device(&mac, t - 3600).into_iter().filter(|l|outcome=="all"||(outcome=="audit")==l.key.audit).collect() };
    let ix = app.list_index();
    let dev_label = pol.devices.get(&mac).map(|d| App::device_label(d, &mac)).unwrap_or_default();
    let mut groups: Vec<Value> = Vec::new();
    for (reason, label) in crate::rules::REASONS {
        // Keep actual drops and Audit-allowed attempts separate, even at one address.
        let entries: Vec<Value> = crate::recent::Recent::by_address(&lines, reason)
            .into_iter()
            .map(|m| {
                let dir = if m.outbound { "out" } else { "in" };
                let info = block_info(app, &ix, &BlockFacts { mac: &mac, label: &dev_label, reason, remote: &m.remote, dir, ports: &m.ports, domain: "" });
                json!({
                    "remote": m.remote, "dir": dir, "count": m.count, "last": m.last, "audit": m.audit, "info": info,
                    "action": allow_action(&pol, reason, m.ports.first().map(|p| p.0.as_str()).unwrap_or(""), m.ports.first().map(|p| p.1).unwrap_or(0)),
                    "actions": port_actions(&pol, reason, &m.ports),
                })
            })
            .collect();
        if !entries.is_empty() {
            let n: u64 = entries.iter().map(|e| e["count"].as_u64().unwrap_or(0)).sum();
            groups.push(json!({ "reason": reason, "label": label, "count": n, "entries": entries }));
        }
    }
    let d = pol.devices.get(&mac);
    let settled=pol.devices.iter().filter(|(_,d)|matches!(d.policy,DevicePolicy::Trusted|DevicePolicy::LanOnly|DevicePolicy::Block)).map(|(mac,_)|mac.clone()).collect();
    let alerts = true_alerts(app.log.rows("alert", "", t - 7 * 86400, 200).into_iter().filter(|r|r.device==mac && !mac.is_empty()).collect(), &settled);
    // Same likely-culprit as the device detail, so Allow sits next to it here too.
    let culprit = if !mac.is_empty() && d.is_some_and(|x| x.auditing(t)) {
        let (rows, _) = app.log.audit_list(t - 7 * 86400, 500);
        rows.into_iter().filter(|r| r.device == mac).max_by_key(|r| r.count).map(|r| {
            let what = if r.meta.port > 0 {
                format!("{} {}/{}", r.meta.remote, r.meta.proto, r.meta.port)
            } else if !r.meta.remote.is_empty() {
                r.meta.remote.clone()
            } else {
                "unknown destination".into()
            };
            json!({ "what": what, "count": r.count, "remote": r.meta.remote, "proto": r.meta.proto, "port": r.meta.port, "reason": r.meta.reason, "dir": r.meta.dir })
        })
    } else {
        None
    };
    json!({
        "status": status(app, user),
        "devices": devs.into_iter().map(|(l, m)| json!({ "mac": m, "label": l })).collect::<Vec<_>>(),
        "mac": mac,
        "device": d.map(|d| device_json(app, &mac, d)),
        "groups": groups,
        "alerts": alerts,
        "culprit": culprit,
        "names_seen": app.pdns.lock().unwrap().len().1,
        "mode": pol.mode,
        "now": t,
    })
}

/// Allows what one block (or audit line) was about, the narrowest way
/// that works for its reason.
fn allow_change(app: &Arc<App>, req: &Req, who: &crate::auth::Who) -> Resp {
    let user = who.name.as_str();
    let b = body(req);
    let Some(mac) = normal_mac(&s(&b, "mac")) else { return bad("Unknown device.") };
    let reason = s(&b, "reason");
    let remote = s(&b, "remote");
    let proto = s(&b, "proto").to_ascii_lowercase();
    let port = b["port"].as_u64().unwrap_or(0).min(65535) as u16;
    let mut pol = app.policy.read().unwrap().clone();
    let Some(d) = pol.devices.get(&mac) else { return bad("Unknown device.") };
    let label = App::device_label(d, &mac);
    let ip_reasons = ["devblock", "devlan", "telemetry", "black", "threat", "country", "strict"];
    let action = allow_action(&pol, &reason, &proto, port);
    if action["allow"].is_null() {
        return bad(action["why"].as_str().unwrap_or("Nothing to allow here."));
    }
    let permanent = b["permanent"].as_bool().unwrap_or(!pol.white_expiry);
    let what = if ip_reasons.contains(&reason.as_str()) {
        let Some(net) = remote.parse::<std::net::IpAddr>().ok().map(|ip| ip.to_string()) else { return bad("That isn't an address.") };
        let until = if permanent || !pol.white_expiry { 0 } else { now() + crate::policy::WHITE_AUTO_SECS };
        let d = pol.devices.get_mut(&mac).unwrap();
        if !d.allow.contains(&net) {
            d.allow.push(net.clone());
        }
        // An Allow for this device also takes off any deny entry of its own
        // that covers this address, so nothing for this device still blocks it.
        {
            let ip: Option<std::net::IpAddr> = net.parse().ok();
            let seen = app.seen.lock().unwrap();
            let before = d.deny.len();
            d.deny.retain(|e| match crate::policy::parse_entry(e) {
                Ok(crate::policy::Entry::Net(n)) => !ip.is_some_and(|ip| net_has(&n, ip)),
                Ok(crate::policy::Entry::Site(s)) => !seen.of(&s).contains(&net),
                _ => true,
            });
            if d.deny.len() != before && !who.can("block_list") {
                return deny_list_refused(&label);
            }
        }
        if until > 0 {
            d.allow_until.insert(net.clone(), until);
        } else {
            d.allow_until.remove(&net);
        }
        if until > 0 {
            format!("{net} allowed for {label} for 30 days by {user}")
        } else {
            format!("{net} added to the allow list of {label} by {user}")
        }
    } else if reason == "devdeny" {
        let ip: Option<std::net::IpAddr> = remote.parse().ok();
        let seen = app.seen.lock().unwrap();
        let d = pol.devices.get_mut(&mac).unwrap();
        let before = d.deny.len();
        d.deny.retain(|e| match crate::policy::parse_entry(e) {
            Ok(crate::policy::Entry::Port(p, n)) => !(p == proto && n == port),
            Ok(crate::policy::Entry::Net(n)) => !ip.is_some_and(|ip| crate::policy::parse_net(&n).is_some_and(|_| net_has(&n, ip))),
            Ok(crate::policy::Entry::Site(s)) => !seen.of(&s).contains(&remote),
            Err(_) => true,
        });
        if d.deny.len() == before {
            return bad("Nothing on the deny list matches this any more.");
        }
        format!("deny list entry for {remote} taken off {label} by {user}")
    } else {
        // wan or lanport, no setting for every device (checked above).
        // This device's own deny entry for the same port would still block it.
        if let Some(d) = pol.devices.get_mut(&mac) {
            let before = d.deny.len();
            d.deny.retain(|e| !matches!(crate::policy::parse_entry(e), Ok(crate::policy::Entry::Port(p, n)) if p == proto && n == port));
            if d.deny.len() != before && !who.can("block_list") {
                return deny_list_refused(&label);
            }
        }
        let e = match pol.inbound.iter_mut().find(|i| i.same(&proto, port, &mac)) {
            Some(e) => e,
            None => {
                pol.inbound.push(crate::policy::InPort { proto: proto.clone(), port, mac: mac.clone(), ..Default::default() });
                pol.inbound.last_mut().unwrap()
            }
        };
        if reason == "wan" {
            e.on = true;
        } else {
            e.lan_off = false;
        }
        (e.own, e.follow, e.custom, e.new) = (true, false, true, false);
        format!("{} {} for {label} by {user}", port_label(&proto, port), if reason == "wan" { "opened from the router side" } else { "allowed from the LAN side" })
    };
    let r = app.change(None, pol, &what);
    if r.is_ok() {
        let reasons: Vec<&str> = if ip_reasons.contains(&reason.as_str()) { ip_reasons.to_vec() } else { vec![reason.as_str()] };
        let (p, n) = if ip_reasons.contains(&reason.as_str()) { ("", 0) } else { (proto.as_str(), port) };
        app.log.handle_audit(&mac, &remote, p, n, &reasons);
        if p.is_empty(){app.log.handle_resolved_alerts(&mac,&remote);}else{app.log.handle_stopped_alerts(&mac,&crate::caplog::Meta{remote:remote.clone(),proto:p.into(),port:n,dir:if reason=="wan"{"in"}else{"out"}.into(),..Default::default()});}
        app.log.handle_surge(&mac);
        if ip_reasons.contains(&reason.as_str()) {
            app.log.clear_quiet_tuple(&mac, &remote, "", 0);
        } else {
            app.log.clear_quiet_tuple(&mac, &remote, &proto, port);
        }
    }
    done(r)
}

/// An Allow that would also take entries off a device's deny list needs
/// the block list permission too.
fn deny_list_refused(label: &str) -> Resp {
    resp(403, "application/json", json!({"error": format!("{label}'s own deny list blocks this, and this user can't change block lists.")}).to_string())
}

pub fn net_has(net: &str, ip: std::net::IpAddr) -> bool {
    let (a, len) = net.split_once('/').unwrap_or((net, ""));
    match (a.parse::<std::net::IpAddr>(), ip) {
        (Ok(std::net::IpAddr::V4(n)), std::net::IpAddr::V4(i)) => {
            let len: u32 = len.parse().unwrap_or(32).min(32);
            let m = if len == 0 { 0 } else { u32::MAX << (32 - len) };
            u32::from(n) & m == u32::from(i) & m
        }
        (Ok(std::net::IpAddr::V6(n)), std::net::IpAddr::V6(i)) => {
            let len: u32 = len.parse().unwrap_or(128).min(128);
            let m = if len == 0 { 0 } else { u128::MAX << (128 - len) };
            u128::from(n) & m == u128::from(i) & m
        }
        _ => false,
    }
}

fn audit_page(app: &App, user: &str) -> Value {
    let (rows, total) = app.log.audit_list(now() - 7 * 86400, 500);
    let pol = app.policy.read().unwrap().clone();
    let ix = app.list_index();
    let list: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            let label = pol.devices.get(&r.device).map(|d| App::device_label(d, &r.device)).unwrap_or_else(|| if r.device.is_empty() { "Unknown device".into() } else { r.device.clone() });
            let known = !r.device.is_empty() && pol.devices.contains_key(&r.device);
            let action = if !known { json!({ "why": "Not a known device." }) } else { allow_action(&pol, &r.meta.reason, &r.meta.proto, r.meta.port) };
            let ports = crate::caplog::port_list(&r.ports);
            let info = block_info(app, &ix, &BlockFacts { mac: &r.device, label: &label, reason: &r.meta.reason, remote: &r.meta.remote, dir: &r.meta.dir, ports: &ports, domain: &r.meta.domain });
            json!({
                "key": format!("{}|{}|{}", r.device, r.meta.reason, r.meta.remote),
                "mac": r.device, "device": label, "reason": r.meta.reason, "why": reason_label(&r.meta.reason),
                "remote": r.meta.remote, "proto": r.meta.proto, "port": r.meta.port, "dir": r.meta.dir,
                "count": r.count, "first": r.first, "last": r.last, "action": action, "info": info,
                "actions": if known { port_actions(&pol, &r.meta.reason, &ports) } else { vec![] },
            })
        })
        .collect();
    let t = now();
    // Item 20: for each device in Audit, point at the busiest remote/port.
    let mut by_mac: std::collections::HashMap<String, (u64, String, String, u16, String, String)> = std::collections::HashMap::new();
    for r in &list {
        let mac = r["mac"].as_str().unwrap_or("").to_string();
        if mac.is_empty() { continue; }
        let count = r["count"].as_u64().unwrap_or(0);
        let remote = r["remote"].as_str().unwrap_or("").to_string();
        let proto = r["proto"].as_str().unwrap_or("").to_string();
        let port = r["port"].as_u64().unwrap_or(0) as u16;
        let reason = r["reason"].as_str().unwrap_or("").to_string();
        let dir = r["dir"].as_str().unwrap_or("").to_string();
        let e = by_mac.entry(mac).or_insert((0, String::new(), String::new(), 0, String::new(), String::new()));
        if count > e.0 {
            *e = (count, remote, proto, port, reason, dir);
        }
    }
    let auditing: Vec<Value> = pol.devices.iter().filter(|(_, d)| d.auditing(t)).map(|(m, d)| {
        let culprit = by_mac.get(m).map(|(n, remote, proto, port, reason, dir)| {
            let what = if *port > 0 {
                format!("{remote} {proto}/{port}")
            } else if !remote.is_empty() {
                remote.clone()
            } else {
                "unknown destination".into()
            };
            json!({ "what": what, "count": n, "remote": remote, "proto": proto, "port": port, "reason": reason, "dir": dir })
        });
        json!({ "mac": m, "label": App::device_label(d, m), "until": d.audit_until, "culprit": culprit })
    }).collect();
    json!({ "status": status(app, user), "rows": list, "total": total, "mode": pol.mode, "auditing": auditing, "offset": app.tz_offset() })
}

/// Audit on or off for one device, and "keep blocking" for audit lines.
fn audit_change(app: &Arc<App>, req: &Req, user: &str) -> Resp {
    let b = body(req);
    if s(&b, "action") == "keep" {
        let Some(mac) = normal_mac(&s(&b, "mac")) else { return bad("Unknown device.") };
        let reason = s(&b, "reason");
        let port = b["port"].as_u64().unwrap_or(0).min(65535) as u16;
        let n = app.log.handle_audit(&mac, &s(&b, "remote"), &s(&b, "proto"), port, &[reason.as_str()]);
        return ok(json!({ "ok": true, "handled": n }));
    }
    let Some(mac) = normal_mac(&s(&b, "mac")) else { return bad("Unknown device.") };
    let mut pol = app.policy.read().unwrap().clone();
    let Some(d) = pol.devices.get_mut(&mac) else { return bad("Unknown device.") };
    let label = App::device_label(d, &mac);
    let what = match b["minutes"].as_i64() {
        Some(0) => {
            d.audit_until = 0;
            format!("audit off for {label} by {user}")
        }
        Some(-1) => {
            d.audit_until = i64::MAX;
            format!("audit on for {label} until turned off, by {user}")
        }
        Some(m) if (1..=7 * 24 * 60).contains(&m) => {
            d.audit_until = now() + m * 60;
            format!("audit on for {label} for {} by {user}", if m % 60 == 0 { plural_h(m / 60) } else { format!("{m} minutes") })
        }
        _ => return bad("Pick how long."),
    };
    done(app.change(None, pol, &what))
}

fn plural_h(h: i64) -> String {
    if h == 1 { "1 hour".into() } else { format!("{h} hours") }
}

/// Profiles that fit a device, and whether each is already in place.
fn profiles_json(pol: &crate::policy::Policy, mac: &str, d: &crate::policy::Device) -> Vec<Value> {
    crate::profiles::for_device(&d.vendor, &d.hostname)
        .into_iter()
        .map(|p| {
            let open = |proto: &str, port: u16, who: &str| pol.inbound.iter().any(|i| i.same(proto, port, who) && i.on);
            let global_set = |proto: &str, port: u16| pol.inbound.iter().find(|i| i.same(proto, port, ""));
            let done = p.ports.iter().all(|(pr, n)| match global_set(pr, *n) {
                Some(g) => g.on,
                None => open(pr, *n, mac),
            }) && p.discovery.iter().all(|(pr, n)| open(pr, *n, ""));
            let risky: Vec<String> = p.ports.iter().chain(p.discovery).filter(|(pr, n)| port_risk(pr, *n).is_some()).map(|(pr, n)| port_label(pr, *n)).collect();
            json!({
                "id": p.id, "name": p.name, "what": p.what, "source": p.source, "note": p.note,
                "ports": p.ports.iter().map(|(pr, n)| port_label(pr, *n)).collect::<Vec<_>>(),
                "discovery": p.discovery.iter().map(|(pr, n)| port_label(pr, *n)).collect::<Vec<_>>(),
                "risky": risky, "applied": done,
            })
        })
        .collect()
}

fn profile_change(app: &Arc<App>, req: &Req, user: &str) -> Resp {
    let b = body(req);
    let Some(mac) = normal_mac(&s(&b, "mac")) else { return bad("Unknown device.") };
    let Some(p) = crate::profiles::get(&s(&b, "id")) else { return bad("Unknown profile.") };
    let mut pol = app.policy.read().unwrap().clone();
    let Some(d) = pol.devices.get(&mac) else { return bad("Unknown device.") };
    let label = App::device_label(d, &mac);
    let mut skipped = Vec::new();
    for (proto, port) in p.ports {
        if pol.inbound.iter().any(|i| i.same(proto, *port, "")) {
            // The setting for every device wins; leave the owner's choice there.
            skipped.push(port_label(proto, *port));
            continue;
        }
        match pol.inbound.iter_mut().find(|i| i.same(proto, *port, &mac)) {
            Some(e) => {
                (e.on, e.own, e.follow, e.custom, e.new) = (true, true, false, true, false);
            }
            None => pol.inbound.push(crate::policy::InPort { proto: proto.to_string(), port: *port, mac: mac.clone(), on: true, own: true, custom: true, ..Default::default() }),
        }
    }
    for (proto, port) in p.discovery {
        match pol.inbound.iter_mut().find(|i| i.same(proto, *port, "")) {
            Some(e) => {
                // A port the owner already opened fully stays that way.
                if !e.on {
                    e.group = true;
                }
                (e.on, e.new) = (true, false);
            }
            None => pol.inbound.push(crate::policy::InPort { proto: proto.to_string(), port: *port, on: true, custom: true, group: true, ..Default::default() }),
        }
        // Devices that follow everybody's setting see the new one.
        for i in pol.inbound.iter_mut().filter(|i| !i.mac.is_empty() && i.proto == *proto && i.port == *port && !i.is_own()) {
            (i.on, i.follow) = (true, true);
        }
    }
    let mut what = format!("{} settings applied to {label} by {user}", p.name);
    if !skipped.is_empty() {
        what += &format!(" ({} left as set for every device)", skipped.join(", "));
    }
    done(app.change(None, pol, &what))
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_strict_outbound_block_can_be_allowed_by_address() {
        let pol = crate::policy::Policy::default();
        assert_eq!(allow_action(&pol, "strict", "tcp", 5000)["allow"], "Allow This Address");
    }

    use super::*;

    #[test]
    fn troubleshooter_offers_a_device_port_even_with_a_global_entry() {
        // D-1: a device's own entry wins, so the per-device allow is real.
        let pol = crate::policy::Policy::default();
        assert!(pol.inbound.iter().any(|i| i.same("tcp", 3389, "")));
        assert_eq!(allow_action(&pol, "wan", "tcp", 3389)["allow"], "Open This Port for This Device");
        assert_eq!(allow_action(&pol, "lanport", "tcp", 3389)["allow"], "Let the LAN Side Use This Port");
    }

    #[test]
    fn spa_routes_cover_every_submenu_path() {
        // Must match SUBS + top nav in assets/app.js. A missing entry is the
        // Direct load of /settings/updates must serve the SPA shell.
        const PATHS: &[&str] = &[
            "/",
            "/devices", "/devices/troubleshoot",
            "/firewall", "/firewall/mode", "/firewall/presets", "/firewall/hardening", "/firewall/other",
            "/firewall/coach", "/firewall/geo", "/firewall/white", "/firewall/black",
            "/firewall/audit", "/firewall/rules",
            "/ports", "/ports/devices",
            "/log",
            "/settings", "/settings/certs", "/settings/general", "/settings/log",
            "/settings/account", "/settings/view", "/settings/setup",
            "/settings/updates", "/settings/help", "/settings/about",
        ];
        for p in PATHS {
            let r = spa_page(p).unwrap_or_else(|| panic!("SPA path {p} has no server shell"));
            assert_eq!(r.status, 200, "{p}");
            assert!(r.kind.starts_with("text/html"), "{p} kind {}", r.kind);
        }
        assert!(spa_page("/settings/nope").is_none());
        assert!(spa_page("/api/updates").is_none());
    }


    #[test]
    fn map_direction_follows_the_data() {
        // The desktop app's own cases.
        assert_eq!(map_dir(1_200_000, 40_000, false), "in");
        assert_eq!(map_dir(10, 900, false), "out");
        assert_eq!(map_dir(0, 0, false), "out");
        assert_eq!(map_dir(0, 0, true), "in");
        // Real conntrack lines with accounting on, seen from the LAN device.
        let by_ip: HashMap<String, (String, String)> = [("192.168.1.42".to_string(), ("laptop".to_string(), "aa:bb:cc:00:00:01".to_string()))].into();
        let download = net::parse_conntrack("ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.1.42 dst=142.250.72.14 sport=51544 dport=443 packets=410 bytes=24816 src=142.250.72.14 dst=192.168.1.42 sport=443 dport=51544 packets=2210 bytes=3145728 [ASSURED] mark=0 use=1").unwrap();
        assert_eq!(side(&by_ip, &download), ("laptop", "aa:bb:cc:00:00:01", "142.250.72.14", "in"));
        let upload = net::parse_conntrack("ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.1.42 dst=52.96.165.2 sport=50110 dport=443 packets=3100 bytes=4194304 src=52.96.165.2 dst=192.168.1.42 sport=443 dport=50110 packets=900 bytes=51200 [ASSURED] mark=0 use=1").unwrap();
        assert_eq!(side(&by_ip, &upload), ("laptop", "aa:bb:cc:00:00:01", "52.96.165.2", "out"));
        let served = net::parse_conntrack("ipv4     2 tcp      6 300 ESTABLISHED src=203.0.113.9 dst=192.168.1.42 sport=40022 dport=22 packets=60 bytes=4800 src=192.168.1.42 dst=203.0.113.9 sport=22 dport=40022 packets=80 bytes=96000 [ASSURED] mark=0 use=1").unwrap();
        assert_eq!(side(&by_ip, &served), ("laptop", "aa:bb:cc:00:00:01", "203.0.113.9", "out"));
    }

    // Load test: cargo test --release -- --ignored scale --nocapture
    #[test]
    fn alerts_only_what_needs_the_owner() {
        let row = |device: &str, handled: bool, last: i64| crate::caplog::Row { outcome:"unknown".into(), id: last, first: last, last, reason: String::new(), kind: "device".into(), device: device.into(), text: format!("{device} {handled}"), count: 1, handled, remote: String::new(), dir: String::new(), ports: String::new(), domain: String::new() };
        let settled: std::collections::HashSet<String> = ["trusted-or-blocked".to_string()].into();
        let a = true_alerts(vec![row("open", false, 1), row("open", true, 2), row("trusted-or-blocked", false, 3), row("", false, 4)], &settled);
        let texts: Vec<&str> = a.iter().map(|v| v["text"].as_str().unwrap()).collect();
        assert_eq!(texts, [" false", "open false"]);
    }

    // Worst case for Geo-Blocking: every country but one, on the real
    // database from the real_download test. Writes the ruleset to
    // $GEO_OUT for timing nft. cargo test --release -- --ignored geo_worst_case
    #[test]
    #[ignore]
    fn geo_worst_case() {
        use std::time::Instant;
        let rss = || std::fs::read_to_string("/proc/self/status").unwrap_or_default().lines().find(|l| l.starts_with("VmRSS")).unwrap_or("").split_whitespace().nth(1).unwrap_or("0").parse::<u64>().unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("fg-geoworst-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("geo")).unwrap();
        for f in ["geo4.bin", "geo6.bin", "geo.json"] {
            std::fs::copy(std::env::temp_dir().join("fg-geo-real/geo").join(f), dir.join("geo").join(f)).unwrap();
        }
        std::fs::write(dir.join("gateway.conf"), "mode=bridge\nlan=eth1\nwan=eth0\nsafety_hosts=10.10.10.42\nadmin_port=8443\n").unwrap();
        std::env::set_var("FOILGW_STATE", &dir);
        let conf = dir.join("gateway.conf").display().to_string();
        let r0 = rss();
        let t = Instant::now();
        let app = Arc::new(App::open(&conf));
        eprintln!("open with location db: {:?}, rss {} -> {} kB", t.elapsed(), r0, rss());
        {
            let mut p = app.policy.write().unwrap();
            p.geo = true;
            p.countries = geo::countries().keys().filter(|c| **c != "US").map(|c| c.to_string()).collect();
        }
        let cfg = Config::load(&conf).unwrap();
        let (a, c2) = (app.clone(), cfg.clone());
        let t = Instant::now();
        let build = std::thread::spawn(move || a.ruleset(&c2));
        // Page calls while the build runs: none may wait for it.
        let (mut worst, mut n) = (std::time::Duration::ZERO, 0);
        while !build.is_finished() {
            let t = Instant::now();
            let _ = firewall(&app, "t", false);
            let _ = dashboard(&app, "t");
            worst = worst.max(t.elapsed());
            n += 1;
        }
        let text = build.join().unwrap();
        eprintln!("ruleset build (cold): {:?}; {n} firewall+dashboard calls meanwhile, slowest {:?}", t.elapsed(), worst);
        let t = Instant::now();
        let again = app.ruleset(&cfg);
        eprintln!("ruleset build (cached): {:?}, {} bytes, rss {} kB", t.elapsed(), again.len(), rss());
        let t = Instant::now();
        let fw = firewall(&app, "t", false).to_string().len();
        let fw_t = t.elapsed();
        let t = Instant::now();
        let view = app.ruleset_view(&cfg).len();
        eprintln!("firewall page after: {fw_t:?} ({fw} bytes); rules view {:?} ({view} bytes)", t.elapsed());
        let p = app.policy.read().unwrap().clone();
        let e = app.geo_elems(&p, false).unwrap();
        eprintln!("{} countries -> {} v4 + {} v6 ranges", p.countries.len(), e.n4, e.n6);
        if let Ok(out) = std::env::var("GEO_OUT") {
            std::fs::write(out, &text).unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[ignore]
    fn scale() {
        use std::time::Instant;
        let dir = std::env::temp_dir().join(format!("fg-scale-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mac = |n: usize| format!("02:00:00:00:{:02x}:{:02x}", n / 256, n % 256);
        let ip = |n: usize| format!("10.10.{}.{}", 10 + n / 250, 1 + n % 250);
        let mut pol = Policy::default();
        for n in 0..500 {
            let d = crate::policy::Device { name: if n % 3 == 0 { format!("Laptop {n}") } else { String::new() }, ip: ip(n), vendor: "Raspberry Pi".into(), first_seen: 1, last_seen: now() - (n as i64 % 600), new: n % 50 == 0, ..Default::default() };
            pol.devices.insert(mac(n), d);
            if n % 5 == 0 {
                pol.inbound.push(crate::policy::InPort { proto: "tcp".into(), port: 8000 + (n % 40) as u16, mac: mac(n), on: true, own: true, ..Default::default() });
            }
        }
        for p in 0..60u16 {
            pol.inbound.push(crate::policy::InPort { proto: "tcp".into(), port: 8000 + p, on: p % 2 == 0, lan_off: p % 3 == 0, hits: 3, ..Default::default() });
        }
        std::fs::write(dir.join("policy.json"), serde_json::to_string(&pol).unwrap()).unwrap();
        let mut ct = String::new();
        for n in 0..5000 {
            let d = n % 500;
            ct += &format!("ipv4     2 tcp      6 431999 ESTABLISHED src={} dst=93.184.{}.{} sport={} dport=443 packets=10 bytes={} src=93.184.{}.{} dst={} sport=443 dport={} packets=12 bytes={} [ASSURED] mark=0 use=1\n", ip(d), n % 200, n % 250, 30000 + n, 1000 + n, n % 200, n % 250, ip(d), 30000 + n, 5000 + n);
        }
        std::fs::write(dir.join("conntrack"), ct).unwrap();
        std::fs::write(dir.join("gateway.conf"), "mode=bridge\nlan=eth1\nwan=eth0\nsafety_hosts=10.10.10.42\nadmin_port=8443\n").unwrap();
        std::env::set_var("FOILGW_STATE", &dir);
        std::env::set_var("FOILGW_CONNTRACK", dir.join("conntrack"));
        let conf = dir.join("gateway.conf").display().to_string();
        let app = Arc::new(App::open(&conf));
        let t = Instant::now();
        for n in 0..20000 {
            app.log.note("block", &format!("{} tried tcp {} from 1.2.{}.{}", ip(n % 500), 8000 + n % 90, n % 200, n % 250));
        }
        eprintln!("20000 log lines written in {:?}", t.elapsed());
        let req = |q: &[(&str, &str)]| Req { method: "GET".into(), path: "/".into(), query: q.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect(), headers: HashMap::new(), body: vec![], ip: "10.10.10.42".into(), local: String::new(), local_port: 8443 };
        let time = |what: &str, f: &dyn Fn() -> usize| {
            f();
            let t = Instant::now();
            let mut size = 0;
            for _ in 0..10 {
                size = f();
            }
            eprintln!("{what:<34} {:>8.2} ms  (size {size})", t.elapsed().as_secs_f64() * 100.0);
            let rss = || std::fs::read_to_string("/proc/self/status").unwrap_or_default().lines().find(|l| l.starts_with("VmRSS")).unwrap_or("").split_whitespace().nth(1).unwrap_or("0").parse::<u64>().unwrap_or(0);
            let before = rss();
            for _ in 0..std::env::var("SOAK_RUNS").ok().and_then(|v| v.parse().ok()).unwrap_or(0) {
                f();
            }
            eprintln!("{:<34} rss {} -> {} kB", "", before, rss());
        };
        let len = |v: Value| v.to_string().len();
        time("poll_traffic (5000 conntrack)", &|| { app.poll_traffic(); 0 });
        time("net::connections parse", &|| net::connections().len());
        time("/api/dashboard", &|| len(dashboard(&app, "t")));
        time("/api/devices first 100", &|| len(devices(&app, "t", &req(&[]))));
        time("/api/devices q=laptop sort=traffic", &|| len(devices(&app, "t", &req(&[("q", "laptop"), ("sort", "traffic")]))));
        time("/api/ports global", &|| len(ports(&app, "t", &req(&[("tab", "global")]))));
        time("/api/ports per device", &|| len(ports(&app, "t", &req(&[("tab", "devices")]))));
        time("/api/log first 200", &|| app.log.page("", "", 0, i64::MAX, "new", 0, 200).1 as usize);
        time("/api/log search", &|| app.log.page("block", "10.10.10.7 ", 0, i64::MAX, "count", 0, 200).1 as usize);
        let cfg = Config::load(&conf).unwrap();
        time("nft ruleset build", &|| app.ruleset(&cfg).len());
        let _ = std::fs::remove_dir_all(&dir);
    }



    #[test]
    fn risky_ports_say_why() {
        assert!(port_risk("tcp", 3389).unwrap().starts_with("Not recommended"));
        assert!(port_risk("tcp", 445).is_some());
        assert!(port_risk("udp", 1900).is_some());
        assert!(port_risk("tcp", 443).is_none());
        assert_eq!(port_name("tcp", 3389), "Remote Desktop");
    }

    #[test]
    fn stamps_and_query() {
        assert_eq!(stamp(0), "1970-01-01 00:00:00");
        assert_eq!(stamp(1_793_586_896), "2026-11-02 02:34:56");
        assert_eq!(unescape("a%20b+c%2F"), "a b c/");
        assert_eq!(unescape("100%"), "100%");
    }

    #[test]
    fn dates_masks_and_fixed_addresses() {
        assert_eq!(day_start("2026-11-02", 0), Some(1_793_577_600));
        assert_eq!(day_start("2026-11-02", -8 * 3600), Some(1_793_577_600 + 8 * 3600));
        assert_eq!(day_start("nope", 0), None);
        assert_eq!((prefix_of("255.255.255.0"), prefix_of("24"), prefix_of("255.0.255.0")), (Some(24), Some(24), None));
        let f = fixed_from(&json!({"ip": "10.10.10.5", "mask": "255.255.255.0", "gateway": "10.10.10.1", "dns": "10.10.10.1, 9.9.9.9"})).unwrap();
        assert_eq!((f.cidr(), f.dns.len()), ("10.10.10.5/24".into(), 2));
        assert!(fixed_from(&json!({"ip": "10.10.10.5", "mask": "255.255.255.0", "gateway": "10.10.11.1"})).is_err());
        let old = build_cfg(&json!({"lan": "eth3", "wan": "eth0", "safety": false}), None).unwrap();
        let mut with = old.clone();
        with.fixed = Some(f);
        assert!(build_cfg(&json!({"admin_port": 9000}), Some(&with)).unwrap().fixed.is_some());
    }

    #[test]
    fn config_from_form() {
        let b = json!({"lan": "eth3", "wan": "eth0", "safety_hosts": "10.10.10.42", "admin_port": 9443});
        let c = build_cfg(&b, None).unwrap();
        assert_eq!(c.safety_ports, vec![22, 9443]);
        assert!(build_cfg(&json!({"lan": "eth3", "wan": "eth3", "safety_hosts": "10.0.0.1"}), None).is_err());
        assert!(build_cfg(&json!({"lan": "eth3", "wan": "eth0", "safety_hosts": "nope"}), None).is_err());
        let v6 = build_cfg(&json!({"lan": "eth3", "wan": "eth0", "safety_hosts": "10.0.0.1, 2001:db8::1"}), None).unwrap();
        assert_eq!(v6.safety_hosts.len(), 2, "IPv6 safety hosts can be saved from the page (A-27)");
        let c2 = build_cfg(&json!({"admin_port": 8444}), Some(&c)).unwrap();
        assert_eq!((c2.lan.clone(), c2.admin_port), (vec!["eth3".to_string()], 8444));
        let c3 = build_cfg(&json!({"lan": ["eth0", "eth1"], "wan": "eth3", "safety": false}), None).unwrap();
        assert_eq!(c3.lan, vec!["eth0", "eth1"]);
        assert!(build_cfg(&json!({"lan": ["eth0", "eth3"], "wan": "eth3", "safety": false}), None).is_err());
    }

    #[test]
    fn facing_the_internet_starts_with_the_page_and_ssh_local_only() {
        let c = build_cfg(&json!({"lan": "eth3", "wan": "eth0", "safety": false, "placement": "internet_switch"}), None).unwrap();
        assert!(!c.admin_from_wan);
        // Behind a router the default stays as it was.
        let r = build_cfg(&json!({"lan": "eth3", "wan": "eth0", "safety": false}), None).unwrap();
        assert!(r.admin_from_wan);
        // Moving to the internet placement closes it; the owner can open it again on purpose.
        assert!(!build_cfg(&json!({"placement": "internet_switch"}), Some(&r)).unwrap().admin_from_wan);
        let both = build_cfg(&json!({"admin_from": "both"}), Some(&c)).unwrap();
        assert!(both.admin_from_wan);
        assert!(build_cfg(&json!({"admin_port": 9000}), Some(&both)).unwrap().admin_from_wan, "an owner's choice is kept");
    }
}

#[cfg(test)]
mod handled_alert_regressions {
    use super::*;
    #[test]
    fn unknown_legacy_port_outcome_is_not_assumed_stopped() {
        let log=crate::caplog::Log::open(":memory:").unwrap();log.add("device","cam","8.8.8.8 on the router side tried tcp 80 on Cam. It's on the Ports list.",1,0);
        assert_eq!(true_alerts(log.rows("device","",0,10),&Default::default()).len(),1);
        assert_eq!(log.rows("look","",0,10).len(),1);
    }
    #[test]
    fn blocked_and_legacy_handled_alerts_stay_in_log_not_dashboard() {
        let log=crate::caplog::Log::open(":memory:").unwrap();
        log.add_block("alert","cam","Stopped by enforcement.",1,0,&crate::caplog::Meta{outcome:"dropped".into(),..Default::default()});
        log.add_block("alert","cam","Sudden blocked burst",2,0,&crate::caplog::Meta{reason:"surge".into(),..Default::default()});
        log.add("device","cam","8.8.8.8 on the router side tried tcp 80 on Cam. It's on the Ports list.",3,0);
        log.add("alert","cam","Cam reached to 8.8.8.8, which is on a threat list. Audit is on, so it was let through.",4,0);
        log.add("alert","","Bridged traffic is not filtered",5,0);
        log.handle_id(log.rows("device","",0,100)[0].id);
        let raw=log.rows("","",0,100);assert_eq!(raw.len(),5);
        let shown=true_alerts(raw,&Default::default());assert_eq!(shown.len(),2);assert!(shown.iter().any(|v|v["text"].as_str().unwrap().contains("Audit is on")));
        assert_eq!(log.rows("","",0,100).len(),5);
    }
}

#[cfg(test)]
mod real_api_tests {
    use super::*;
    fn app() -> Arc<App> {
        static SETUP:Mutex<()>=Mutex::new(());let _guard=SETUP.lock().unwrap();
        let existing=std::env::var("FOILGW_TEST_EXISTING_STATE").ok();
        let dir=existing.as_ref().map(std::path::PathBuf::from).unwrap_or_else(||std::env::temp_dir().join(format!("foilgw-api-test-{}",crate::auth::token())));assert!(dir.starts_with(std::env::temp_dir()));std::fs::create_dir_all(&dir).unwrap();
        let conf=dir.join("gateway.conf");if existing.is_none(){std::fs::write(&conf,"lan=eth1\nwan=eth0\nsafety_hosts=192.168.1.2\nadmin_port=18843\n").unwrap();
        std::fs::write(dir.join("policy.json"),"{\"mode\":\"normal\"}").unwrap();}
        let old=std::env::var_os("FOILGW_STATE");std::env::set_var("FOILGW_STATE",&dir);
        let mut a=App::open(conf.to_str().unwrap());if let Some(v)=old{std::env::set_var("FOILGW_STATE",v)}else{std::env::remove_var("FOILGW_STATE")};
        if !a.auth.has_users(){a.auth.add("tester","local-fixture-password").unwrap();}
        a.speed_test=Arc::new(crate::speedtest::SpeedTest::local_fixture(std::env::var("FOILGW_TEST_MEASUREMENT").unwrap_or_else(|_|"http://127.0.0.1:9".into())));
        Arc::new(a)
    }
    #[test]
    fn fewer_log_days_asks_before_deleting_history() {
        // C-4
        let a=app();
        let token=a.auth.login("tester","local-fixture-password","127.0.0.1").unwrap();
        a.policy.write().unwrap().log_days=90;
        a.log.add("setting","","old line",crate::caplog::now()-30*86400,0);
        let ask=|body:Value|{let mut r=req("POST",&token,"");r.path="/api/settings".into();r.body=body.to_string().into_bytes();let g=route(&a,&r);(g.status,String::from_utf8_lossy(&g.body).to_string())};
        let (st,body)=ask(json!({"action":"log_days","days":9}));
        assert_eq!(st,200);assert!(body.contains("\"confirm_delete\":1"),"{body}");
        assert_eq!(a.policy.read().unwrap().log_days,90,"nothing changed yet");
        assert_eq!(a.log.count_older(9),1,"nothing deleted yet");
        let (st,body)=ask(json!({"action":"log_days","days":9,"confirm":true}));
        assert_eq!(st,200,"{body}");assert!(!body.contains("confirm_delete"),"{body}");
        assert_eq!(a.policy.read().unwrap().log_days,9);
        assert_eq!(a.log.count_older(9),0);
        let (_,body)=ask(json!({"action":"log_days","days":5}));
        assert!(!body.contains("confirm_delete"),"{body}");assert_eq!(a.policy.read().unwrap().log_days,5);
        std::fs::remove_dir_all(&a.dir).unwrap();
    }
    #[test]
    fn detection_repair_does_not_classify_outcome_from_english_suffix() {
        let log=crate::caplog::Log::open(":memory:").unwrap();
        log.add("alert","cam","Unresolved warning. Blocked.",1,0);
        assert_eq!(true_alerts(log.rows("alert","",0,10),&Default::default()).len(),1);
    }
    #[test]
    fn detection_repair_on_has_canonical_unresolved_postfilter_observation() {
        let a=app();let mut p=a.policy.read().unwrap().clone();p.deep_detect=true;
        let text=crate::rules::policy_ruleset(a.cfg.read().unwrap().as_ref().unwrap(),&a.plan(&p));
        assert!(text.contains("chain dd_unhandled"),"On must generate real observation, not only retain a flag");
        assert!(text.contains("dd_syn4")&&text.contains("dd_syn6"));
        p.deep_detect=false;let text=crate::rules::policy_ruleset(a.cfg.read().unwrap().as_ref().unwrap(),&a.plan(&p));
        assert!(!text.contains("chain dd_unhandled"));
    }
    #[test]
    fn router_side_port_scan_stays_bounded() {
        let a=app();
        let mac="aa:bb:cc:00:11:22";
        let before=a.policy.read().unwrap().inbound.len();
        for port in 1..=10_000u16 { a.saw_inbound("tcp",port,mac,"203.0.113.9"); }
        let p=a.policy.read().unwrap().clone();
        // Ports with an entry for everybody follow it and aren't "new"; there are only a few.
        let follows=p.inbound.iter().filter(|i|i.mac==mac&&i.follow).count();
        let seen=p.inbound.iter().filter(|i|i.mac==mac&&i.new).count();
        assert_eq!(seen,crate::app::SEEN_PORTS_MAX,"seen-only ports are capped");
        assert!(p.inbound.iter().filter(|i|i.mac==mac&&i.new).all(|i|i.port>10_000-crate::app::SEEN_PORTS_MAX as u16-follows as u16),"the oldest go first");
        assert!(p.inbound.len()<=before+crate::app::SEEN_PORTS_MAX+follows);
        let seen=seen+follows;
        let text=crate::rules::policy_ruleset(a.cfg.read().unwrap().as_ref().unwrap(),&a.plan(&p));
        assert!(!text.contains(&format!("ether daddr {mac}")),"seen-only ports add no rules");
        // Saves are batched: the file on disk is behind the 10,000 hits.
        let disk=crate::policy::Policy::load(&a.policy_path());
        assert!(disk.inbound.iter().filter(|i|i.mac==mac).count()<seen);
        // A port the owner set by hand still gets its rule.
        let mut q=p.clone();
        if let Some(i)=q.inbound.iter_mut().find(|i|i.mac==mac&&i.new){i.on=true;i.own=true;i.new=false;}
        let text=crate::rules::policy_ruleset(a.cfg.read().unwrap().as_ref().unwrap(),&a.plan(&q));
        assert!(text.contains(&format!("ether daddr {mac}")));
    }
    /// B-14 on a real kernel. Run as root inside a throwaway network
    /// namespace: `sudo FOILGW_ALLOW_NO_SYSTEMD=1 ip netns exec <ns> <test binary> --ignored a_failed_save`.
    #[test]
    #[ignore = "needs root and nft, run in a throwaway network namespace"]
    fn a_failed_save_after_the_rules_load_is_undone_at_once() {
        let a=app();
        let list=||crate::nft(&["list","ruleset"],None).unwrap();
        let mut first=a.policy.read().unwrap().clone();first.block_dot=true;
        a.change(None,first,"first").unwrap();assert!(a.confirm_pending("test"));
        let before=list();let conf=std::fs::read_to_string(&a.conf_path).unwrap();
        let pol_before=a.policy.read().unwrap().clone();
        // policy.json can't be replaced: a folder with a file sits in its place.
        let pp=a.policy_path();std::fs::remove_file(&pp).unwrap();std::fs::create_dir_all(format!("{pp}/x")).unwrap();
        let mut p=pol_before.clone();p.block_vpn=!p.block_vpn;
        let err=a.change(None,p,"second").unwrap_err();
        assert!(err.contains("undone"),"{err}");
        assert_eq!(list(),before,"the old rules are back at once");
        assert_eq!(std::fs::read_to_string(&a.conf_path).unwrap(),conf);
        assert_eq!(a.policy.read().unwrap().block_vpn,pol_before.block_vpn);
        assert!(a.pending.lock().unwrap().is_none(),"nothing left waiting");
        assert!(!std::path::Path::new(&format!("{}/pending-undo.json",a.dir)).exists(),"no stale undo record");
    }
    #[test]
    fn a_refresh_never_loads_a_change_still_waiting_for_keep() {
        let a=app();
        a.test_pending("admin");
        // Without the check this would try to load (and confirm) the rules.
        assert_eq!(a.load_rules_for_test(),Err(crate::app::WAITING_FOR_TEST.to_string()));
        a.refresh_rules();
        assert!(a.pending.lock().unwrap().is_some(),"the waiting change is still waiting");
        a.undo_now();
        assert!(a.pending.lock().unwrap().is_none());
    }
    #[test]
    fn preview_lists_settings_page_going_lan_only_unless_keep_both() {
        let a=app();
        let preview=|body:serde_json::Value|{
            let r=Req{method:"POST".into(),path:"/api/firewall".into(),query:Default::default(),headers:HashMap::new(),body:body.to_string().into_bytes(),ip:"127.0.0.1".into(),local:"127.0.0.1".into(),local_port:18843};
            let out=firewall_change(&a,&r);assert_eq!(out.status,200);
            let v:serde_json::Value=serde_json::from_slice(&out.body).unwrap();
            v["diff"].as_array().unwrap().iter().any(|l|l["label"]=="Settings Reachable From"&&l["to"]=="Local Network Only")
        };
        let normal=crate::presets::Preset::Normal.bundle().prefer_admin_lan;
        a.cfg.write().unwrap().as_mut().unwrap().admin_from_wan=true;
        assert_eq!(preview(json!({"preview":true,"leave_audit":true})),normal);
        assert_eq!(preview(json!({"preview":true,"mode":"normal"})),normal);
        for p in crate::presets::Preset::ALL{assert_eq!(preview(json!({"preview":true,"preset":p})),p.bundle().prefer_admin_lan,"{p:?}");}
        assert!(!preview(json!({"preview":true,"mode":"block_all"})));
        // Keep Both chosen (saved, or in the same request): nothing changes, nothing shown.
        assert!(!preview(json!({"preview":true,"leave_audit":true,"admin_keep_both":true})));
        a.policy.write().unwrap().admin_keep_both=true;
        assert!(!preview(json!({"preview":true,"leave_audit":true})));
        a.policy.write().unwrap().admin_keep_both=false;
        // Already LAN-only: nothing to show.
        a.cfg.write().unwrap().as_mut().unwrap().admin_from_wan=false;
        assert!(!preview(json!({"preview":true,"leave_audit":true})));
        let _=std::fs::remove_dir_all(&a.dir);
    }
    #[test]
    fn best_practices_skip_saves_without_a_firewall_change() {
        let a=app();
        let r=Req{method:"POST".into(),path:"/api/coach".into(),query:Default::default(),headers:HashMap::new(),body:json!({"dismiss":"block_vpn","answers":{}}).to_string().into_bytes(),ip:"127.0.0.1".into(),local:"127.0.0.1".into(),local_port:18843};
        let out=coach_post(&a,&r);assert_eq!(out.status,200);
        assert!(a.pending.lock().unwrap().is_none(),"no undo timer for a Skip");
        assert_eq!(a.policy.read().unwrap().coach_dismissed,vec!["block_vpn".to_string()]);
        let saved=std::fs::read_to_string(a.policy_path()).unwrap();assert!(saved.contains("block_vpn"));
        assert_eq!(coach_post(&a,&r).status,200);assert_eq!(a.policy.read().unwrap().coach_dismissed.len(),1);
        let _=std::fs::remove_dir_all(&a.dir);
    }
    #[test]
    fn log_download_uses_the_search_and_today_filters() {
        let a=app();
        a.log.add("alert","aa:aa:aa:aa:aa:01","Camera tried something odd",now(),0);
        a.log.add("alert","aa:aa:aa:aa:aa:02","Printer tried something else",now(),0);
        a.log.add("alert","aa:aa:aa:aa:aa:03","Old kettle line",1,0);
        let token=a.auth.login("tester","local-fixture-password","127.0.0.1").unwrap();
        let get=|query:&[(&str,&str)]|{
            let r=Req{method:"GET".into(),path:"/api/log.txt".into(),query:query.iter().map(|(k,v)|(k.to_string(),v.to_string())).collect(),headers:HashMap::from([("cookie".into(),format!("fg_session={token}"))]),body:vec![],ip:"127.0.0.1".into(),local:"127.0.0.1".into(),local_port:18843};
            let out=route(&a,&r);assert_eq!(out.status,200);String::from_utf8(out.body).unwrap()
        };
        let all=get(&[]);assert!(all.contains("Camera")&&all.contains("Printer"));
        let cam=get(&[("q","Camera")]);assert!(cam.contains("Camera")&&!cam.contains("Printer"),"{cam}");
        let today=get(&[("today","1")]);assert!(today.contains("Camera")&&!today.contains("kettle"),"{today}");assert!(all.contains("kettle"));
        let _=std::fs::remove_dir_all(&a.dir);
    }
    #[test]
    fn only_address_allows_offer_expiry() {
        let pol=crate::policy::Policy::default();
        for r in ["devblock","devlan","telemetry","black","threat","country"]{assert_eq!(allow_action(&pol,r,"",0)["expires"],true,"{r}");}
        assert!(allow_action(&pol,"devdeny","tcp",22)["expires"].is_null());
        assert!(allow_action(&pol,"wan","tcp",8080)["expires"].is_null());
        assert!(allow_action(&pol,"lanport","udp",5000)["expires"].is_null());
    }
    #[test]
    fn apply_paths_honour_keep_both() {
        let mut c=Config::parse("lan=eth1\nwan=eth0\nsafety_hosts=192.168.1.2\n").unwrap();c.admin_from_wan=true;
        assert!(admin_goes_lan(Some(&c),false,true));
        assert!(!admin_goes_lan(Some(&c),true,true));
        assert!(!admin_goes_lan(Some(&c),false,false));
        assert!(!admin_goes_lan(None,false,true));
    }
    fn req(method:&str,token:&str,action:&str)->Req {
        Req{method:method.into(),path:"/api/speed-test".into(),query:Default::default(),headers:HashMap::from([("x-fg".into(),"1".into()),("cookie".into(),format!("fg_session={token}"))]),body:json!({"action":action}).to_string().into_bytes(),ip:"127.0.0.1".into(),local:"127.0.0.1".into(),local_port:18843}
    }
    #[test]
    fn speed_routes_require_session_csrf_admin_and_valid_action() {
        let a=app();assert_eq!(route(&a,&req("GET","","" )).status,401);
        assert_eq!(route(&a,&req("POST","","run")).status,401);
        let token=a.auth.login("tester","local-fixture-password","127.0.0.1").unwrap();
        let mut r=req("POST",&token,"run");r.headers.remove("x-fg");assert_eq!(route(&a,&r).status,403);
        assert_eq!(speed_test_change(&a,&req("POST",&token,"run"),"not-an-admin").status,403);
        assert_eq!(route(&a,&req("POST",&token,"unknown")).status,400);
        assert_eq!(route(&a,&req("GET",&token,"")).status,200);
        assert_eq!(route(&a,&req("POST",&token,"run")).status,200);
        a.speed_test.cancel();let end=std::time::Instant::now()+Duration::from_secs(5);while a.speed_test.snapshot().running{assert!(std::time::Instant::now()<end);std::thread::sleep(Duration::from_millis(10));}
        std::fs::remove_dir_all(&a.dir).unwrap();
    }
    #[test]
    fn stopping_one_port_does_not_resolve_a_different_allowed_flow() {
        let a=app();let mut b=crate::app::Block{reason:"threat".into(),inif:"eth1".into(),physin:"eth1".into(),smac:String::new(),dmac:String::new(),src:"192.168.1.10".into(),dst:"8.8.8.8".into(),proto:"tcp".into(),dport:443,audit:true};
        a.record_block(&b);b.reason="dot".into();b.audit=false;b.dport=853;a.record_block(&b);assert_eq!(a.log.rows("alert","",0,100).len(),1);
        b.reason="country".into();a.record_block(&b);assert_eq!(a.log.rows("alert","",0,100).len(),1);b.dport=443;a.record_block(&b);assert!(a.log.rows("alert","",0,100).is_empty());std::fs::remove_dir_all(&a.dir).unwrap();
    }
    #[test]
    fn stopped_traffic_generates_evidence_without_alerts() {
        let a=app();
        let mut b=crate::app::Block{reason:"threat".into(),inif:"eth1".into(),physin:"eth1".into(),smac:"02:00:00:00:00:01".into(),dmac:String::new(),src:"192.168.1.10".into(),dst:"8.8.8.8".into(),proto:"tcp".into(),dport:443,audit:false};
        for reason in ["threat","country","mode","telemetry","devblock"]{b.reason=reason.into();a.record_block(&b);}
        assert!(a.log.rows("alert","",0,100).is_empty());assert_eq!(a.log.rows("block","",0,100).len(),5);
        b.reason="threat".into();b.audit=true;a.record_block(&b);assert_eq!(a.log.rows("alert","",0,100).len(),1);assert_eq!(a.log.rows("audit","",0,100).len(),1);
        std::fs::remove_dir_all(&a.dir).unwrap();
    }
    #[test]
    fn map_modes_separate_forwarded_bytes_from_actual_recent_drop_counts() {
        let a=app();let at=std::time::Instant::now();let k=crate::maptraffic::Key{mac:"a".into(),remote:"8.8.8.8".into(),inbound:false};
        {let mut m=a.map_traffic.lock().unwrap();m.sample(HashMap::new(),at);m.sample(HashMap::from([(k,64)]),at);}
        let drop=crate::recent::Key{mac:"a".into(),reason:"country".into(),remote:"1.1.1.1".into(),proto:"tcp".into(),port:443,outbound:true,audit:false};
        {let mut r=a.recent.lock().unwrap();r.add(drop.clone(),now());r.add(drop.clone(),now());r.add(crate::recent::Key{audit:true,..drop.clone()},now());r.add(crate::recent::Key{remote:"9.9.9.9".into(),..drop},now()-120);}
        let traffic=observed_map(&a,false);assert_eq!(traffic["total"],1);assert_eq!(traffic["unplaced_bytes"],64);
        let blocked=observed_map(&a,true);assert_eq!(blocked["total"],2);assert_eq!(blocked["unplaced"],2);assert_eq!(blocked["unplaced_bytes"],0);assert_eq!(blocked["blocked"],true);
        std::fs::remove_dir_all(&a.dir).unwrap();
    }
    #[test]
    fn audit_allowed_new_port_is_not_mistaken_for_a_handled_drop() {
        let a=app();a.policy.write().unwrap().devices.insert("02:00:00:00:00:01".into(),crate::policy::Device{ip:"192.168.1.10".into(),..Default::default()});
        let mut b=crate::app::Block{reason:"wan".into(),inif:"eth0".into(),physin:"eth0".into(),dmac:"02:00:00:00:00:01".into(),smac:String::new(),dst:"192.168.1.10".into(),src:"8.8.8.8".into(),proto:"tcp".into(),dport:8080,audit:true};
        a.record_block(&b);assert_eq!(a.log.rows("alert","",0,100).len(),1);
        b.audit=false;a.record_block(&b);assert!(a.log.rows("alert","",0,100).is_empty());assert!(a.log.rows("","",0,100).iter().any(|r|r.kind=="alert"&&r.handled));
        b.audit=true;a.record_block(&b);assert_eq!(a.log.rows("alert","",0,100).len(),1);
        std::fs::remove_dir_all(&a.dir).unwrap();
    }
    #[test]
    #[ignore = "Local headless API harness, run only with an explicit loopback measurement fixture"]
    fn browser_api_server() {
        let target=std::env::var("FOILGW_TEST_MEASUREMENT").expect("local fixture required");assert!(target.starts_with("http://127.0.0.1:"));
        let a=app();let mac="02:00:00:00:00:02";
        a.policy.write().unwrap().devices.insert(mac.into(),crate::policy::Device{name:"Local fixture client".into(),ip:"192.168.1.10".into(),..Default::default()});
        for audit in [false,true] {a.recent.lock().unwrap().add(crate::recent::Key{mac:mac.into(),reason:"country".into(),remote:"8.8.8.8".into(),proto:"tcp".into(),port:443,outbound:true,audit},now());}
        if std::env::var("FOILGW_ISOLATED_API").as_deref()==Ok("1") {
            assert!(std::fs::read_to_string("/proc/self/uid_map").unwrap().split_whitespace().collect::<Vec<_>>().last()==Some(&"1"));
            assert!(!std::path::Path::new("/run/systemd/private").exists());
            let worker=a.clone();std::thread::spawn(move||loop {worker.poll_detection();std::thread::sleep(Duration::from_secs(2));});
        }
        if let (Ok(url),Ok(ca))=(std::env::var("FOILGW_TEST_UPDATE_API"),std::env::var("FOILGW_TEST_UPDATE_CA_DER")) {
            // Local TLS release fixture only (test build); short timings stand in for the hourly schedule.
            assert!(url.starts_with("https://localhost:"));
            crate::updater::set_test_api(url,std::fs::read(ca).unwrap());crate::updater::load_state(&a.dir);
            crate::updater::start_checker(a.dir.clone(),crate::updater::Timing{first:Duration::from_secs(1),every:Duration::from_secs(3),retry:Duration::from_secs(1)});
        }
        let tls=cert(&a.dir).unwrap();let listener=TcpListener::bind("127.0.0.1:18843").unwrap();println!("LOCAL_API_READY {}",a.dir);
        for tcp in listener.incoming().flatten(){let(a,tls)=(a.clone(),tls.clone());std::thread::spawn(move||{let _=handle(&a,tls,tcp);});}
    }
}

#[cfg(test)]
mod permission_tests {
    use super::*;

    fn app() -> Arc<App> {
        static SETUP: Mutex<()> = Mutex::new(());
        let _g = SETUP.lock().unwrap();
        let dir = std::env::temp_dir().join(format!("foilgw-perm-test-{}", crate::auth::token()));
        std::fs::create_dir_all(&dir).unwrap();
        let conf = dir.join("gateway.conf");
        std::fs::write(&conf, "lan=eth1\nwan=eth0\nsafety_hosts=192.168.1.2\nadmin_port=18843\n").unwrap();
        std::fs::write(dir.join("policy.json"), "{\"mode\":\"normal\"}").unwrap();
        let old = std::env::var_os("FOILGW_STATE");
        std::env::set_var("FOILGW_STATE", &dir);
        let mut a = App::open(conf.to_str().unwrap());
        if let Some(v) = old { std::env::set_var("FOILGW_STATE", v) } else { std::env::remove_var("FOILGW_STATE") }
        a.auth.add("boss", "boss-password-123").unwrap();
        a.speed_test = Arc::new(crate::speedtest::SpeedTest::local_fixture("http://127.0.0.1:9".into()));
        Arc::new(a)
    }

    fn rq(method: &str, path: &str, body: Value) -> Req {
        Req { method: method.into(), path: path.into(), query: Default::default(), headers: HashMap::new(), body: body.to_string().into_bytes(), ip: "10.0.0.9".into(), local: "127.0.0.1".into(), local_port: 18843 }
    }
    fn with_key(mut r: Req, key: &str) -> Req {
        r.headers.insert("authorization".into(), format!("Bearer {key}"));
        r
    }
    fn with_cookie(mut r: Req, t: &str) -> Req {
        r.headers.insert("cookie".into(), format!("fg_session={t}"));
        r.headers.insert("x-fg".into(), "1".into());
        r
    }
    fn custom(a: &App, name: &str, perms: &[&str], web: bool, api: bool) {
        let e = crate::auth::Edit { old_name: String::new(), name: name.into(), role: "custom".into(), perms: perms.iter().map(|p| p.to_string()).collect(), web, api, password: if web { "custom-password-1".into() } else { String::new() } };
        a.auth.edit(&e).unwrap();
    }
    fn body_for(m: &str, p: &str) -> Value {
        match (m, p) {
            ("POST", "/api/audit") => json!({"action": "keep"}),
            ("POST", "/api/ports") => json!({"action": "seen"}),
            ("POST", "/api/list") => json!({"list": "black"}),
            ("POST", "/api/device") => json!({"mac": "aa", "policy": "normal"}),
            _ => json!({}),
        }
    }

    #[test]
    fn reference_list_matches_the_permission_check() {
        for (m, p, n, _) in ROUTES {
            let got = need(&rq(m, p, body_for(m, p)));
            let want = if *n == "any" { Need::Anyone } else { Need::All(vec![n]) };
            assert_eq!(got, want, "{m} {p}");
            assert!(*n == "any" || crate::auth::PERMS.iter().any(|(id, ..)| id == n), "{n}");
        }
        // Every permission is used by at least one route.
        for (id, ..) in crate::auth::PERMS {
            assert!(ROUTES.iter().any(|r| r.2 == *id), "{id} unused");
        }
    }

    #[test]
    fn body_decides_what_mixed_routes_need() {
        let n = |p: &str, b: Value| need(&rq("POST", p, b));
        assert_eq!(n("/api/device", json!({"forget": true})), Need::Admin);
        assert_eq!(n("/api/device", json!({"name": "x"})), Need::All(vec!["device_actions"]));
        assert_eq!(n("/api/device", json!({"telemetry": true})), Need::All(vec!["device_actions"]));
        assert_eq!(n("/api/device", json!({"allow": []})), Need::All(vec!["allow_list"]));
        assert_eq!(n("/api/device", json!({"deny": []})), Need::All(vec!["block_list"]));
        assert_eq!(n("/api/device", json!({"policy": "blocked", "deny": []})), Need::All(vec!["device_actions", "block_list"]));
        assert_eq!(n("/api/list", json!({"list": "white"})), Need::All(vec!["allow_list"]));
        assert_eq!(n("/api/list", json!({"list": "other"})), Need::Admin);
        assert_eq!(n("/api/audit", json!({"action": "on"})), Need::Admin);
        assert_eq!(n("/api/ports", json!({"action": "add"})), Need::Admin);
        for p in ["/api/settings", "/api/users", "/api/notify", "/api/restart", "/api/firewall", "/api/profile", "/api/coach", "/api/restore", "/api/updates/install", "/api/updates/rollback", "/api/rollback-version", "/api/hold", "/api/made-up"] {
            assert_eq!(n(p, json!({})), Need::Admin, "{p}");
        }
        for p in ["/api/settings", "/api/users", "/api/notify", "/api/certs", "/api/backup", "/api/coach", "/api/made-up"] {
            assert_eq!(need(&rq("GET", p, json!({}))), Need::Admin, "{p}");
        }
    }

    #[test]
    fn every_key_gets_the_same_fixed_access() {
        // A-17: a key's access doesn't follow its user's role or permissions.
        let a = app();
        custom(&a, "onlystatus", &["status"], false, true);
        custom(&a, "boss2", &[], false, true);
        a.auth.edit(&crate::auth::Edit { old_name: "boss2".into(), name: "boss2".into(), role: "admin".into(), perms: vec![], web: false, api: true, password: String::new() }).unwrap();
        for name in ["onlystatus", "boss2"] {
            let key = a.auth.new_key(name).unwrap();
            for (m, p, ..) in ROUTES {
                if *m == "GET" {
                    let r = route(&a, &with_key(rq(m, p, body_for(m, p)), &key));
                    assert!(r.status != 403 && r.status != 401, "{name} refused {m} {p}");
                }
            }
            for p in ["/api/settings", "/api/coach", "/api/certs"] {
                assert_ne!(route(&a, &with_key(rq("GET", p, json!({})), &key)).status, 403, "{name} GET {p}");
            }
            // Protection changes pass the permission check (not run here).
            for p in ["/api/firewall", "/api/coach", "/api/list", "/api/allow", "/api/audit", "/api/ports", "/api/device", "/api/profile"] {
                assert!(key_may(&rq("POST", p, json!({}))), "{p}");
            }
            // Accounts and the system: never with a key, even an admin's.
            for p in ["/api/users", "/api/notify", "/api/backup"] {
                assert_eq!(route(&a, &with_key(rq("GET", p, json!({})), &key)).status, 403, "{name} GET {p}");
            }
            for p in ["/api/users", "/api/notify", "/api/settings", "/api/certs", "/api/restore", "/api/restart", "/api/updates/install", "/api/updates/rollback", "/api/rollback-version", "/api/hold", "/api/setup", "/api/made-up"] {
                assert_eq!(route(&a, &with_key(rq("POST", p, json!({"action": "save"})), &key)).status, 403, "{name} POST {p}");
            }
            assert_eq!(route(&a, &with_key(rq("POST", "/api/me/password", json!({})), &key)).status, 403);
        }
        // Refusals are in the Capture Log.
        assert!(a.log.rows("alert", "was refused", 0, 5).iter().any(|r| r.text.contains("with an API key")));
        std::fs::remove_dir_all(&a.dir).unwrap();
    }

    #[test]
    fn allowed_actions_run_and_clear_alerts() {
        let a = app();
        custom(&a, "helper", &["handle_alerts"], false, true);
        let key = a.auth.new_key("helper").unwrap();
        a.log.add("alert", "cam", "one", 1, 0);
        a.log.add("alert", "cam", "two", 2, 0);
        let ids: Vec<i64> = a.log.rows("alert", "", 0, 10).iter().map(|r| r.id).collect();
        let r = route(&a, &with_key(rq("POST", "/api/alerts/clear", json!({"ids": ids})), &key));
        assert_eq!(r.status, 200);
        assert!(a.log.rows("alert", "", 0, 10).iter().all(|r| r.handled), "cleared alerts stay in the log, marked handled");
        assert_eq!(route(&a, &with_key(rq("POST", "/api/alerts/clear", json!({"ids": []})), &key)).status, 400);
        // Only alert and device lines can be cleared; other lines are refused and left alone.
        a.log.note("setting", "boss changed something");
        a.log.add("alert", "cam", "three", 3, 0);
        let set = a.log.rows("setting", "", 0, 10)[0].id;
        let three = a.log.rows("alert", "three", 0, 10)[0].id;
        assert_eq!(route(&a, &with_key(rq("POST", "/api/alerts/clear", json!({"ids": [set]})), &key)).status, 400);
        assert_eq!(route(&a, &with_key(rq("POST", "/api/alerts/clear", json!({"ids": [three, set]})), &key)).status, 400);
        assert_eq!(route(&a, &with_key(rq("POST", "/api/alert", json!({"id": set})), &key)).status, 400);
        assert!(!a.log.rows("setting", "", 0, 10)[0].handled && !a.log.rows("alert", "three", 0, 10)[0].handled, "nothing cleared");
        assert_eq!(route(&a, &with_key(rq("POST", "/api/alerts/clear", json!({"ids": [three]})), &key)).status, 200);
        std::fs::remove_dir_all(&a.dir).unwrap();
    }

    #[test]
    fn web_only_api_only_and_both() {
        let a = app();
        custom(&a, "webonly", &["status"], true, false);
        custom(&a, "apionly", &["status"], false, true);
        custom(&a, "both", &["status"], true, true);
        // Web only: signs in, but a key doesn't work.
        let t = a.auth.login("webonly", "custom-password-1", "10.0.0.1").unwrap();
        assert_eq!(route(&a, &with_cookie(rq("GET", "/api/dashboard", json!({})), &t)).status, 200);
        let k = a.auth.new_key("webonly").unwrap();
        assert_eq!(route(&a, &with_key(rq("GET", "/api/dashboard", json!({})), &k)).status, 401);
        // API only: no web sign-in at all.
        assert!(a.auth.login("apionly", "custom-password-1", "10.0.0.2").is_err());
        let k = a.auth.new_key("apionly").unwrap();
        assert_eq!(route(&a, &with_key(rq("GET", "/api/dashboard", json!({})), &k)).status, 200);
        // Both.
        let t = a.auth.login("both", "custom-password-1", "10.0.0.3").unwrap();
        assert_eq!(route(&a, &with_cookie(rq("GET", "/api/dashboard", json!({})), &t)).status, 200);
        let k = a.auth.new_key("both").unwrap();
        assert_eq!(route(&a, &with_key(rq("GET", "/api/dashboard", json!({})), &k)).status, 200);
        // A web user is refused admin pages and actions too.
        assert_eq!(route(&a, &with_cookie(rq("GET", "/api/users", json!({})), &t)).status, 403);
        assert_eq!(route(&a, &with_cookie(rq("POST", "/api/restart", json!({})), &t)).status, 403);
        // Turning web off ends that user's sessions at once.
        let e = crate::auth::Edit { old_name: "both".into(), name: "both".into(), role: "custom".into(), perms: vec!["status".into()], web: false, api: true, password: String::new() };
        a.auth.edit(&e).unwrap();
        assert_eq!(route(&a, &with_cookie(rq("GET", "/api/dashboard", json!({})), &t)).status, 401);
        // A-17: a key's access is fixed, so the user's permissions don't change it.
        let e = crate::auth::Edit { perms: vec![], ..e };
        a.auth.edit(&e).unwrap();
        assert_eq!(route(&a, &with_key(rq("GET", "/api/dashboard", json!({})), &k)).status, 200);
        std::fs::remove_dir_all(&a.dir).unwrap();
    }

    #[test]
    fn revoked_wrong_and_removed_keys_fail_and_lock_out() {
        let a = app();
        custom(&a, "bot", &["status"], false, true);
        let k = a.auth.new_key("bot").unwrap();
        assert!(k.starts_with("fgk_") && k.len() == 68);
        assert!(!std::fs::read_to_string(a.dir.clone() + "/users.json").unwrap().contains(&k[4..]), "the key itself is never stored");
        // Replacing a key stops the old one.
        let k2 = a.auth.new_key("bot").unwrap();
        assert_eq!(route(&a, &with_key(rq("GET", "/api/me", json!({})), &k)).status, 401);
        assert_eq!(route(&a, &with_key(rq("GET", "/api/me", json!({})), &k2)).status, 200);
        a.auth.revoke_key("bot").unwrap();
        assert_eq!(route(&a, &with_key(rq("GET", "/api/me", json!({})), &k2)).status, 401);
        let k3 = a.auth.new_key("bot").unwrap();
        a.auth.remove("bot").unwrap();
        assert_eq!(route(&a, &with_key(rq("GET", "/api/me", json!({})), &k3)).status, 401);
        // Keys only open the API, never a page or sign-in.
        assert_eq!(route(&a, &with_key(rq("GET", "/", json!({})), &k3)).status, 404);
        // Wrong keys share the sign-in lockout.
        let r = || {
            let mut r = rq("GET", "/api/me", json!({}));
            r.ip = "10.9.9.9".into();
            with_key(r, "fgk_wrong")
        };
        for _ in 0..5 {
            assert_eq!(route(&a, &r()).status, 401);
        }
        assert_eq!(route(&a, &r()).status, 429);
        assert!(a.auth.login("boss", "boss-password-123", "10.9.9.9").is_err(), "the same address can't sign in either");
        std::fs::remove_dir_all(&a.dir).unwrap();
    }

    #[test]
    fn a_key_can_keep_its_own_change() {
        // Changing a list needs nft (root), so the bench checks a real change;
        // here: a key reaches the confirm, which used to be 404 for keys.
        let a = app();
        custom(&a, "jarvis", &["block_list"], false, true);
        let key = a.auth.new_key("jarvis").unwrap();
        let r = route(&a, &with_key(rq("POST", "/api/confirm", json!({})), &key));
        assert_eq!(r.status, 200);
        assert_eq!(serde_json::from_slice::<Value>(&r.body).unwrap()["kept"], false, "nothing was waiting");
        std::fs::remove_dir_all(&a.dir).unwrap();
    }

    #[test]
    fn one_list_permission_cant_change_the_other_list() {
        let a = app();
        a.policy.write().unwrap().white.push("203.0.113.9".into());
        custom(&a, "blocker", &["block_list"], true, false);
        custom(&a, "allower", &["allow_list"], true, false);
        custom(&a, "both", &["block_list", "allow_list"], true, false);
        let b = a.auth.login("blocker", "custom-password-1", "10.0.0.2").unwrap();
        let w = a.auth.login("allower", "custom-password-1", "10.0.0.3").unwrap();
        let both = a.auth.login("both", "custom-password-1", "10.0.0.4").unwrap();
        // Black-listing a White list entry would take it off the White list.
        let r = route(&a, &with_cookie(rq("POST", "/api/list", json!({"list": "black", "add": "203.0.113.9"})), &b));
        assert_eq!(r.status, 403);
        assert!(a.policy.read().unwrap().white.contains(&"203.0.113.9".to_string()), "White list untouched");
        assert!(!a.policy.read().unwrap().black.contains(&"203.0.113.9".to_string()));
        // A new entry is fine with block_list alone.
        assert_ne!(route(&a, &with_cookie(rq("POST", "/api/list", json!({"list": "black", "add": "198.51.100.7"})), &b)).status, 403);
        // With both permissions the move is allowed.
        assert_ne!(route(&a, &with_cookie(rq("POST", "/api/list", json!({"list": "black", "add": "203.0.113.9"})), &both)).status, 403);
        // Allowing a device deny-list entry changes a block list: allow_list alone is refused.
        let dd = json!({"mac": "aa:bb:cc:dd:ee:ff", "reason": "devdeny", "remote": "192.0.2.1"});
        assert_eq!(route(&a, &with_cookie(rq("POST", "/api/allow", dd.clone()), &w)).status, 403);
        assert_ne!(route(&a, &with_cookie(rq("POST", "/api/allow", dd), &both)).status, 403);
        assert_ne!(route(&a, &with_cookie(rq("POST", "/api/allow", json!({"mac": "aa:bb:cc:dd:ee:ff", "reason": "black", "remote": "192.0.2.1"})), &w)).status, 403);
        std::fs::remove_dir_all(&a.dir).unwrap();
    }

    #[test]
    fn anyone_changes_their_own_password_with_the_current_one_and_other_sign_ins_end() {
        let a = app();
        custom(&a, "watcher", &["status"], true, true);
        let mine = a.auth.login("watcher", "custom-password-1", "10.0.0.9").unwrap();
        let other = a.auth.login("watcher", "custom-password-1", "10.0.0.8").unwrap();
        let ask = |body: Value| route(&a, &with_cookie(rq("POST", "/api/me/password", body), &mine)).status;
        assert_eq!(ask(json!({"current": "custom-password-1", "password": "Brand-new-pass-1", "again": "Brand-new-pass-2"})), 400, "repeat must match");
        assert_eq!(ask(json!({"current": "wrong-one", "password": "Brand-new-pass-1", "again": "Brand-new-pass-1"})), 400, "current must be right");
        assert_eq!(ask(json!({"password": "Brand-new-pass-1", "again": "Brand-new-pass-1"})), 400, "current is required");
        assert!(a.auth.user_for(&other).is_some(), "nothing changed yet");
        assert_eq!(ask(json!({"current": "custom-password-1", "password": "Brand-new-pass-1", "again": "Brand-new-pass-1"})), 200);
        assert!(a.auth.user_for(&mine).is_some(), "the session that changed it stays");
        assert!(a.auth.user_for(&other).is_none(), "other sign-ins end");
        assert!(a.auth.login("watcher", "Brand-new-pass-1", "10.0.0.7").is_ok());
        // A key can't change a password.
        let key = a.auth.new_key("watcher").unwrap();
        assert_eq!(route(&a, &with_key(rq("POST", "/api/me/password", json!({"current": "Brand-new-pass-1", "password": "Another-pass-12", "again": "Another-pass-12"})), &key)).status, 403);
        // An admin setting someone's password ends that user's sign-ins.
        let boss = a.auth.login("boss", "boss-password-123", "10.0.0.6").unwrap();
        let w = a.auth.login("watcher", "Brand-new-pass-1", "10.0.0.5").unwrap();
        let edit = json!({"action": "save", "old_name": "watcher", "name": "watcher", "role": "custom", "perms": ["status"], "web": true, "api": true, "password": "Admin-set-pass-1"});
        assert_eq!(route(&a, &with_cookie(rq("POST", "/api/users", edit), &boss)).status, 200);
        assert!(a.auth.user_for(&w).is_none());
        assert!(a.auth.user_for(&boss).is_some());
        std::fs::remove_dir_all(&a.dir).unwrap();
    }

    #[test]
    fn reading_pages_doesnt_keep_an_update_and_setup_confirm_is_post_only() {
        let a = app();
        let boss = a.auth.login("boss", "boss-password-123", "10.0.0.6").unwrap();
        crate::updater::write_pending(&a.dir, "1.0.0", "1.0.1", 600, true).unwrap();
        assert_eq!(route(&a, &with_cookie(rq("GET", "/api/dashboard", json!({})), &boss)).status, 200);
        assert_eq!(route(&a, &with_cookie(rq("GET", "/api/updates", json!({})), &boss)).status, 200);
        assert!(crate::updater::read_pending(&a.dir).is_some(), "a GET must not keep the update");
        assert_eq!(route(&a, &with_cookie(rq("POST", "/api/updates/ack", json!({})), &boss)).status, 200);
        assert!(crate::updater::read_pending(&a.dir).is_none());
        assert_ne!(route(&a, &rq("GET", "/api/setup/confirm", json!({}))).status, 200);
        std::fs::remove_dir_all(&a.dir).unwrap();
    }

    #[test]
    fn status_without_the_status_permission_has_no_dashboard_data() {
        let a = app();
        custom(&a, "nobody", &[], true, true);
        let key = a.auth.new_key("nobody").unwrap();
        let r = route(&a, &with_key(rq("GET", "/api/status", json!({})), &key));
        assert_eq!(r.status, 200);
        let v: Value = serde_json::from_slice(&r.body).unwrap();
        for k in ["auditing", "blocked_today", "mem_used", "disk_used", "host", "new_devices"] {
            assert!(v.get(k).is_none(), "{k} leaked");
        }
        assert!(v.get("mode").is_some() && v.get("version").is_some());
        let boss = a.auth.login("boss", "boss-password-123", "10.0.0.6").unwrap();
        let v: Value = serde_json::from_slice(&route(&a, &with_cookie(rq("GET", "/api/status", json!({})), &boss)).body).unwrap();
        assert!(v.get("auditing").is_some() && v.get("blocked_today").is_some());
        std::fs::remove_dir_all(&a.dir).unwrap();
    }

    #[test]
    fn port_change_is_kept_only_from_the_new_port() {
        let a = app();
        let t = a.auth.login("boss", "boss-password-123", "10.0.0.9").unwrap();
        a.wait_for_port_for_test(19443);
        let out = route(&a, &with_cookie(rq("POST", "/api/confirm", json!({})), &t));
        assert_eq!(out.status, 200);
        let v: Value = serde_json::from_slice(&out.body).unwrap();
        assert_eq!((v["kept"].as_bool(), v["port"].as_u64()), (Some(false), Some(19443)));
        assert_eq!(a.pending_port(), Some(19443), "old port's Keep it must not keep the change");
        let pol = a.policy.read().unwrap().clone();
        assert!(a.change(None, pol, "another change").is_err(), "a new change must not keep the port change either");
        assert_eq!(a.pending_port(), Some(19443));
        // From the new port it is kept.
        let mut r = with_cookie(rq("POST", "/api/confirm", json!({})), &t);
        r.local_port = 19443;
        let v: Value = serde_json::from_slice(&route(&a, &r).body).unwrap();
        assert_eq!(v["kept"], true);
        a.restart.store(false, std::sync::atomic::Ordering::Relaxed);
        std::fs::remove_dir_all(&a.dir).unwrap();
    }

    #[test]
    fn a_crashed_page_gives_its_slot_back_and_one_address_gets_eight() {
        let ip = "203.0.113.77";
        let held: Vec<_> = (0..MAX_PER_IP).map(|_| Slot::take(ip, false).expect("room for eight")).collect();
        assert!(Slot::take(ip, false).is_none(), "a ninth from one address is refused");
        assert!(Slot::take("203.0.113.78", false).map(drop).is_some(), "another address still gets in");
        drop(held);
        let r = std::panic::catch_unwind(|| {
            let _s = Slot::take(ip, false).unwrap();
            panic!("page crashed")
        });
        assert!(r.is_err());
        let again: Vec<_> = (0..MAX_PER_IP).map(|_| Slot::take(ip, false).expect("the crash gave its slot back")).collect();
        drop(again);
        assert!(PER_IP.lock().unwrap().as_ref().map_or(true, |m| !m.contains_key(ip)));
    }

    #[test]
    fn slow_clients_are_cut_off_and_cant_hold_every_slot() {
        use std::io::Read as _;
        let a = app();
        let tls = cert(&a.dir).unwrap();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let _ = listen_on(a, tls, l, port);
        });
        let open = || {
            let c = TcpStream::connect(("127.0.0.1", port)).unwrap();
            c.set_read_timeout(Some(Duration::from_millis(700))).unwrap();
            c
        };
        let closed = |c: &mut TcpStream| matches!(c.read(&mut [0u8; 64]), Ok(0)) || matches!(c.read(&mut [0u8; 64]), Err(ref e) if e.kind() == std::io::ErrorKind::ConnectionReset);
        let mut slow: Vec<TcpStream> = (0..MAX_PER_IP).map(|_| open()).collect();
        std::thread::sleep(Duration::from_millis(200));
        // They trickle one byte now and then, each under the 15 s read limit.
        for c in &mut slow {
            std::io::Write::write_all(c, b"\x16").unwrap();
        }
        let mut ninth = open();
        assert!(closed(&mut ninth), "a ninth connection from one address is dropped");
        let t = Instant::now();
        for c in &mut slow {
            c.set_read_timeout(Some(Duration::from_secs(HEAD_SECS + 5))).unwrap();
            let _ = c.read(&mut [0u8; 64]);
        }
        let took = t.elapsed();
        assert!(took < Duration::from_secs(HEAD_SECS + 4), "slow clients were cut off at the deadline, took {took:?}");
        std::thread::sleep(Duration::from_millis(200));
        let mut fresh = open();
        assert!(!closed(&mut fresh), "after the slow ones are cut off a new connection is served");
    }

    #[test]
    fn unusable_settings_ports_are_refused() {
        assert!(port_problem(22, 8443).is_some());
        assert!(port_problem(53, 8443).is_some());
        assert!(port_problem(0, 8443).is_some());
        assert!(port_problem(70000, 8443).is_some());
        let busy = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let p = busy.local_addr().unwrap().port();
        assert!(port_problem(p as u64, 8443).unwrap().contains("in use"));
        assert!(port_problem(p as u64, p).is_none(), "the current port is fine");
        drop(busy);
        assert!(port_problem(p as u64, 8443).is_none());
    }

    #[test]
    fn allow_list_alone_cant_open_ports_or_empty_a_deny_list() {
        let a = app();
        let mac = "aa:bb:cc:dd:ee:ff";
        a.policy.write().unwrap().devices.insert(mac.into(), crate::policy::Device { deny: vec!["203.0.113.0/24".into(), "tcp/5900".into()], ..Default::default() });
        custom(&a, "allower", &["allow_list"], true, false);
        // A web user with only Allow list (keys have fixed access, A-17).
        let key = a.auth.login("allower", "custom-password-1", "10.0.0.9").unwrap();
        // Opening a port from the router side is admin-only, like the Ports page.
        let r = route(&a, &with_cookie(rq("POST", "/api/allow", json!({"mac": mac, "reason": "wan", "proto": "tcp", "port": 5900})), &key));
        assert_eq!(r.status, 403);
        // Allowing an address the device's own deny list covers would empty that list.
        let r = route(&a, &with_cookie(rq("POST", "/api/allow", json!({"mac": mac, "reason": "black", "remote": "203.0.113.7"})), &key));
        assert_eq!(r.status, 403);
        // Same for a LAN-side port the device denies.
        let r = route(&a, &with_cookie(rq("POST", "/api/allow", json!({"mac": mac, "reason": "lanport", "proto": "tcp", "port": 5900})), &key));
        assert_eq!(r.status, 403);
        let p = a.policy.read().unwrap();
        assert_eq!(p.devices[mac].deny, vec!["203.0.113.0/24".to_string(), "tcp/5900".to_string()], "deny list untouched");
        assert!(!p.inbound.iter().any(|i| i.port == 5900), "no port opened");
        drop(p);
        std::fs::remove_dir_all(&a.dir).unwrap();
    }

    #[test]
    fn only_the_owner_or_an_admin_keeps_a_change() {
        let a = app();
        custom(&a, "jarvis", &["block_list"], true, true);
        custom(&a, "kid", &["status"], true, true);
        let kid = a.auth.login("kid", "custom-password-1", "10.0.0.2").unwrap();
        let kid_key = a.auth.new_key("kid").unwrap();
        a.test_pending("jarvis");
        for r in [route(&a, &with_cookie(rq("POST", "/api/confirm", json!({})), &kid)), route(&a, &with_key(rq("POST", "/api/confirm", json!({})), &kid_key))] {
            assert_eq!(r.status, 200);
            assert_eq!(serde_json::from_slice::<Value>(&r.body).unwrap()["kept"], false, "someone else's change");
        }
        assert!(a.pending.lock().unwrap().is_some(), "still waiting");
        let p = a.pending.lock().unwrap().take().unwrap();
        assert!(p.may_keep("jarvis", false) && p.may_keep("boss", true) && !p.may_keep("kid", false));
        // A change the gateway made itself (no user) is for admins only.
        a.test_pending("");
        let p = a.pending.lock().unwrap().take().unwrap();
        assert!(!p.may_keep("", false) && p.may_keep("boss", true));
        std::fs::remove_dir_all(&a.dir).unwrap();
    }

    #[test]
    fn a_new_change_cant_keep_someone_elses_waiting_change() {
        let a = app();
        custom(&a, "jarvis", &["block_list"], true, true);
        custom(&a, "kid", &["block_list"], true, true);
        let kid = a.auth.login("kid", "custom-password-1", "10.0.0.2").unwrap();
        let jarvis = a.auth.login("jarvis", "custom-password-1", "10.0.0.3").unwrap();
        a.test_pending("jarvis");
        let r = route(&a, &with_cookie(rq("POST", "/api/list", json!({"list": "black", "add": "203.0.113.9"})), &kid));
        assert_ne!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        assert!(String::from_utf8_lossy(&r.body).contains("waiting to be confirmed"));
        assert!(a.pending.lock().unwrap().is_some(), "still waiting");
        assert!(!a.policy.read().unwrap().black.contains(&"203.0.113.9".to_string()));
        // The owner may: the waiting change is kept, and the log says how.
        // (The new rules themselves need nft, which tests don't have.)
        route(&a, &with_cookie(rq("POST", "/api/list", json!({"list": "black", "add": "203.0.113.9"})), &jarvis));
        assert!(a.pending.lock().unwrap().is_none());
        assert_eq!(a.log.rows("", "Kept by starting a new change", 0, 10).len(), 1);
        std::fs::remove_dir_all(&a.dir).unwrap();
    }

    #[test]
    fn refused_calls_make_one_summary_alert_per_user_per_window() {
        let a = app();
        custom(&a, "refusenik", &["status"], false, true);
        let key = a.auth.new_key("refusenik").unwrap();
        for p in ["/api/backup", "/api/users", "/api/notify"] {
            assert_eq!(route(&a, &with_key(rq("GET", p, json!({})), &key)).status, 403);
        }
        // Every refusal is in the Capture Log (and under the Alerts filter)...
        assert_eq!(a.log.rows("", "refusenik was refused", 0, 10).len(), 3);
        assert_eq!(a.log.rows("alert", "refusenik was refused", 0, 10).len(), 3);
        // ...but the dashboard and Needs a Look get one line with the count.
        let dash: Vec<String> = true_alerts(a.log.rows("alert", "", 0, 100), &Default::default()).iter().map(|v| v["text"].as_str().unwrap_or("").to_string()).collect();
        assert_eq!(dash, vec!["3 refused calls from refusenik. Each one is in the Capture Log.".to_string()]);
        assert_eq!(a.log.rows("look", "refused", 0, 10).len(), 1);
        // Cleared or not, the next one in the window updates that line rather than making another.
        let id = a.log.rows("look", "refused", 0, 10)[0].id;
        a.log.handle_ids(&[id]);
        refused_alert(&a, "refusenik", now());
        assert_eq!(a.log.rows("look", "refused", 0, 10).len(), 0);
        // After 10 minutes a new alert starts again at 1.
        refused_alert(&a, "refusenik", now() + REFUSAL_WINDOW);
        assert_eq!(a.log.rows("look", "refused", 0, 10)[0].text, "1 refused call from refusenik. Each one is in the Capture Log.");
        std::fs::remove_dir_all(&a.dir).unwrap();
    }

    #[test]
    fn only_admins_reach_setup_when_it_runs_again() {
        let a = app();
        custom(&a, "kid", &["status"], true, false);
        let boss = a.auth.login("boss", "boss-password-123", "10.0.0.1").unwrap();
        let kid = a.auth.login("kid", "custom-password-1", "10.0.0.2").unwrap();
        assert_eq!(route(&a, &with_cookie(rq("POST", "/api/settings", json!({"action": "rerun_setup", "confirm": "YES"})), &boss)).status, 200);
        assert!(a.setup_mode());
        for (m, p) in [("GET", "/api/setup/info"), ("POST", "/api/setup/state"), ("POST", "/api/setup"), ("GET", "/setup")] {
            assert_eq!(route(&a, &with_cookie(rq(m, p, json!({"admin_port": 9443})), &kid)).status, 403, "{m} {p}");
        }
        assert_eq!(route(&a, &with_cookie(rq("GET", "/api/setup/info", json!({})), &boss)).status, 200);
        std::fs::remove_dir_all(&a.dir).unwrap();
    }

    #[test]
    fn the_last_admin_is_kept_and_self_removal_refused() {
        let a = app();
        assert!(a.auth.remove("boss").is_err());
        let e = crate::auth::Edit { old_name: "boss".into(), name: "boss".into(), role: "custom".into(), perms: vec![], web: true, api: false, password: String::new() };
        assert!(a.auth.edit(&e).is_err());
        let e = crate::auth::Edit { role: "admin".into(), web: false, ..e };
        assert!(a.auth.edit(&e).is_err(), "an admin who can't sign in doesn't count");
        let t = a.auth.login("boss", "boss-password-123", "10.0.0.1").unwrap();
        let r = route(&a, &with_cookie(rq("POST", "/api/users", json!({"action": "remove", "name": "boss"})), &t));
        assert_eq!(r.status, 400);
        // The Users page never shows a hash or key.
        let v = route(&a, &with_cookie(rq("GET", "/api/users", json!({})), &t));
        let text = String::from_utf8_lossy(&v.body).to_string();
        assert!(v.status == 200 && !text.contains("argon2") && !text.contains("key_hash"));
        std::fs::remove_dir_all(&a.dir).unwrap();
    }

    #[test]
    fn upgrade_from_1_1_2_keeps_admins_and_rollback_keeps_custom_users_out() {
        let dir = std::env::temp_dir().join(format!("foilgw-upg-{}", crate::auth::token()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("users.json");
        let h = crate::auth::hash("old-admin-password").unwrap();
        std::fs::write(&path, serde_json::to_string(&json!([{"name": "tony", "hash": h, "role": "admin"}])).unwrap()).unwrap();
        let a = crate::auth::Auth::load(path.to_str().unwrap());
        assert!(a.login("tony", "old-admin-password", "1.1.1.1").is_ok(), "1.1.2 admins still sign in");
        let w = a.who("tony").unwrap();
        assert!(w.admin && w.can("updates_check"));
        let e = crate::auth::Edit { old_name: String::new(), name: "kid".into(), role: "custom".into(), perms: vec!["status".into()], web: true, api: false, password: "kid-password-1".into() };
        a.edit(&e).unwrap();
        // What 1.1.2 would read: a "hash" only for web admins.
        let disk: Vec<Value> = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let kid = disk.iter().find(|u| u["name"] == "kid").unwrap();
        assert_eq!(kid["hash"], "");
        assert!(kid["pw"].as_str().unwrap().starts_with("$argon2"));
        let tony = disk.iter().find(|u| u["name"] == "tony").unwrap();
        assert!(tony["hash"].as_str().unwrap().starts_with("$argon2"));
        // And 1.2.0 reading it back still signs the custom user in.
        let b = crate::auth::Auth::load(path.to_str().unwrap());
        assert!(b.login("kid", "kid-password-1", "1.1.1.2").is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
