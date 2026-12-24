use serde::Serialize;
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::Command;

#[derive(Clone, Debug, Serialize)]
pub struct Port {
    pub name: String,
    pub mac: String,
    pub up: bool,
    pub link: bool,
    pub speed: String,
    pub max_speed: String,
    pub bus: String,
    pub ips: Vec<String>,
    pub leased: Vec<String>,
    pub default_route: bool,
    pub master: String,
}

fn sys(path: &str) -> String {
    fs::read_to_string(path).map(|s| s.trim().to_string()).unwrap_or_default()
}

pub(crate) fn ip_json(args: &[&str]) -> Vec<Value> {
    Command::new("ip")
        .args(args)
        .output()
        .ok()
        .and_then(|o| serde_json::from_slice::<Vec<Value>>(&o.stdout).ok())
        .unwrap_or_default()
}

pub fn is_physical(name: &str) -> bool {
    let base = format!("/sys/class/net/{name}");
    let has = |x: &str| std::path::Path::new(&format!("{base}/{x}")).exists();
    if has("wireless") || has("phy80211") || has("bridge") || has("bonding") {
        return false;
    }
    if has("device") {
        return true;
    }
    std::env::var("FOILGW_VETH_PORTS").as_deref() == Ok("1") && fs::read_link(&base).map(|l| l.to_string_lossy().contains("/virtual/")).unwrap_or(false) && sys(&format!("{base}/type")) == "1" && !name.starts_with("lo")
}

fn bus(name: &str) -> String {
    let dev = fs::canonicalize(format!("/sys/class/net/{name}/device")).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
    if dev.is_empty() {
        String::new()
    } else if dev.contains("/usb") {
        "USB".into()
    } else if dev.contains("/pci") {
        "PCIe".into()
    } else {
        "built-in".into()
    }
}

pub fn parse_max_speed(ethtool: &str) -> String {
    let mut best = 0u64;
    let mut inside = false;
    for line in ethtool.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("Supported link modes:") {
            inside = true;
            best = best.max(modes_max(rest));
        } else if inside {
            if t.contains(':') {
                inside = false;
            } else {
                best = best.max(modes_max(t));
            }
        }
    }
    speed_text(best)
}

fn modes_max(text: &str) -> u64 {
    text.split_whitespace().filter_map(|m| m.split("base").next()?.parse::<u64>().ok()).max().unwrap_or(0)
}

fn speed_text(mbs: u64) -> String {
    match mbs {
        0 => String::new(),
        m if m >= 1000 && m % 1000 == 0 => format!("{} Gb/s", m / 1000),
        m if m >= 1000 => format!("{:.1} Gb/s", m as f64 / 1000.0),
        m => format!("{m} Mb/s"),
    }
}

pub fn iface_operstate(name: &str) -> String {
    sys(&format!("/sys/class/net/{name}/operstate"))
}

pub fn iface_carrier_up(name: &str) -> bool {
    let op = iface_operstate(name);
    if op == "down" || op == "lowerlayerdown" {
        return false;
    }
    let c = sys(&format!("/sys/class/net/{name}/carrier"));
    if !c.is_empty() {
        return c != "0";
    }
    let flags = sys(&format!("/sys/class/net/{name}/flags"));
    if let Ok(f) = i64::from_str_radix(flags.trim_start_matches("0x"), 16) {
        return (f & 1) != 0;
    }
    false
}

pub fn iface_stats_bytes(name: &str) -> Option<(u64, u64)> {
    let rx = sys(&format!("/sys/class/net/{name}/statistics/rx_bytes")).parse::<u64>().ok()?;
    let tx = sys(&format!("/sys/class/net/{name}/statistics/tx_bytes")).parse::<u64>().ok()?;
    Some((rx, tx))
}

fn max_speed(name: &str, mac: &str) -> String {
    use std::sync::{Mutex, OnceLock};
    static CACHE: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
    let key = format!("{name} {mac}");
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(v) = cache.lock().unwrap_or_else(|e| e.into_inner()).get(&key) {
        return v.clone();
    }
    let v = sysfs_speed_label(name).unwrap_or_else(|| Command::new("ethtool").arg(name).output().map(|o| parse_max_speed(&String::from_utf8_lossy(&o.stdout))).unwrap_or_default());
    let mut g = cache.lock().unwrap_or_else(|e| e.into_inner());
    if g.len() >= 64 {
        g.clear();
    }
    g.insert(key, v.clone());
    v
}

pub fn ports() -> Vec<Port> {
    scan(is_physical)
}

pub fn bridge_port() -> Option<Port> {
    scan(|n| n == crate::bridge::NAME).into_iter().next()
}

pub fn enslaved(name: &str) -> bool {
    std::path::Path::new(&format!("/sys/class/net/{name}/master")).exists()
}

fn scan(want: impl Fn(&str) -> bool) -> Vec<Port> {
    let addrs = ip_json(&["-j", "addr", "show"]);
    let default_devs: Vec<String> = ip_json(&["-j", "-4", "route", "show", "default"]).iter().filter_map(|r| r["dev"].as_str().map(String::from)).collect();
    let mut out = Vec::new();
    for a in &addrs {
        let name = a["ifname"].as_str().unwrap_or("").to_string();
        if name.is_empty() || name == "lo" || a["link_type"].as_str() != Some("ether") || !want(&name) {
            continue;
        }
        let info: Vec<&Value> = a["addr_info"].as_array().map(|v| v.iter().filter(|i| i["scope"] != "link").collect()).unwrap_or_default();
        let cidr = |i: &&Value| format!("{}/{}", i["local"].as_str().unwrap_or(""), i["prefixlen"]);
        let ips = info.iter().map(cidr).collect();
        let leased = info.iter().filter(|i| i["dynamic"].as_bool() == Some(true) && i["family"] == "inet").map(cidr).collect();
        let base = format!("/sys/class/net/{name}");
        let speed = sys(&format!("{base}/speed"));
        let link = sys(&format!("{base}/carrier")) == "1";
        let mac = sys(&format!("{base}/address"));
        out.push(Port {
            max_speed: max_speed(&name, &mac),
            bus: bus(&name),
            mac,
            up: a["flags"].as_array().map(|f| f.iter().any(|x| x == "UP")).unwrap_or(false),
            speed: if !link || speed.starts_with('-') || speed.is_empty() { String::new() } else { speed_text(speed.parse().unwrap_or(0)) },
            link,
            ips,
            leased,
            default_route: default_devs.contains(&name),
            master: a["master"].as_str().unwrap_or("").to_string(),
            name,
        });
    }
    out.sort_by_key(|a| natural(&a.name));
    out
}

fn natural(name: &str) -> (String, u64) {
    let digits: String = name.chars().rev().take_while(|c| c.is_ascii_digit()).collect::<Vec<_>>().into_iter().rev().collect();
    (name[..name.len() - digits.len()].to_string(), digits.parse().unwrap_or(0))
}

pub fn all_ports_cached() -> std::sync::Arc<Vec<Port>> {
    use std::sync::{Arc, Mutex, OnceLock};
    static CACHE: OnceLock<Mutex<Cached<Port>>> = OnceLock::new();
    let c = CACHE.get_or_init(|| Mutex::new(None));
    let mut g = c.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, v)) = g.as_ref() {
        if at.elapsed() < std::time::Duration::from_secs(2) {
            return v.clone();
        }
    }
    let v = Arc::new(scan(|_| true));
    *g = Some((std::time::Instant::now(), v.clone()));
    v
}

pub fn port_cached(name: &str) -> Option<Port> {
    all_ports_cached().iter().find(|p| p.name == name).cloned()
}

pub fn port(name: &str) -> Option<Port> {
    if name == crate::bridge::NAME {
        return bridge_port();
    }
    ports().into_iter().find(|p| p.name == name)
}

pub fn port_of(ip: &str) -> Option<String> {
    let linked = |d: &str| sys(&format!("/sys/class/net/{d}/carrier")) == "1";
    let mut best: Option<(bool, String)> = None;
    for n in ip_json(&["-j", "-4", "neigh", "show", "to", ip]) {
        let state: Vec<String> = n["state"].as_array().map(|s| s.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
        let Some(dev) = n["dev"].as_str() else { continue };
        if state.iter().any(|x| x == "FAILED" || x == "INCOMPLETE") || !linked(dev) {
            continue;
        }
        let fresh = !state.iter().any(|x| x == "STALE");
        let dev = match n["lladdr"].as_str() {
            Some(mac) if dev == crate::bridge::NAME => crate::bridge::port_of_mac(mac).unwrap_or(dev.to_string()),
            _ => dev.to_string(),
        };
        if best.as_ref().is_none_or(|b| fresh && !b.0) {
            best = Some((fresh, dev));
        }
    }
    best.map(|b| b.1).or_else(|| ip_json(&["-j", "route", "get", ip]).first().and_then(|r| r["dev"].as_str().map(String::from))).filter(|d| d != "lo")
}

#[derive(Clone, Debug)]
pub struct Neighbour {
    pub ip: String,
    pub mac: String,
    pub dev: String,
}

pub fn neighbours() -> Vec<Neighbour> {
    ip_json(&["-j", "-4", "neigh", "show"])
        .iter()
        .filter_map(|n| {
            let mac = n["lladdr"].as_str()?.to_ascii_lowercase();
            let state: Vec<String> = n["state"].as_array().map(|s| s.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
            if state.iter().any(|s| s == "FAILED" || s == "INCOMPLETE") {
                return None;
            }
            Some(Neighbour {
                ip: n["dst"].as_str()?.to_string(),
                mac,
                dev: n["dev"].as_str().unwrap_or("").to_string(),
            })
        })
        .collect()
}

pub fn leases() -> HashMap<String, (String, String)> {
    let mut out = HashMap::new();
    for path in ["/var/lib/misc/dnsmasq.leases", "/var/lib/dnsmasq/dnsmasq.leases"] {
        out.extend(parse_dnsmasq(&sys(path)));
    }
    out.extend(parse_dhcpd(&sys("/var/lib/dhcp/dhcpd.leases")));
    out
}

pub fn parse_dnsmasq(text: &str) -> HashMap<String, (String, String)> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let host = f.get(3).filter(|h| **h != "*").map(|h| h.to_string()).unwrap_or_default();
            Some((crate::policy::normal_mac(f.get(1)?)?, (f.get(2)?.to_string(), host)))
        })
        .collect()
}

pub fn parse_dhcpd(text: &str) -> HashMap<String, (String, String)> {
    let mut out = HashMap::new();
    for block in text.split("lease ").skip(1) {
        let ip = block.split_whitespace().next().unwrap_or("").to_string();
        let field = |k: &str| block.lines().find_map(|l| l.trim().strip_prefix(k).map(|v| v.trim().trim_end_matches(';').trim_matches('"').to_string()));
        if let Some(mac) = field("hardware ethernet").and_then(|m| crate::policy::normal_mac(&m)) {
            out.insert(mac, (ip, field("client-hostname").unwrap_or_default()));
        }
    }
    out
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Conn {
    pub proto: String,
    pub src: String,
    pub dst: String,
    pub sport: u16,
    pub dport: u16,
    pub state: String,
    pub bytes: u64,
    pub orig_bytes: u64,
    pub reply_bytes: u64,
}

pub fn connections() -> Vec<Conn> {
    if let Ok(file) = std::env::var("FOILGW_CONNTRACK") {
        return conntrack_text(&fs::read_to_string(file).unwrap_or_default());
    }
    if let Ok(v) = crate::nftnl::conntrack() {
        return one_per_flow(v);
    }
    if let Some(t) = fs::read_to_string("/proc/net/nf_conntrack").ok().filter(|t| !t.is_empty()) {
        return conntrack_text(&t);
    }
    let text = Command::new("conntrack").args(["-L", "-o", "extended"]).output().ok().map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
    conntrack_text(&text.unwrap_or_default())
}

fn conntrack_text(t: &str) -> Vec<Conn> {
    one_per_flow(t.lines().filter_map(parse_conntrack).collect())
}

fn one_per_flow(list: Vec<Conn>) -> Vec<Conn> {
    let mut at: HashMap<(String, String, u16, String, u16), usize> = HashMap::with_capacity(list.len());
    let mut out: Vec<Conn> = Vec::with_capacity(list.len());
    for c in list {
        let k = (c.proto.clone(), c.src.clone(), c.sport, c.dst.clone(), c.dport);
        match at.get(&k) {
            Some(&i) => {
                if c.bytes > out[i].bytes {
                    out[i] = c;
                }
            }
            None => {
                at.insert(k, out.len());
                out.push(c);
            }
        }
    }
    out
}

pub fn connections_cached() -> std::sync::Arc<Vec<Conn>> {
    use std::sync::{Arc, Mutex, OnceLock};
    static CACHE: OnceLock<Mutex<Cached<Conn>>> = OnceLock::new();
    let c = CACHE.get_or_init(|| Mutex::new(None));
    let mut g = c.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, v)) = g.as_ref() {
        if at.elapsed() < std::time::Duration::from_secs(1) {
            return v.clone();
        }
    }
    let v = Arc::new(connections());
    *g = Some((std::time::Instant::now(), v.clone()));
    v
}

pub fn parse_conntrack(line: &str) -> Option<Conn> {
    let f: Vec<&str> = line.split_whitespace().collect();
    let proto = f.get(2)?.to_string();
    if !proto.chars().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    let first = |k: &str| f.iter().find_map(|x| x.strip_prefix(k)).map(String::from);
    let state = if proto == "tcp" { f.get(5).filter(|s| s.chars().all(|c| c.is_ascii_uppercase() || c == '_')).map(|s| s.to_string()).unwrap_or_default() } else { String::new() };
    let mut counts = f.iter().filter_map(|x| x.strip_prefix("bytes=")).filter_map(|b| b.parse::<u64>().ok());
    let (orig_bytes, reply_bytes) = (counts.next().unwrap_or(0), counts.next().unwrap_or(0));
    let bytes = orig_bytes + reply_bytes;
    Some(Conn {
        src: first("src=")?,
        dst: first("dst=")?,
        sport: first("sport=").and_then(|p| p.parse().ok()).unwrap_or(0),
        dport: first("dport=").and_then(|p| p.parse().ok()).unwrap_or(0),
        proto,
        state,
        bytes,
        orig_bytes,
        reply_bytes,
    })
}

pub fn bridge_filtering() -> bool {
    let on = sys("/proc/sys/net/bridge/bridge-nf-call-iptables") == "1" && sys("/proc/sys/net/bridge/bridge-nf-call-ip6tables") == "1";
    on || crate::bridge::lan_table_loaded()
}

pub fn default_gateways() -> Vec<String> {
    let out = Command::new("ip").args(["-4", "route", "show", "default"]).output().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
    out.lines().filter_map(|l| l.split_whitespace().skip_while(|w| *w != "via").nth(1).map(String::from)).collect()
}

pub fn default_gateways6() -> Vec<String> {
    let out = Command::new("ip").args(["-6", "route", "show", "default"]).output().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
    gateways_in(&out)
}

fn gateways_in(text: &str) -> Vec<String> {
    let mut v: Vec<String> = text.lines().filter_map(|l| l.split_whitespace().skip_while(|w| *w != "via").nth(1)).filter(|a| a.parse::<std::net::IpAddr>().is_ok()).map(String::from).collect();
    v.dedup();
    v
}

pub fn gateways() -> Vec<std::net::Ipv4Addr> {
    ip_json(&["-j", "-4", "route", "show", "default"]).iter().filter_map(|r| r["gateway"].as_str()?.parse().ok()).collect()
}

pub fn resolvers() -> Vec<String> {
    ["/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"].iter().map(|p| resolvers_in(&sys(p))).find(|v| !v.is_empty()).unwrap_or_default()
}

fn resolvers_in(text: &str) -> Vec<String> {
    text.lines().filter_map(|l| l.trim().strip_prefix("nameserver")).map(|a| a.trim().to_string()).filter(|a| a.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| !ip.is_loopback())).collect()
}

pub fn uptime_secs() -> u64 {
    sys("/proc/uptime").split('.').next().and_then(|s| s.parse().ok()).unwrap_or(0)
}

pub fn temperature() -> Option<f64> {
    cpu_temp_in(Path::new(&std::env::var("FOILGW_THERMAL").unwrap_or_else(|_| "/sys/class/thermal".into())))
}

pub fn cpu_temp_in(root: &Path) -> Option<f64> {
    let mut zones: Vec<(String, f64)> = Vec::new();
    for e in fs::read_dir(root).ok()?.flatten() {
        if !e.file_name().to_string_lossy().starts_with("thermal_zone") {
            continue;
        }
        let kind = sys(&format!("{}/type", e.path().display())).trim().to_lowercase();
        if let Ok(t) = sys(&format!("{}/temp", e.path().display())).trim().parse::<f64>() {
            let c = t / 1000.0;
            if c > -40.0 && c < 150.0 {
                zones.push((kind, c));
            }
        }
    }
    let cpu = |k: &str| !k.contains("gpu") && (["soc", "cpu", "cluster", "x86_pkg", "package", "coretemp", "k10temp"].iter().any(|n| k.contains(n)) || k.ends_with("-thermal") || k.ends_with("_thermal"));
    let hottest = zones.iter().filter(|z| cpu(&z.0)).map(|z| z.1).fold(None, |m: Option<f64>, c| Some(m.map_or(c, |m| m.max(c))));
    hottest.or_else(|| (zones.len() == 1).then(|| zones[0].1))
}

const SEEN_REUSE: std::time::Duration = std::time::Duration::from_millis(1000);

static SEEN4: std::sync::Mutex<Option<(std::time::Instant, Vec<(String, String)>)>> = std::sync::Mutex::new(None);

fn reusable(at: std::time::Instant, now: std::time::Instant) -> bool {
    now.checked_duration_since(at).is_some_and(|d| d < SEEN_REUSE)
}

fn read_seen(set: &str) -> Vec<(String, String)> {
    let Ok((_, elems)) = crate::nftnl::set("inet", crate::rules::TABLE, set) else { return Vec::new() };
    pairs(set, &elems)
}

fn seen_pairs(set: &str) -> Vec<(String, String)> {
    if set != "seen4" {
        return read_seen(set);
    }
    let now = std::time::Instant::now();
    let mut g = SEEN4.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, v)) = g.as_ref() {
        if reusable(*at, now) {
            return v.clone();
        }
    }
    let v = read_seen(set);
    *g = Some((now, v.clone()));
    v
}

pub fn pairs(set: &str, elems: &[crate::nftnl::Elem]) -> Vec<(String, String)> {
    let len = if set.ends_with('6') { 16 } else { 4 };
    elems.iter().filter_map(|e| {
        let f = crate::nftnl::fields(&e.key, &[6, len])?;
        Some((crate::nftnl::mac(&f[0]), crate::nftnl::addr(&f[1])?))
    }).collect()
}

pub fn learned() -> HashMap<String, String> {
    seen_by_mac(seen_pairs("seen4"))
}

pub fn addr_owners() -> HashMap<String, String> {
    ["seen4", "seen6"].iter().flat_map(|s| seen_pairs(s)).map(|(mac, ip)| (ip, mac)).collect()
}

pub fn fold_by_mac(by_addr: &HashMap<String, u64>, owners: &HashMap<String, String>) -> HashMap<String, u64> {
    let mut m = HashMap::new();
    for (ip, b) in by_addr {
        if let Some(mac) = owners.get(ip) {
            *m.entry(mac.clone()).or_insert(0) += b;
        }
    }
    m
}

pub fn seen_by_mac(pairs: Vec<(String, String)>) -> HashMap<String, String> {
    let mut m: HashMap<String, String> = HashMap::new();
    for (mac, ip) in pairs {
        let keep = m.get(&mac).is_some_and(|old| !old.starts_with("169.254.") && ip.starts_with("169.254."));
        if !keep {
            m.insert(mac, ip);
        }
    }
    m
}

pub fn disk(path: &str) -> (u64, u64) {
    let Ok(c) = std::ffi::CString::new(path) else { return (0, 0) };
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return (0, 0);
    }
    let f = st.f_frsize as u64;
    let used = (st.f_blocks as u64).saturating_sub(st.f_bfree as u64) * f;
    (used, used + st.f_bavail as u64 * f)
}

pub fn memory() -> (u64, u64) {
    let text = sys("/proc/meminfo");
    let kb = |k: &str| text.lines().find_map(|l| l.strip_prefix(k)).and_then(|v| v.split_whitespace().next()?.parse::<u64>().ok()).unwrap_or(0) * 1024;
    let total = kb("MemTotal:");
    (total.saturating_sub(kb("MemAvailable:")), total)
}

pub fn cpu_ticks() -> (u64, u64) {
    let text = sys("/proc/stat");
    let v: Vec<u64> = text.lines().next().unwrap_or("").split_whitespace().skip(1).filter_map(|x| x.parse().ok()).collect();
    let total: u64 = v.iter().sum();
    let idle = v.get(3).copied().unwrap_or(0) + v.get(4).copied().unwrap_or(0);
    (total - idle, total)
}

pub fn port_bytes(name: &str) -> (u64, u64) {
    let read = |f: &str| fs::read_to_string(format!("/sys/class/net/{name}/statistics/{f}")).ok().and_then(|t| t.trim().parse().ok()).unwrap_or(0);
    (read("rx_bytes"), read("tx_bytes"))
}

pub fn device_bytes(set: &str) -> HashMap<String, u64> {
    crate::nftnl::set("inet", crate::rules::TABLE, set).map(|(_, e)| set_bytes(&e)).unwrap_or_default()
}

pub fn set_bytes(elems: &[crate::nftnl::Elem]) -> HashMap<String, u64> {
    elems.iter().filter_map(|e| Some((crate::nftnl::value(&e.key)?, e.bytes?))).collect()
}

pub fn blocked_counter() -> Option<u64> {
    crate::nftnl::counter("inet", crate::rules::TABLE, crate::rules::BLOCK_COUNTER).ok().map(|c| c.0)
}


fn sysfs_speed_label(name: &str) -> Option<String> {
    let mbps: u64 = std::fs::read_to_string(format!("/sys/class/net/{name}/speed")).ok()?.trim().parse().ok()?;
    if mbps == 0 || mbps > 400_000 {
        return None;
    }
    if mbps >= 1000 && mbps % 1000 == 0 {
        Some(format!("{}G", mbps / 1000))
    } else if mbps == 2500 {
        Some("2.5G".into())
    } else {
        Some(format!("{mbps}M"))
    }
}

#[cfg(test)]
mod tests {
    fn el(mac: [u8; 6], ip: &str) -> crate::nftnl::Elem {
        let mut key = mac.to_vec();
        key.extend_from_slice(&[0, 0]);
        match ip.parse::<std::net::IpAddr>().unwrap() {
            std::net::IpAddr::V4(a) => key.extend_from_slice(&a.octets()),
            std::net::IpAddr::V6(a) => key.extend_from_slice(&a.octets()),
        }
        crate::nftnl::Elem { key, ..Default::default() }
    }

    #[test]
    fn routed_downloads_add_up_per_device() {
        let owners: std::collections::HashMap<String, String> = super::pairs("seen6", &[el([2, 0, 0, 0, 0, 0x0a], "fd00::a")]).into_iter().chain(super::pairs("seen4", &[el([2, 0, 0, 0, 0, 0x0a], "192.168.50.10")])).map(|(m, i)| (i, m)).collect();
        assert_eq!(owners.get("fd00::a").map(|s| s.as_str()), Some("02:00:00:00:00:0a"));
        let bytes: std::collections::HashMap<String, u64> = [("192.168.50.10", 100u64), ("fd00::a", 50), ("192.168.50.99", 7)].iter().map(|(a, b)| (a.to_string(), *b)).collect();
        let per = super::fold_by_mac(&bytes, &owners);
        assert_eq!(per.len(), 1, "an address nobody owns isn't shown");
        assert_eq!(per["02:00:00:00:00:0a"], 150);
    }

    #[test]
    fn ipv6_router_comes_from_default_routes() {
        let t = "default via fe80::1 dev br-fgw proto ra metric 1024 expires 1790sec hopl 64 pref medium\ndefault proto ra metric 1024 pref medium\n\tnexthop via fe80::2 dev br-fgw weight 1\n\tnexthop via fe80::2 dev br-fgw weight 1\n";
        assert_eq!(super::gateways_in(t), vec!["fe80::1", "fe80::2"]);
        assert!(super::gateways_in("default dev wg0 metric 5\n").is_empty());
    }

    use super::*;

    #[test]
    fn resolved_stub_alone_names_no_server() {
        assert!(resolvers_in("nameserver 127.0.0.53\noptions edns0\n").is_empty());
        assert_eq!(resolvers_in("# resolved upstream\nnameserver 192.168.1.1\nnameserver 1.1.1.1\n"), vec!["192.168.1.1", "1.1.1.1"]);
    }

    #[test]
    fn a_flow_read_twice_is_one_connection() {
        let igmp = "ipv4     2 unknown  2 599 src=192.168.30.1 dst=224.0.0.22 packets=2 bytes=80 [UNREPLIED] src=224.0.0.22 dst=192.168.30.1 packets=0 bytes=0 mark=0 use=1";
        let igmp_later = "ipv4     2 unknown  2 598 src=192.168.30.1 dst=224.0.0.22 packets=3 bytes=120 [UNREPLIED] src=224.0.0.22 dst=192.168.30.1 packets=0 bytes=0 mark=0 use=1";
        let tcp = "ipv4     2 tcp      6 431999 ESTABLISHED src=10.10.10.42 dst=1.1.1.1 sport=50522 dport=443 packets=12 bytes=1800 src=1.1.1.1 dst=10.10.10.42 sport=443 dport=50522 packets=10 bytes=9000 [ASSURED] mark=0 use=1";
        let got = conntrack_text(&[igmp, tcp, igmp_later, tcp].join("
"));
        assert_eq!(got.len(), 2, "each flow once, however often the table listed it");
        assert_eq!((got[0].proto.as_str(), got[0].src.as_str(), got[0].bytes), ("unknown", "192.168.30.1", 120));
        assert_eq!((got[1].dst.as_str(), got[1].dport, got[1].bytes), ("1.1.1.1", 443, 10800));
        let other_port = tcp.replace("sport=50522 dport=443 packets=12", "sport=50523 dport=443 packets=12");
        assert_eq!(conntrack_text(&[tcp, other_port.as_str()].join("
")).len(), 2, "different flows stay apart");
        assert!(conntrack_text("").is_empty());
    }

    #[test]
    #[ignore]
    fn netlink_dump_lists_a_live_flow() {
        let port: u16 = std::env::var("FG_CT_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(4242);
        let nl = crate::nftnl::conntrack().expect("netlink conntrack dump");
        assert!(nl.iter().any(|c| c.sport == port), "netlink dump has no flow from port {port} among {}", nl.len());
        assert_eq!(one_per_flow(nl.clone()).len(), nl.len(), "a netlink dump lists each flow once");
    }

    #[test]
    fn conntrack_line() {
        let l = "ipv4     2 tcp      6 431999 ESTABLISHED src=10.10.10.42 dst=10.10.10.50 sport=50522 dport=8443 packets=12 bytes=1800 src=10.10.10.50 dst=10.10.10.42 sport=8443 dport=50522 packets=10 bytes=9000 [ASSURED] mark=0 use=1";
        let c = parse_conntrack(l).unwrap();
        assert_eq!((c.src.as_str(), c.dport, c.state.as_str(), c.bytes), ("10.10.10.42", 8443, "ESTABLISHED", 10800));
        let u = "ipv4     2 udp      17 20 src=10.10.10.5 dst=1.1.1.1 sport=5353 dport=53 src=1.1.1.1 dst=10.10.10.5 sport=53 dport=5353 mark=0 use=1";
        assert_eq!(parse_conntrack(u).unwrap().state, "");
        assert_eq!((c.orig_bytes, c.reply_bytes), (1800, 9000));
        let g = "ipv6     10 icmpv6   58 29 src=2001:db8::5 dst=2606:4700::1111 type=128 code=0 id=7 packets=3 bytes=312 src=2606:4700::1111 dst=2001:db8::5 type=129 code=0 id=7 packets=3 bytes=312 mark=0 use=1";
        assert_eq!(parse_conntrack(g).unwrap().proto, "icmpv6");
        assert!(parse_conntrack("garbage").is_none());
    }

    #[test]
    fn lease_files() {
        let d = parse_dnsmasq("1730000000 AA:BB:CC:00:11:22 10.10.10.50 printer *\n1730000000 aa:bb:cc:00:11:23 10.10.10.51 * *\n");
        assert_eq!(d["aa:bb:cc:00:11:22"], ("10.10.10.50".to_string(), "printer".to_string()));
        assert_eq!(d["aa:bb:cc:00:11:23"].1, "");
        let i = parse_dhcpd("lease 10.0.0.9 {\n  hardware ethernet 00:11:22:33:44:55;\n  client-hostname \"cam\";\n}\n");
        assert_eq!(i["00:11:22:33:44:55"], ("10.0.0.9".to_string(), "cam".to_string()));
    }

    #[test]
    fn counters() {
        let ip = crate::nftnl::Elem { key: vec![10, 10, 10, 42], packets: Some(3), bytes: Some(420), expires_ms: None };
        let mac = crate::nftnl::Elem { key: vec![0xaa, 0xbb, 0xcc, 0, 0x11, 0x22], packets: Some(1), bytes: Some(60), expires_ms: None };
        let m = set_bytes(&[ip, mac]);
        assert_eq!((m["10.10.10.42"], m["aa:bb:cc:00:11:22"]), (420, 60));
    }
}

#[cfg(test)]
mod temp_tests {
    use super::*;

    #[test]
    fn seen_addresses() {
        let p = |m: &str, ip: &str| (m.to_string(), ip.to_string());
        let m = seen_by_mac(vec![p("02:00:00:00:00:01", "169.254.3.4"), p("02:00:00:00:00:01", "10.10.10.9"), p("02:00:00:00:00:02", "10.10.10.7"), p("02:00:00:00:00:02", "169.254.1.1")]);
        assert_eq!(m["02:00:00:00:00:01"], "10.10.10.9");
        assert_eq!(m["02:00:00:00:00:02"], "10.10.10.7");
        assert!(seen_by_mac(Vec::new()).is_empty());
    }

    fn zone(root: &Path, n: u32, kind: &str, milli: &str) {
        let d = root.join(format!("thermal_zone{n}"));
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("type"), kind).unwrap();
        fs::write(d.join("temp"), milli).unwrap();
    }

    #[test]
    fn picks_the_cpu_zone() {
        let root = std::env::temp_dir().join(format!("fg-thermal-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        assert_eq!(cpu_temp_in(&root), None);
        zone(&root, 0, "soc-thermal\n", "47200\n");
        assert_eq!(cpu_temp_in(&root), Some(47.2));
        zone(&root, 1, "acpitz", "80000");
        zone(&root, 2, "gpu-thermal", "90000");
        assert_eq!(cpu_temp_in(&root), Some(47.2));
        fs::remove_dir_all(root.join("thermal_zone0")).unwrap();
        assert_eq!(cpu_temp_in(&root), None);
        fs::remove_dir_all(root.join("thermal_zone2")).unwrap();
        assert_eq!(cpu_temp_in(&root), Some(80.0));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        zone(&root, 0, "cluster0_thermal\n", "62000\n");
        zone(&root, 1, "cluster1_thermal\n", "64500\n");
        zone(&root, 2, "gpu-thermal", "90000");
        zone(&root, 3, "acpitz", "95000");
        assert_eq!(cpu_temp_in(&root), Some(64.5));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn disk_reads_the_root() {
        let (used, total) = disk("/");
        assert!(total > 0 && used <= total);
        assert_eq!(disk("/no/such/place"), (0, 0));
    }

    #[test]
    fn one_poll_tick_reads_the_seen4_set_once_and_the_next_tick_reads_it_again() {
        let t = std::time::Instant::now();
        assert!(reusable(t, t + std::time::Duration::from_millis(5)));
        assert!(!reusable(t, t + std::time::Duration::from_millis(1000)));
        assert!(!reusable(t, t + std::time::Duration::from_secs(2)));
        assert!(!reusable(t + std::time::Duration::from_secs(1), t));
    }
}

type Cached<T> = Option<(std::time::Instant, std::sync::Arc<Vec<T>>)>;
