use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::Path;

pub struct Feed {
    pub id: &'static str,
    pub name: &'static str,
    pub url: &'static str,
    pub hosts: bool,
}

pub const TELEMETRY: &[Feed] = &[
    Feed { id: "telemetry-windows", name: "WindowsSpyBlocker spy hosts", url: "https://raw.githubusercontent.com/crazy-max/WindowsSpyBlocker/master/data/hosts/spy.txt", hosts: true },
    Feed { id: "telemetry-windows-ips", name: "WindowsSpyBlocker spy addresses", url: "https://raw.githubusercontent.com/crazy-max/WindowsSpyBlocker/master/data/firewall/spy.txt", hosts: false },
    Feed { id: "telemetry-nvidia", name: "NVIDIA telemetry blocklist", url: "https://raw.githubusercontent.com/ravetank/nvidia-telemetry-blocklist/main/nvidia_telemetry_blocklist.hosts", hosts: true },
    Feed { id: "telemetry-smarttv", name: "Perflyst Smart TV list", url: "https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/SmartTV.txt", hosts: true },
];

pub const THREATS: &[Feed] = &[
    Feed { id: "spamhaus-drop", name: "Spamhaus DROP", url: "https://www.spamhaus.org/drop/drop.txt", hosts: false },
    Feed { id: "spamhaus-dropv6", name: "Spamhaus DROPv6", url: "https://www.spamhaus.org/drop/dropv6.txt", hosts: false },
    Feed { id: "feodo-c2", name: "abuse.ch Feodo C2", url: "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", hosts: false },
];

const SKIP: &[&str] = &["login.", "accounts.", "img.", "images.", "assets.", ".edgesuite.net", ".akamaized.net"];

pub fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new().timeout_connect(std::time::Duration::from_secs(15)).timeout(std::time::Duration::from_secs(600)).redirects(0).user_agent(concat!("FoilGateway/", env!("CARGO_PKG_VERSION"))).build()
}

pub fn download_to(url: &str, path: &Path, cap: u64, on: &dyn Fn(u64, u64)) -> Result<u64, String> {
    let resp = agent().get(url).call().map_err(|e| failed(url, e))?;
    let status = resp.status();
    if !(200..300).contains(&status) {
        return Err(format!("download failed: the server answered {status}"));
    }
    let total = resp.header("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
    let mut r = resp.into_reader();
    let tmp = path.with_extension("part");
    let mut f = std::fs::File::create(&tmp).map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut done = 0u64;
    loop {
        let n = r.read(&mut buf).map_err(|e| format!("download cut off: {e}"))?;
        if n == 0 {
            break;
        }
        done += n as u64;
        if done > cap {
            drop(f);
            let _ = std::fs::remove_file(&tmp);
            return Err("download was far bigger than expected, stopped".into());
        }
        std::io::Write::write_all(&mut f, &buf[..n]).map_err(|e| e.to_string())?;
        on(done, total);
    }
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    Ok(done)
}

pub fn failed(url: &str, e: ureq::Error) -> String {
    if let ureq::Error::Transport(t) = &e {
        if t.kind() == ureq::ErrorKind::Dns {
            return lookup_failed(url);
        }
    }
    format!("download failed: {e}")
}

fn lookup_failed(url: &str) -> String {
    let host = url.split("://").nth(1).unwrap_or(url).split(['/', ':']).next().unwrap_or("");
    format!("download failed: couldn't look up {host} (DNS refused or didn't answer).")
}

pub fn fetch_text(url: &str) -> Result<String, String> {
    let resp = agent().get(url).call().map_err(|e| failed(url, e))?;
    let status = resp.status();
    if !(200..300).contains(&status) {
        return Err(format!("download failed: the server answered {status}"));
    }
    let mut s = String::new();
    resp.into_reader().take(30_000_000).read_to_string(&mut s).map_err(|e| e.to_string())?;
    if s.trim().is_empty() {
        return Err("the list came back empty".into());
    }
    Ok(s)
}

pub fn parse_addresses(text: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        let token = line.split(';').next().unwrap_or("").split_whitespace().next().unwrap_or("");
        if let Some(n) = crate::policy::parse_net(token).filter(|n| feed_net_ok(n)) {
            seen.insert(n);
        }
    }
    seen.into_iter().collect()
}

pub fn feed_net_ok(net: &str) -> bool {
    let (addr, prefix) = net.split_once('/').map_or((net, None), |(a, p)| (a, p.parse::<u32>().ok()));
    let Ok(ip) = addr.parse::<IpAddr>() else { return false };
    fn overlap(a: u128, len: u32, base: u128, blen: u32, bits: u32) -> bool {
        let l = len.min(blen);
        let mask = if l == 0 { 0 } else { u128::MAX << (bits - l) } & if bits == 128 { u128::MAX } else { (1u128 << bits) - 1 };
        a & mask == base & mask
    }
    match ip {
        IpAddr::V4(v) => {
            let len = prefix.unwrap_or(32);
            const BAD: &[([u8; 4], u32)] = &[([0, 0, 0, 0], 8), ([10, 0, 0, 0], 8), ([127, 0, 0, 0], 8), ([169, 254, 0, 0], 16), ([172, 16, 0, 0], 12), ([192, 168, 0, 0], 16), ([100, 64, 0, 0], 10), ([224, 0, 0, 0], 4), ([240, 0, 0, 0], 4)];
            len >= 8 && !BAD.iter().any(|(b, bl)| overlap(u32::from(v) as u128, len, u32::from(std::net::Ipv4Addr::from(*b)) as u128, *bl, 32))
        }
        IpAddr::V6(v) => {
            let len = prefix.unwrap_or(128);
            let bad: [(std::net::Ipv6Addr, u32); 6] = [
                (std::net::Ipv6Addr::UNSPECIFIED, 128),
                (std::net::Ipv6Addr::LOCALHOST, 128),
                (std::net::Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96),
                (std::net::Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
                (std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
                (std::net::Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
            ];
            len >= 19 && !bad.iter().any(|(b, bl)| overlap(u128::from(v), len, u128::from(*b), *bl, 128))
        }
    }
}

pub fn suspicious_drop(new: usize, old: usize) -> Option<String> {
    if new == 0 {
        return Some("the new copy had no usable entries, so the old list is kept".into());
    }
    if old >= 100 && new * 2 < old {
        return Some(format!("the new copy had {new} entries, under half of the {old} before, so the old list is kept"));
    }
    None
}

pub fn parse_hosts(text: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    for line in text.lines().map(|l| l.split('#').next().unwrap_or("").trim()) {
        let name = line.split_whitespace().last().unwrap_or("");
        if let Some(d) = crate::policy::domain_of(name) {
            if !SKIP.iter().any(|s| d.starts_with(s) || d.ends_with(s)) {
                seen.insert(d);
            }
        }
    }
    seen.into_iter().collect()
}

pub fn resolve(name: &str) -> Vec<IpAddr> {
    lookup(name).unwrap_or_default()
}

pub fn lookup(name: &str) -> Result<Vec<IpAddr>, ()> {
    let servers = upstream_servers(&std::fs::read_to_string("/run/systemd/resolve/resolv.conf").unwrap_or_default());
    lookup_from(name, &servers, std::time::Duration::from_millis(1500))
}

pub const LOOKUP_QPS: u64 = 12;

static NEXT_SEND: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);

pub fn pace_slot(next: &mut Option<std::time::Instant>, now: std::time::Instant, gap: std::time::Duration) -> std::time::Duration {
    let at = match *next {
        Some(t) if t > now => t,
        _ => now,
    };
    *next = Some(at + gap);
    at - now
}

fn wait_turn() {
    let gap = std::time::Duration::from_millis(1000 / LOOKUP_QPS);
    let wait = pace_slot(&mut crate::locks::mutex(&NEXT_SEND), std::time::Instant::now(), gap);
    if !wait.is_zero() {
        std::thread::sleep(wait);
    }
}

pub fn lookup_from(name: &str, servers: &[SocketAddr], wait: std::time::Duration) -> Result<Vec<IpAddr>, ()> {
    if !servers.is_empty() {
        return match lookup_via(name, servers, wait) {
            Some(Ok(v)) => Ok(v.into_iter().filter(|ip| !ip.is_loopback() && !ip.is_unspecified()).collect()),
            _ => Err(()),
        };
    }
    (name, 443).to_socket_addrs().map(|a| a.map(|s| s.ip()).filter(|ip| !ip.is_loopback() && !ip.is_unspecified()).collect()).map_err(|_| ())
}

pub fn upstream_servers(conf: &str) -> Vec<SocketAddr> {
    let mut v: Vec<IpAddr> = conf.lines().filter_map(|l| l.trim().strip_prefix("nameserver")).filter_map(|a| a.trim().split('%').next().and_then(|x| x.parse().ok())).filter(|ip: &IpAddr| !ip.is_loopback() && !ip.is_unspecified()).collect();
    v.sort_by_key(|ip| ip.is_ipv6());
    v.dedup();
    v.into_iter().map(|ip| SocketAddr::new(ip, 53)).collect()
}

fn dns_question(name: &str, qtype: u16, id: u16) -> Vec<u8> {
    let mut q = vec![(id >> 8) as u8, id as u8, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for part in name.trim_end_matches('.').split('.').filter(|p| !p.is_empty()) {
        q.push(part.len().min(63) as u8);
        q.extend(part.as_bytes().iter().take(63));
    }
    q.extend([0, (qtype >> 8) as u8, qtype as u8, 0, 1]);
    q
}

fn skip_name(b: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let l = *b.get(i)? as usize;
        if l == 0 {
            return Some(i + 1);
        }
        if l & 0xC0 == 0xC0 {
            return Some(i + 2);
        }
        i += 1 + l;
    }
}

fn dns_reply(b: &[u8], id: u16, qtype: u16) -> Option<Result<Vec<IpAddr>, ()>> {
    if b.len() < 12 || u16::from_be_bytes([b[0], b[1]]) != id || b[2] & 0x80 == 0 {
        return None;
    }
    match b[3] & 15 {
        0 => {}
        3 => return Some(Ok(vec![])),
        _ => return Some(Err(())),
    }
    let qd = u16::from_be_bytes([b[4], b[5]]) as usize;
    let an = u16::from_be_bytes([b[6], b[7]]) as usize;
    let mut i = 12;
    for _ in 0..qd {
        i = skip_name(b, i)? + 4;
    }
    let mut out = vec![];
    for _ in 0..an {
        i = skip_name(b, i)?;
        let h = b.get(i..i + 10)?;
        let (t, len) = (u16::from_be_bytes([h[0], h[1]]), u16::from_be_bytes([h[8], h[9]]) as usize);
        let d = b.get(i + 10..i + 10 + len)?;
        match (t, len) {
            (1, 4) if qtype == 1 => out.push(IpAddr::from([d[0], d[1], d[2], d[3]])),
            (28, 16) if qtype == 28 => out.push(IpAddr::from(<[u8; 16]>::try_from(d).ok()?)),
            _ => {}
        }
        i += 10 + len;
    }
    Some(Ok(out))
}

fn ask_one(server: SocketAddr, name: &str, qtype: u16, wait: std::time::Duration) -> Option<Result<Vec<IpAddr>, ()>> {
    let local: SocketAddr = if server.is_ipv6() { "[::]:0".parse().ok()? } else { "0.0.0.0:0".parse().ok()? };
    let sock = std::net::UdpSocket::bind(local).ok()?;
    sock.set_read_timeout(Some(wait)).ok()?;
    wait_turn();
    let id = (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(7) as u16) ^ qtype;
    sock.send_to(&dns_question(name, qtype, id), server).ok()?;
    let end = std::time::Instant::now() + wait;
    let mut buf = [0u8; 1500];
    while std::time::Instant::now() < end {
        let Ok((n, from)) = sock.recv_from(&mut buf) else { return None };
        if from == server {
            if let Some(r) = dns_reply(&buf[..n], id, qtype) {
                return Some(r);
            }
        }
    }
    None
}

pub fn lookup_via(name: &str, servers: &[SocketAddr], wait: std::time::Duration) -> Option<Result<Vec<IpAddr>, ()>> {
    for s in servers {
        match ask_one(*s, name, 1, wait) {
            Some(Ok(mut v)) => {
                if let Some(Ok(six)) = ask_one(*s, name, 28, wait) {
                    v.extend(six);
                }
                return Some(Ok(v));
            }
            Some(Err(())) | None => continue,
        }
    }
    None
}

pub const ADDR_KEEP_DAYS: i64 = 30;

#[derive(Default, serde::Serialize)]
pub struct SeenAddrs {
    pub sites: BTreeMap<String, BTreeMap<String, i64>>,
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

impl SeenAddrs {
    pub fn load(path: &str) -> SeenAddrs {
        std::fs::read_to_string(path).ok().map(|t| SeenAddrs::parse(&t, now())).unwrap_or_default()
    }
    fn parse(text: &str, t: i64) -> SeenAddrs {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else { return SeenAddrs::default() };
        let mut out = SeenAddrs::default();
        for (site, addrs) in v["sites"].as_object().into_iter().flatten() {
            let e = out.sites.entry(site.clone()).or_default();
            match addrs {
                serde_json::Value::Array(l) => l.iter().filter_map(|a| a.as_str()).for_each(|a| {
                    e.insert(a.to_string(), t);
                }),
                serde_json::Value::Object(m) => m.iter().for_each(|(a, w)| {
                    e.insert(a.clone(), w.as_i64().unwrap_or(t));
                }),
                _ => {}
            }
        }
        out
    }
    pub fn save(&self, path: &str) {
        let _ = crate::safefile::write(path, serde_json::to_string(self).unwrap_or_default().as_bytes(), false, false);
    }
    pub fn refresh(&mut self, site: &str) -> bool {
        let mut names = vec![site.to_string()];
        if !site.starts_with("www.") {
            names.push(format!("www.{site}"));
        }
        let found: Vec<String> = names.iter().flat_map(|n| resolve(n)).map(|ip| ip.to_string()).collect();
        self.merge(site, &found, now())
    }
    pub fn refresh_checked(&mut self, site: &str) -> Result<bool, ()> {
        let names = if site.starts_with("www.") { vec![site.to_string()] } else { vec![site.to_string(), format!("www.{site}")] };
        let got: Vec<Result<Vec<IpAddr>, ()>> = names.iter().map(|n| lookup(n)).collect();
        if got.iter().all(|r| r.is_err()) {
            return Err(());
        }
        let found: Vec<String> = got.into_iter().flatten().flatten().map(|ip| ip.to_string()).collect();
        Ok(self.merge(site, &found, now()))
    }
    pub fn merge(&mut self, site: &str, found: &[String], t: i64) -> bool {
        let e = self.sites.entry(site.to_string()).or_default();
        let before = e.len();
        let mut new = false;
        for a in found {
            new |= e.insert(a.clone(), t).is_none();
        }
        if !found.is_empty() {
            let cut = t - ADDR_KEEP_DAYS * 86400;
            e.retain(|_, w| *w >= cut);
        }
        new || e.len() != before
    }
    pub fn of(&self, site: &str) -> Vec<String> {
        self.sites.get(site).map(|s| s.keys().cloned().collect()).unwrap_or_default()
    }
    pub fn shared_with(&self, site: &str, others: &[String]) -> Vec<String> {
        let Some(mine) = self.sites.get(site) else { return vec![] };
        others.iter().filter(|o| o.as_str() != site).filter(|o| self.sites.get(o.as_str()).is_some_and(|m| m.keys().any(|a| mine.contains_key(a)))).cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_dns() -> (SocketAddr, std::net::UdpSocket) {
        let live = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = live.local_addr().unwrap();
        let srv = live.try_clone().unwrap();
        std::thread::spawn(move || {
            let mut b = [0u8; 1500];
            while let Ok((n, from)) = srv.recv_from(&mut b) {
                let q = &b[..n];
                let end = skip_name(q, 12).unwrap();
                let qtype = u16::from_be_bytes([q[end], q[end + 1]]);
                let gone = q[12..end].windows(4).any(|w| w == b"gone");
                let mut r = q[..end + 4].to_vec();
                r[2] = 0x81;
                r[3] = if gone { 0x83 } else { 0x80 };
                let ans = !gone && qtype == 1;
                r[7] = ans as u8;
                if ans {
                    r.extend([0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 7]);
                }
                let _ = srv.send_to(&r, from);
            }
        });
        let dead = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        (addr, dead)
    }

    #[test]
    fn site_lookups_skip_a_silent_upstream_and_take_no_such_name_as_an_answer() {
        let (live, dead) = fake_dns();
        let dead_addr = dead.local_addr().unwrap();
        let wait = std::time::Duration::from_millis(300);
        let ok: IpAddr = "203.0.113.7".parse().unwrap();
        assert_eq!(lookup_via("ok.example", &[dead_addr, live], wait), Some(Ok(vec![ok])), "the silent first upstream is skipped");
        assert_eq!(lookup_via("gone.example", &[dead_addr, live], wait), Some(Ok(vec![])), "no such name is an answer, not a failure");
        assert_eq!(lookup_via("ok.example", &[dead_addr], wait), None, "only silent upstreams means no answer");
        assert_eq!(lookup_via("ok.example", &[], wait), None);
    }

    #[test]
    fn lookups_are_paced_so_a_site_pass_never_floods_the_upstream_resolver() {
        let gap = std::time::Duration::from_millis(1000 / LOOKUP_QPS);
        let t0 = std::time::Instant::now();
        let mut next = None;
        let waits: Vec<std::time::Duration> = (0..4).map(|_| pace_slot(&mut next, t0, gap)).collect();
        assert_eq!(waits, vec![std::time::Duration::ZERO, gap, gap * 2, gap * 3]);
        assert_eq!(pace_slot(&mut next, t0 + gap * 10, gap), std::time::Duration::ZERO, "an idle resolver is asked at once");
        assert!(LOOKUP_QPS <= 20);
    }

    #[test]
    fn a_silent_upstream_is_not_asked_again_through_the_system_resolver() {
        let (_, dead) = fake_dns();
        let dead_addr = dead.local_addr().unwrap();
        assert_eq!(lookup_from("localhost", &[dead_addr], std::time::Duration::from_millis(200)), Err(()), "no second burst through getaddrinfo to the same silent servers");
        assert_eq!(lookup_from("localhost", &[], std::time::Duration::from_millis(200)), Ok(vec![]), "no upstream list at all still uses the system resolver");
    }

    #[test]
    fn a_lookup_pass_with_the_same_addresses_reports_no_change_so_no_rules_rebuild() {
        let mut seen = SeenAddrs::default();
        assert!(seen.merge("example.com", &["203.0.113.7".into()], now()), "first sight is a change");
        assert!(!seen.merge("example.com", &["203.0.113.7".into()], now()), "same answer again is not");
        assert!(seen.merge("example.com", &["203.0.113.8".into()], now()), "a new address is");
    }

    #[test]
    fn upstreams_come_from_the_real_resolver_list_with_ipv4_first() {
        let conf = "nameserver fd25:6dd4:df5e:8::1
nameserver 192.168.1.1
nameserver 127.0.0.53
search lan
";
        let v = upstream_servers(conf);
        assert_eq!(v, vec!["192.168.1.1:53".parse::<SocketAddr>().unwrap(), "[fd25:6dd4:df5e:8::1]:53".parse().unwrap()]);
    }

    #[test]
    fn failed_lookup_says_so_plainly() {
        let e = lookup_failed("https://download.db-ip.com:443/free/x.csv.gz");
        assert_eq!(e, "download failed: couldn't look up download.db-ip.com (DNS refused or didn't answer).");
    }

    #[test]
    fn site_addresses_expire_after_30_days() {
        let day = 86400;
        let mut s = SeenAddrs::default();
        s.merge("a.com", &["1.1.1.1".into(), "2.2.2.2".into()], 0);
        s.merge("a.com", &["2.2.2.2".into()], 29 * day);
        assert_eq!(s.of("a.com").len(), 2, "both seen within 30 days");
        s.merge("a.com", &["2.2.2.2".into()], 31 * day);
        assert_eq!(s.of("a.com"), vec!["2.2.2.2"]);
        s.merge("a.com", &[], 400 * day);
        assert_eq!(s.of("a.com"), vec!["2.2.2.2"]);
        let old = SeenAddrs::parse(r#"{"sites":{"b.com":["3.3.3.3"]}}"#, 5);
        assert_eq!(old.sites["b.com"]["3.3.3.3"], 5);
        let saved = serde_json::to_string(&s).unwrap();
        assert_eq!(SeenAddrs::parse(&saved, 0).sites["a.com"]["2.2.2.2"], 31 * day);
    }

    #[test]
    fn sites_sharing_an_address_are_found() {
        let mut s = SeenAddrs::default();
        s.merge("a.com", &["1.1.1.1".into()], 0);
        s.merge("b.com", &["1.1.1.1".into(), "9.9.9.9".into()], 0);
        s.merge("c.com", &["8.8.8.8".into()], 0);
        let all: Vec<String> = ["a.com", "b.com", "c.com"].map(String::from).to_vec();
        assert_eq!(s.shared_with("a.com", &all), vec!["b.com"]);
        assert!(s.shared_with("c.com", &all).is_empty());
    }

    #[test]
    fn drop_and_feodo_samples() {
        let drop = "; Spamhaus DROP List 2026/10/01 - (c) 2026 The Spamhaus Project\n; Last-Modified: Wed, 01 Oct 2026\n1.10.16.0/20 ; SBL256894\n2.56.192.0/22 ; SBL459831\n";
        assert_eq!(parse_addresses(drop), vec!["1.10.16.0/20", "2.56.192.0/22"]);
        let feodo = "# abuse.ch Feodo Tracker\n#\n162.243.103.246\n50.16.16.211\n";
        assert_eq!(parse_addresses(feodo).len(), 2);
    }

    #[test]
    fn lists_cant_block_everything_or_the_lan() {
        let bad = "0.0.0.0/0 ; oops\n::/0\n192.168.0.0/16\n10.1.2.3\n172.0.0.0/8\n127.0.0.1\n169.254.1.1\n224.0.0.251\n4.0.0.0/7\nfe80::1\nfd00::/8\nff02::fb\n2000::/3\n::1\n";
        assert!(parse_addresses(bad).is_empty(), "{:?}", parse_addresses(bad));
        let good = "1.10.16.0/20\n5.0.0.0/8\n172.32.0.1\n2a00:1:2::/48\n2600::/19\n";
        assert_eq!(parse_addresses(good).len(), 5, "{:?}", parse_addresses(good));
        assert!(parse_addresses("<html><body>502 Bad Gateway</body></html>").is_empty());
        assert!(suspicious_drop(0, 0).is_some());
        assert!(suspicious_drop(49, 100).is_some());
        assert!(suspicious_drop(50, 100).is_none());
        assert!(suspicious_drop(3, 0).is_none());
        assert!(suspicious_drop(2, 5).is_none(), "a small list takes a real drop");
        assert!(suspicious_drop(49, 99).is_none());
        assert!(suspicious_drop(0, 5).is_some(), "an empty copy is still refused");
    }

    #[test]
    fn hosts_files() {
        let t = "# comment\n0.0.0.0 vortex.data.microsoft.com\n0.0.0.0 login.live.com\nsamsungads.com\n127.0.0.1 localhost\n";
        assert_eq!(parse_hosts(t), vec!["samsungads.com", "vortex.data.microsoft.com"]);
    }

    fn serve_once(listener: std::net::TcpListener, resp: String) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            let (mut c, _) = listener.accept().unwrap();
            let mut b = [0u8; 2048];
            let _ = c.read(&mut b);
            c.write_all(resp.as_bytes()).unwrap();
        })
    }

    #[test]
    fn download_does_not_follow_http_redirects() {
        use std::net::TcpListener;
        let dest = TcpListener::bind("127.0.0.1:0").unwrap();
        let dest_addr = dest.local_addr().unwrap();
        let src = TcpListener::bind("127.0.0.1:0").unwrap();
        let src_addr = src.local_addr().unwrap();
        let body = "example.com\n";
        let hd = serve_once(dest, format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ));
        let hs = serve_once(src, format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{dest_addr}/ok.txt\r\nConnection: close\r\n\r\n"
        ));
        let dir = std::env::temp_dir().join(format!("fgw-h2-dl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("list.txt");
        let got = download_to(&format!("http://{src_addr}/x.txt"), &path, 1024, &|_, _| {});
        assert!(got.is_err(), "a 302 must not be followed: {got:?}");
        let err = got.unwrap_err();
        assert!(err.contains("302"), "{err}");
        assert!(!path.exists(), "a refused redirect must not write the list file");
        download_to(&format!("http://{dest_addr}/ok.txt"), &path, 1024, &|_, _| {}).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), body, "a normal 200 is still saved");
        hd.join().unwrap();
        hs.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
