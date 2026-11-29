//! Downloaded lists (telemetry hosts, threat lists) and the addresses of
//! websites named on the lists. Nothing downloads unless its feature is on.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::net::{IpAddr, ToSocketAddrs};
use std::path::Path;

pub struct Feed {
    pub id: &'static str,
    pub name: &'static str,
    pub url: &'static str,
    pub hosts: bool,
}

// Same lists as the Windows edition, plus the smart TV one since a gateway
// mostly sees TVs, speakers and cameras.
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

// Hosts on telemetry lists that also carry sign-in or downloads.
const SKIP: &[&str] = &["login.", "accounts.", "img.", "images.", "assets.", ".edgesuite.net", ".akamaized.net"];

pub fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new().timeout_connect(std::time::Duration::from_secs(15)).timeout(std::time::Duration::from_secs(600)).user_agent(concat!("FoilGateway/", env!("CARGO_PKG_VERSION"))).build()
}

/// Downloads to a file, reporting (done, total) as it goes. Total is 0 when
/// the server doesn't say.
pub fn download_to(url: &str, path: &Path, cap: u64, on: &dyn Fn(u64, u64)) -> Result<u64, String> {
    let resp = agent().get(url).call().map_err(|e| failed(url, e))?;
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
            return Err("download was far bigger than expected, stopped".into());
        }
        std::io::Write::write_all(&mut f, &buf[..n]).map_err(|e| e.to_string())?;
        on(done, total);
    }
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    Ok(done)
}

/// Why a download failed, in plain words. A failed name lookup says so
/// instead of ureq's "Dns Failed ... os error 16" (static glibc reports a
/// refused lookup that way).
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
    let mut s = String::new();
    resp.into_reader().take(30_000_000).read_to_string(&mut s).map_err(|e| e.to_string())?;
    if s.trim().is_empty() {
        return Err("the list came back empty".into());
    }
    Ok(s)
}

/// Addresses and networks in a downloaded list. Comments start with ; or #.
/// Entries a block list must never hold are left out (see `feed_net_ok`).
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

/// False for a network a downloaded list must not block (B-20): wider
/// than /8 (IPv4) or /19 (IPv6), or touching private, loopback,
/// link-local, multicast or unspecified space. One such line in a broken
/// or tampered list would otherwise cut off the whole internet or the LAN.
pub fn feed_net_ok(net: &str) -> bool {
    let (addr, prefix) = net.split_once('/').map_or((net, None), |(a, p)| (a, p.parse::<u32>().ok()));
    let Ok(ip) = addr.parse::<IpAddr>() else { return false };
    // Does addr/len overlap base/blen? (One holds the other.)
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
            let bad: [(&str, u32); 6] = [("::", 128), ("::1", 128), ("::ffff:0:0", 96), ("fc00::", 7), ("fe80::", 10), ("ff00::", 8)];
            len >= 19 && !bad.iter().any(|(b, bl)| overlap(u128::from(v), len, u128::from(b.parse::<std::net::Ipv6Addr>().unwrap()), *bl, 128))
        }
    }
}

/// Why a fresh download shouldn't replace the list already in use, if it
/// shouldn't (B-20). A list that parses to nothing, or to under half of
/// what it had, is more likely an error page or a broken mirror than real.
pub fn suspicious_drop(new: usize, old: usize) -> Option<String> {
    if new == 0 {
        return Some("the new copy had no usable entries, so the old list is kept".into());
    }
    // Tony, 29 Nov 2026: small lists (under 100) always take the new copy.
    if old >= 100 && new * 2 < old {
        return Some(format!("the new copy had {new} entries, under half of the {old} before, so the old list is kept"));
    }
    None
}

/// Host names in a hosts-style file ("0.0.0.0 host" or one name per line).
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

/// Like `resolve`, but Err when the lookup failed. A name that doesn't
/// exist and a server that refused look the same here (glibc on some
/// systems reports both as EBUSY), so callers tell them apart with a
/// name that resolved before.
pub fn lookup(name: &str) -> Result<Vec<IpAddr>, ()> {
    (name, 443).to_socket_addrs().map(|a| a.map(|s| s.ip()).filter(|ip| !ip.is_loopback() && !ip.is_unspecified()).collect()).map_err(|_| ())
}

/// Addresses not seen in a lookup for this long are dropped (B-19, Tony
/// 29 Nov 2026), so shared CDN addresses a site has moved off stop
/// blocking or allowing other sites.
pub const ADDR_KEEP_DAYS: i64 = 30;

/// The addresses each site resolved to, with when each was last seen.
/// Big sites rotate addresses, so ones seen in the last ADDR_KEEP_DAYS
/// stay. Saved so a restart doesn't forget them.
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
    /// Reads the saved file. Files from before B-19 hold a plain list per
    /// site; those addresses count as seen now, so they get the full
    /// 30 days before they can go.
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
        let _ = std::fs::write(path, serde_json::to_string(self).unwrap_or_default());
    }
    /// Looks the site up now and adds what it finds. True when anything was new.
    pub fn refresh(&mut self, site: &str) -> bool {
        let mut names = vec![site.to_string()];
        if !site.starts_with("www.") {
            names.push(format!("www.{site}"));
        }
        let found: Vec<String> = names.iter().flat_map(|n| resolve(n)).map(|ip| ip.to_string()).collect();
        self.merge(site, &found, now())
    }
    /// `refresh`, but Err (and nothing merged) when every lookup failed.
    pub fn refresh_checked(&mut self, site: &str) -> Result<bool, ()> {
        let names = if site.starts_with("www.") { vec![site.to_string()] } else { vec![site.to_string(), format!("www.{site}")] };
        let got: Vec<Result<Vec<IpAddr>, ()>> = names.iter().map(|n| lookup(n)).collect();
        if got.iter().all(|r| r.is_err()) {
            return Err(());
        }
        let found: Vec<String> = got.into_iter().flatten().flatten().map(|ip| ip.to_string()).collect();
        Ok(self.merge(site, &found, now()))
    }
    /// Records addresses a lookup just found. When it found any, the
    /// site's addresses not seen for ADDR_KEEP_DAYS go; a lookup that found
    /// nothing (DNS down) drops nothing. True when anything was new.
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
    /// The other given sites that share at least one address with `site`.
    pub fn shared_with(&self, site: &str, others: &[String]) -> Vec<String> {
        let Some(mine) = self.sites.get(site) else { return vec![] };
        others.iter().filter(|o| o.as_str() != site).filter(|o| self.sites.get(o.as_str()).is_some_and(|m| m.keys().any(|a| mine.contains_key(a)))).cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        // A failed lookup drops nothing, however old.
        s.merge("a.com", &[], 400 * day);
        assert_eq!(s.of("a.com"), vec!["2.2.2.2"]);
        // Old saved files (plain lists) still load, stamped as seen now.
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
        // An HTML error page parses to nothing.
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
}
