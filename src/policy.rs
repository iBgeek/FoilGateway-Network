use crate::rules::Mode;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DevicePolicy {
    Trusted,
    #[default]
    Normal,
    LanOnly,
    Block,
}

impl DevicePolicy {
    pub fn label(self) -> &'static str {
        match self {
            DevicePolicy::Trusted => "Trusted",
            DevicePolicy::Normal => "Normal",
            DevicePolicy::LanOnly => "Local Network Only",
            DevicePolicy::Block => "Block All",
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Device {
    pub name: String,
    pub ip: String,
    pub vendor: String,
    pub policy: DevicePolicy,
    pub telemetry: bool,
    pub telemetry_off: bool,
    pub allow: Vec<String>,
    pub deny: Vec<String>,
    #[serde(default)]
    pub allow_until: BTreeMap<String, i64>,
    pub first_seen: i64,
    pub last_seen: i64,
    pub new: bool,
    pub hostname: String,
    pub audit_until: i64,
}

pub const WHITE_AUTO_SECS: i64 = 30 * 86400;

impl Device {
    pub fn auditing(&self, now: i64) -> bool {
        self.audit_until > now
    }

    pub fn allow_live(&self, entry: &str, now: i64) -> bool {
        match self.allow_until.get(entry) {
            Some(&u) if u > 0 => u > now,
            _ => true,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct InPort {
    pub proto: String,
    pub port: u16,
    pub mac: String,
    pub on: bool,
    pub lan_off: bool,
    pub follow: bool,
    pub new: bool,
    pub custom: bool,
    pub hits: u64,
    pub last_seen: i64,
    pub from: String,
    pub own: bool,
    pub group: bool,
}

pub const CHOICES: &[&str] = &["allow", "block_wan", "block_lan", "block_both"];

impl InPort {
    pub fn is_own(&self) -> bool {
        !self.mac.is_empty() && !self.follow && (self.own || self.custom || self.on || self.lan_off)
    }

    pub fn choice(&self) -> &'static str {
        match (self.on, self.lan_off) {
            (true, false) => "allow",
            (false, false) => "block_wan",
            (true, true) => "block_lan",
            (false, true) => "block_both",
        }
    }

    pub fn set_choice(&mut self, c: &str) -> bool {
        let (on, lan_off) = match c {
            "allow" => (true, false),
            "block_wan" => (false, false),
            "block_lan" => (true, true),
            "block_both" => (false, true),
            _ => return false,
        };
        if (on, lan_off) != (self.on, self.lan_off) {
            self.group = false;
        }
        self.on = on;
        self.lan_off = lan_off;
        true
    }

    pub fn same(&self, proto: &str, port: u16, mac: &str) -> bool {
        self.proto == proto && self.port == port && self.mac == mac
    }
}

pub fn default_inbound() -> Vec<InPort> {
    vec![InPort { proto: "tcp".into(), port: 3389, on: false, lan_off: false, ..Default::default() }]
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Policy {
    pub mode: Mode,
    pub telemetry_all: bool,
    pub white: Vec<String>,
    pub black: Vec<String>,
    pub countries: Vec<String>,
    pub threats: bool,
    pub new_devices: DevicePolicy,
    pub geo: bool,
    pub timezone: String,
    pub devices: BTreeMap<String, Device>,
    pub inbound: Vec<InPort>,
    pub out_seen: BTreeMap<String, i64>,
    pub log_days: i64,
    pub dash_cards: BTreeMap<String, bool>,
    #[serde(default = "default_hour12")]
    pub hour12: bool,
    #[serde(default = "default_date_fmt")]
    pub date_fmt: String,
    #[serde(default)]
    pub installed_at: i64,
    #[serde(default)]
    pub preset: Option<crate::presets::Preset>,
    #[serde(default)]
    pub strict_outbound: bool,
    #[serde(default)]
    pub strict_ports: Option<std::collections::BTreeSet<String>>,
    #[serde(default)]
    pub block_ipv6: bool,
    #[serde(default)]
    pub block_vpn: bool,
    #[serde(default)]
    pub block_dot: bool,
    #[serde(default)]
    pub white_expiry: bool,
    #[serde(default)]
    pub white_until: BTreeMap<String, i64>,
    #[serde(default)]
    pub admin_keep_both: bool,
    #[serde(default)]
    pub coach_dismissed: Vec<String>,
    #[serde(default)]
    pub dns_proxy: bool,
    #[serde(default)]
    pub sticky_identity: bool,
    #[serde(default)]
    pub deep_detect: bool,
    #[serde(default)]
    pub peer_filter: bool,
    #[serde(default)]
    pub l2_block: Vec<u16>,
    #[serde(default)]
    pub feeds_off: std::collections::BTreeSet<String>,
    #[serde(default)]
    pub dns_on: bool,
    #[serde(default)]
    pub dns: crate::dnsmod::server::Settings,
}

fn default_hour12() -> bool { true }
fn default_date_fmt() -> String { "ymd".into() }

pub const QUIET_DAYS: i64 = 6;

impl Default for Policy {
    fn default() -> Self {
        Policy {
            mode: Mode::Normal,
            telemetry_all: false,
            white: vec![],
            black: vec![],
            countries: vec![],
            threats: false,
            new_devices: DevicePolicy::Normal,
            geo: false,
            timezone: "UTC".into(),
            devices: BTreeMap::new(),
            inbound: default_inbound(),
            out_seen: BTreeMap::new(),
            log_days: 90,
            dash_cards: BTreeMap::new(),
            hour12: true,
            date_fmt: "ymd".into(),
            installed_at: 0,
            preset: None,
            strict_outbound: false,
            strict_ports: None,
            block_ipv6: false,
            block_vpn: false,
            block_dot: false,
            white_expiry: false,
            white_until: BTreeMap::new(),
            admin_keep_both: false,
            coach_dismissed: vec![],
            dns_proxy: false,
            sticky_identity: false,
            deep_detect: false,
            peer_filter: false,
            l2_block: vec![],
            feeds_off: Default::default(),
            dns_on: false,
            dns: Default::default(),
        }
    }
}

impl Policy {
    pub fn keep_found(&mut self, base: &Policy, live: &Policy) {
        for (mac, d) in &live.devices {
            let was = base.devices.get(mac);
            match self.devices.get_mut(mac) {
                Some(n) => {
                    if was.is_none_or(|b| b.ip != d.ip) {
                        n.ip = d.ip.clone();
                    }
                    if was.is_none_or(|b| b.hostname != d.hostname) {
                        n.hostname = d.hostname.clone();
                    }
                    n.last_seen = n.last_seen.max(d.last_seen);
                }
                None if was.is_none() => {
                    self.devices.insert(mac.clone(), d.clone());
                }
                None => {}
            }
        }
        for i in &live.inbound {
            let was = base.inbound.iter().find(|b| b.same(&i.proto, i.port, &i.mac));
            match self.inbound.iter_mut().find(|n| n.same(&i.proto, i.port, &i.mac)) {
                Some(n) => {
                    if was.is_none_or(|b| b.hits != i.hits || b.last_seen != i.last_seen) {
                        n.hits = n.hits.max(i.hits);
                        n.last_seen = n.last_seen.max(i.last_seen);
                        n.from = i.from.clone();
                    }
                }
                None if was.is_none() && i.hits > 0 && !i.custom => self.inbound.push(i.clone()),
                None => {}
            }
        }
        for (k, t) in &live.out_seen {
            let e = self.out_seen.entry(k.clone()).or_insert(*t);
            *e = (*e).max(*t);
        }
    }

    pub fn card_on(&self, id: &str) -> bool {
        self.dash_cards.get(id).copied().unwrap_or(true)
    }

    #[cfg(test)]
    pub fn load(path: &str) -> Policy {
        let (p, notes) = Policy::load_with_notes(path);
        for n in notes {
            eprintln!("foilgw: settings file: {n}");
        }
        p
    }

    pub fn load_with_notes(path: &str) -> (Policy, Vec<String>) {
        let mut notes = Vec::new();
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if !std::path::Path::new(&format!("{path}.prev")).exists() {
                    return (Policy::default(), notes);
                }
                notes.push("policy.json is missing".into());
                String::new()
            }
            Err(e) => {
                notes.push(format!("policy.json can't be read ({e})"));
                String::new()
            }
        };
        if let Some(mut p) = Policy::from_text(&text, path, &mut notes) {
            crate::dnsmod::server::tidy_list_names(&mut p.dns.lists);
            notes.extend(p.validate());
            p.sync_strict();
            return (p, notes);
        }
        let bad = crate::safefile::bad_name(path);
        if std::fs::rename(path, &bad).is_ok() {
            notes.push(format!("policy.json was damaged and was kept as {}", file_name(&bad)));
        }
        let prev = format!("{path}.prev");
        if let Ok(t) = std::fs::read_to_string(&prev) {
            let mut scratch = Vec::new();
            if let Some(mut p) = Policy::from_text(&t, &prev, &mut scratch) {
                crate::dnsmod::server::tidy_list_names(&mut p.dns.lists);
                notes.push("the settings were restored from the last good copy (policy.json.prev); changes made since that copy was saved may be missing".into());
                notes.extend(scratch);
                notes.extend(p.validate());
                p.sync_strict();
                return (p, notes);
            }
        }
        notes.push("there was no good copy to fall back to, so the settings went back to their defaults; the damaged file is kept so they can be recovered".into());
        (Policy::default(), notes)
    }

    pub fn from_value_migrated(mut v: serde_json::Value) -> Option<Policy> {
        if let Some(obj) = v.as_object_mut() {
            migrate_block_ipv6(obj);
            migrate_discovery_ports(obj);
        }
        serde_json::from_value(v).ok()
    }

    fn from_text(text: &str, path: &str, notes: &mut Vec<String>) -> Option<Policy> {
        let mut v = serde_json::from_str::<serde_json::Value>(text).ok()?;
        let obj = v.as_object_mut()?;
        migrate_block_ipv6(obj);
        migrate_discovery_ports(obj);
        if let Ok(p) = serde_json::from_value::<Policy>(v.clone()) {
            return Some(p);
        }
        let mut good = serde_json::Map::new();
        let mut dropped = Vec::new();
        for (k, val) in v.as_object()? {
            let mut trial = good.clone();
            trial.insert(k.clone(), val.clone());
            if serde_json::from_value::<Policy>(serde_json::Value::Object(trial.clone())).is_ok() {
                good = trial;
            } else {
                dropped.push(k.clone());
            }
        }
        let p = serde_json::from_value::<Policy>(serde_json::Value::Object(good)).ok()?;
        let copy = crate::safefile::bad_name(path);
        let kept = std::fs::copy(path, &copy).is_ok();
        notes.push(format!(
            "these settings couldn't be read and went back to their defaults: {}{}",
            dropped.iter().map(|d| shown(d)).collect::<Vec<_>>().join(", "),
            if kept { format!(" (the original file is kept as {})", file_name(&copy)) } else { String::new() }
        ));
        Some(p)
    }

    pub fn validate(&mut self) -> Vec<String> {
        let mut notes = Vec::new();
        let mut devices = BTreeMap::new();
        for (key, d) in std::mem::take(&mut self.devices) {
            match normal_mac(&key) {
                Some(m) if devices.contains_key(&m) => notes.push(format!("dropped a second entry for device {m}")),
                Some(m) => {
                    devices.insert(m, d);
                }
                None => notes.push(format!("dropped a device with a broken address ({})", shown(&key))),
            }
        }
        self.devices = devices;
        self.inbound.retain_mut(|i| {
            i.proto = i.proto.trim().to_ascii_lowercase();
            if i.proto != "tcp" && i.proto != "udp" {
                notes.push(format!("dropped an open port with an unknown kind ({})", shown(&i.proto)));
                return false;
            }
            if i.port == 0 {
                notes.push("dropped an open port numbered 0".into());
                return false;
            }
            if !i.mac.is_empty() {
                match normal_mac(&i.mac) {
                    Some(m) => i.mac = m,
                    None => {
                        notes.push(format!("dropped open port {} {} for a broken device address ({})", i.proto, i.port, shown(&i.mac)));
                        return false;
                    }
                }
            }
            true
        });
        notes
    }

    #[cfg(test)]
    pub fn open(path: &str, installed: bool) -> Policy {
        let (p, notes) = Policy::open_with_notes(path, installed);
        for n in notes {
            eprintln!("foilgw: settings file: {n}");
        }
        p
    }

    pub fn open_with_notes(path: &str, installed: bool) -> (Policy, Vec<String>) {
        if installed || std::path::Path::new(path).exists() || std::path::Path::new(&format!("{path}.prev")).exists() {
            let (mut p, notes) = Policy::load_with_notes(path);
            if p.installed_at == 0 {
                p.installed_at = crate::caplog::now().saturating_sub((QUIET_DAYS + 1) * 86400);
            }
            return (p, notes);
        }
        let p = Policy {
            mode: Mode::Audit,
            installed_at: crate::caplog::now(),
            ..Policy::default()
        };
        let _ = p.save(path);
        (p, Vec::new())
    }

    pub fn alarm_quiet(&self, now: i64) -> bool {
        self.installed_at > 0 && now.saturating_sub(self.installed_at) < QUIET_DAYS * 86400
    }

    pub fn white_live(&self, entry: &str, now: i64) -> bool {
        match self.white_until.get(entry) {
            Some(&u) if u > 0 => u > now,
            _ => true,
        }
    }

    pub fn expire_allows(&mut self, now: i64) -> Vec<String> {
        let mut gone = Vec::new();
        let dead_white: Vec<String> = self.white.iter().filter(|e| !self.white_live(e, now)).cloned().collect();
        if !dead_white.is_empty() {
            self.white.retain(|e| !dead_white.contains(e));
            for e in &dead_white {
                self.white_until.remove(e);
            }
            gone.push(format!(
                "{} white-list {}",
                dead_white.len(),
                if dead_white.len() == 1 { "entry" } else { "entries" }
            ));
        }
        self.white_until.retain(|e, _| self.white.iter().any(|x| x == e));
        let macs: Vec<String> = self.devices.keys().cloned().collect();
        for mac in macs {
            let Some(d) = self.devices.get_mut(&mac) else { continue };
            let dead: Vec<String> = d.allow.iter().filter(|e| !d.allow_live(e, now)).cloned().collect();
            if dead.is_empty() {
                continue;
            }
            d.allow.retain(|e| !dead.contains(e));
            for e in &dead {
                d.allow_until.remove(e);
            }
            let label = if d.name.is_empty() { mac.as_str() } else { d.name.as_str() };
            gone.push(format!(
                "{} allow {} on {label}",
                dead.len(),
                if dead.len() == 1 { "entry" } else { "entries" }
            ));
        }
        gone
    }

    pub fn sync_strict(&mut self) {
        if !self.strict_outbound {
            self.strict_ports = None;
        } else if self.strict_ports.is_none() {
            self.strict_ports = Some(self.out_seen.keys().filter(|k| port_key(k).is_some()).cloned().collect());
        }
    }

    pub fn trim_out_seen(&mut self, now: i64) {
        self.out_seen.retain(|_, t| now - *t < 30 * 86400);
        if self.out_seen.len() > 2000 {
            let mut v: Vec<(i64, String)> = std::mem::take(&mut self.out_seen).into_iter().map(|(k, t)| (t, k)).collect();
            v.sort_unstable_by(|a, b| b.cmp(a));
            v.truncate(2000);
            self.out_seen = v.into_iter().map(|(t, k)| (k, t)).collect();
        }
    }

    pub fn save(&self, path: &str) -> Result<(), String> {
        let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        crate::safefile::write(path, text.as_bytes(), false, true).map_err(|e| format!("can't save settings: {e}"))
    }
}

fn migrate_block_ipv6(obj: &mut serde_json::Map<String, serde_json::Value>) {
    if !obj.contains_key("block_ipv6") {
        if let Some(through) = obj.remove("ipv6_enabled").and_then(|x| x.as_bool()) {
            obj.insert("block_ipv6".into(), serde_json::Value::Bool(!through));
        }
    } else {
        obj.remove("ipv6_enabled");
    }
}

fn migrate_discovery_ports(obj: &mut serde_json::Map<String, serde_json::Value>) {
    if let Some(list) = obj.get_mut("inbound").and_then(|x| x.as_array_mut()) {
        for e in list.iter_mut().filter_map(|x| x.as_object_mut()) {
            if e.contains_key("group") {
                continue;
            }
            let s = |k: &str| e.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
            let b = |k: &str| e.get(k).and_then(|x| x.as_bool()).unwrap_or(false);
            let port = e.get("port").and_then(|x| x.as_u64()).unwrap_or(0);
            if s("proto") == "udp" && (port == 5353 || port == 1900) && s("mac").is_empty() && b("on") && !b("lan_off") {
                e.insert("group".into(), serde_json::Value::Bool(true));
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Entry {
    Net(String),
    Site(String),
    Port(&'static str, u16),
}

pub fn parse_entry(text: &str) -> Result<Entry, String> {
    let t = text.trim();
    let lower = t.to_ascii_lowercase();
    for (pre, proto) in [("tcp/", "tcp"), ("udp/", "udp"), ("port ", "tcp")] {
        if let Some(p) = lower.strip_prefix(pre) {
            return p.trim().parse::<u16>().ok().filter(|p| *p > 0).map(|p| Entry::Port(proto, p)).ok_or(format!("{t}: not a port"));
        }
    }
    if let Some(net) = parse_net(t) {
        return Ok(Entry::Net(net));
    }
    if let Some(d) = domain_of(t) {
        return Ok(Entry::Site(d));
    }
    Err(format!("{t}: not an address, network, website or port (try tcp/443)"))
}

pub fn parse_net(text: &str) -> Option<String> {
    let (addr, prefix) = match text.split_once('/') {
        Some((a, p)) => (a, Some(p.parse::<u8>().ok()?)),
        None => (text, None),
    };
    let ip: std::net::IpAddr = addr.trim().parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    match prefix {
        Some(p) if p > max => None,
        Some(p) if p < max => {
            Some(match ip {
                std::net::IpAddr::V4(v) => {
                    let m = if p == 0 { 0 } else { u32::MAX << (32 - p) };
                    format!("{}/{p}", std::net::Ipv4Addr::from(u32::from(v) & m))
                }
                std::net::IpAddr::V6(v) => {
                    let m = if p == 0 { 0 } else { u128::MAX << (128 - p) };
                    format!("{}/{p}", std::net::Ipv6Addr::from(u128::from(v) & m))
                }
            })
        }
        _ => Some(ip.to_string()),
    }
}

pub fn domain_of(text: &str) -> Option<String> {
    let mut rest = text.trim();
    if let Some((_, after)) = rest.split_once("://") {
        rest = after;
    }
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.rsplit_once('@').map_or(host, |(_, h)| h);
    let host = host.split(':').next().unwrap_or("").trim_end_matches('.').to_ascii_lowercase();
    let host = host.strip_prefix("*.").unwrap_or(&host).to_string();
    let label_ok = |l: &str| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    let labels: Vec<&str> = host.split('.').collect();
    let tld = labels.last().copied().unwrap_or("");
    if host.len() > 253 || labels.len() < 2 || !labels.iter().all(|l| label_ok(l)) || tld.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some(host)
}

fn file_name(path: &str) -> String {
    std::path::Path::new(path).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| path.into())
}

fn shown(s: &str) -> String {
    let c: String = s.chars().filter(|c| !c.is_control()).take(40).collect();
    if s.chars().count() > 40 { format!("{c}...") } else { c }
}

pub fn normal_mac(text: &str) -> Option<String> {
    let hex: String = text.chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_ascii_lowercase();
    if hex.len() != 12 || text.chars().any(|c| !(c.is_ascii_hexdigit() || c == ':' || c == '-')) {
        return None;
    }
    Some(hex.as_bytes().chunks(2).filter_map(|c| std::str::from_utf8(c).ok()).collect::<Vec<_>>().join(":"))
}

pub fn port_key(k: &str) -> Option<(&str, u16)> {
    let (proto, port) = k.split_once(' ')?;
    let port: u16 = port.parse().ok()?;
    (matches!(proto, "tcp" | "udp") && port > 0).then_some((proto, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_owner_change_keeps_what_was_found_while_it_applied() {
        let dev = |ip: &str| Device { ip: ip.into(), last_seen: 10, ..Default::default() };
        let mut base = Policy::default();
        base.devices.insert("02:00:00:00:00:01".into(), dev("192.168.1.10"));
        base.devices.insert("02:00:00:00:00:02".into(), dev("192.168.1.20"));
        base.inbound.push(InPort { proto: "tcp".into(), port: 80, hits: 1, last_seen: 10, ..Default::default() });
        let mut new = base.clone();
        new.devices.get_mut("02:00:00:00:00:01").unwrap().name = "Laptop".into();
        new.devices.remove("02:00:00:00:00:02");
        new.inbound.push(InPort { proto: "tcp".into(), port: 22, custom: true, ..Default::default() });
        let mut live = base.clone();
        let d1 = live.devices.get_mut("02:00:00:00:00:01").unwrap();
        d1.ip = "192.168.1.11".into();
        d1.hostname = "laptop".into();
        d1.last_seen = 20;
        live.devices.insert("02:00:00:00:00:03".into(), dev("192.168.1.30"));
        live.inbound[0].hits = 5;
        live.inbound[0].last_seen = 20;
        live.inbound.push(InPort { proto: "udp".into(), port: 53, hits: 1, last_seen: 20, new: true, ..Default::default() });
        live.out_seen.insert("tcp/443".into(), 20);
        new.keep_found(&base, &live);
        let d1 = &new.devices["02:00:00:00:00:01"];
        assert_eq!((d1.name.as_str(), d1.ip.as_str(), d1.hostname.as_str(), d1.last_seen), ("Laptop", "192.168.1.11", "laptop", 20));
        assert!(!new.devices.contains_key("02:00:00:00:00:02"), "a forgotten device stays forgotten");
        assert!(new.devices.contains_key("02:00:00:00:00:03"), "a device found meanwhile is kept");
        assert_eq!((new.inbound[0].hits, new.inbound[0].last_seen), (5, 20));
        assert!(new.inbound.iter().any(|i| i.port == 22 && i.custom), "the owner's port stays");
        assert!(new.inbound.iter().any(|i| i.port == 53 && i.new), "a port seen meanwhile is kept");
        assert_eq!(new.out_seen.get("tcp/443"), Some(&20));
        let mut old = base.clone();
        let b = old.clone();
        old.keep_found(&b, &new);
        assert!(old.devices.contains_key("02:00:00:00:00:03"));
        assert!(old.inbound.iter().any(|i| i.port == 53));
        assert!(!old.inbound.iter().any(|i| i.port == 22), "undo removes the owner's own port");
        assert_eq!(old.devices["02:00:00:00:00:01"].name, "", "undo takes back the rename");
    }

    #[test]
    fn strict_takes_the_seen_ports_once_and_forgets_them_when_off() {
        let mut p = Policy::default();
        p.out_seen.insert("tcp 443".into(), 1);
        p.out_seen.insert("udp 3478".into(), 1);
        p.out_seen.insert("icmp 0".into(), 1);
        p.sync_strict();
        assert_eq!(p.strict_ports, None);
        p.strict_outbound = true;
        p.sync_strict();
        let want: std::collections::BTreeSet<String> = ["tcp 443", "udp 3478"].iter().map(|s| s.to_string()).collect();
        assert_eq!(p.strict_ports.as_ref(), Some(&want));
        p.out_seen.insert("tcp 22".into(), 2);
        p.sync_strict();
        assert_eq!(p.strict_ports.as_ref(), Some(&want), "a port first used after turning on is not kept");
        p.strict_outbound = false;
        p.sync_strict();
        assert_eq!(p.strict_ports, None);
        assert_eq!(port_key("tcp 443"), Some(("tcp", 443)));
        assert_eq!(port_key("tcp 0"), None);
        assert_eq!(port_key("icmp 8"), None);
        assert_eq!(port_key("tcp x"), None);
    }

    #[test]
    fn dashboard_cards_default_on_and_old_files_load() {
        let p: Policy = serde_json::from_str(r#"{"mode":"lan_only","log_days":30}"#).unwrap();
        assert_eq!(p.mode, Mode::LanOnly);
        assert!(p.card_on("cpu") && p.card_on("some_future_card"));
        let mut p = p;
        p.dash_cards.insert("cpu".into(), false);
        let back: Policy = serde_json::from_str(&serde_json::to_string(&p).unwrap()).unwrap();
        assert!(!back.card_on("cpu") && back.card_on("disk"));
    }

    #[test]
    fn fresh_install_starts_in_audit_and_upgrades_keep_their_mode() {
        let dir = std::env::temp_dir().join(format!("fgw-open-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("policy.json");
        let path = path.to_str().unwrap();
        let _ = std::fs::remove_file(path);
        let fresh = Policy::open(path, false);
        assert_eq!(fresh.mode, Mode::Audit);
        assert!(fresh.installed_at > 0);
        assert!(fresh.alarm_quiet(crate::caplog::now()));
        assert_eq!(Policy::load(path).mode, Mode::Audit);
        std::fs::write(path, r#"{"telemetry_all":true}"#).unwrap();
        let up = Policy::open(path, true);
        assert_eq!(up.mode, Mode::Normal);
        assert!(!up.alarm_quiet(crate::caplog::now()), "upgrades skip the quiet week");
        std::fs::write(path, r#"{"mode":"lan_only"}"#).unwrap();
        assert_eq!(Policy::open(path, false).mode, Mode::LanOnly);
        std::fs::remove_file(path).unwrap();
        assert_eq!(Policy::open(path, true).mode, Mode::Normal);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn alarm_quiet_covers_the_first_week_only() {
        let mut p = Policy::default();
        p.installed_at = 1_700_000_000;
        assert!(p.alarm_quiet(1_700_000_000 + 3 * 86400));
        assert!(!p.alarm_quiet(1_700_000_000 + QUIET_DAYS * 86400));
        p.installed_at = 0;
        assert!(!p.alarm_quiet(1_700_000_000));
    }

    #[test]
    fn audit_until_runs_out() {
        let d = Device { audit_until: 100, ..Default::default() };
        assert!(d.auditing(99) && !d.auditing(100));
        assert!(Device { audit_until: i64::MAX, ..Default::default() }.auditing(i64::MAX - 1));
        assert!(!Device::default().auditing(0));
    }

    #[test]
    fn white_expiry_drops_due_entries() {
        let mut p = Policy::default();
        p.white_expiry = true;
        p.white.push("1.2.3.4".into());
        p.white_until.insert("1.2.3.4".into(), 100);
        p.white.push("9.9.9.9".into());
        let mut d = Device::default();
        d.allow.push("8.8.8.8".into());
        d.allow_until.insert("8.8.8.8".into(), 50);
        d.allow.push("8.8.4.4".into());
        p.devices.insert("aa:bb:cc:00:00:01".into(), d);
        let gone = p.expire_allows(100);
        assert!(!gone.is_empty());
        assert_eq!(p.white, vec!["9.9.9.9".to_string()]);
        let d = p.devices.get("aa:bb:cc:00:00:01").unwrap();
        assert_eq!(d.allow, vec!["8.8.4.4".to_string()]);
    }

    #[test]
    fn fresh_policy_keeps_rdp_off() {
        let p = Policy::default();
        assert_eq!(p.inbound.len(), 1);
        assert_eq!((p.inbound[0].port, p.inbound[0].on, p.inbound[0].lan_off), (3389, false, false));
        assert!(!p.block_ipv6);
        assert!(!p.strict_outbound && !p.block_vpn && !p.block_dot);
    }

    #[test]
    fn block_ipv6_migrates_from_ipv6_enabled() {
        let dir = std::env::temp_dir().join(format!("fgw-pol-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("policy.json");
        std::fs::write(&path, r#"{"ipv6_enabled":true}"#).unwrap();
        let p = Policy::load(path.to_str().unwrap());
        assert!(!p.block_ipv6, "through=true → block_ipv6=false");
        std::fs::write(&path, r#"{"ipv6_enabled":false}"#).unwrap();
        let p = Policy::load(path.to_str().unwrap());
        assert!(p.block_ipv6, "through=false → block_ipv6=true");
        std::fs::write(&path, r#"{"block_ipv6":true,"ipv6_enabled":true}"#).unwrap();
        let p = Policy::load(path.to_str().unwrap());
        assert!(p.block_ipv6, "new field wins");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn entries() {
        assert_eq!(parse_entry("tcp/443"), Ok(Entry::Port("tcp", 443)));
        assert_eq!(parse_entry("UDP/53"), Ok(Entry::Port("udp", 53)));
        assert!(parse_entry("tcp/0").is_err());
        assert_eq!(parse_entry("10.1.2.3/8"), Ok(Entry::Net("10.0.0.0/8".into())));
        assert_eq!(parse_entry("1.2.3.4"), Ok(Entry::Net("1.2.3.4".into())));
        assert_eq!(parse_entry("1.2.3.4/32"), Ok(Entry::Net("1.2.3.4".into())));
        assert_eq!(parse_entry("2001:db8::1/32"), Ok(Entry::Net("2001:db8::/32".into())));
        assert_eq!(parse_entry("https://www.Example.com/a?b"), Ok(Entry::Site("www.example.com".into())));
        assert!(parse_entry("1.2.3.4/40").is_err());
        assert!(parse_entry("rm -rf /").is_err());
        assert!(parse_entry("a.com; flush ruleset").is_err());
    }

    #[test]
    fn old_profile_discovery_ports_become_group_only() {
        let v = serde_json::json!({"inbound": [
            {"proto":"udp","port":5353,"mac":"","on":true,"custom":true},
            {"proto":"udp","port":1900,"mac":"","on":true},
            {"proto":"udp","port":1900,"mac":"","on":false},
            {"proto":"udp","port":5353,"mac":"","on":true,"lan_off":true},
            {"proto":"udp","port":5353,"mac":"aa:bb:cc:dd:ee:ff","on":true,"own":true},
            {"proto":"udp","port":5000,"mac":"","on":true},
            {"proto":"tcp","port":5353,"mac":"","on":true},
            {"proto":"udp","port":5353,"mac":"","on":true,"group":false}
        ]});
        let read = |v: &serde_json::Value| { let mut n = Vec::new(); Policy::from_text(&v.to_string(), "/nonexistent/policy.json", &mut n).unwrap() };
        let p = read(&v);
        let g: Vec<bool> = p.inbound.iter().map(|i| i.group).collect();
        assert_eq!(g, vec![true, true, false, false, false, false, false, false]);
        let again = read(&serde_json::to_value(&p).unwrap());
        assert_eq!(again.inbound, p.inbound);
        let mut e = again.inbound[0].clone();
        e.set_choice("block_wan");
        e.set_choice("allow");
        assert!(!e.group);
    }

    #[test]
    fn sites_like_windows() {
        assert_eq!(domain_of("http://user@site.org:8080/x").as_deref(), Some("site.org"));
        assert_eq!(domain_of("*.baidu.com").as_deref(), Some("baidu.com"));
        assert_eq!(domain_of("1.2.3.4"), None);
        assert_eq!(domain_of("localhost"), None);
    }

    #[test]
    fn macs() {
        assert_eq!(normal_mac("AA-BB-CC-00-11-22").as_deref(), Some("aa:bb:cc:00:11:22"));
        assert_eq!(normal_mac("aa:bb:cc:00:11"), None);
        assert_eq!(normal_mac("aa:bb:cc:00:11:2z"), None);
    }

    #[test]
    fn old_files_still_load() {
        let p: Policy = serde_json::from_str(r#"{"mode":"lan_only"}"#).unwrap();
        assert_eq!(p.mode, Mode::LanOnly);
        assert_eq!(p.new_devices, DevicePolicy::Normal);
        assert!(!p.geo);
        assert_eq!((p.inbound[0].port, p.inbound[0].on), (3389, false));
    }
}

#[cfg(test)]
mod keep_found_tests {
    use super::*;

    #[test]
    fn a_backup_is_read_like_the_settings_file() {
        let p = Policy::from_value_migrated(serde_json::json!({"ipv6_enabled": false})).unwrap();
        assert!(p.block_ipv6);
        let p = Policy::from_value_migrated(serde_json::json!({"ipv6_enabled": true})).unwrap();
        assert!(!p.block_ipv6);
        let p = Policy::from_value_migrated(serde_json::json!({"ipv6_enabled": false, "block_ipv6": false})).unwrap();
        assert!(!p.block_ipv6, "the new name wins");
        assert!(Policy::from_value_migrated(serde_json::json!("not a backup")).is_none());
    }

    #[test]
    fn a_change_keeps_what_was_found_while_it_applied() {
        let mut base = Policy::default();
        base.devices.insert("aa:aa:aa:aa:aa:01".into(), Device { ip: "10.0.0.1".into(), ..Default::default() });
        base.devices.insert("aa:aa:aa:aa:aa:02".into(), Device::default());
        let mut new = base.clone();
        new.devices.get_mut("aa:aa:aa:aa:aa:01").unwrap().name = "Printer".into();
        new.devices.remove("aa:aa:aa:aa:aa:02");
        let mut live = base.clone();
        live.devices.get_mut("aa:aa:aa:aa:aa:01").unwrap().ip = "10.0.0.9".into();
        live.devices.insert("aa:aa:aa:aa:aa:03".into(), Device::default());
        live.out_seen.insert("tcp/443".into(), 5);
        new.keep_found(&base, &live);
        let d = &new.devices["aa:aa:aa:aa:aa:01"];
        assert_eq!((d.name.as_str(), d.ip.as_str()), ("Printer", "10.0.0.9"));
        assert!(new.devices.contains_key("aa:aa:aa:aa:aa:03"), "found meanwhile is kept");
        assert!(!new.devices.contains_key("aa:aa:aa:aa:aa:02"), "forgotten stays forgotten");
        assert_eq!(new.out_seen.get("tcp/443"), Some(&5));
    }
}

#[cfg(test)]
mod damaged_file_tests {
    use super::*;

    fn dir() -> String {
        let d = std::env::temp_dir().join(format!("fg-pol-{}", crate::auth::token()));
        std::fs::create_dir_all(&d).unwrap();
        d.display().to_string()
    }

    #[test]
    fn one_bad_setting_keeps_the_rest() {
        let d = dir();
        let p = format!("{d}/policy.json");
        std::fs::write(&p, r#"{"mode":"lan_only","black":["9.9.9.9"],"block_ipv6":"yes please"}"#).unwrap();
        let (pol, notes) = Policy::load_with_notes(&p);
        assert_eq!(pol.mode, Mode::LanOnly);
        assert_eq!(pol.black, vec!["9.9.9.9".to_string()]);
        assert!(notes.iter().any(|n| n.contains("block_ipv6")), "{notes:?}");
        assert!(std::fs::read_dir(&d).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().starts_with("policy.json.bad-")));
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn garbage_file_falls_back_to_last_good_copy() {
        let d = dir();
        let p = format!("{d}/policy.json");
        let mut good = Policy::default();
        good.mode = Mode::LanOnly;
        good.save(&p).unwrap();
        good.black = vec!["8.8.4.4".into()];
        good.save(&p).unwrap();
        std::fs::write(&p, "{ half a fi").unwrap();
        let (pol, notes) = Policy::load_with_notes(&p);
        assert_eq!(pol.mode, Mode::LanOnly);
        assert!(notes.iter().any(|n| n.contains("last good copy")), "{notes:?}");
        assert!(!std::path::Path::new(&p).exists() || std::fs::read_to_string(&p).unwrap() != "{ half a fi");
        assert!(std::fs::read_dir(&d).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().starts_with("policy.json.bad-")));
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn missing_file_is_a_quiet_fresh_start() {
        let d = dir();
        let (pol, notes) = Policy::load_with_notes(&format!("{d}/policy.json"));
        assert!(notes.is_empty());
        assert_eq!(pol.mode, Policy::default().mode);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn a_hand_choice_ends_discovery_only() {
        let mut e = InPort { proto: "udp".into(), port: 1900, on: true, group: true, ..Default::default() };
        assert!(e.set_choice("allow"));
        assert!(e.group, "choosing what it already is keeps it discovery only");
        assert!(e.set_choice("block_wan"));
        assert!(!e.group);
        assert!(e.set_choice("allow"));
        assert!(!e.group, "opened by hand: fully open");
    }
}
