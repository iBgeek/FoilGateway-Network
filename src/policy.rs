//! What the owner chose: modes, lists, devices. Kept in
//! /var/lib/foilgateway/policy.json. The rules are built from this.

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
    pub allow: Vec<String>,
    pub deny: Vec<String>,
    /// When an allow entry expires (unix). Missing or 0 = permanent.
    #[serde(default)]
    pub allow_until: BTreeMap<String, i64>,
    pub first_seen: i64,
    pub last_seen: i64,
    /// Still waiting for the owner to look at it.
    pub new: bool,
    pub hostname: String,
    /// Audit for this device until this time (0 = off, i64::MAX = until
    /// turned off): what would be blocked is logged and let through.
    pub audit_until: i64,
}

/// Default lifetime for auto-learned allows when whitelist expiry is on.
pub const WHITE_AUTO_SECS: i64 = 30 * 86400;

impl Device {
    pub fn auditing(&self, now: i64) -> bool {
        self.audit_until > now
    }

    /// True when this allow entry is still in force (permanent or not yet due).
    pub fn allow_live(&self, entry: &str, now: i64) -> bool {
        match self.allow_until.get(entry) {
            Some(&u) if u > 0 => u > now,
            _ => true,
        }
    }
}

/// A port that devices on the LAN side can be reached on from the router
/// side. The list fills itself from what the gateway sees: blocked tries
/// from the router side and connections that came in. `mac` empty means
/// every LAN device. The entry for everybody beats a device's own entry,
/// which only counts on ports that have none.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct InPort {
    pub proto: String,
    pub port: u16,
    pub mac: String,
    /// New connections from the router side get through.
    pub on: bool,
    /// New connections from the LAN side to this port are stopped.
    pub lan_off: bool,
    /// A device's entry that just shows what it got from the entry for
    /// everybody. Turning it on or off by hand makes it its own.
    pub follow: bool,
    /// Seen but not looked at yet.
    pub new: bool,
    /// Added by hand rather than seen.
    pub custom: bool,
    pub hits: u64,
    pub last_seen: i64,
    /// Who tried last, for the list.
    pub from: String,
    /// A device entry the owner set by hand.
    pub own: bool,
    /// Opened by a device profile for discovery (mDNS, SSDP): only
    /// multicast gets through, not packets sent to one device (B-13).
    pub group: bool,
}

/// The four ways a port can be set.
pub const CHOICES: &[&str] = &["allow", "block_wan", "block_lan", "block_both"];

impl InPort {
    /// A device's own setting, as opposed to one that follows everybody's
    /// or was only seen. Older files had no `own`, so an entry opened or
    /// added by hand counts too.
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
        // A choice made by hand opens or shuts the port fully (B-13).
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

/// RDP is listed so Ports can warn. External (router side) stays Off; LAN stays
/// allowed until FortNox (or the owner) turns LAN Off too.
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
    /// MAC address, lower case with colons.
    pub devices: BTreeMap<String, Device>,
    pub inbound: Vec<InPort>,
    /// "tcp 443" -> when a LAN device last started a connection to it.
    pub out_seen: BTreeMap<String, i64>,
    /// Days of Capture Log kept.
    pub log_days: i64,
    /// Dashboard top cards the owner turned on or off (Settings > View), by
    /// card id. A card not listed shows (the page's card list has the
    /// defaults); the server only uses this to skip work for cards set off.
    pub dash_cards: BTreeMap<String, bool>,
    /// 12-hour clock on the pages when true; 24-hour when false.
    #[serde(default = "default_hour12")]
    pub hour12: bool,
    /// Date layout: ymd | mdy | dmy.
    #[serde(default = "default_date_fmt")]
    pub date_fmt: String,
    /// Unix time when this install first wrote a policy. Used to quiet
    /// attack-style warnings while a baseline is learned (about a week).
    /// 0 means unknown (upgrades): treat as past the quiet window.
    #[serde(default)]
    pub installed_at: i64,
    /// Last named protection preset applied, if any. Drift shows as Custom.
    #[serde(default)]
    pub preset: Option<crate::presets::Preset>,
    /// Fail-closed new outbound (Strict). Off by default; On in FortNox.
    #[serde(default)]
    pub strict_outbound: bool,
    /// Ports ("tcp 443") LAN devices were already using when Strict
    /// Outbound was turned on; they stay allowed (B-2). None while Strict
    /// is off. Taken again each time it is turned on.
    #[serde(default)]
    pub strict_ports: Option<std::collections::BTreeSet<String>>,
    /// When true, no IPv6 traffic passes through the gateway, neighbour /
    /// router discovery and DHCPv6 included; the gateway's own management
    /// over IPv6 still works. Default Off.
    /// Legacy `ipv6_enabled` (through) migrates in Policy::load:
    /// through=true → block_ipv6=false.
    #[serde(default)]
    pub block_ipv6: bool,
    /// Block common VPN / WireGuard ports (e.g. 51820). Off by default.
    #[serde(default)]
    pub block_vpn: bool,
    /// Block DoT on TCP/UDP 853 so host lists are harder to skip. On with lists in Normal+.
    #[serde(default)]
    pub block_dot: bool,
    /// Time-box auto-learned whitelist entries. Permanent stays available.
    #[serde(default)]
    pub white_expiry: bool,
    /// Expiry times for global white-list entries (unix). Missing or 0 = permanent.
    #[serde(default)]
    pub white_until: BTreeMap<String, i64>,
    /// Owner chose Keep Both on the admin WAN nudge; stop showing the banner.
    #[serde(default)]
    pub admin_keep_both: bool,
    /// Best Practices suggestion ids the owner dismissed.
    #[serde(default)]
    pub coach_dismissed: Vec<String>,
    /// Wave D: hold ordinary DNS so name lists stick. Default Off.
    #[serde(default)]
    pub dns_proxy: bool,
    /// Wave I: stronger identity beyond soft MAC sticky. Default Off.
    #[serde(default)]
    pub sticky_identity: bool,
    /// Wave Det: deeper detection than volume heuristics. Default Off.
    #[serde(default)]
    pub deep_detect: bool,
    /// Wave R: want device-to-device filter when topology allows. Default Off.
    /// Bridge placements refuse to enable this even if the flag is set.
    #[serde(default)]
    pub peer_filter: bool,
    /// Ethernet types that aren't IP, blocked on every port (l2.rs; 0 = 802.3 LLC). Default none.
    #[serde(default)]
    pub l2_block: Vec<u16>,
    /// Downloaded lists (by id) the owner turned off on Hardening. An off
    /// list isn't downloaded or used. Default none.
    #[serde(default)]
    pub feeds_off: std::collections::BTreeSet<String>,
}

fn default_hour12() -> bool { true }
fn default_date_fmt() -> String { "ymd".into() }

/// Days after install when Blocked Today stays calm while learning usual.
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
        }
    }
}

impl Policy {
    /// A-12/B-24: carry over what the background jobs found while an
    /// owner change was being made from `base`: new devices, their
    /// address, host name and last seen, ports seen from the router side,
    /// and outbound ports in use. `live` is the policy as it is now.
    /// Nothing the owner set is touched, and nothing the owner removed
    /// comes back.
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
                // Only entries the router side really hit, never a hand-made one.
                None if was.is_none() && i.hits > 0 && !i.custom => self.inbound.push(i.clone()),
                None => {}
            }
        }
        for (k, t) in &live.out_seen {
            let e = self.out_seen.entry(k.clone()).or_insert(*t);
            *e = (*e).max(*t);
        }
    }

    /// Whether a dashboard card is shown. Unlisted cards show.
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

    /// Loads the settings and says what had to be done to get them. A
    /// missing file is a fresh start. A damaged file is never silently
    /// replaced: it is kept as `policy.json.bad-<time>`, and the last good
    /// copy (`policy.json.prev`) is used. A file that reads but has one bad
    /// setting keeps everything else; only that setting goes back to its
    /// default.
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
            notes.extend(p.validate());
            p.sync_strict();
            return (p, notes);
        }
        // Unreadable: keep it for the owner and fall back to the last good copy.
        let bad = crate::safefile::bad_name(path);
        if std::fs::rename(path, &bad).is_ok() {
            notes.push(format!("policy.json was damaged and was kept as {}", file_name(&bad)));
        }
        let prev = format!("{path}.prev");
        if let Ok(t) = std::fs::read_to_string(&prev) {
            let mut scratch = Vec::new();
            if let Some(mut p) = Policy::from_text(&t, &prev, &mut scratch) {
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

    /// Settings read the same way whether from policy.json or a backup
    /// (A-12): names used by older versions are carried over first.
    pub fn from_value_migrated(mut v: serde_json::Value) -> Option<Policy> {
        if let Some(obj) = v.as_object_mut() {
            // 0.7.6: Block IPv6 replaces IPv6 Through Gateway (inverted).
            if !obj.contains_key("block_ipv6") {
                if let Some(through) = obj.remove("ipv6_enabled").and_then(|x| x.as_bool()) {
                    obj.insert("block_ipv6".into(), serde_json::Value::Bool(!through));
                }
            } else {
                obj.remove("ipv6_enabled");
            }
            migrate_discovery_ports(obj);
        }
        serde_json::from_value(v).ok()
    }

    /// The settings in `text`, or None when it isn't a settings file at all.
    fn from_text(text: &str, path: &str, notes: &mut Vec<String>) -> Option<Policy> {
        let mut v = serde_json::from_str::<serde_json::Value>(text).ok()?;
        let obj = v.as_object_mut()?;
        // 0.7.6: Block IPv6 replaces IPv6 Through Gateway (inverted).
        if !obj.contains_key("block_ipv6") {
            if let Some(through) = obj.remove("ipv6_enabled").and_then(|x| x.as_bool()) {
                obj.insert("block_ipv6".into(), serde_json::Value::Bool(!through));
            }
        } else {
            obj.remove("ipv6_enabled");
        }
        migrate_discovery_ports(obj);
        if let Ok(p) = serde_json::from_value::<Policy>(v.clone()) {
            return Some(p);
        }
        // One bad setting must not wipe the rest: keep every setting that
        // reads, and put only the bad ones back to their defaults.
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

    /// Makes sure nothing in the settings can end up as raw text in the
    /// firewall rules. Device addresses are written the standard way
    /// (lower case with colons); ones that aren't device addresses at all,
    /// and port entries that can't be right, are dropped. Returns a line
    /// for each thing it changed. List entries (white, black, a device's
    /// allow and deny) are left as typed: the rules only ever use the ones
    /// that read as an address, site or port.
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

    /// A brand new install starts in Audit, so nothing breaks while the
    /// owner sees what would be blocked. Saved settings keep their mode:
    /// files from before Audit existed load as whatever they say (Normal
    /// when the field is missing). `installed` is true when there's any
    /// sign of an earlier install, such as a gateway config.
    #[cfg(test)]
    pub fn open(path: &str, installed: bool) -> Policy {
        let (p, notes) = Policy::open_with_notes(path, installed);
        for n in notes {
            eprintln!("foilgw: settings file: {n}");
        }
        p
    }

    /// `open`, also saying what had to be repaired (see `load_with_notes`).
    pub fn open_with_notes(path: &str, installed: bool) -> (Policy, Vec<String>) {
        if installed || std::path::Path::new(path).exists() || std::path::Path::new(&format!("{path}.prev")).exists() {
            let (mut p, notes) = Policy::load_with_notes(path);
            // Upgrades with no stamp: already past quiet (don't re-alarm-suppress).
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

    /// True for the first QUIET_DAYS after a fresh install: still log blocks,
    /// but don't paint Blocked Today red/yellow or fire surge attack alerts.
    pub fn alarm_quiet(&self, now: i64) -> bool {
        self.installed_at > 0 && now.saturating_sub(self.installed_at) < QUIET_DAYS * 86400
    }

    /// True when a global white entry is still in force.
    pub fn white_live(&self, entry: &str, now: i64) -> bool {
        match self.white_until.get(entry) {
            Some(&u) if u > 0 => u > now,
            _ => true,
        }
    }

    /// Drop expired white / device-allow entries. Returns labels of what was removed.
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

    /// Strict Outbound On: keep the ports devices were already using, taken
    /// the moment it turns on (or, for a file saved with Strict already on,
    /// when it is first loaded). Off: forget them, so turning it on again
    /// takes a fresh list. Call after anything that sets strict_outbound.
    pub fn sync_strict(&mut self) {
        if !self.strict_outbound {
            self.strict_ports = None;
        } else if self.strict_ports.is_none() {
            self.strict_ports = Some(self.out_seen.keys().filter(|k| port_key(k).is_some()).cloned().collect());
        }
    }

    /// Ports that only ever show up once (games, calls) would make the
    /// list grow for ever: keep 30 days and at most 2000, newest first.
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

/// 0.7.x (B-17): discovery ports a device profile opened for every
/// device were saved before `group` existed, so they still let packets
/// sent to one device through. mDNS (udp 5353) and SSDP (udp 1900) are
/// only used for discovery, so an every-device entry for them that is
/// open and has no `group` yet goes to group messages only. Runs once:
/// the next save writes `group`, and a later choice made by hand on
/// Ports opens the port fully again.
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

/// One line of an allow/deny list, checked when it's typed in.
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

/// "10.0.0.0/8", "1.2.3.4", "2001:db8::/32" in nft's form, or None.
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
            // nft refuses host bits in a prefix, so clear them.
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

/// The site a list entry names. "https://www.example.com/page?x=1" gives
/// "www.example.com". HTTPS hides the page, so a link only stands for its site.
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

/// Untrusted text made safe to show in a log line: printable and short.
fn shown(s: &str) -> String {
    let c: String = s.chars().filter(|c| !c.is_control()).take(40).collect();
    if s.chars().count() > 40 { format!("{c}...") } else { c }
}

pub fn normal_mac(text: &str) -> Option<String> {
    let hex: String = text.chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_ascii_lowercase();
    if hex.len() != 12 || text.chars().any(|c| !(c.is_ascii_hexdigit() || c == ':' || c == '-')) {
        return None;
    }
    Some(hex.as_bytes().chunks(2).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join(":"))
}

/// "tcp 443" -> ("tcp", 443); None for anything else.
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
        // A-12 / B-24
        let dev = |ip: &str| Device { ip: ip.into(), last_seen: 10, ..Default::default() };
        let mut base = Policy::default();
        base.devices.insert("02:00:00:00:00:01".into(), dev("192.168.1.10"));
        base.devices.insert("02:00:00:00:00:02".into(), dev("192.168.1.20"));
        base.inbound.push(InPort { proto: "tcp".into(), port: 80, hits: 1, last_seen: 10, ..Default::default() });
        // The owner renames device 1, forgets device 2 and adds a port by hand.
        let mut new = base.clone();
        new.devices.get_mut("02:00:00:00:00:01").unwrap().name = "Laptop".into();
        new.devices.remove("02:00:00:00:00:02");
        new.inbound.push(InPort { proto: "tcp".into(), port: 22, custom: true, ..Default::default() });
        // Meanwhile the background jobs see things.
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
        // An undo going back to base keeps the finds but not the owner's hand-made port.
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
        // A 0.5.7 policy file has no card choices: every card shows.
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
        // Nothing there at all: Audit, and it's saved so a restart keeps it.
        let fresh = Policy::open(path, false);
        assert_eq!(fresh.mode, Mode::Audit);
        assert!(fresh.installed_at > 0);
        assert!(fresh.alarm_quiet(crate::caplog::now()));
        assert_eq!(Policy::load(path).mode, Mode::Audit);
        // An install from before Audit existed: no mode field means Normal.
        std::fs::write(path, r#"{"telemetry_all":true}"#).unwrap();
        let up = Policy::open(path, true);
        assert_eq!(up.mode, Mode::Normal);
        assert!(!up.alarm_quiet(crate::caplog::now()), "upgrades skip the quiet week");
        std::fs::write(path, r#"{"mode":"lan_only"}"#).unwrap();
        assert_eq!(Policy::open(path, false).mode, Mode::LanOnly);
        // A gateway config but no policy file yet is an upgrade too.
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
        p.white.push("9.9.9.9".into()); // permanent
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
        // Saved and read again, the flag sticks and a hand choice still wins.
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
        // A pre-0.7.6 backup with IPv6 kept off must restore with Block IPv6 On.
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
        // The owner's edit: a name, and one device forgotten.
        let mut new = base.clone();
        new.devices.get_mut("aa:aa:aa:aa:aa:01").unwrap().name = "Printer".into();
        new.devices.remove("aa:aa:aa:aa:aa:02");
        // Meanwhile the background jobs found a device and a new address.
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
        good.save(&p).unwrap(); // first save is now policy.json.prev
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
