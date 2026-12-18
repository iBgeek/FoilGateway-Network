use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

pub const FILE: &str = "router.json";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RouterCfg {
    pub wan: Wan,
    pub ipv6: Ipv6,
    pub lan: Lan,
    pub forwards: Vec<super::forwards::Forward>,
    pub loopback: bool,
    pub upnp: bool,
    pub main_name: String,
    pub vlans: Vec<Vlan>,
    pub vlan_rules: BTreeMap<String, BTreeMap<String, Reach>>,
    pub vlan_of: BTreeMap<String, u32>,
    #[serde(default)]
    pub next_vlan_id: u32,
    pub vpn: super::vpn::Vpn,
    #[serde(default)]
    pub dns_source: String,
    #[serde(default)]
    pub dns_servers: Vec<Ipv4Addr>,
    #[serde(default)]
    pub old_lans: Vec<OldLan>,
    #[serde(default)]
    pub qos_of: BTreeMap<String, String>,
    #[serde(default)]
    pub qos: super::qos::QosCfg,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OldLan {
    pub lan_ip: Ipv4Addr,
    pub prefix_len: u8,
    pub until: u64,
}

pub const MAIN_VLAN: u32 = 1;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Vlan {
    pub id: u32,
    pub name: String,
    pub tag: u16,
    pub lan: Lan,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Reach {
    Allowed,
    #[serde(alias = "established")]
    Blocked,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WanMode {
    Dhcp,
    Fixed,
    Pppoe,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Wan {
    pub mode: WanMode,
    pub mtu: u16,
    pub mac_clone: String,
    pub ip: Option<Ipv4Addr>,
    pub prefix_len: u8,
    pub gateway: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
    pub pppoe_user: String,
}

impl Default for Wan {
    fn default() -> Self {
        Wan { mode: WanMode::Dhcp, mtu: 0, mac_clone: String::new(), ip: None, prefix_len: 24, gateway: None, dns: Vec::new(), pppoe_user: String::new() }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum V6Mode {
    Off,
    Pd,
    Static,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Ipv6 {
    pub mode: V6Mode,
    pub pd_len: u8,
    pub addr: String,
    pub gateway: String,
}

impl Default for Ipv6 {
    fn default() -> Self {
        Ipv6 { mode: V6Mode::Pd, pd_len: 56, addr: String::new(), gateway: String::new() }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Lan {
    pub lan_ip: Ipv4Addr,
    pub prefix_len: u8,
    pub start: Ipv4Addr,
    pub end: Ipv4Addr,
    pub lease_secs: u32,
    pub reservations: std::collections::BTreeMap<String, Ipv4Addr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_ip: Option<Ipv4Addr>,
}

impl Lan {
    pub fn dns_addr(&self) -> Ipv4Addr {
        self.dns_ip.unwrap_or(self.lan_ip)
    }
}

impl Default for Lan {
    fn default() -> Self {
        Lan {
            lan_ip: Ipv4Addr::new(192, 168, 50, 1),
            prefix_len: 24,
            start: Ipv4Addr::new(192, 168, 50, 100),
            end: Ipv4Addr::new(192, 168, 50, 250),
            lease_secs: 86400,
            reservations: Default::default(),
            dns_ip: None,
        }
    }
}

impl Default for RouterCfg {
    fn default() -> Self {
        RouterCfg {
            wan: Wan::default(),
            ipv6: Ipv6::default(),
            lan: Lan::default(),
            forwards: vec![],
            loopback: true,
            upnp: false,
            main_name: "Main LAN".into(),
            vlans: vec![],
            vlan_rules: BTreeMap::new(),
            next_vlan_id: 0,
            vlan_of: BTreeMap::new(),
            vpn: super::vpn::Vpn::default(),
            dns_source: String::new(),
            dns_servers: vec![],
            old_lans: vec![],
            qos_of: BTreeMap::new(),
            qos: Default::default(),
        }
    }
}

pub(crate) fn mask(len: u8) -> u32 {
    if len == 0 { 0 } else { u32::MAX << (32 - len as u32) }
}

pub fn check_lan(l: &Lan) -> Result<(), (&'static str, String)> {
    if !(8..=30).contains(&l.prefix_len) {
        return Err(("prefix_len", "Pick a subnet between /8 and /30.".into()));
    }
    let m = mask(l.prefix_len);
    let ip = u32::from(l.lan_ip);
    let net = ip & m;
    let bcast = net | !m;
    if ip == net || ip == bcast || !l.lan_ip.is_private() {
        return Err(("lan_ip", "Use a private address inside the subnet, like 192.168.50.1.".into()));
    }
    for (f, a) in [("start", l.start), ("end", l.end)] {
        let a = u32::from(a);
        if a & m != net || a == net || a == bcast {
            return Err((f, format!("Must be inside {}/{}.", Ipv4Addr::from(net), l.prefix_len)));
        }
    }
    if u32::from(l.start) > u32::from(l.end) {
        return Err(("end", "The range must end after it starts.".into()));
    }
    if (u32::from(l.start)..=u32::from(l.end)).contains(&ip) {
        return Err(("start", format!("The range can't include the router's own address {}.", l.lan_ip)));
    }
    if l.lease_secs < 120 {
        return Err(("lease_secs", "Leases must last at least 2 minutes.".into()));
    }
    if let Some(d) = l.dns_ip.filter(|d| *d != l.lan_ip) {
        let v = u32::from(d);
        if v & m != net || v == net || v == bcast {
            return Err(("dns_ip", format!("The DNS address must be inside {}/{}.", Ipv4Addr::from(net), l.prefix_len)));
        }
        if (u32::from(l.start)..=u32::from(l.end)).contains(&v) || l.reservations.values().any(|a| *a == d) {
            return Err(("dns_ip", format!("{d} is handed out to devices, so the DNS can't use it.")));
        }
    }
    let mut used = std::collections::BTreeSet::new();
    for (mac, a) in &l.reservations {
        let v = u32::from(*a);
        if v & m != net || v == net || v == bcast || *a == l.lan_ip || Some(*a) == l.dns_ip {
            return Err(("reserve", format!("{a} for {mac} must be inside {}/{} and not the router's own address.", Ipv4Addr::from(net), l.prefix_len)));
        }
        if !used.insert(*a) {
            return Err(("reserve", format!("{a} is already reserved for another device.")));
        }
    }
    Ok(())
}

type Stamp = (String, u64, i64, i64, u64, u64);

static LOADED: std::sync::Mutex<Option<(Stamp, RouterCfg)>> = std::sync::Mutex::new(None);

fn stamp(p: &str) -> Option<Stamp> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(p).ok()?;
    Some((p.to_string(), m.len(), m.mtime(), m.mtime_nsec(), m.ino(), m.ctime_nsec() as u64))
}

pub fn load(dir: &str) -> RouterCfg {
    let p = format!("{dir}/{FILE}");
    let before = stamp(&p);
    if let Some(b) = &before {
        if let Some((s, c)) = LOADED.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            if s == b {
                return c.clone();
            }
        }
    }
    let (c, notes) = load_with_notes(dir);
    if notes.is_empty() && before.is_some() && stamp(&p) == before {
        *LOADED.lock().unwrap_or_else(|e| e.into_inner()) = before.map(|b| (b, c.clone()));
    }
    for n in &notes {
        eprintln!("foilgw: router.json: {n}");
    }
    c
}

fn load_with_notes(dir: &str) -> (RouterCfg, Vec<String>) {
    let p = format!("{dir}/{FILE}");
    let mut notes = Vec::new();
    match std::fs::read_to_string(&p) {
        Ok(t) => {
            if let Ok(c) = serde_json::from_str(&t) {
                return (c, notes);
            }
            notes.push("router.json does not parse".into());
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return (RouterCfg::default(), notes);
        }
        Err(e) => {
            notes.push(format!("router.json can't be read ({e})"));
        }
    }
    if std::path::Path::new(&p).exists() {
        let bad = crate::safefile::bad_name(&p);
        if std::fs::rename(&p, &bad).is_ok() {
            let name = std::path::Path::new(&bad).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or(bad.clone());
            notes.push(format!("router.json was damaged and was kept as {name}"));
        }
    }
    let prev = format!("{p}.prev");
    if let Ok(t) = std::fs::read_to_string(&prev) {
        if let Ok(c) = serde_json::from_str::<RouterCfg>(&t) {
            notes.push("the router settings were restored from the last good copy (router.json.prev); changes made since that copy was saved may be missing".into());
            if let Err(e) = std::fs::copy(&prev, &p) {
                notes.push(format!("couldn't put that copy back as router.json ({e})"));
            } else {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
                }
            }
            return (c, notes);
        }
    }
    notes.push("there was no good copy to fall back to, so the router settings went back to their defaults; the damaged file is kept so they can be recovered".into());
    (RouterCfg::default(), notes)
}

pub fn save(dir: &str, c: &RouterCfg) -> Result<(), String> {
    let p = format!("{dir}/{FILE}");
    let t = serde_json::to_string_pretty(c).map_err(|e| e.to_string())?;
    crate::safefile::write(&p, t.as_bytes(), true, true).map_err(|e| format!("can't write {p}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_plan_is_valid_and_round_trips() {
        let c = RouterCfg::default();
        check_lan(&c.lan).unwrap();
        let t = serde_json::to_string(&c).unwrap();
        assert_eq!(serde_json::from_str::<RouterCfg>(&t).unwrap(), c);
        assert_eq!(serde_json::from_str::<RouterCfg>("{}").unwrap(), c);
    }

    #[test]
    fn bad_lan_plans_name_their_field() {
        let mut l = Lan::default();
        l.start = Ipv4Addr::new(192, 168, 60, 10);
        assert_eq!(check_lan(&l).unwrap_err().0, "start");
        let mut l = Lan::default();
        l.start = Ipv4Addr::new(192, 168, 50, 1);
        assert_eq!(check_lan(&l).unwrap_err().0, "start");
        let mut l = Lan::default();
        l.end = Ipv4Addr::new(192, 168, 50, 50);
        assert_eq!(check_lan(&l).unwrap_err().0, "end");
        let mut l = Lan::default();
        l.lan_ip = Ipv4Addr::new(8, 8, 8, 1);
        assert_eq!(check_lan(&l).unwrap_err().0, "lan_ip");
        let mut l = Lan::default();
        l.prefix_len = 31;
        assert_eq!(check_lan(&l).unwrap_err().0, "prefix_len");
    }

    #[test]
    fn dns_address_must_be_a_free_lan_address() {
        let mut l = Lan { lan_ip: Ipv4Addr::new(10, 10, 10, 1), start: Ipv4Addr::new(10, 10, 10, 100), end: Ipv4Addr::new(10, 10, 10, 200), ..Lan::default() };
        assert_eq!(l.dns_addr(), l.lan_ip, "unset: DNS is on the router's address");
        l.dns_ip = Some(Ipv4Addr::new(10, 10, 10, 3));
        assert!(check_lan(&l).is_ok());
        assert_eq!(l.dns_addr(), Ipv4Addr::new(10, 10, 10, 3));
        l.dns_ip = Some(Ipv4Addr::new(10, 10, 11, 3));
        assert_eq!(check_lan(&l).unwrap_err().0, "dns_ip", "outside the subnet");
        l.dns_ip = Some(Ipv4Addr::new(10, 10, 10, 150));
        assert_eq!(check_lan(&l).unwrap_err().0, "dns_ip", "inside the DHCP range");
        l.dns_ip = Some(Ipv4Addr::new(10, 10, 10, 3));
        l.reservations.insert("aa:bb:cc:dd:ee:ff".into(), Ipv4Addr::new(10, 10, 10, 3));
        assert!(check_lan(&l).is_err(), "reserved for a device");
    }

    fn h5_dir(tag: &str) -> (std::path::PathBuf, String) {
        let dir = std::env::temp_dir().join(format!("fgw-h5-cfg-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let d = dir.to_str().unwrap().to_string();
        (dir, d)
    }

    fn h5_lan(a: u8, b: u8, c: u8) -> RouterCfg {
        let mut cfg = RouterCfg::default();
        cfg.lan.lan_ip = Ipv4Addr::new(a, b, c, 1);
        cfg.lan.start = Ipv4Addr::new(a, b, c, 100);
        cfg.lan.end = Ipv4Addr::new(a, b, c, 200);
        cfg
    }

    #[test]
    fn router_json_load_and_save_after_h5_piece_1() {
        let (dir, d) = h5_dir("load");
        assert_eq!(load(&d).lan.lan_ip, Ipv4Addr::new(192, 168, 50, 1), "a missing file is the factory default");

        let keep = h5_lan(10, 10, 10);
        save(&d, &keep).unwrap();
        assert_eq!(load(&d), keep, "a good file loads as saved");

        let later = h5_lan(10, 20, 30);
        save(&d, &later).unwrap();
        assert_eq!(load(&d), later);
        let prev: RouterCfg = serde_json::from_str(&std::fs::read_to_string(format!("{d}/{FILE}.prev")).unwrap()).unwrap();
        assert_eq!(prev, keep, "save keeps the previous good file as .prev");

        let older = h5_lan(10, 40, 50);
        std::fs::write(format!("{d}/{FILE}.prev"), serde_json::to_string(&older).unwrap()).unwrap();
        std::fs::write(format!("{d}/{FILE}"), "not json {{{").unwrap();
        let got = load(&d);
        assert_eq!(got, older, "a damaged router.json must use .prev, not the factory default");
        let names: Vec<String> = std::fs::read_dir(&d).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        let bad = names.iter().find(|n| n.starts_with(&format!("{FILE}.bad-"))).expect(&format!("damaged file kept as .bad-: {names:?}"));
        assert_eq!(std::fs::read_to_string(dir.join(bad)).unwrap(), "not json {{{");
        assert_eq!(load(&d), older, "the recovered .prev was put back, so the next load is not the factory default");
        let _ = std::fs::remove_dir_all(&dir);

        let (dir2, d2) = h5_dir("noprev");
        std::fs::write(format!("{d2}/{FILE}"), "not json {{{").unwrap();
        let got = load(&d2);
        assert_eq!(got, RouterCfg::default(), "with no .prev, a damaged file still has no last good copy");
        let names: Vec<String> = std::fs::read_dir(&d2).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert!(names.iter().any(|n| n.starts_with(&format!("{FILE}.bad-"))), "damaged file kept as .bad-: {names:?}");
        assert!(!dir2.join(FILE).exists(), "the damaged file must not be left in place as router.json");
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn a_loaded_router_config_is_reused_until_the_file_is_replaced() {
        let (dir, d) = h5_dir("reuse");
        let a = h5_lan(10, 1, 2);
        save(&d, &a).unwrap();
        assert_eq!(load(&d), a);
        assert_eq!(load(&d), a, "an unchanged file loads the same settings");
        let b = h5_lan(10, 3, 4);
        save(&d, &b).unwrap();
        assert_eq!(load(&d), b, "a saved change is seen on the very next load");
        let c = h5_lan(10, 5, 6);
        let tmp = format!("{d}/other.json");
        std::fs::write(&tmp, serde_json::to_string(&c).unwrap()).unwrap();
        std::fs::rename(&tmp, format!("{d}/{FILE}")).unwrap();
        assert_eq!(load(&d), c, "a file put in place by anything else is seen too");
        std::fs::remove_file(format!("{d}/{FILE}")).unwrap();
        assert_eq!(load(&d), RouterCfg::default(), "a removed file is the factory default, not the last cached copy");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
