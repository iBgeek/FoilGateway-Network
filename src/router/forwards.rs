use crate::locks::mutex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::net::Ipv4Addr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
    Both,
}

impl Proto {
    fn overlaps(self, o: Proto) -> bool {
        self == o || self == Proto::Both || o == Proto::Both
    }
    fn dport(self, ports: &str) -> String {
        match self {
            Proto::Tcp => format!("tcp dport {ports}"),
            Proto::Udp => format!("udp dport {ports}"),
            Proto::Both => format!("meta l4proto {{ tcp, udp }} th dport {ports}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Forward {
    pub id: u32,
    pub name: String,
    pub proto: Proto,
    pub ext_from: u16,
    pub ext_to: u16,
    pub device: String,
    pub int_port: Option<u16>,
}

impl Forward {
    fn ports(&self) -> String {
        if self.ext_to == self.ext_from { self.ext_from.to_string() } else { format!("{}-{}", self.ext_from, self.ext_to) }
    }
    fn target(&self, ip: Ipv4Addr) -> String {
        match self.int_port {
            Some(p) => format!("dnat ip to {ip}:{p}"),
            None => format!("dnat ip to {ip}"),
        }
    }
}

pub type Bad = (&'static str, String);

fn port(t: &str) -> Option<u16> {
    t.trim().parse::<u16>().ok().filter(|p| *p > 0)
}

pub fn parse(b: &Value, id: Option<u32>, all: &[Forward], known: &dyn Fn(&str) -> bool) -> Result<Forward, Bad> {
    let s = |k: &str| b.get(k).and_then(|v| v.as_str().map(str::to_string).or_else(|| v.as_u64().map(|n| n.to_string()))).unwrap_or_default();
    let name = s("name").trim().to_string();
    if name.is_empty() {
        return Err(("name", "Give the forward a name.".into()));
    }
    if name.chars().count() > 40 || name.chars().any(char::is_control) {
        return Err(("name", "Use up to 40 letters, numbers, spaces or punctuation.".into()));
    }
    let proto = match s("proto").as_str() {
        "tcp" => Proto::Tcp,
        "udp" => Proto::Udp,
        "both" => Proto::Both,
        _ => return Err(("ports", "Pick TCP, UDP or Both.".into())),
    };
    let ports = s("ports");
    let (from, to) = match ports.split_once('-') {
        Some((a, z)) => (port(a), port(z)),
        None => (port(&ports), port(&ports)),
    };
    let (ext_from, ext_to) = match (from, to) {
        (Some(a), Some(z)) if a <= z => (a, z),
        (Some(_), Some(_)) => return Err(("ports", "Put the lower port first, like 27015-27030.".into())),
        _ => return Err(("ports", "Enter a port from 1 to 65535, or a range like 27015-27030.".into())),
    };
    let device = s("device_id").trim().to_lowercase();
    if device.is_empty() || !known(&device) {
        return Err(("device_id", "Pick a device.".into()));
    }
    let ip = s("int_port");
    let int_port = match ip.trim() {
        "" => None,
        t => match port(t) {
            Some(p) if ext_to != ext_from && p != ext_from => return Err(("int_port", "A range keeps the same ports on the device. Leave this blank.".into())),
            Some(p) if p == ext_from => None,
            Some(p) => Some(p),
            None => return Err(("int_port", "Enter a port from 1 to 65535, or leave it blank for the same port.".into())),
        },
    };
    if let Some(o) = all.iter().find(|o| Some(o.id) != id && o.proto.overlaps(proto) && o.ext_from <= ext_to && ext_from <= o.ext_to) {
        return Err(("ports", format!("Already forwarded by \"{}\".", o.name)));
    }
    let id = id.unwrap_or_else(|| all.iter().map(|f| f.id).max().unwrap_or(0) + 1);
    Ok(Forward { id, name, proto, ext_from, ext_to, device, int_port })
}

pub fn chains(all: &[Forward], ip_of: &dyn Fn(&str) -> Option<Ipv4Addr>, uplink: &str, lan_if: &str, lan_ip: Ipv4Addr, loopback: bool) -> String {
    chains_with(all, ip_of, uplink, lan_if, lan_ip, loopback, "")
}

pub fn chains_with(all: &[Forward], ip_of: &dyn Fn(&str) -> Option<Ipv4Addr>, uplink: &str, lan_if: &str, lan_ip: Ipv4Addr, loopback: bool, upnp: &str) -> String {
    let mut pre = String::new();
    for f in all {
        let Some(ip) = ip_of(&f.device) else { continue };
        let m = f.proto.dport(&f.ports());
        pre += &format!("\t\tiifname \"{uplink}\" {m} {}\n", f.target(ip));
        if loopback {
            pre += &format!("\t\tiifname \"{lan_if}\" fib daddr type local ip daddr != {lan_ip} {m} {}\n", f.target(ip));
        }
    }
    pre += upnp;
    if loopback {
        let from_wan = format!("\t\tiifname \"{uplink}\" ");
        for l in upnp.lines() {
            if let Some(rest) = l.strip_prefix(&from_wan) {
                pre += &format!("\t\tiifname \"{lan_if}\" fib daddr type local ip daddr != {lan_ip} {rest}\n");
            }
        }
    }
    let mut t = format!("\tchain prerouting {{\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n{pre}\t}}\n");
    if loopback {
        t += &format!("\tchain loopback {{\n\t\ttype nat hook postrouting priority srcnat - 1; policy accept;\n\t\tiifname \"{lan_if}\" oifname \"{lan_if}\" ct status dnat masquerade\n\t}}\n");
    }
    t
}

pub const TABLE: &str = "foilgw_fwd";

static APPLIED: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(Some(String::new()));
static FAILED: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

pub fn addrs(dir: &str, r: &super::cfg::RouterCfg) -> std::collections::HashMap<String, Ipv4Addr> {
    let at = super::dhcpd::now();
    let lans = std::iter::once((super::cfg::MAIN_VLAN, &r.lan)).chain(r.vlans.iter().map(|v| (v.id, &v.lan)));
    let mut m = std::collections::HashMap::new();
    let mut pools = vec![];
    for (id, lan) in lans {
        m.extend(lan.reservations.iter().map(|(k, v)| (k.to_lowercase(), *v)));
        pools.push(super::dhcpd::Pool::load_from(dir, &super::run::leases_file(id)));
    }
    for (mac, ip) in crate::net::learned() {
        if let Ok(ip) = ip.parse() {
            m.insert(mac.to_lowercase(), ip);
        }
    }
    for (mac, l) in pools.into_iter().flat_map(|p| p.leases) {
        if !l.offered && l.until > at {
            m.insert(mac.to_lowercase(), l.ip);
        }
    }
    m
}

pub fn sync(dir: &str, uplink: &str, lan_if: &str, r: &super::cfg::RouterCfg, want: bool) {
    let upnp = if want && r.upnp { super::upnpd::rules(uplink) } else { String::new() };
    let text = if want && (!r.forwards.is_empty() || !upnp.is_empty()) {
        let a = addrs(dir, r);
        Some(format!("table inet {TABLE} {{\n{}}}\n", chains_with(&r.forwards, &|d| a.get(d).copied(), uplink, lan_if, r.lan.lan_ip, r.loopback, &upnp)))
    } else {
        None
    };
    let mut last = mutex(&APPLIED);
    if *last == text && mutex(&FAILED).is_none() {
        return;
    }
    let res = match &text {
        Some(t) => crate::nft(&["-f", "-"], Some(&format!("table inet {TABLE}\ndelete table inet {TABLE}\n{t}"))).map(|_| ()),
        None => crate::nft(&["-f", "-"], Some(&format!("table inet {TABLE}\ndelete table inet {TABLE}\n"))).map(|_| ()),
    };
    match res {
        Ok(()) => {
            *last = text;
            *mutex(&FAILED) = None;
        }
        Err(e) => {
            if mutex(&FAILED).as_deref() != Some(e.as_str()) {
                eprintln!("port forwards: {e}");
            }
            *mutex(&FAILED) = Some(e);
        }
    }
}

pub fn failed() -> Option<String> {
    mutex(&FAILED).clone()
}

pub fn changed() {
    *mutex(&APPLIED) = Some(String::new());
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const PC: &str = "aa:bb:cc:00:00:10";
    fn known(d: &str) -> bool { d == PC }

    #[test]
    fn a_forward_to_a_vlan_device_finds_it_by_its_vlan_reservation_or_lease() {
        let dir = std::env::temp_dir().join(format!("fg-fwd-{}", crate::auth::token()));
        std::fs::create_dir_all(&dir).unwrap();
        let d = dir.display().to_string();
        let mut r = crate::router::cfg::RouterCfg::default();
        let e = crate::router::vlans::Edit { id: None, name: "IoT".into(), tag: 20, subnet: "192.168.20.0/24".into(), dhcp_start: "192.168.20.100".into(), dhcp_end: "192.168.20.200".into() };
        assert_eq!(crate::router::vlans::apply_edit(&mut r, &e, None), Ok(2));
        r.vlans[0].lan.reservations.insert("AA:BB:CC:00:00:20".into(), Ipv4Addr::new(192, 168, 20, 50));
        let mut pool = crate::router::dhcpd::Pool::default();
        let lease = |ip, until, offered| crate::router::dhcpd::Lease { ip, until, offered, host: String::new() };
        let now = crate::router::dhcpd::now();
        pool.leases.insert("aa:bb:cc:00:00:21".into(), lease(Ipv4Addr::new(192, 168, 20, 101), now + 3600, false));
        pool.leases.insert("aa:bb:cc:00:00:22".into(), lease(Ipv4Addr::new(192, 168, 20, 102), now + 3600, true));
        pool.leases.insert("aa:bb:cc:00:00:23".into(), lease(Ipv4Addr::new(192, 168, 20, 103), now.saturating_sub(10), false));
        pool.save_to(&d, &crate::router::run::leases_file(2)).unwrap();
        let mut main = crate::router::dhcpd::Pool::default();
        main.leases.insert(PC.into(), lease(Ipv4Addr::new(192, 168, 1, 120), now + 3600, false));
        main.save(&d).unwrap();
        let a = addrs(&d, &r);
        assert_eq!(a.get("aa:bb:cc:00:00:20"), Some(&Ipv4Addr::new(192, 168, 20, 50)));
        assert_eq!(a.get("aa:bb:cc:00:00:21"), Some(&Ipv4Addr::new(192, 168, 20, 101)));
        assert_eq!(a.get(PC), Some(&Ipv4Addr::new(192, 168, 1, 120)));
        assert!(!a.contains_key("aa:bb:cc:00:00:22"), "an offer is not a lease");
        assert!(!a.contains_key("aa:bb:cc:00:00:23"), "an expired lease is not used");
        let f = Forward { id: 1, name: "cam".into(), proto: Proto::Tcp, ext_from: 8080, ext_to: 8080, device: "aa:bb:cc:00:00:21".into(), int_port: None };
        assert!(chains(&[f], &|x| a.get(x).copied(), "wan0", "br-fgw", Ipv4Addr::new(192, 168, 1, 1), false).contains("dnat ip to 192.168.20.101"));
        let _ = std::fs::remove_dir_all(dir);
    }
    fn add(b: Value, all: &[Forward]) -> Result<Forward, Bad> { parse(&b, None, all, &known) }

    #[test]
    fn forwards_are_checked_before_saving() {
        let plex = add(json!({"name":"Plex","proto":"tcp","ports":"32400","device_id":"AA:BB:CC:00:00:10"}), &[]).unwrap();
        assert_eq!((plex.id, plex.ext_from, plex.ext_to, plex.int_port, plex.device.as_str()), (1, 32400, 32400, None, PC));
        let steam = add(json!({"name":"Steam","proto":"both","ports":"27015-27030","device_id":PC,"int_port":null}), &[plex.clone()]).unwrap();
        assert_eq!((steam.id, steam.ext_from, steam.ext_to), (2, 27015, 27030));
        let all = [plex.clone(), steam.clone()];
        let field = |b: Value| add(b, &all).unwrap_err().0;
        assert_eq!(field(json!({"name":" ","proto":"tcp","ports":"80","device_id":PC})), "name");
        assert_eq!(field(json!({"name":"x","proto":"tcp","ports":"0","device_id":PC})), "ports");
        assert_eq!(field(json!({"name":"x","proto":"tcp","ports":"70000","device_id":PC})), "ports");
        assert_eq!(field(json!({"name":"x","proto":"tcp","ports":"90-80","device_id":PC})), "ports");
        assert_eq!(field(json!({"name":"x","proto":"tcp","ports":"80","device_id":"aa:bb:cc:00:00:99"})), "device_id");
        assert_eq!(field(json!({"name":"x","proto":"tcp","ports":"80-90","device_id":PC,"int_port":"8080"})), "int_port");
        assert_eq!(field(json!({"name":"x","proto":"tcp","ports":"80","device_id":PC,"int_port":"abc"})), "int_port");
        let e = add(json!({"name":"x","proto":"tcp","ports":"32000-32500","device_id":PC}), &all).unwrap_err();
        assert_eq!(e.0, "ports");
        assert!(e.1.contains("Plex"));
        assert_eq!(field(json!({"name":"x","proto":"udp","ports":"27020","device_id":PC})), "ports");
        assert!(add(json!({"name":"x","proto":"udp","ports":"32400","device_id":PC}), &all).is_ok(), "UDP 32400 is free");
        let ed = parse(&json!({"name":"Plex","proto":"tcp","ports":32400,"device_id":PC,"int_port":"32401"}), Some(1), &all, &known).unwrap();
        assert_eq!((ed.id, ed.int_port), (1, Some(32401)));
        let same = add(json!({"name":"y","proto":"tcp","ports":"443","device_id":PC,"int_port":"443"}), &all).unwrap();
        assert_eq!(same.int_port, None, "the same port inside is stored as same");
    }

    #[test]
    fn forwards_become_dnat_rules_for_devices_with_an_address() {
        let all = [
            Forward { id: 1, name: "Plex".into(), proto: Proto::Tcp, ext_from: 32400, ext_to: 32400, device: PC.into(), int_port: None },
            Forward { id: 2, name: "Web".into(), proto: Proto::Tcp, ext_from: 8080, ext_to: 8080, device: PC.into(), int_port: Some(80) },
            Forward { id: 3, name: "Steam".into(), proto: Proto::Both, ext_from: 27015, ext_to: 27030, device: PC.into(), int_port: None },
            Forward { id: 4, name: "Off".into(), proto: Proto::Udp, ext_from: 9000, ext_to: 9000, device: "aa:bb:cc:00:00:99".into(), int_port: None },
        ];
        let ip = |d: &str| (d == PC).then(|| Ipv4Addr::new(192, 168, 50, 20));
        let lan = Ipv4Addr::new(192, 168, 50, 1);
        let t = chains(&all, &ip, "eth0", "br-fgw", lan, false);
        assert!(t.contains("type nat hook prerouting priority dstnat"));
        assert!(t.contains("iifname \"eth0\" tcp dport 32400 dnat ip to 192.168.50.20\n"));
        assert!(t.contains("iifname \"eth0\" tcp dport 8080 dnat ip to 192.168.50.20:80\n"));
        assert!(t.contains("iifname \"eth0\" meta l4proto { tcp, udp } th dport 27015-27030 dnat ip to 192.168.50.20\n"));
        assert!(!t.contains("9000"), "a device with no address gets no rule");
        assert!(!t.contains("br-fgw") && !t.contains("loopback"));
        let l = chains(&all, &ip, "eth0", "br-fgw", lan, true);
        assert!(l.contains("iifname \"br-fgw\" fib daddr type local ip daddr != 192.168.50.1 tcp dport 32400 dnat ip to 192.168.50.20\n"));
        assert!(l.contains("iifname \"br-fgw\" oifname \"br-fgw\" ct status dnat masquerade"));
        let u = chains_with(&all, &ip, "eth0", "br-fgw", lan, true, "\t\tiifname \"eth0\" udp dport 3074 dnat ip to 192.168.50.30:3074\n");
        assert!(u.contains("iifname \"eth0\" udp dport 3074 dnat ip to 192.168.50.30:3074\n"));
        assert!(u.contains("iifname \"br-fgw\" fib daddr type local ip daddr != 192.168.50.1 udp dport 3074 dnat ip to 192.168.50.30:3074\n"), "UPnP mappings get loopback too");
    }
}
