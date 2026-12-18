use std::net::Ipv4Addr;

pub const PER_DEVICE: usize = 32;
pub const MAX_ALL: usize = 256;
pub const MAX_LEASE: u64 = 86_400;
pub const LOWEST: u16 = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn parse(t: &str) -> Option<Proto> {
        match t.trim().to_ascii_uppercase().as_str() {
            "TCP" => Some(Proto::Tcp),
            "UDP" => Some(Proto::Udp),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Proto::Tcp => "TCP",
            Proto::Udp => "UDP",
        }
    }
    fn nft(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Mapping {
    pub id: u32,
    pub mac: String,
    pub ip: Ipv4Addr,
    pub proto: Proto,
    pub ext: u16,
    pub int: u16,
    pub desc: String,
    pub since: u64,
    pub until: u64,
}

#[derive(Debug, PartialEq)]
pub struct Fault(pub u16, pub &'static str);

pub const INVALID_ARGS: Fault = Fault(402, "Invalid Args");
pub const NOT_AUTHORIZED: Fault = Fault(606, "Action not authorized");
pub const NO_SUCH_ENTRY: Fault = Fault(714, "NoSuchEntryInArray");
pub const CONFLICT: Fault = Fault(718, "ConflictInMappingEntry");
pub const REMOTE_WILDCARD_ONLY: Fault = Fault(726, "RemoteHostOnlySupportsWildcard");
pub const NO_PORTS: Fault = Fault(728, "NoPortMapsAvailable");
pub const OTHER_MECHANISM: Fault = Fault(729, "ConflictWithOtherMechanisms");
pub const ARRAY_INDEX_INVALID: Fault = Fault(713, "SpecifiedArrayIndexInvalid");

pub struct Ctx<'a> {
    pub from_ip: Ipv4Addr,
    pub from_mac: &'a str,
    pub taken: &'a dyn Fn(Proto, u16) -> bool,
    pub now: u64,
}

pub struct Ask {
    pub remote_host: String,
    pub ext: u16,
    pub proto: Proto,
    pub int: u16,
    pub client: String,
    pub enabled: bool,
    pub desc: String,
    pub lease: u64,
}

#[derive(Default)]
pub struct Table {
    pub maps: Vec<Mapping>,
    next: u32,
}

fn clean_desc(d: &str) -> String {
    let t: String = d.chars().filter(|c| !c.is_control()).take(64).collect();
    let t = t.trim().to_string();
    if t.is_empty() { "UPnP".into() } else { t }
}

impl Table {
    fn allowed(&self, a: &Ask, c: &Ctx, ext: u16) -> Result<(), Fault> {
        if !a.remote_host.trim().is_empty() {
            return Err(REMOTE_WILDCARD_ONLY);
        }
        if a.client.trim().parse::<Ipv4Addr>().ok() != Some(c.from_ip) {
            return Err(NOT_AUTHORIZED);
        }
        if a.int < LOWEST || ext < LOWEST {
            return Err(NOT_AUTHORIZED);
        }
        if (c.taken)(a.proto, ext) {
            return Err(OTHER_MECHANISM);
        }
        Ok(())
    }

    fn lease(l: u64) -> u64 {
        if l == 0 || l > MAX_LEASE { MAX_LEASE } else { l }
    }

    fn put(&mut self, a: &Ask, c: &Ctx, ext: u16) -> Result<u16, Fault> {
        if let Some(m) = self.maps.iter_mut().find(|m| m.proto == a.proto && m.ext == ext) {
            if m.mac != c.from_mac {
                return Err(CONFLICT);
            }
            m.ip = c.from_ip;
            m.int = a.int;
            m.desc = clean_desc(&a.desc);
            m.until = c.now + Self::lease(a.lease);
            return Ok(ext);
        }
        if self.maps.iter().filter(|m| m.mac == c.from_mac).count() >= PER_DEVICE || self.maps.len() >= MAX_ALL {
            return Err(NO_PORTS);
        }
        self.next += 1;
        self.maps.push(Mapping { id: self.next, mac: c.from_mac.to_string(), ip: c.from_ip, proto: a.proto, ext, int: a.int, desc: clean_desc(&a.desc), since: c.now, until: c.now + Self::lease(a.lease) });
        Ok(ext)
    }

    pub fn add(&mut self, a: &Ask, c: &Ctx) -> Result<u16, Fault> {
        if a.ext == 0 {
            return Err(Fault(716, "WildCardNotPermittedInExtPort"));
        }
        self.allowed(a, c, a.ext)?;
        if !a.enabled {
            self.maps.retain(|m| !(m.proto == a.proto && m.ext == a.ext && m.mac == c.from_mac));
            return Ok(a.ext);
        }
        self.put(a, c, a.ext)
    }

    pub fn add_any(&mut self, a: &Ask, c: &Ctx) -> Result<u16, Fault> {
        if !a.enabled {
            return Err(INVALID_ARGS);
        }
        let start = if a.ext < LOWEST { a.int.max(LOWEST) } else { a.ext };
        let free = |t: &Table, p: u16| !(c.taken)(a.proto, p) && t.maps.iter().all(|m| !(m.proto == a.proto && m.ext == p) || m.mac == c.from_mac);
        let pick = (start..=u16::MAX).chain(LOWEST..start).find(|p| free(self, *p)).ok_or(NO_PORTS)?;
        self.allowed(a, c, pick)?;
        self.put(a, c, pick)
    }

    pub fn delete(&mut self, proto: Proto, ext: u16, c: &Ctx) -> Result<(), Fault> {
        let Some(i) = self.maps.iter().position(|m| m.proto == proto && m.ext == ext) else { return Err(NO_SUCH_ENTRY) };
        if self.maps[i].mac != c.from_mac {
            return Err(NOT_AUTHORIZED);
        }
        self.maps.remove(i);
        Ok(())
    }

    pub fn close(&mut self, id: u32) -> bool {
        let n = self.maps.len();
        self.maps.retain(|m| m.id != id);
        self.maps.len() != n
    }

    pub fn find(&self, proto: Proto, ext: u16) -> Option<&Mapping> {
        self.maps.iter().find(|m| m.proto == proto && m.ext == ext)
    }

    pub fn prune(&mut self, now: u64, addr_of: &dyn Fn(&str) -> Option<Ipv4Addr>, blocked: &dyn Fn(&str) -> bool, taken: &dyn Fn(Proto, u16) -> bool) -> bool {
        let n = self.maps.len();
        self.maps.retain(|m| m.until > now && addr_of(&m.mac).is_none_or(|a| a == m.ip) && !blocked(&m.mac) && !taken(m.proto, m.ext));
        self.maps.len() != n
    }

    pub fn rules(&self, uplink: &str) -> String {
        let mut t = String::new();
        for m in &self.maps {
            t += &format!("\t\tiifname \"{uplink}\" {} dport {} dnat ip to {}:{}\n", m.proto.nft(), m.ext, m.ip, m.int);
        }
        t
    }
}

pub fn arg(body: &str, name: &str) -> Option<String> {
    let mut rest = body;
    loop {
        let i = rest.find('<')?;
        rest = &rest[i + 1..];
        let end = rest.find('>')?;
        let tag = &rest[..end];
        let local = tag.trim_end_matches('/').split_whitespace().next().unwrap_or("").rsplit(':').next().unwrap_or("");
        if local == name && !tag.starts_with('/') {
            if tag.ends_with('/') {
                return Some(String::new());
            }
            let inner = &rest[end + 1..];
            let close = inner.find("</")?;
            return Some(unescape(&inner[..close]));
        }
        rest = &rest[end + 1..];
    }
}

fn unescape(t: &str) -> String {
    t.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
}

pub fn escape(t: &str) -> String {
    t.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&apos;")
}

pub fn soap_action(h: &str) -> Option<(u8, String)> {
    let h = h.trim().trim_matches('"');
    let (svc, act) = h.split_once('#')?;
    let v = svc.strip_prefix("urn:schemas-upnp-org:service:WANIPConnection:")?.parse::<u8>().ok().filter(|v| *v == 1 || *v == 2)?;
    (!act.is_empty() && act.len() < 64 && act.chars().all(|c| c.is_ascii_alphanumeric())).then(|| (v, act.to_string()))
}

pub fn envelope(ver: u8, action: &str, args: &[(&str, String)]) -> String {
    let inner: String = args.iter().map(|(k, v)| format!("<{k}>{}</{k}>", escape(v))).collect();
    format!("<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:{action}Response xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:{ver}\">{inner}</u:{action}Response></s:Body></s:Envelope>\r\n")
}

pub fn fault_xml(f: &Fault) -> String {
    format!("<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\"><errorCode>{}</errorCode><errorDescription>{}</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>\r\n", f.0, f.1)
}

pub struct World<'a> {
    pub ctx: Ctx<'a>,
    pub wan_ip: Option<Ipv4Addr>,
    pub wan_up: bool,
    pub up_secs: u64,
}

fn num<T: std::str::FromStr>(body: &str, k: &str) -> Result<T, Fault> {
    arg(body, k).and_then(|v| v.trim().parse().ok()).ok_or(INVALID_ARGS)
}

fn ask(body: &str) -> Result<Ask, Fault> {
    Ok(Ask {
        remote_host: arg(body, "NewRemoteHost").unwrap_or_default(),
        ext: num(body, "NewExternalPort")?,
        proto: arg(body, "NewProtocol").and_then(|p| Proto::parse(&p)).ok_or(INVALID_ARGS)?,
        int: num(body, "NewInternalPort").and_then(|p: u16| if p == 0 { Err(INVALID_ARGS) } else { Ok(p) })?,
        client: arg(body, "NewInternalClient").ok_or(INVALID_ARGS)?,
        enabled: arg(body, "NewEnabled").map(|v| v.trim() == "1" || v.trim().eq_ignore_ascii_case("true")).unwrap_or(true),
        desc: arg(body, "NewPortMappingDescription").unwrap_or_default(),
        lease: num(body, "NewLeaseDuration")?,
    })
}

fn entry(m: &Mapping, now: u64) -> Vec<(&'static str, String)> {
    vec![
        ("NewInternalPort", m.int.to_string()),
        ("NewInternalClient", m.ip.to_string()),
        ("NewEnabled", "1".into()),
        ("NewPortMappingDescription", m.desc.clone()),
        ("NewLeaseDuration", m.until.saturating_sub(now).to_string()),
    ]
}

pub fn call(t: &mut Table, ver: u8, action: &str, body: &str, w: &World) -> Result<String, Fault> {
    let now = w.ctx.now;
    let out = |args: Vec<(&str, String)>| Ok(envelope(ver, action, &args));
    match action {
        "GetExternalIPAddress" => out(vec![("NewExternalIPAddress", w.wan_ip.map(|i| i.to_string()).unwrap_or_default())]),
        "GetStatusInfo" => out(vec![
            ("NewConnectionStatus", if w.wan_up { "Connected" } else { "Disconnected" }.into()),
            ("NewLastConnectionError", "ERROR_NONE".into()),
            ("NewUptime", w.up_secs.to_string()),
        ]),
        "GetConnectionTypeInfo" => out(vec![("NewConnectionType", "IP_Routed".into()), ("NewPossibleConnectionTypes", "IP_Routed".into())]),
        "GetNATRSIPStatus" => out(vec![("NewRSIPAvailable", "0".into()), ("NewNATEnabled", "1".into())]),
        "AddPortMapping" => {
            t.add(&ask(body)?, &w.ctx)?;
            out(vec![])
        }
        "AddAnyPortMapping" if ver == 2 => {
            let p = t.add_any(&ask(body)?, &w.ctx)?;
            out(vec![("NewReservedPort", p.to_string())])
        }
        "DeletePortMapping" => {
            if !arg(body, "NewRemoteHost").unwrap_or_default().trim().is_empty() {
                return Err(NO_SUCH_ENTRY);
            }
            let p = arg(body, "NewProtocol").and_then(|p| Proto::parse(&p)).ok_or(INVALID_ARGS)?;
            t.delete(p, num(body, "NewExternalPort")?, &w.ctx)?;
            out(vec![])
        }
        "GetSpecificPortMappingEntry" => {
            let p = arg(body, "NewProtocol").and_then(|p| Proto::parse(&p)).ok_or(INVALID_ARGS)?;
            let m = t.find(p, num(body, "NewExternalPort")?).ok_or(NO_SUCH_ENTRY)?;
            out(entry(m, now))
        }
        "GetGenericPortMappingEntry" => {
            let i: usize = num(body, "NewPortMappingIndex")?;
            let m = t.maps.get(i).ok_or(ARRAY_INDEX_INVALID)?;
            let mut a = vec![("NewRemoteHost", String::new()), ("NewExternalPort", m.ext.to_string()), ("NewProtocol", m.proto.name().into())];
            a.extend(entry(m, now));
            out(a)
        }
        _ => Err(Fault(401, "Invalid Action")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PC: &str = "aa:bb:cc:00:00:10";
    const TV: &str = "aa:bb:cc:00:00:20";
    fn pc() -> Ipv4Addr { Ipv4Addr::new(192, 168, 50, 20) }
    fn none(_: Proto, _: u16) -> bool { false }
    fn ctx<'a>(mac: &'a str, ip: Ipv4Addr, taken: &'a dyn Fn(Proto, u16) -> bool) -> Ctx<'a> {
        Ctx { from_ip: ip, from_mac: mac, taken, now: 1000 }
    }
    fn ask(ext: u16, int: u16, client: &str, lease: u64) -> Ask {
        Ask { remote_host: String::new(), ext, proto: Proto::Udp, int, client: client.into(), enabled: true, desc: "Xbox".into(), lease }
    }

    #[test]
    fn a_device_opens_a_port_to_itself_only() {
        let mut t = Table::default();
        let c = ctx(PC, pc(), &none);
        assert_eq!(t.add(&ask(3074, 3074, "192.168.50.20", 3600), &c), Ok(3074));
        assert_eq!(t.maps[0].until, 4600);
        assert_eq!(t.add(&ask(3075, 3075, "192.168.50.30", 3600), &c), Err(NOT_AUTHORIZED), "another device's address");
        assert_eq!(t.add(&ask(3076, 3076, "0.0.0.0", 3600), &c), Err(NOT_AUTHORIZED));
        assert!(t.rules("eth0").contains("iifname \"eth0\" udp dport 3074 dnat ip to 192.168.50.20:3074\n"));
    }

    #[test]
    fn low_ports_taken_ports_and_remote_hosts_are_refused() {
        let mut t = Table::default();
        let taken = |p: Proto, n: u16| p == Proto::Tcp && n == 8443;
        let c = ctx(PC, pc(), &taken);
        assert_eq!(t.add(&ask(80, 8080, "192.168.50.20", 0), &c), Err(NOT_AUTHORIZED));
        assert_eq!(t.add(&ask(8080, 22, "192.168.50.20", 0), &c), Err(NOT_AUTHORIZED));
        let mut a = ask(8443, 8443, "192.168.50.20", 0);
        a.proto = Proto::Tcp;
        assert_eq!(t.add(&a, &c), Err(OTHER_MECHANISM));
        let mut r = ask(9000, 9000, "192.168.50.20", 0);
        r.remote_host = "1.2.3.4".into();
        assert_eq!(t.add(&r, &c), Err(REMOTE_WILDCARD_ONLY));
        assert!(t.maps.is_empty());
    }

    #[test]
    fn leases_are_capped_and_forever_becomes_a_day() {
        let mut t = Table::default();
        let c = ctx(PC, pc(), &none);
        t.add(&ask(5000, 5000, "192.168.50.20", 0), &c).unwrap();
        t.add(&ask(5001, 5001, "192.168.50.20", 9_999_999), &c).unwrap();
        assert!(t.maps.iter().all(|m| m.until == 1000 + MAX_LEASE));
    }

    #[test]
    fn another_device_cant_take_or_remove_a_mapping() {
        let mut t = Table::default();
        t.add(&ask(3074, 3074, "192.168.50.20", 60), &ctx(PC, pc(), &none)).unwrap();
        let tv = Ipv4Addr::new(192, 168, 50, 30);
        assert_eq!(t.add(&ask(3074, 3074, "192.168.50.30", 60), &ctx(TV, tv, &none)), Err(CONFLICT));
        assert_eq!(t.delete(Proto::Udp, 3074, &ctx(TV, tv, &none)), Err(NOT_AUTHORIZED));
        assert_eq!(t.add_any(&ask(3074, 3074, "192.168.50.30", 60), &ctx(TV, tv, &none)), Ok(3075));
        assert_eq!(t.delete(Proto::Udp, 3074, &ctx(PC, pc(), &none)), Ok(()));
        assert_eq!(t.delete(Proto::Udp, 3074, &ctx(PC, pc(), &none)), Err(NO_SUCH_ENTRY));
    }

    #[test]
    fn renewing_keeps_one_entry_and_limits_hold() {
        let mut t = Table::default();
        let c = ctx(PC, pc(), &none);
        t.add(&ask(4000, 4000, "192.168.50.20", 60), &c).unwrap();
        t.add(&ask(4000, 4001, "192.168.50.20", 120), &c).unwrap();
        assert_eq!(t.maps.len(), 1);
        assert_eq!((t.maps[0].int, t.maps[0].until), (4001, 1120));
        for p in 0..PER_DEVICE as u16 {
            let _ = t.add(&ask(10000 + p, 10000 + p, "192.168.50.20", 60), &c);
        }
        assert_eq!(t.maps.len(), PER_DEVICE);
        assert_eq!(t.add(&ask(20000, 20000, "192.168.50.20", 60), &c), Err(NO_PORTS));
    }

    #[test]
    fn prune_drops_ended_moved_blocked_and_owner_forwarded() {
        let mut t = Table::default();
        let c = ctx(PC, pc(), &none);
        for (p, l) in [(6000, 10), (6001, 600), (6002, 600), (6003, 600)] {
            t.add(&ask(p, p, "192.168.50.20", l), &c).unwrap();
        }
        let here = |_: &str| Some(pc());
        let nob = |_: &str| false;
        let fwd = |_: Proto, p: u16| p == 6003;
        assert!(t.prune(1011, &here, &nob, &fwd));
        assert_eq!(t.maps.iter().map(|m| m.ext).collect::<Vec<_>>(), vec![6001, 6002]);
        assert!(t.prune(1011, &|_| Some(Ipv4Addr::new(192, 168, 50, 99)), &nob, &none), "device moved");
        assert!(t.maps.is_empty());
        t.add(&ask(6005, 6005, "192.168.50.20", 600), &c).unwrap();
        assert!(!t.prune(1011, &|_| None, &nob, &none), "a device not placed yet keeps its mapping");
        t.maps.clear();
        t.add(&ask(6004, 6004, "192.168.50.20", 600), &c).unwrap();
        assert!(t.prune(1011, &here, &|m| m == PC, &none), "device blocked");
        assert!(t.maps.is_empty());
    }

    #[test]
    fn soap_calls_round_trip() {
        let mut t = Table::default();
        let taken = none;
        let w = World { ctx: ctx(PC, pc(), &taken), wan_ip: Some(Ipv4Addr::new(73, 1, 2, 3)), wan_up: true, up_secs: 50 };
        let body = "<?xml version=\"1.0\"?><s:Envelope><s:Body><u:AddPortMapping xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\"><NewRemoteHost></NewRemoteHost><NewExternalPort>3074</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>3074</NewInternalPort><NewInternalClient>192.168.50.20</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>Xbox &amp; Live</NewPortMappingDescription><NewLeaseDuration>0</NewLeaseDuration></u:AddPortMapping></s:Body></s:Envelope>";
        assert_eq!(soap_action("\"urn:schemas-upnp-org:service:WANIPConnection:1#AddPortMapping\""), Some((1, "AddPortMapping".into())));
        assert_eq!(soap_action("urn:schemas-upnp-org:service:WANPPPConnection:1#AddPortMapping"), None);
        call(&mut t, 1, "AddPortMapping", body, &w).unwrap();
        assert_eq!(t.maps[0].desc, "Xbox & Live");
        let ip = call(&mut t, 1, "GetExternalIPAddress", "", &w).unwrap();
        assert!(ip.contains("<NewExternalIPAddress>73.1.2.3</NewExternalIPAddress>"));
        let g = call(&mut t, 1, "GetGenericPortMappingEntry", "<NewPortMappingIndex>0</NewPortMappingIndex>", &w).unwrap();
        assert!(g.contains("<NewExternalPort>3074</NewExternalPort>") && g.contains("Xbox &amp; Live"));
        assert_eq!(call(&mut t, 1, "GetGenericPortMappingEntry", "<NewPortMappingIndex>1</NewPortMappingIndex>", &w), Err(ARRAY_INDEX_INVALID));
        assert_eq!(call(&mut t, 1, "AddAnyPortMapping", body, &w), Err(Fault(401, "Invalid Action")), "IGD 2 only");
        assert_eq!(call(&mut t, 1, "AddPortMapping", "<NewExternalPort>x</NewExternalPort>", &w), Err(INVALID_ARGS));
        assert!(fault_xml(&CONFLICT).contains("<errorCode>718</errorCode>"));
        assert_eq!(arg("<a:NewX/>", "NewX"), Some(String::new()));
    }
}
