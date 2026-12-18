use crate::locks::{mutex, read_lock, write_lock};
use super::upnp::{self, Proto, Table};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

pub const HTTP_PORT: u16 = 49152;
const SSDP: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
const MAX_CONNS: usize = 16;
const MAX_HEAD: usize = 4096;
const MAX_BODY: usize = 8192;
const REQUEST_SECS: u64 = 10;

#[derive(Clone, Default)]
pub struct Info {
    pub dir: String,
    pub wan: String,
    pub lan_ip: Option<Ipv4Addr>,
    pub prefix: u8,
    pub wan_ip: Option<Ipv4Addr>,
    pub wan_up: bool,
    pub blocked: HashSet<String>,
    pub taken: HashSet<(u8, u16)>,
    pub uuid: String,
}

static TABLE: Mutex<Option<Table>> = Mutex::new(None);
static INFO: RwLock<Option<Info>> = RwLock::new(None);
static RUN: Mutex<Option<(Arc<AtomicBool>, Ipv4Addr)>> = Mutex::new(None);
static STARTED: Mutex<u64> = Mutex::new(0);
static CONNS: AtomicUsize = AtomicUsize::new(0);

fn key(p: Proto) -> u8 {
    match p {
        Proto::Tcp => 6,
        Proto::Udp => 17,
    }
}

fn in_lan(i: &Info, a: Ipv4Addr) -> bool {
    let Some(l) = i.lan_ip else { return false };
    let m = if i.prefix == 0 { 0 } else { u32::MAX << (32 - i.prefix.min(32) as u32) };
    u32::from(a) & m == u32::from(l) & m && a != l
}

pub fn rules(uplink: &str) -> String {
    mutex(&TABLE).as_ref().map(|t| t.rules(uplink)).unwrap_or_default()
}

pub fn mappings() -> Vec<upnp::Mapping> {
    mutex(&TABLE).as_ref().map(|t| t.maps.clone()).unwrap_or_default()
}

pub fn close(id: u32) -> bool {
    mutex(&TABLE).as_mut().is_some_and(|t| t.close(id))
}

pub fn taken_ports(r: &super::cfg::RouterCfg, admin_port: u16) -> HashSet<(u8, u16)> {
    let mut t: HashSet<(u8, u16)> = [(6, 22), (6, admin_port)].into_iter().collect();
    if r.vpn.on {
        t.insert((17, r.vpn.port));
    }
    for f in &r.forwards {
        for p in f.ext_from..=f.ext_to {
            let both = matches!(f.proto, super::forwards::Proto::Both);
            if both || matches!(f.proto, super::forwards::Proto::Tcp) {
                t.insert((6, p));
            }
            if both || matches!(f.proto, super::forwards::Proto::Udp) {
                t.insert((17, p));
            }
        }
    }
    t
}

pub fn tick(mut info: Info, want: bool, addr_of: &dyn Fn(&str) -> Option<Ipv4Addr>) {
    let mut run = mutex(&RUN);
    let alive = run.as_ref().is_some_and(|(s, ip)| !s.load(Ordering::Relaxed) && Some(*ip) == info.lan_ip);
    if !want || !alive {
        if let Some((s, _)) = run.take() {
            s.store(true, Ordering::Relaxed);
        }
    }
    if !want {
        if mutex(&TABLE).take().is_some_and(|t| !t.maps.is_empty()) {
            super::forwards::changed();
        }
        *write_lock(&INFO) = None;
        return;
    }
    info.uuid = uuid(&info.dir);
    let lan_ip = info.lan_ip;
    *write_lock(&INFO) = Some(info.clone());
    let now = super::dhcpd::now();
    {
        let mut t = mutex(&TABLE);
        let t = t.get_or_insert_with(Table::default);
        let taken = |p: Proto, n: u16| info.taken.contains(&(key(p), n));
        if t.prune(now, addr_of, &|m| info.blocked.contains(m), &taken) {
            super::forwards::changed();
        }
    }
    if run.is_none() {
        let Some(ip) = lan_ip else { return };
        let stop = Arc::new(AtomicBool::new(false));
        match start(ip, stop.clone()) {
            Ok(()) => {
                *mutex(&STARTED) = now;
                *run = Some((stop, ip));
            }
            Err(e) => {
                stop.store(true, Ordering::Relaxed);
                eprintln!("UPnP: {e}");
            }
        }
    }
}

fn uuid(dir: &str) -> String {
    let p = format!("{dir}/upnp-uuid");
    if let Ok(t) = std::fs::read_to_string(&p) {
        let t = t.trim();
        if t.len() == 36 && t.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
            return t.to_string();
        }
    }
    let mut b = [0u8; 16];
    let _ = getrandom::getrandom(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    let u = format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32]);
    let _ = crate::safefile::write(&p, u.as_bytes(), true, false);
    u
}

fn start(ip: Ipv4Addr, stop: Arc<AtomicBool>) -> Result<(), String> {
    let http = TcpListener::bind(SocketAddrV4::new(ip, HTTP_PORT)).map_err(|e| format!("can't listen on {ip}:{HTTP_PORT}: {e}"))?;
    http.set_nonblocking(true).map_err(|e| e.to_string())?;
    let ssdp = crate::dhcp::socket_port(crate::bridge::NAME, 1900)?;
    ssdp.join_multicast_v4(&SSDP, &ip).map_err(|e| format!("can't join SSDP multicast: {e}"))?;
    let _ = ssdp.set_multicast_ttl_v4(2);
    ssdp.set_read_timeout(Some(Duration::from_secs(1))).map_err(|e| e.to_string())?;
    let st = stop.clone();
    std::thread::spawn(move || serve_ssdp(ssdp, ip, st));
    std::thread::spawn(move || serve_http(http, stop));
    Ok(())
}

const TYPES: [(&str, u8); 8] = [
    ("urn:schemas-upnp-org:device:InternetGatewayDevice:1", 1),
    ("urn:schemas-upnp-org:device:WANDevice:1", 1),
    ("urn:schemas-upnp-org:device:WANConnectionDevice:1", 1),
    ("urn:schemas-upnp-org:service:WANIPConnection:1", 1),
    ("urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1", 1),
    ("urn:schemas-upnp-org:device:InternetGatewayDevice:2", 2),
    ("urn:schemas-upnp-org:device:WANDevice:2", 2),
    ("urn:schemas-upnp-org:service:WANIPConnection:2", 2),
];

fn udn(uuid: &str, v: u8) -> String {
    format!("uuid:{}{}", &uuid[..35], if v == 1 { '1' } else { '2' })
}

pub fn answers(st: &str, uuid: &str) -> Vec<(String, String, u8)> {
    let mut out = vec![];
    for v in [1u8, 2] {
        let u = udn(uuid, v);
        match st {
            "ssdp:all" => {
                out.push(("upnp:rootdevice".into(), format!("{u}::upnp:rootdevice"), v));
                out.extend(TYPES.iter().filter(|t| t.1 == v).map(|(t, _)| (t.to_string(), format!("{u}::{t}"), v)));
            }
            "upnp:rootdevice" => out.push((st.into(), format!("{u}::upnp:rootdevice"), v)),
            s if s == u => out.push((s.into(), u.clone(), v)),
            s => out.extend(TYPES.iter().filter(|t| t.1 == v && t.0 == s).map(|(t, _)| (t.to_string(), format!("{u}::{t}"), v))),
        }
    }
    out
}

fn header<'a>(msg: &'a str, name: &str) -> Option<&'a str> {
    msg.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case(name)).map(|(_, v)| v.trim()))
}

fn serve_ssdp(sock: UdpSocket, ip: Ipv4Addr, stop: Arc<AtomicBool>) {
    let mut buf = [0u8; 1500];
    let mut last_notify = std::time::Instant::now() - Duration::from_secs(3600);
    while !stop.load(Ordering::Relaxed) {
        let Some(info) = read_lock(&INFO).clone() else { break };
        if last_notify.elapsed() > Duration::from_secs(600) {
            for (nt, usn, v) in answers("ssdp:all", &info.uuid) {
                let m = format!("NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nCACHE-CONTROL: max-age=1800\r\nLOCATION: http://{ip}:{HTTP_PORT}/rootDesc{v}.xml\r\nNT: {nt}\r\nNTS: ssdp:alive\r\nSERVER: Linux UPnP/1.1 FoilGateway/1\r\nUSN: {usn}\r\n\r\n");
                let _ = sock.send_to(m.as_bytes(), SocketAddrV4::new(SSDP, 1900));
            }
            last_notify = std::time::Instant::now();
        }
        let Ok((n, from)) = sock.recv_from(&mut buf) else { continue };
        let std::net::SocketAddr::V4(from) = from else { continue };
        if !in_lan(&info, *from.ip()) {
            continue;
        }
        let msg = String::from_utf8_lossy(&buf[..n]);
        if !msg.starts_with("M-SEARCH * HTTP/1.1") || header(&msg, "MAN").map(|m| m.trim_matches('"')) != Some("ssdp:discover") {
            continue;
        }
        let Some(st) = header(&msg, "ST") else { continue };
        for (st, usn, v) in answers(st, &info.uuid).into_iter().take(20) {
            let m = format!("HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nEXT:\r\nLOCATION: http://{ip}:{HTTP_PORT}/rootDesc{v}.xml\r\nSERVER: Linux UPnP/1.1 FoilGateway/1\r\nST: {st}\r\nUSN: {usn}\r\n\r\n");
            let _ = sock.send_to(m.as_bytes(), from);
        }
    }
    if let Some(info) = read_lock(&INFO).clone() {
        for (nt, usn, _) in answers("ssdp:all", &info.uuid) {
            let m = format!("NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nNT: {nt}\r\nNTS: ssdp:byebye\r\nUSN: {usn}\r\n\r\n");
            let _ = sock.send_to(m.as_bytes(), SocketAddrV4::new(SSDP, 1900));
        }
    }
}

fn serve_http(l: TcpListener, stop: Arc<AtomicBool>) {
    while !stop.load(Ordering::Relaxed) {
        match l.accept() {
            Ok((s, _)) => {
                if CONNS.fetch_add(1, Ordering::SeqCst) >= MAX_CONNS {
                    CONNS.fetch_sub(1, Ordering::SeqCst);
                    continue;
                }
                std::thread::spawn(move || {
                    let _ = one(s);
                    CONNS.fetch_sub(1, Ordering::SeqCst);
                });
            }
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    }
}

fn reply(s: &mut TcpStream, code: &str, body: &str) -> std::io::Result<()> {
    write!(s, "HTTP/1.1 {code}\r\nCONTENT-TYPE: text/xml; charset=\"utf-8\"\r\nCONTENT-LENGTH: {}\r\nCONNECTION: close\r\nSERVER: Linux UPnP/1.1 FoilGateway/1\r\nEXT:\r\n\r\n{body}", body.len())
}

fn read_before(s: &mut TcpStream, buf: &mut [u8], deadline: Instant) -> std::io::Result<usize> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "request took too long"));
    }
    s.set_read_timeout(Some(left.min(Duration::from_secs(5))))?;
    s.read(buf)
}

fn one(mut s: TcpStream) -> std::io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(REQUEST_SECS);
    s.set_write_timeout(Some(Duration::from_secs(5)))?;
    let Some(info) = read_lock(&INFO).clone() else { return Ok(()) };
    let std::net::SocketAddr::V4(peer) = s.peer_addr()? else { return Ok(()) };
    if !in_lan(&info, *peer.ip()) {
        return Ok(());
    }
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    let head_end = loop {
        let n = read_before(&mut s, &mut chunk, deadline)?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if buf.len() > MAX_HEAD {
            return reply(&mut s, "431 Request Header Fields Too Large", "");
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut first = head.lines().next().unwrap_or("").split_whitespace();
    let (method, path) = (first.next().unwrap_or(""), first.next().unwrap_or(""));
    let len: usize = header(&head, "CONTENT-LENGTH").and_then(|v| v.parse().ok()).unwrap_or(0);
    if len > MAX_BODY {
        return reply(&mut s, "413 Payload Too Large", "");
    }
    while buf.len() < head_end + len {
        let n = read_before(&mut s, &mut chunk, deadline)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = String::from_utf8_lossy(&buf[head_end..(head_end + len).min(buf.len())]).to_string();
    let lan = info.lan_ip.unwrap_or(Ipv4Addr::UNSPECIFIED);
    match (method, path) {
        ("GET", "/rootDesc1.xml") => reply(&mut s, "200 OK", &root_desc(1, &info.uuid, lan)),
        ("GET", "/rootDesc2.xml") => reply(&mut s, "200 OK", &root_desc(2, &info.uuid, lan)),
        ("GET", "/WANIPCn1.xml") => reply(&mut s, "200 OK", &scpd(1)),
        ("GET", "/WANIPCn2.xml") => reply(&mut s, "200 OK", &scpd(2)),
        ("GET", "/WANCfg.xml") => reply(&mut s, "200 OK", WANCFG_SCPD),
        ("POST", "/ctl/IPConn") => {
            let (code, out) = control(&info, *peer.ip(), header(&head, "SOAPACTION").unwrap_or(""), &body);
            reply(&mut s, code, &out)
        }
        ("POST", "/ctl/CommonIfCfg") => {
            let act = header(&head, "SOAPACTION").unwrap_or("").trim_matches('"').rsplit('#').next().unwrap_or("").to_string();
            if act == "GetCommonLinkProperties" {
                let out = format!("<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:GetCommonLinkPropertiesResponse xmlns:u=\"urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1\"><NewWANAccessType>Ethernet</NewWANAccessType><NewLayer1UpstreamMaxBitRate>0</NewLayer1UpstreamMaxBitRate><NewLayer1DownstreamMaxBitRate>0</NewLayer1DownstreamMaxBitRate><NewPhysicalLinkStatus>{}</NewPhysicalLinkStatus></u:GetCommonLinkPropertiesResponse></s:Body></s:Envelope>\r\n", if info.wan_up { "Up" } else { "Down" });
                reply(&mut s, "200 OK", &out)
            } else {
                reply(&mut s, "500 Internal Server Error", &upnp::fault_xml(&upnp::Fault(401, "Invalid Action")))
            }
        }
        _ => reply(&mut s, "404 Not Found", ""),
    }
}

fn control(info: &Info, from: Ipv4Addr, soap: &str, body: &str) -> (&'static str, String) {
    let err = |f: upnp::Fault| ("500 Internal Server Error", upnp::fault_xml(&f));
    let Some((ver, action)) = upnp::soap_action(soap) else { return err(upnp::Fault(401, "Invalid Action")) };
    let mac = crate::net::neighbours().into_iter().find(|n| n.ip == from.to_string() && n.dev == crate::bridge::NAME).map(|n| n.mac.to_lowercase());
    let Some(mac) = mac else { return err(upnp::NOT_AUTHORIZED) };
    if info.blocked.contains(&mac) {
        return err(upnp::NOT_AUTHORIZED);
    }
    let taken = |p: Proto, n: u16| info.taken.contains(&(key(p), n));
    let now = super::dhcpd::now();
    let w = upnp::World { ctx: upnp::Ctx { from_ip: from, from_mac: &mac, taken: &taken, now }, wan_ip: info.wan_ip, wan_up: info.wan_up, up_secs: now.saturating_sub(*mutex(&STARTED)) };
    let changed;
    let res = {
        let mut g = mutex(&TABLE);
        let Some(t) = g.as_mut() else { return err(upnp::NOT_AUTHORIZED) };
        let before = t.maps.clone();
        let res = upnp::call(t, ver, &action, body, &w);
        changed = t.maps != before;
        res
    };
    if changed {
        let r = super::cfg::load(&info.dir);
        if let Err(e) = super::run::sync_forwards(&info.dir, &info.wan, &r) {
            eprintln!("UPnP: {e}");
        }
    }
    match res {
        Ok(x) => ("200 OK", x),
        Err(f) => err(f),
    }
}

fn root_desc(v: u8, uuid: &str, lan: Ipv4Addr) -> String {
    let u = udn(uuid, v);
    let cfg = if v == 1 { "<serviceList><service><serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType><serviceId>urn:upnp-org:serviceId:WANCommonIFC1</serviceId><SCPDURL>/WANCfg.xml</SCPDURL><controlURL>/ctl/CommonIfCfg</controlURL><eventSubURL>/evt/CommonIfCfg</eventSubURL></service></serviceList>" } else { "" };
    format!("<?xml version=\"1.0\"?>\r\n<root xmlns=\"urn:schemas-upnp-org:device-1-0\"><specVersion><major>1</major><minor>{minor}</minor></specVersion><device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:{v}</deviceType><friendlyName>Foil Gateway</friendlyName><manufacturer>Foil Gateway Network</manufacturer><modelName>Foil Gateway</modelName><UDN>{u}</UDN><presentationURL>https://{lan}/</presentationURL><deviceList><device><deviceType>urn:schemas-upnp-org:device:WANDevice:{v}</deviceType><friendlyName>WAN</friendlyName><manufacturer>Foil Gateway Network</manufacturer><modelName>Foil Gateway</modelName><UDN>{u}-w</UDN>{cfg}<deviceList><device><deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:{v}</deviceType><friendlyName>WAN connection</friendlyName><manufacturer>Foil Gateway Network</manufacturer><modelName>Foil Gateway</modelName><UDN>{u}-c</UDN><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:{v}</serviceType><serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId><SCPDURL>/WANIPCn{v}.xml</SCPDURL><controlURL>/ctl/IPConn</controlURL><eventSubURL>/evt/IPConn</eventSubURL></service></serviceList></device></deviceList></device></deviceList></device></root>\r\n", minor = if v == 1 { 0 } else { 1 })
}

fn scpd(v: u8) -> String {
    let a = |name: &str, args: &[(&str, &str, &str)]| -> String {
        let al: String = args.iter().map(|(n, d, s)| format!("<argument><name>{n}</name><direction>{d}</direction><relatedStateVariable>{s}</relatedStateVariable></argument>")).collect();
        format!("<action><name>{name}</name><argumentList>{al}</argumentList></action>")
    };
    let map_in = [("NewRemoteHost", "in", "RemoteHost"), ("NewExternalPort", "in", "ExternalPort"), ("NewProtocol", "in", "PortMappingProtocol"), ("NewInternalPort", "in", "InternalPort"), ("NewInternalClient", "in", "InternalClient"), ("NewEnabled", "in", "PortMappingEnabled"), ("NewPortMappingDescription", "in", "PortMappingDescription"), ("NewLeaseDuration", "in", "PortMappingLeaseDuration")];
    let entry_out = [("NewInternalPort", "out", "InternalPort"), ("NewInternalClient", "out", "InternalClient"), ("NewEnabled", "out", "PortMappingEnabled"), ("NewPortMappingDescription", "out", "PortMappingDescription"), ("NewLeaseDuration", "out", "PortMappingLeaseDuration")];
    let mut acts = String::new();
    acts += &a("GetExternalIPAddress", &[("NewExternalIPAddress", "out", "ExternalIPAddress")]);
    acts += &a("GetStatusInfo", &[("NewConnectionStatus", "out", "ConnectionStatus"), ("NewLastConnectionError", "out", "LastConnectionError"), ("NewUptime", "out", "Uptime")]);
    acts += &a("GetConnectionTypeInfo", &[("NewConnectionType", "out", "ConnectionType"), ("NewPossibleConnectionTypes", "out", "PossibleConnectionTypes")]);
    acts += &a("GetNATRSIPStatus", &[("NewRSIPAvailable", "out", "RSIPAvailable"), ("NewNATEnabled", "out", "NATEnabled")]);
    acts += &a("AddPortMapping", &map_in);
    if v == 2 {
        let mut any: Vec<(&str, &str, &str)> = map_in.to_vec();
        any.push(("NewReservedPort", "out", "ExternalPort"));
        acts += &a("AddAnyPortMapping", &any);
    }
    acts += &a("DeletePortMapping", &[("NewRemoteHost", "in", "RemoteHost"), ("NewExternalPort", "in", "ExternalPort"), ("NewProtocol", "in", "PortMappingProtocol")]);
    let mut spec = vec![("NewRemoteHost", "in", "RemoteHost"), ("NewExternalPort", "in", "ExternalPort"), ("NewProtocol", "in", "PortMappingProtocol")];
    spec.extend(entry_out);
    acts += &a("GetSpecificPortMappingEntry", &spec);
    let mut gen = vec![("NewPortMappingIndex", "in", "PortMappingNumberOfEntries"), ("NewRemoteHost", "out", "RemoteHost"), ("NewExternalPort", "out", "ExternalPort"), ("NewProtocol", "out", "PortMappingProtocol")];
    gen.extend(entry_out);
    acts += &a("GetGenericPortMappingEntry", &gen);
    let sv = |n: &str, t: &str| format!("<stateVariable sendEvents=\"no\"><name>{n}</name><dataType>{t}</dataType></stateVariable>");
    let mut vars = String::new();
    for (n, t) in [("ExternalIPAddress", "string"), ("ConnectionStatus", "string"), ("LastConnectionError", "string"), ("Uptime", "ui4"), ("ConnectionType", "string"), ("PossibleConnectionTypes", "string"), ("RSIPAvailable", "boolean"), ("NATEnabled", "boolean"), ("RemoteHost", "string"), ("ExternalPort", "ui2"), ("PortMappingProtocol", "string"), ("InternalPort", "ui2"), ("InternalClient", "string"), ("PortMappingEnabled", "boolean"), ("PortMappingDescription", "string"), ("PortMappingLeaseDuration", "ui4"), ("PortMappingNumberOfEntries", "ui2")] {
        vars += &sv(n, t);
    }
    format!("<?xml version=\"1.0\"?>\r\n<scpd xmlns=\"urn:schemas-upnp-org:service-1-0\"><specVersion><major>1</major><minor>0</minor></specVersion><actionList>{acts}</actionList><serviceStateTable>{vars}</serviceStateTable></scpd>\r\n")
}

const WANCFG_SCPD: &str = "<?xml version=\"1.0\"?>\r\n<scpd xmlns=\"urn:schemas-upnp-org:service-1-0\"><specVersion><major>1</major><minor>0</minor></specVersion><actionList><action><name>GetCommonLinkProperties</name><argumentList><argument><name>NewWANAccessType</name><direction>out</direction><relatedStateVariable>WANAccessType</relatedStateVariable></argument><argument><name>NewLayer1UpstreamMaxBitRate</name><direction>out</direction><relatedStateVariable>Layer1UpstreamMaxBitRate</relatedStateVariable></argument><argument><name>NewLayer1DownstreamMaxBitRate</name><direction>out</direction><relatedStateVariable>Layer1DownstreamMaxBitRate</relatedStateVariable></argument><argument><name>NewPhysicalLinkStatus</name><direction>out</direction><relatedStateVariable>PhysicalLinkStatus</relatedStateVariable></argument></argumentList></action></actionList><serviceStateTable><stateVariable sendEvents=\"no\"><name>WANAccessType</name><dataType>string</dataType></stateVariable><stateVariable sendEvents=\"no\"><name>Layer1UpstreamMaxBitRate</name><dataType>ui4</dataType></stateVariable><stateVariable sendEvents=\"no\"><name>Layer1DownstreamMaxBitRate</name><dataType>ui4</dataType></stateVariable><stateVariable sendEvents=\"yes\"><name>PhysicalLinkStatus</name><dataType>string</dataType></stateVariable></serviceStateTable></scpd>\r\n";

#[cfg(test)]
mod tests {
    use super::*;
    const U: &str = "0123abcd-0000-4000-8000-00000000000a";

    #[test]
    fn searches_get_the_right_description() {
        let a = answers("urn:schemas-upnp-org:device:InternetGatewayDevice:1", U);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].2, 1);
        let b = answers("urn:schemas-upnp-org:service:WANIPConnection:2", U);
        assert_eq!((b.len(), b[0].2), (1, 2));
        assert_eq!(answers("upnp:rootdevice", U).len(), 2);
        assert!(answers("urn:schemas-upnp-org:device:MediaServer:1", U).is_empty());
        assert_ne!(udn(U, 1), udn(U, 2));
        assert!(answers("ssdp:all", U).len() >= 10);
    }

    #[test]
    fn descriptions_name_the_control_page() {
        let d = root_desc(2, U, Ipv4Addr::new(192, 168, 50, 1));
        assert!(d.contains("InternetGatewayDevice:2") && d.contains("WANIPConnection:2") && d.contains("<controlURL>/ctl/IPConn</controlURL>"));
        assert!(scpd(2).contains("AddAnyPortMapping") && !scpd(1).contains("AddAnyPortMapping"));
    }

    #[test]
    fn a_client_that_trickles_bytes_is_cut_off_at_the_request_deadline() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            let mut c = TcpStream::connect(addr).unwrap();
            for _ in 0..40 {
                if c.write_all(b"G").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let (mut s, _) = l.accept().unwrap();
        let deadline = Instant::now() + Duration::from_millis(400);
        let mut chunk = [0u8; 16];
        let mut got = 0;
        let end = loop {
            match read_before(&mut s, &mut chunk, deadline) {
                Ok(0) => break None,
                Ok(n) => got += n,
                Err(e) => break Some(e.kind()),
            }
        };
        assert_eq!(end, Some(std::io::ErrorKind::TimedOut), "a slow sender must not hold a connection slot past the deadline");
        assert!(got >= 1 && got < 40);
        drop(s);
        t.join().unwrap();
    }

    #[test]
    fn only_the_lan_subnet_counts() {
        let i = Info { lan_ip: Some(Ipv4Addr::new(192, 168, 50, 1)), prefix: 24, ..Default::default() };
        assert!(in_lan(&i, Ipv4Addr::new(192, 168, 50, 20)));
        assert!(!in_lan(&i, Ipv4Addr::new(192, 168, 50, 1)));
        assert!(!in_lan(&i, Ipv4Addr::new(10, 0, 0, 5)));
    }
}
