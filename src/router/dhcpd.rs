use super::cfg::Lan;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddrV4};

const COOKIE: [u8; 4] = [99, 130, 83, 99];
pub const LEASES: &str = "leases.json";
const OFFER_SECS: u64 = 60;
const DECLINE_SECS: u64 = 600;

pub const DISCOVER: u8 = 1;
pub const OFFER: u8 = 2;
pub const REQUEST: u8 = 3;
pub const DECLINE: u8 = 4;
pub const ACK: u8 = 5;
pub const NAK: u8 = 6;
pub const RELEASE: u8 = 7;
pub const INFORM: u8 = 8;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Lease {
    pub ip: Ipv4Addr,
    pub until: u64,
    #[serde(default)]
    pub offered: bool,
    #[serde(default)]
    pub host: String,
}

#[derive(Clone, Debug)]
pub struct Plan {
    pub us: Ipv4Addr,
    pub prefix_len: u8,
    pub start: Ipv4Addr,
    pub end: Ipv4Addr,
    pub lease_secs: u32,
    pub dns: Vec<Ipv4Addr>,
    pub reserved: BTreeMap<[u8; 6], Ipv4Addr>,
    pub unicast: std::collections::BTreeSet<[u8; 6]>,
}

impl Plan {
    pub fn from_lan(l: &Lan, dns: Vec<Ipv4Addr>) -> Plan {
        let reserved = l.reservations.iter().filter_map(|(m, a)| Some((crate::dhcp::mac_bytes(m)?, *a))).collect();
        Plan { us: l.lan_ip, prefix_len: l.prefix_len, start: l.start, end: l.end, lease_secs: l.lease_secs, dns, reserved, unicast: Default::default() }
    }
    fn mask(&self) -> u32 {
        super::cfg::mask(self.prefix_len)
    }
    fn inside(&self, a: Ipv4Addr) -> bool {
        let (m, v, us) = (self.mask(), u32::from(a), u32::from(self.us));
        v & m == us & m && v != us & m && v != (us & m) | !m && a != self.us
    }
    fn in_range(&self, a: Ipv4Addr) -> bool {
        (u32::from(self.start)..=u32::from(self.end)).contains(&u32::from(a))
    }
}

#[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Pool {
    pub leases: BTreeMap<String, Lease>,
    #[serde(default)]
    pub declined: BTreeMap<Ipv4Addr, u64>,
}

pub fn mac_text(m: &[u8; 6]) -> String {
    m.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

#[derive(Debug, PartialEq)]
pub struct Msg {
    pub kind: u8,
    pub xid: u32,
    pub flags: u16,
    pub ciaddr: Ipv4Addr,
    pub giaddr: Ipv4Addr,
    pub mac: [u8; 6],
    pub requested: Option<Ipv4Addr>,
    pub server: Option<Ipv4Addr>,
    pub host: String,
    pub raw_head: Vec<u8>,
}

pub fn clean_host(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '.').take(63).collect()
}

pub fn parse(b: &[u8]) -> Option<Msg> {
    if b.len() < 240 || b[0] != 1 || b[1] != 1 || b[2] != 6 || b[236..240] != COOKIE {
        return None;
    }
    let v4 = |i: usize| Ipv4Addr::new(b[i], b[i + 1], b[i + 2], b[i + 3]);
    let mut m = Msg {
        xid: u32::from_be_bytes(b[4..8].try_into().ok()?),
        flags: u16::from_be_bytes([b[10], b[11]]),
        ciaddr: v4(12),
        giaddr: v4(24),
        mac: b[28..34].try_into().ok()?,
        raw_head: b[..236].to_vec(),
        kind: 0,
        requested: None,
        server: None,
        host: String::new(),
    };
    let mut i = 240;
    while i < b.len() && b[i] != 255 {
        if b[i] == 0 {
            i += 1;
            continue;
        }
        let len = *b.get(i + 1)? as usize;
        let v = b.get(i + 2..i + 2 + len)?;
        match (b[i], len) {
            (53, 1) => m.kind = v[0],
            (50, 4) => m.requested = Some(Ipv4Addr::new(v[0], v[1], v[2], v[3])),
            (54, 4) => m.server = Some(Ipv4Addr::new(v[0], v[1], v[2], v[3])),
            (12, _) => m.host = clean_host(&String::from_utf8_lossy(v)),
            _ => {}
        }
        i += 2 + len;
    }
    (m.kind != 0).then_some(m)
}

#[derive(Debug, PartialEq)]
pub enum Reply {
    None,
    Offer(Ipv4Addr),
    Ack(Ipv4Addr),
    Inform,
    Nak,
}

impl Pool {
    pub fn load(dir: &str) -> Pool {
        Pool::load_from(dir, LEASES)
    }
    pub fn load_from(dir: &str, file: &str) -> Pool {
        std::fs::read_to_string(format!("{dir}/{file}")).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
    }

    pub fn save(&self, dir: &str) -> Result<(), String> {
        self.save_to(dir, LEASES)
    }
    pub fn save_to(&self, dir: &str, file: &str) -> Result<(), String> {
        let t = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        crate::safefile::write(&format!("{dir}/{file}"), &t, true, false).map_err(|e| e.to_string())
    }

    fn taken(&self, plan: &Plan, a: Ipv4Addr, mac: &[u8; 6], now: u64) -> bool {
        let me = mac_text(mac);
        plan.reserved.iter().any(|(m, r)| *r == a && m != mac)
            || self.leases.iter().any(|(m, l)| l.ip == a && *m != me && l.until > now)
            || self.declined.get(&a).is_some_and(|t| *t > now)
            || a == plan.us
    }

    pub fn pick(&self, plan: &Plan, mac: &[u8; 6], asked: Option<Ipv4Addr>, now: u64) -> Option<Ipv4Addr> {
        if let Some(r) = plan.reserved.get(mac) {
            return Some(*r);
        }
        let ok = |a: Ipv4Addr| plan.in_range(a) && !self.taken(plan, a, mac, now);
        if let Some(l) = self.leases.get(&mac_text(mac)) {
            if ok(l.ip) {
                return Some(l.ip);
            }
        }
        if let Some(a) = asked.filter(|a| ok(*a)) {
            return Some(a);
        }
        let last_used = |a: Ipv4Addr| self.leases.values().filter(|l| l.ip == a).map(|l| l.until).max();
        (u32::from(plan.start)..=u32::from(plan.end)).map(Ipv4Addr::from).filter(|a| ok(*a)).min_by_key(|a| last_used(*a).map_or((0, 0), |t| (1, t)))
    }

    fn hold(&mut self, mac: &[u8; 6], ip: Ipv4Addr, until: u64, offered: bool, host: &str) {
        let e = self.leases.entry(mac_text(mac)).or_insert(Lease { ip, until, offered, host: String::new() });
        e.ip = ip;
        e.until = until;
        e.offered = offered;
        if !host.is_empty() {
            e.host = host.to_string();
        }
    }

    pub fn handle(&mut self, plan: &Plan, m: &Msg, now: u64) -> Reply {
        let me = mac_text(&m.mac);
        match m.kind {
            DISCOVER => match self.pick(plan, &m.mac, m.requested, now) {
                Some(a) => {
                    let keep = self.leases.get(&me).filter(|l| l.ip == a && !l.offered).map(|l| l.until).unwrap_or(0);
                    if keep > now {
                        Reply::Offer(a)
                    } else {
                        self.hold(&m.mac, a, now + OFFER_SECS, true, &m.host);
                        Reply::Offer(a)
                    }
                }
                None => Reply::None,
            },
            REQUEST => {
                if m.server.is_some_and(|s| s != plan.us) {
                    if self.leases.get(&me).is_some_and(|l| l.offered) {
                        self.leases.remove(&me);
                    }
                    return Reply::None;
                }
                let want = match m.requested {
                    Some(a) => a,
                    None if !m.ciaddr.is_unspecified() => m.ciaddr,
                    None => return Reply::Nak,
                };
                if !plan.inside(want) {
                    return Reply::Nak;
                }
                let right = match plan.reserved.get(&m.mac) {
                    Some(r) => *r == want,
                    None => plan.in_range(want) && !self.taken(plan, want, &m.mac, now),
                };
                if !right {
                    return Reply::Nak;
                }
                self.hold(&m.mac, want, now + plan.lease_secs as u64, false, &m.host);
                Reply::Ack(want)
            }
            DECLINE => {
                if let Some(a) = m.requested.filter(|a| plan.inside(*a)) {
                    self.declined.insert(a, now + DECLINE_SECS);
                    if self.leases.get(&me).is_some_and(|l| l.ip == a) {
                        self.leases.remove(&me);
                    }
                }
                Reply::None
            }
            RELEASE => {
                if let Some(l) = self.leases.get_mut(&me).filter(|l| l.ip == m.ciaddr) {
                    l.until = now.min(l.until);
                    l.offered = false;
                }
                Reply::None
            }
            INFORM if plan.inside(m.ciaddr) => Reply::Inform,
            _ => Reply::None,
        }
    }

    pub fn tidy(&mut self, plan: &Plan, now: u64) {
        self.declined.retain(|_, t| *t > now);
        self.leases.retain(|_, l| !(l.offered && l.until <= now));
        let room = (u32::from(plan.end) - u32::from(plan.start) + 1) as usize;
        while self.leases.len() > room * 2 {
            let Some(old) = self.leases.iter().filter(|(_, l)| l.until <= now).min_by_key(|(_, l)| l.until).map(|(m, _)| m.clone()) else { break };
            self.leases.remove(&old);
        }
    }
}

pub fn build(plan: &Plan, m: &Msg, r: &Reply) -> Option<Vec<u8>> {
    let (kind, yi) = match r {
        Reply::None => return None,
        Reply::Offer(a) => (OFFER, *a),
        Reply::Ack(a) => (ACK, *a),
        Reply::Inform => (ACK, Ipv4Addr::UNSPECIFIED),
        Reply::Nak => (NAK, Ipv4Addr::UNSPECIFIED),
    };
    let mut p = m.raw_head.clone();
    p[0] = 2;
    p[3] = 0;
    p[8..10].fill(0);
    if !matches!(r, Reply::Inform) {
        p[12..16].fill(0);
    }
    p[16..20].copy_from_slice(&yi.octets());
    p[20..24].copy_from_slice(&if kind == NAK { [0; 4] } else { plan.us.octets() });
    p[44..236].fill(0);
    p.extend_from_slice(&COOKIE);
    p.extend_from_slice(&[53, 1, kind, 54, 4]);
    p.extend_from_slice(&plan.us.octets());
    if kind != NAK {
        let mask = plan.mask();
        p.extend_from_slice(&[1, 4]);
        p.extend_from_slice(&mask.to_be_bytes());
        p.extend_from_slice(&[3, 4]);
        p.extend_from_slice(&plan.us.octets());
        p.extend_from_slice(&[28, 4]);
        p.extend_from_slice(&(u32::from(plan.us) | !mask).to_be_bytes());
        let dns: Vec<u8> = plan.dns.iter().take(8).flat_map(|d| d.octets()).collect();
        if !dns.is_empty() {
            p.extend_from_slice(&[6, dns.len() as u8]);
            p.extend_from_slice(&dns);
        }
        if !matches!(r, Reply::Inform) {
            let t = plan.lease_secs;
            for (code, v) in [(51u8, t), (58, t / 2), (59, t / 8 * 7)] {
                p.extend_from_slice(&[code, 4]);
                p.extend_from_slice(&v.to_be_bytes());
            }
        }
    } else {
        let msg = b"address not available";
        p.extend_from_slice(&[56, msg.len() as u8]);
        p.extend_from_slice(msg);
    }
    p.push(255);
    if p.len() < 300 {
        p.resize(300, 0);
    }
    Some(p)
}

pub fn dest(m: &Msg, r: &Reply) -> SocketAddrV4 {
    if !matches!(r, Reply::Nak) && !m.ciaddr.is_unspecified() {
        SocketAddrV4::new(m.ciaddr, 68)
    } else {
        SocketAddrV4::new(Ipv4Addr::BROADCAST, 68)
    }
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn udp_broadcast_packet(src: Ipv4Addr, body: &[u8]) -> Vec<u8> {
    let ulen = 8 + body.len();
    let tlen = 20 + ulen;
    let mut v = Vec::with_capacity(tlen);
    v.extend_from_slice(&[0x45, 0, (tlen >> 8) as u8, tlen as u8, 0, 0, 0, 0, 64, 17, 0, 0]);
    v.extend_from_slice(&src.octets());
    v.extend_from_slice(&[255, 255, 255, 255]);
    let ck = !fold(sum16(&v[..20]));
    v[10..12].copy_from_slice(&ck.to_be_bytes());
    v.extend_from_slice(&67u16.to_be_bytes());
    v.extend_from_slice(&68u16.to_be_bytes());
    v.extend_from_slice(&(ulen as u16).to_be_bytes());
    v.extend_from_slice(&[0, 0]);
    v.extend_from_slice(body);
    let mut pseudo = Vec::with_capacity(12);
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&[255, 255, 255, 255, 0, 17]);
    pseudo.extend_from_slice(&(ulen as u16).to_be_bytes());
    let mut ck = !fold(sum16(&pseudo) + sum16(&v[20..]));
    if ck == 0 {
        ck = 0xffff;
    }
    v[26..28].copy_from_slice(&ck.to_be_bytes());
    v
}

fn sum16(b: &[u8]) -> u32 {
    b.chunks(2).map(|c| u32::from(c[0]) << 8 | u32::from(*c.get(1).unwrap_or(&0))).sum()
}

fn fold(mut s: u32) -> u16 {
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    s as u16
}

fn send_to_mac(iface: &str, mac: [u8; 6], src: Ipv4Addr, body: &[u8]) -> Result<(), String> {
    let pkt = udp_broadcast_packet(src, body);
    let name = std::ffi::CString::new(iface).map_err(|_| "bad interface name".to_string())?;
    unsafe {
        let idx = libc::if_nametoindex(name.as_ptr());
        if idx == 0 {
            return Err("no such interface".into());
        }
        let proto = (libc::ETH_P_IP as u16).to_be();
        let fd = libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, proto as libc::c_int);
        if fd < 0 {
            return Err("can't open a packet socket".into());
        }
        let mut sa: libc::sockaddr_ll = std::mem::zeroed();
        sa.sll_family = libc::AF_PACKET as u16;
        sa.sll_protocol = proto;
        sa.sll_ifindex = idx as i32;
        sa.sll_halen = 6;
        sa.sll_addr[..6].copy_from_slice(&mac);
        let n = libc::sendto(fd, pkt.as_ptr() as *const libc::c_void, pkt.len(), 0, &sa as *const _ as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t);
        libc::close(fd);
        if n < 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
    }
    Ok(())
}

fn send_from(sock: &std::net::UdpSocket, src: Ipv4Addr, to: SocketAddrV4, body: &[u8]) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    unsafe {
        let mut dst: libc::sockaddr_in = std::mem::zeroed();
        dst.sin_family = libc::AF_INET as libc::sa_family_t;
        dst.sin_port = to.port().to_be();
        dst.sin_addr.s_addr = u32::from(*to.ip()).to_be();
        let mut iov = libc::iovec { iov_base: body.as_ptr() as *mut libc::c_void, iov_len: body.len() };
        let space = libc::CMSG_SPACE(std::mem::size_of::<libc::in_pktinfo>() as u32) as usize;
        let mut ctl = vec![0u8; space];
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_name = &mut dst as *mut _ as *mut libc::c_void;
        msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ctl.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = space as _;
        let c = libc::CMSG_FIRSTHDR(&msg);
        (*c).cmsg_level = libc::IPPROTO_IP;
        (*c).cmsg_type = libc::IP_PKTINFO;
        (*c).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::in_pktinfo>() as u32) as _;
        let mut info: libc::in_pktinfo = std::mem::zeroed();
        info.ipi_spec_dst.s_addr = u32::from(src).to_be();
        std::ptr::write_unaligned(libc::CMSG_DATA(c) as *mut libc::in_pktinfo, info);
        if libc::sendmsg(sock.as_raw_fd(), &msg, 0) < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

fn read_lock<T>(m: &std::sync::RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    m.read().unwrap_or_else(|e| e.into_inner())
}

pub fn serve(iface: &str, own_mac: [u8; 6], dir: &str, leases: &str, plan: &std::sync::RwLock<Plan>, stop: &std::sync::atomic::AtomicBool) -> Result<(), String> {
    use std::sync::atomic::Ordering;
    let sock = crate::dhcp::server_socket(iface)?;
    sock.set_read_timeout(Some(std::time::Duration::from_millis(500))).ok();
    let mut pool = Pool::load_from(dir, leases);
    let mut buf = [0u8; 1500];
    let mut tidied = 0;
    while !stop.load(Ordering::Relaxed) {
        let Ok((n, _)) = sock.recv_from(&mut buf) else { continue };
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let Some(m) = parse(&buf[..n]) else { continue };
        if m.mac == own_mac || !m.giaddr.is_unspecified() {
            continue;
        }
        let p = read_lock(plan).clone();
        let t = now();
        let before = serde_json::to_string(&pool).unwrap_or_default();
        let r = pool.handle(&p, &m, t);
        if t > tidied + 60 {
            pool.tidy(&p, t);
            tidied = t;
        }
        if let Some(out) = build(&p, &m, &r) {
            let to = dest(&m, &r);
            if p.unicast.contains(&m.mac) && to.ip().is_broadcast() {
                if let Err(e) = send_to_mac(iface, m.mac, p.us, &out) {
                    eprintln!("foilgw: router DHCP can't answer {} on {iface}: {e}", mac_text(&m.mac));
                }
            } else if let Err(e) = send_from(&sock, p.us, to, &out) {
                eprintln!("foilgw: router DHCP can't answer {} on {iface}: {e}", mac_text(&m.mac));
            }
        }
        if matches!(r, Reply::Ack(_)) || matches!(m.kind, DECLINE | RELEASE) || serde_json::to_string(&pool).unwrap_or_default() != before {
            if let Err(e) = pool.save_to(dir, leases) {
                eprintln!("foilgw: router DHCP can't save leases: {e}");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn answers_leave_from_the_server_address_not_the_first_one() {
        let rx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
        let tx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let to = match rx.local_addr().unwrap() { std::net::SocketAddr::V4(a) => a, _ => unreachable!() };
        send_from(&tx, Ipv4Addr::new(127, 0, 0, 9), to, b"hi").unwrap();
        let mut b = [0u8; 8];
        let (n, from) = rx.recv_from(&mut b).unwrap();
        assert_eq!((&b[..n], from.ip()), (&b"hi"[..], std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9))));
    }

    use super::*;

    #[test]
    fn broadcast_packet_checksums_verify() {
        let body = vec![7u8; 301];
        let v = udp_broadcast_packet(Ipv4Addr::new(192, 168, 20, 1), &body);
        assert_eq!(v.len(), 20 + 8 + 301);
        assert_eq!(fold(sum16(&v[..20])), 0xffff);
        let mut pseudo = vec![192, 168, 20, 1, 255, 255, 255, 255, 0, 17];
        pseudo.extend_from_slice(&((8 + 301) as u16).to_be_bytes());
        assert_eq!(fold(sum16(&pseudo) + sum16(&v[20..])), 0xffff);
        assert_eq!(&v[16..20], &[255, 255, 255, 255]);
        assert_eq!(u16::from_be_bytes([v[22], v[23]]), 68);
    }

    const A: [u8; 6] = [2, 0, 0, 0, 0, 0xa];
    const B: [u8; 6] = [2, 0, 0, 0, 0, 0xb];

    fn plan() -> Plan {
        let mut l = Lan::default();
        l.start = Ipv4Addr::new(192, 168, 50, 100);
        l.end = Ipv4Addr::new(192, 168, 50, 102);
        l.lease_secs = 3600;
        Plan::from_lan(&l, vec![Ipv4Addr::new(192, 168, 50, 1)])
    }

    fn pkt(kind: u8, mac: [u8; 6], ciaddr: Ipv4Addr, req: Option<Ipv4Addr>, server: Option<Ipv4Addr>) -> Vec<u8> {
        let mut p = vec![0u8; 236];
        p[0] = 1;
        p[1] = 1;
        p[2] = 6;
        p[4..8].copy_from_slice(&0x1234u32.to_be_bytes());
        p[12..16].copy_from_slice(&ciaddr.octets());
        p[28..34].copy_from_slice(&mac);
        p.extend_from_slice(&COOKIE);
        p.extend_from_slice(&[53, 1, kind, 12, 5]);
        p.extend_from_slice(b"phone");
        if let Some(a) = req {
            p.extend_from_slice(&[50, 4]);
            p.extend_from_slice(&a.octets());
        }
        if let Some(a) = server {
            p.extend_from_slice(&[54, 4]);
            p.extend_from_slice(&a.octets());
        }
        p.push(255);
        p
    }

    fn msg(kind: u8, mac: [u8; 6], ciaddr: Ipv4Addr, req: Option<Ipv4Addr>, server: Option<Ipv4Addr>) -> Msg {
        parse(&pkt(kind, mac, ciaddr, req, server)).unwrap()
    }

    const Z: Ipv4Addr = Ipv4Addr::UNSPECIFIED;
    fn ip(d: u8) -> Ipv4Addr {
        Ipv4Addr::new(192, 168, 50, d)
    }
    const US: Option<Ipv4Addr> = Some(Ipv4Addr::new(192, 168, 50, 1));

    fn opt(p: &[u8], code: u8) -> Option<Vec<u8>> {
        let mut i = 240;
        while i < p.len() && p[i] != 255 {
            if p[i] == 0 {
                i += 1;
                continue;
            }
            if p[i] == code {
                return Some(p[i + 2..i + 2 + p[i + 1] as usize].to_vec());
            }
            i += 2 + p[i + 1] as usize;
        }
        None
    }

    #[test]
    fn full_exchange_gives_a_lease_with_all_settings() {
        let (p, mut pool) = (plan(), Pool::default());
        let d = msg(DISCOVER, A, Z, None, None);
        let r = pool.handle(&p, &d, 1000);
        assert_eq!(r, Reply::Offer(ip(100)));
        let out = build(&p, &d, &r).unwrap();
        assert!(out.len() >= 300);
        assert_eq!(out[0], 2);
        assert_eq!(&out[16..20], &[192, 168, 50, 100]);
        assert_eq!(opt(&out, 53).unwrap(), [OFFER]);
        assert_eq!(opt(&out, 54).unwrap(), [192, 168, 50, 1]);
        assert_eq!(opt(&out, 1).unwrap(), [255, 255, 255, 0]);
        assert_eq!(opt(&out, 3).unwrap(), [192, 168, 50, 1]);
        assert_eq!(opt(&out, 6).unwrap(), [192, 168, 50, 1]);
        assert_eq!(opt(&out, 28).unwrap(), [192, 168, 50, 255]);
        assert_eq!(opt(&out, 51).unwrap(), 3600u32.to_be_bytes());
        assert_eq!(opt(&out, 58).unwrap(), 1800u32.to_be_bytes());
        assert_eq!(dest(&d, &r), SocketAddrV4::new(Ipv4Addr::BROADCAST, 68));
        let q = msg(REQUEST, A, Z, Some(ip(100)), US);
        assert_eq!(pool.handle(&p, &q, 1001), Reply::Ack(ip(100)));
        let l = &pool.leases[&mac_text(&A)];
        assert_eq!((l.until, l.offered, l.host.as_str()), (4601, false, "phone"));
        let renew = msg(REQUEST, A, ip(100), None, None);
        let r = pool.handle(&p, &renew, 3000);
        assert_eq!(r, Reply::Ack(ip(100)));
        assert_eq!(dest(&renew, &r), SocketAddrV4::new(ip(100), 68));
    }

    #[test]
    fn two_devices_never_share_and_full_pool_stays_quiet() {
        let (p, mut pool) = (plan(), Pool::default());
        let mut got = vec![];
        for n in 0..3u8 {
            let mac = [2, 0, 0, 0, 1, n];
            let Reply::Offer(a) = pool.handle(&p, &msg(DISCOVER, mac, Z, None, None), 10) else { panic!() };
            assert_eq!(pool.handle(&p, &msg(REQUEST, mac, Z, Some(a), US), 10), Reply::Ack(a));
            got.push(a);
        }
        got.sort();
        assert_eq!(got, [ip(100), ip(101), ip(102)]);
        assert_eq!(pool.handle(&p, &msg(DISCOVER, B, Z, None, None), 10), Reply::None);
        assert_eq!(pool.handle(&p, &msg(REQUEST, B, Z, Some(ip(100)), None), 10), Reply::Nak);
    }

    #[test]
    fn device_keeps_its_address_after_expiry_and_restart() {
        let dir = std::env::temp_dir().join(format!("fgw-dhcpd-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let d = dir.to_str().unwrap();
        let p = plan();
        let mut pool = Pool::default();
        pool.handle(&p, &msg(DISCOVER, A, Z, None, None), 10);
        pool.handle(&p, &msg(DISCOVER, B, Z, None, None), 10);
        pool.handle(&p, &msg(REQUEST, B, Z, Some(ip(101)), US), 10);
        pool.save(d).unwrap();
        let pool = Pool::load(d);
        assert_eq!(pool.pick(&p, &B, None, 1_000_000), Some(ip(101)));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn reservations_win_and_are_never_given_to_others() {
        let mut l = Lan::default();
        l.start = ip(100);
        l.end = ip(101);
        l.reservations.insert(mac_text(&A), ip(100));
        let p = Plan::from_lan(&l, vec![]);
        let mut pool = Pool::default();
        assert_eq!(pool.handle(&p, &msg(DISCOVER, B, Z, Some(ip(100)), None), 5), Reply::Offer(ip(101)));
        assert_eq!(pool.handle(&p, &msg(REQUEST, B, Z, Some(ip(100)), None), 5), Reply::Nak);
        assert_eq!(pool.handle(&p, &msg(DISCOVER, A, Z, None, None), 5), Reply::Offer(ip(100)));
        let mut l2 = l.clone();
        l2.reservations.insert(mac_text(&A), ip(20));
        let p2 = Plan::from_lan(&l2, vec![]);
        assert_eq!(pool.handle(&p2, &msg(REQUEST, A, Z, Some(ip(20)), None), 6), Reply::Ack(ip(20)));
        let out = build(&p2, &msg(DISCOVER, A, Z, None, None), &Reply::Offer(ip(20))).unwrap();
        assert_eq!(opt(&out, 6), None);
    }

    #[test]
    fn wrong_subnet_after_a_move_gets_nak_so_the_device_starts_over() {
        let (p, mut pool) = (plan(), Pool::default());
        let r = pool.handle(&p, &msg(REQUEST, A, Z, Some(Ipv4Addr::new(10, 10, 10, 77)), None), 5);
        assert_eq!(r, Reply::Nak);
        let out = build(&p, &msg(REQUEST, A, Z, None, None), &r).unwrap();
        assert_eq!(opt(&out, 53).unwrap(), [NAK]);
        assert_eq!(&out[16..20], &[0, 0, 0, 0]);
        assert_eq!(opt(&out, 51), None);
    }

    #[test]
    fn decline_release_inform_and_other_servers() {
        let (p, mut pool) = (plan(), Pool::default());
        pool.handle(&p, &msg(DISCOVER, A, Z, None, None), 5);
        assert_eq!(pool.handle(&p, &msg(REQUEST, A, Z, Some(ip(100)), Some(ip(9))), 6), Reply::None);
        assert!(pool.leases.is_empty());
        pool.handle(&p, &msg(DISCOVER, A, Z, None, None), 7);
        assert_eq!(pool.handle(&p, &msg(DECLINE, A, Z, Some(ip(100)), US), 8), Reply::None);
        assert_eq!(pool.handle(&p, &msg(DISCOVER, B, Z, None, None), 9), Reply::Offer(ip(101)));
        assert_eq!(pool.pick(&p, &A, Some(ip(100)), 9 + DECLINE_SECS), Some(ip(100)));
        pool.handle(&p, &msg(REQUEST, B, Z, Some(ip(101)), US), 10);
        pool.handle(&p, &msg(RELEASE, B, ip(101), None, US), 11);
        assert!(!pool.taken(&p, ip(101), &A, 12));
        let i = msg(INFORM, B, ip(101), None, None);
        let r = pool.handle(&p, &i, 12);
        assert_eq!(r, Reply::Inform);
        let out = build(&p, &i, &r).unwrap();
        assert_eq!((&out[16..20], opt(&out, 51)), (&[0u8, 0, 0, 0][..], None));
        assert_eq!(&out[12..16], &[192, 168, 50, 101]);
    }

    #[test]
    fn hostile_dhcp_hostnames_are_reduced_to_safe_characters() {
        let hostile: Vec<Vec<u8>> = vec![
            b"<script>alert(1)</script>".to_vec(),
            b"\"><img src=x onerror=alert('x')>".to_vec(),
            b"evil\nhost\r\nX-Injected: 1".to_vec(),
            b"nul\0byte\0".to_vec(),
            vec![0xff, 0xfe, b'a', 0xc3, 0x28, b'b'],
            "caf\u{e9}\u{202e}gpj.exe".as_bytes().to_vec(),
            vec![b'x'; 255],
            b"\x1b[31mred\x1b[0m\t;rm -rf /;`id`$(id)&|".to_vec(),
        ];
        for h in hostile {
            let mut p = pkt(DISCOVER, A, Z, None, None);
            let at = p.iter().rposition(|b| *b == 255).unwrap();
            p.truncate(at);
            p.push(12);
            p.push(h.len() as u8);
            p.extend_from_slice(&h);
            p.push(255);
            let m = parse(&p).unwrap();
            assert!(m.host.len() <= 63, "{:?}", m.host);
            assert!(m.host.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.'), "{:?}", m.host);
            assert_eq!(m.host, clean_host(&String::from_utf8_lossy(&h)));
        }
        assert_eq!(clean_host("<script>alert(1)</script>"), "scriptalert1script");
        assert_eq!(clean_host("a\"b'c\n\0d"), "abcd");
        assert_eq!(clean_host(&"y".repeat(300)).len(), 63);
        assert_eq!(clean_host("Tony-Carbon.lan"), "Tony-Carbon.lan");
    }

    #[test]
    fn junk_is_ignored() {
        assert!(parse(&[0u8; 100]).is_none());
        let mut p = pkt(DISCOVER, A, Z, None, None);
        p.truncate(245);
        assert!(parse(&p).is_none() || parse(&p).unwrap().kind == DISCOVER);
        let mut p = pkt(DISCOVER, A, Z, None, None);
        p[0] = 2;
        assert!(parse(&p).is_none());
    }

    #[test]
    fn tidy_bounds_the_file() {
        let p = plan();
        let mut pool = Pool::default();
        for n in 0..50u8 {
            pool.leases.insert(mac_text(&[2, 0, 0, 0, 2, n]), Lease { ip: ip(100), until: n as u64, offered: false, host: String::new() });
        }
        pool.declined.insert(ip(101), 3);
        pool.tidy(&p, 100);
        assert_eq!(pool.leases.len(), 6);
        assert!(pool.declined.is_empty());
        assert!(pool.leases.values().all(|l| l.until >= 44));
    }

    #[test]
    #[ignore]
    fn live_server() {
        let iface = std::env::var("FGW_DHCPD_IFACE").unwrap();
        let dir = std::env::var("FGW_DHCPD_DIR").unwrap();
        let secs: u64 = std::env::var("FGW_DHCPD_SECS").unwrap().parse().unwrap();
        let mut l = Lan::default();
        if let Ok(r) = std::env::var("FGW_DHCPD_RESERVE") {
            let (m, a) = r.split_once('=').unwrap();
            l.reservations.insert(m.into(), a.parse().unwrap());
        }
        let plan = std::sync::RwLock::new(Plan::from_lan(&l, vec![l.lan_ip]));
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let s2 = stop.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(secs));
            s2.store(true, std::sync::atomic::Ordering::Relaxed);
        });
        serve(&iface, [0; 6], &dir, LEASES, &plan, &stop).unwrap();
    }
}
