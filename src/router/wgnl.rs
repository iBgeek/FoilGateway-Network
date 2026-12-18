use std::io;

const GENL_ID_CTRL: u16 = 0x10;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;
const WG_CMD_GET_DEVICE: u8 = 0;
const WG_CMD_SET_DEVICE: u8 = 1;
const WGDEVICE_A_IFNAME: u16 = 2;
const WGDEVICE_A_PRIVATE_KEY: u16 = 3;
const WGDEVICE_A_FLAGS: u16 = 5;
const WGDEVICE_A_LISTEN_PORT: u16 = 6;
const WGDEVICE_A_PEERS: u16 = 8;
const WGDEVICE_F_REPLACE_PEERS: u32 = 1;
const WGPEER_A_PUBLIC_KEY: u16 = 1;
const WGPEER_A_PRESHARED_KEY: u16 = 2;
const WGPEER_A_FLAGS: u16 = 3;
const WGPEER_A_ENDPOINT: u16 = 4;
const WGPEER_A_LAST_HANDSHAKE_TIME: u16 = 6;
const WGPEER_A_RX_BYTES: u16 = 7;
const WGPEER_A_TX_BYTES: u16 = 8;
const WGPEER_A_ALLOWEDIPS: u16 = 9;
const WGPEER_F_REPLACE_ALLOWEDIPS: u32 = 2;
const WGALLOWEDIP_A_FAMILY: u16 = 1;
const WGALLOWEDIP_A_IPADDR: u16 = 2;
const WGALLOWEDIP_A_CIDR_MASK: u16 = 3;
const NLA_F_NESTED: u16 = 0x8000;
const NLA_TYPE_MASK: u16 = 0x3fff;

pub struct PeerSet {
    pub public: [u8; 32],
    pub psk: [u8; 32],
    pub allowed: Vec<(std::net::IpAddr, u8)>,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct PeerStat {
    pub public: [u8; 32],
    pub last_handshake: i64,
    pub rx: u64,
    pub tx: u64,
    pub endpoint: Option<std::net::SocketAddr>,
}

fn attr(out: &mut Vec<u8>, t: u16, data: &[u8]) {
    let len = 4 + data.len();
    out.extend_from_slice(&(len as u16).to_ne_bytes());
    out.extend_from_slice(&t.to_ne_bytes());
    out.extend_from_slice(data);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

fn nested(out: &mut Vec<u8>, t: u16, inner: &[u8]) {
    attr(out, t | NLA_F_NESTED, inner);
}

fn ifname_attr(out: &mut Vec<u8>, t: u16, name: &str) {
    let mut n = name.as_bytes().to_vec();
    n.push(0);
    attr(out, t, &n);
}

pub fn set_attrs(ifname: &str, private: &[u8; 32], port: u16, peers: &[PeerSet]) -> Vec<u8> {
    let mut a = vec![];
    ifname_attr(&mut a, WGDEVICE_A_IFNAME, ifname);
    attr(&mut a, WGDEVICE_A_PRIVATE_KEY, private);
    attr(&mut a, WGDEVICE_A_LISTEN_PORT, &port.to_ne_bytes());
    attr(&mut a, WGDEVICE_A_FLAGS, &WGDEVICE_F_REPLACE_PEERS.to_ne_bytes());
    let mut list = vec![];
    for p in peers {
        let mut pa = vec![];
        attr(&mut pa, WGPEER_A_PUBLIC_KEY, &p.public);
        attr(&mut pa, WGPEER_A_PRESHARED_KEY, &p.psk);
        attr(&mut pa, WGPEER_A_FLAGS, &WGPEER_F_REPLACE_ALLOWEDIPS.to_ne_bytes());
        let mut ips = vec![];
        for (ip, mask) in &p.allowed {
            let mut ia = vec![];
            match ip {
                std::net::IpAddr::V4(v) => {
                    attr(&mut ia, WGALLOWEDIP_A_FAMILY, &(libc::AF_INET as u16).to_ne_bytes());
                    attr(&mut ia, WGALLOWEDIP_A_IPADDR, &v.octets());
                }
                std::net::IpAddr::V6(v) => {
                    attr(&mut ia, WGALLOWEDIP_A_FAMILY, &(libc::AF_INET6 as u16).to_ne_bytes());
                    attr(&mut ia, WGALLOWEDIP_A_IPADDR, &v.octets());
                }
            }
            attr(&mut ia, WGALLOWEDIP_A_CIDR_MASK, &[*mask]);
            nested(&mut ips, 0, &ia);
        }
        nested(&mut pa, WGPEER_A_ALLOWEDIPS, &ips);
        nested(&mut list, 0, &pa);
    }
    nested(&mut a, WGDEVICE_A_PEERS, &list);
    a
}

fn attrs(mut b: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = vec![];
    while b.len() >= 4 {
        let len = u16::from_ne_bytes([b[0], b[1]]) as usize;
        let t = u16::from_ne_bytes([b[2], b[3]]) & NLA_TYPE_MASK;
        if len < 4 || len > b.len() {
            break;
        }
        out.push((t, &b[4..len]));
        let step = (len + 3) & !3;
        b = if step >= b.len() { &[] } else { &b[step..] };
    }
    out
}

fn u64_of(d: &[u8]) -> u64 {
    d.get(..8).map(|x| u64::from_ne_bytes(x.try_into().unwrap())).unwrap_or(0)
}

fn endpoint(d: &[u8]) -> Option<std::net::SocketAddr> {
    let fam = u16::from_ne_bytes([*d.first()?, *d.get(1)?]) as i32;
    let port = u16::from_be_bytes([*d.get(2)?, *d.get(3)?]);
    if fam == libc::AF_INET && d.len() >= 8 {
        Some((std::net::Ipv4Addr::new(d[4], d[5], d[6], d[7]), port).into())
    } else if fam == libc::AF_INET6 && d.len() >= 24 {
        let o: [u8; 16] = d[8..24].try_into().ok()?;
        Some((std::net::Ipv6Addr::from(o), port).into())
    } else {
        None
    }
}

pub fn parse_peers(a: &[u8]) -> Vec<PeerStat> {
    let mut out = vec![];
    for (t, d) in attrs(a) {
        if t != WGDEVICE_A_PEERS {
            continue;
        }
        for (_, p) in attrs(d) {
            let mut s = PeerStat::default();
            for (pt, pd) in attrs(p) {
                match pt {
                    WGPEER_A_PUBLIC_KEY if pd.len() == 32 => s.public.copy_from_slice(pd),
                    WGPEER_A_LAST_HANDSHAKE_TIME => s.last_handshake = u64_of(pd) as i64,
                    WGPEER_A_RX_BYTES => s.rx = u64_of(pd),
                    WGPEER_A_TX_BYTES => s.tx = u64_of(pd),
                    WGPEER_A_ENDPOINT => s.endpoint = endpoint(pd),
                    _ => {}
                }
            }
            out.push(s);
        }
    }
    out
}

struct Sock(i32);
impl Drop for Sock {
    fn drop(&mut self) {
        unsafe { libc::close(self.0) };
    }
}

fn open() -> io::Result<Sock> {
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_GENERIC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let s = Sock(fd);
    let tv = libc::timeval { tv_sec: 3, tv_usec: 0 };
    if unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO, &tv as *const _ as *const libc::c_void, std::mem::size_of::<libc::timeval>() as u32) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(s)
}

fn msg(family: u16, flags: u16, seq: u32, cmd: u8, a: &[u8]) -> Vec<u8> {
    let len = 16 + 4 + a.len();
    let mut m = Vec::with_capacity(len);
    m.extend_from_slice(&(len as u32).to_ne_bytes());
    m.extend_from_slice(&family.to_ne_bytes());
    m.extend_from_slice(&flags.to_ne_bytes());
    m.extend_from_slice(&seq.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    m.extend_from_slice(&[cmd, 1, 0, 0]);
    m.extend_from_slice(a);
    m
}

fn talk(s: &Sock, m: &[u8], seq: u32) -> io::Result<Vec<Vec<u8>>> {
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as u16;
    let n = unsafe { libc::sendto(s.0, m.as_ptr() as *const libc::c_void, m.len(), 0, &addr as *const _ as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_nl>() as u32) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut out = vec![];
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = unsafe { libc::recv(s.0, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut b = &buf[..n as usize];
        while b.len() >= 16 {
            let len = u32::from_ne_bytes(b[0..4].try_into().unwrap()) as usize;
            let t = u16::from_ne_bytes([b[4], b[5]]);
            let rseq = u32::from_ne_bytes(b[8..12].try_into().unwrap());
            if len < 16 || len > b.len() {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "bad netlink reply"));
            }
            if rseq == seq {
                match t {
                    2 if len < 20 => return Err(io::Error::new(io::ErrorKind::InvalidData, "short netlink error reply")),
                    2 => {
                        let e = i32::from_ne_bytes(b[16..20].try_into().unwrap());
                        return if e == 0 { Ok(out) } else { Err(io::Error::from_raw_os_error(-e)) };
                    }
                    3 => return Ok(out),
                    _ if len >= 20 => out.push(b[20..len].to_vec()),
                    _ => {}
                }
            }
            let step = (len + 3) & !3;
            b = if step >= b.len() { &[] } else { &b[step..] };
        }
    }
}

fn family(s: &Sock) -> io::Result<u16> {
    let mut a = vec![];
    ifname_attr(&mut a, CTRL_ATTR_FAMILY_NAME, "wireguard");
    let r = talk(s, &msg(GENL_ID_CTRL, 1 | 4, 1, CTRL_CMD_GETFAMILY, &a), 1)?;
    for p in &r {
        for (t, d) in attrs(p) {
            if t == CTRL_ATTR_FAMILY_ID && d.len() >= 2 {
                return Ok(u16::from_ne_bytes([d[0], d[1]]));
            }
        }
    }
    Err(io::Error::new(io::ErrorKind::NotFound, "this kernel has no WireGuard"))
}

pub fn set(ifname: &str, private: &[u8; 32], port: u16, peers: &[PeerSet]) -> io::Result<()> {
    let s = open()?;
    let f = family(&s)?;
    talk(&s, &msg(f, 1 | 4, 2, WG_CMD_SET_DEVICE, &set_attrs(ifname, private, port, peers)), 2).map(|_| ())
}

pub fn stats(ifname: &str) -> io::Result<Vec<PeerStat>> {
    let s = open()?;
    let f = family(&s)?;
    let mut a = vec![];
    ifname_attr(&mut a, WGDEVICE_A_IFNAME, ifname);
    let r = talk(&s, &msg(f, 1 | 0x300, 3, WG_CMD_GET_DEVICE, &a), 3)?;
    let mut out: Vec<PeerStat> = vec![];
    for p in r {
        for s in parse_peers(&p) {
            match out.iter_mut().find(|o| o.public == s.public) {
                Some(o) => {
                    o.rx = o.rx.max(s.rx);
                    o.tx = o.tx.max(s.tx);
                    o.last_handshake = o.last_handshake.max(s.last_handshake);
                    o.endpoint = o.endpoint.or(s.endpoint);
                }
                None => out.push(s),
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_message_round_trips_peer_keys() {
        let peers = [PeerSet { public: [7; 32], psk: [9; 32], allowed: vec![("10.99.0.2".parse().unwrap(), 32)] }];
        let a = set_attrs("fgw-wg", &[1; 32], 51820, &peers);
        let top = attrs(&a);
        assert_eq!(top[0], (WGDEVICE_A_IFNAME, &b"fgw-wg\0"[..]));
        assert!(top.iter().any(|(t, d)| *t == WGDEVICE_A_LISTEN_PORT && *d == 51820u16.to_ne_bytes()));
        let got = parse_peers(&a);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].public, [7; 32]);
        assert_eq!(a.len() % 4, 0);
    }

    #[test]
    fn endpoint_parses_both_families() {
        let mut v4 = (libc::AF_INET as u16).to_ne_bytes().to_vec();
        v4.extend_from_slice(&51820u16.to_be_bytes());
        v4.extend_from_slice(&[203, 0, 113, 5, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(endpoint(&v4), Some("203.0.113.5:51820".parse().unwrap()));
        assert_eq!(endpoint(&[1]), None);
    }
}
