//! Notes every DHCP exchange that crosses the bridge, so a LAN device
//! changing address can be explained later. Listens on the WAN port with
//! a packet socket; the router's DHCP server is on that side.

use std::net::Ipv4Addr;

#[derive(Debug, PartialEq)]
pub struct Dhcp {
    pub kind: &'static str,
    pub mac: String,
    pub ip: Option<Ipv4Addr>,
    pub server: Option<Ipv4Addr>,
    pub lease: Option<u32>,
    pub host: String,
    /// The client sent this itself (a request whose Ethernet source is the
    /// client hardware address in it). Only then is its host name taken as
    /// the device's name, so one device can't rename another (C-8).
    pub own: bool,
}

fn kind(t: u8) -> &'static str {
    match t {
        1 => "DISCOVER",
        2 => "OFFER",
        3 => "REQUEST",
        4 => "DECLINE",
        5 => "ACK",
        6 => "NAK",
        7 => "RELEASE",
        8 => "INFORM",
        _ => "?",
    }
}

/// An ethernet frame, untagged or with one VLAN tag.
pub fn parse(f: &[u8]) -> Option<Dhcp> {
    let mut o = 12;
    if f.get(o..o + 2)? == [0x81, 0x00] {
        o += 4;
    }
    if f.get(o..o + 2)? != [0x08, 0x00] {
        return None;
    }
    let ip = &f[o + 2..];
    let ihl = (*ip.first()? & 0x0f) as usize * 4;
    // An IPv4 header is at least 20 bytes; anything shorter is broken.
    if ihl < 20 || *ip.get(9)? != 17 {
        return None;
    }
    let udp = ip.get(ihl..)?;
    // Checked reads: a short or broken frame is skipped, never a crash.
    let ports = udp.get(0..4)?;
    let (sp, dp) = (u16::from_be_bytes([ports[0], ports[1]]), u16::from_be_bytes([ports[2], ports[3]]));
    if !matches!((sp, dp), (67, 68) | (68, 67)) {
        return None;
    }
    let b = udp.get(8..)?;
    if b.len() < 240 || b[236..240] != [99, 130, 83, 99] {
        return None;
    }
    let own = b[0] == 1 && f.get(6..12) == Some(&b[28..34]);
    let mac = b[28..34].iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(":");
    let yiaddr = Ipv4Addr::new(b[16], b[17], b[18], b[19]);
    let ciaddr = Ipv4Addr::new(b[12], b[13], b[14], b[15]);
    let (mut t, mut server, mut req, mut lease, mut host) = (0, None, None, None, String::new());
    let mut i = 240;
    while i < b.len() {
        let c = b[i];
        if c == 0 {
            i += 1;
            continue;
        }
        if c == 255 {
            break;
        }
        let n = *b.get(i + 1)? as usize;
        let v = b.get(i + 2..i + 2 + n)?;
        match (c, n) {
            (53, 1) => t = v[0],
            (54, 4) => server = Some(Ipv4Addr::new(v[0], v[1], v[2], v[3])),
            (50, 4) => req = Some(Ipv4Addr::new(v[0], v[1], v[2], v[3])),
            (51, 4) => lease = Some(u32::from_be_bytes([v[0], v[1], v[2], v[3]])),
            (12, _) => host = String::from_utf8_lossy(v).chars().filter(|c| !c.is_control()).collect(),
            _ => {}
        }
        i += 2 + n;
    }
    let set = |a: Ipv4Addr| (!a.is_unspecified()).then_some(a);
    let ip = set(yiaddr).or(req).or(set(ciaddr));
    Some(Dhcp { kind: kind(t), mac, ip, server, lease, host, own })
}

pub fn text(d: &Dhcp) -> String {
    let ip = d.ip.map(|a| a.to_string());
    let host = if d.host.is_empty() { String::new() } else { format!(" ({})", d.host) };
    let from = d.server.map(|s| format!(" from {s}")).unwrap_or_default();
    match d.kind {
        "OFFER" | "ACK" | "NAK" => {
            let lease = d.lease.map(|l| format!(", lease {}", lease_words(l))).unwrap_or_default();
            format!("DHCP {} {} to {}{from}{lease}", d.kind, ip.unwrap_or_default(), d.mac).replace("  ", " ")
        }
        _ => format!("DHCP {} from {}{host}{}", d.kind, d.mac, ip.map(|a| format!(" for {a}")).unwrap_or_default()),
    }
}

fn lease_words(s: u32) -> String {
    match s {
        s if s >= 7200 && s % 3600 == 0 => format!("{} h", s / 3600),
        s if s >= 120 => format!("{} min", s / 60),
        s => format!("{s} s"),
    }
}

/// The kernel filter (C-3): only IPv4 UDP between ports 67 and 68, with
/// or without one 802.1Q tag, and never a later fragment, reaches this
/// process. Every other packet on the WAN port stays in the kernel.
fn filter() -> Vec<libc::sock_filter> {
    const LDH: u16 = 0x28;
    const LDB: u16 = 0x30;
    const JEQ: u16 = 0x15;
    const JSET: u16 = 0x45;
    const LDXB_MSH: u16 = 0xb1;
    const LDH_X: u16 = 0x48;
    const RET: u16 = 0x06;
    // Jump targets are absolute here and turned into offsets below.
    const OK: usize = 27;
    const NO: usize = 28;
    let ip = |at: usize, l2: u32| {
        // One IPv4 header at l2: UDP, first fragment, ports 67 and 68.
        vec![
            (LDB, at + 1, at + 1, l2 + 9),
            (JEQ, at + 2, NO, 17),
            (LDH, at + 3, at + 3, l2 + 6),
            (JSET, NO, at + 4, 0x1fff),
            (LDXB_MSH, at + 5, at + 5, l2),
            (LDH_X, at + 6, at + 6, l2),
            (JEQ, at + 8, at + 7, 67),
            (JEQ, at + 8, NO, 68),
            (LDH_X, at + 9, at + 9, l2 + 2),
            (JEQ, OK, at + 10, 67),
            (JEQ, OK, NO, 68),
        ]
    };
    let mut p = vec![
        (LDH, 1, 1, 12),       // 0 ethertype
        (JEQ, 2, 4, 0x8100),   // 1 tagged ? 2 : 4
        (LDH, 3, 3, 16),       // 2 ethertype after the tag
        (JEQ, 16, NO, 0x0800), // 3 v4 ? tagged : drop
        (JEQ, 5, NO, 0x0800),  // 4 v4 ? untagged : drop
    ];
    p.extend(ip(5, 14));
    p.extend(ip(16, 18));
    p.push((RET, 0, 0, 0x0000_ffff));
    p.push((RET, 0, 0, 0));
    debug_assert_eq!(p.len(), NO + 1);
    p.iter()
        .enumerate()
        .map(|(i, &(code, t, f, k))| {
            let jump = matches!(code, JEQ | JSET);
            let off = |to: usize| if jump { (to - i - 1) as u8 } else { 0 };
            libc::sock_filter { code, jt: off(t), jf: off(f), k }
        })
        .collect()
}

/// A packet socket on one port, giving up every 2 s so the caller can
/// notice the port changed.
pub struct Watch {
    fd: i32,
}

impl Watch {
    pub fn open(port: &str) -> Option<Watch> {
        let name = std::ffi::CString::new(port).ok()?;
        unsafe {
            let idx = libc::if_nametoindex(name.as_ptr());
            if idx == 0 {
                return None;
            }
            let proto = (libc::ETH_P_ALL as u16).to_be();
            let fd = libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, proto as i32);
            if fd < 0 {
                return None;
            }
            // If the kernel refuses the filter, watch unfiltered as before;
            // parse() still skips everything that isn't DHCP.
            let mut prog = filter();
            let fp = libc::sock_fprog { len: prog.len() as u16, filter: prog.as_mut_ptr() };
            libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, &fp as *const _ as *const libc::c_void, std::mem::size_of::<libc::sock_fprog>() as u32);
            let mut sa: libc::sockaddr_ll = std::mem::zeroed();
            sa.sll_family = libc::AF_PACKET as u16;
            sa.sll_protocol = proto;
            sa.sll_ifindex = idx as i32;
            let tv = libc::timeval { tv_sec: 2, tv_usec: 0 };
            libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO, &tv as *const _ as *const libc::c_void, std::mem::size_of::<libc::timeval>() as u32);
            if libc::bind(fd, &sa as *const _ as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_ll>() as u32) < 0 {
                libc::close(fd);
                return None;
            }
            Some(Watch { fd })
        }
    }

    pub fn next(&self) -> Option<Dhcp> {
        let mut buf = [0u8; 1600];
        let n = unsafe { libc::recv(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n <= 0 {
            return None;
        }
        parse(&buf[..n as usize])
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(t: u8, yi: [u8; 4], opts: &[u8]) -> Vec<u8> {
        let mut f = vec![0xff; 6];
        f.extend([4, 0x7b, 0xcb, 0xa9, 0x90, 0xbe, 0x08, 0x00]);
        let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 10, 10, 10, 1, 255, 255, 255, 255];
        let mut b = vec![0u8; 240];
        b[0] = 2;
        b[16..20].copy_from_slice(&yi);
        b[28..34].copy_from_slice(&[4, 0x7b, 0xcb, 0xa9, 0x90, 0xbe]);
        b[236..240].copy_from_slice(&[99, 130, 83, 99]);
        b.extend([53, 1, t]);
        b.extend(opts);
        b.push(255);
        let mut udp = vec![0, 67, 0, 68, 0, 0, 0, 0];
        udp.extend(b);
        ip.extend(udp);
        f.extend(ip);
        f
    }

    #[test]
    fn reads_an_ack() {
        let d = parse(&frame(5, [10, 10, 10, 67], &[54, 4, 10, 10, 10, 1, 51, 4, 0, 1, 0x51, 0x80])).unwrap();
        assert_eq!(text(&d), "DHCP ACK 10.10.10.67 to 04:7b:cb:a9:90:be from 10.10.10.1, lease 24 h");
    }

    #[test]
    fn reads_a_request() {
        let d = parse(&frame(3, [0; 4], &[50, 4, 10, 10, 10, 67, 12, 7, b'C', b'l', b'u', b'n', b'k', b'e', b'r'])).unwrap();
        assert_eq!(text(&d), "DHCP REQUEST from 04:7b:cb:a9:90:be (Clunker) for 10.10.10.67");
    }

    #[test]
    fn kernel_filter_passes_only_dhcp() {
        use crate::pdns::tests::bpf;
        let prog = filter();
        let f = frame(5, [10, 10, 10, 67], &[]);
        assert!(bpf(&prog, &f) > 0);
        let mut req = f.clone();
        (req[35], req[37]) = (68, 67); // client to server
        assert!(bpf(&prog, &req) > 0);
        let mut tagged = f[..12].to_vec();
        tagged.extend([0x81, 0x00, 0, 5]);
        tagged.extend(&f[12..]);
        assert!(bpf(&prog, &tagged) > 0);
        assert!(parse(&tagged).is_some());
        let mut dns = f.clone();
        (dns[34], dns[35]) = (0, 53);
        assert_eq!(bpf(&prog, &dns), 0);
        let mut other = f.clone();
        other[37] = 80;
        assert_eq!(bpf(&prog, &other), 0);
        let mut tcp = f.clone();
        tcp[23] = 6;
        assert_eq!(bpf(&prog, &tcp), 0);
        let mut frag = f.clone();
        frag[21] = 5;
        assert_eq!(bpf(&prog, &frag), 0);
        let mut v6 = f.clone();
        (v6[12], v6[13]) = (0x86, 0xdd);
        assert_eq!(bpf(&prog, &v6), 0);
        // A longer IPv4 header moves the ports; the filter follows.
        let mut opt = f[..14].to_vec();
        opt.push(0x46);
        opt.extend(&f[15..34]);
        opt.extend([1, 1, 1, 1]);
        opt.extend(&f[34..]);
        assert!(bpf(&prog, &opt) > 0);
        assert_eq!(bpf(&prog, &[0u8; 8]), 0);
    }

    // Needs root: the kernel itself checks and accepts the filter.
    #[test]
    #[ignore]
    fn kernel_accepts_the_filter() {
        unsafe {
            let fd = libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, (libc::ETH_P_ALL as u16).to_be() as i32);
            assert!(fd >= 0, "needs root");
            let mut prog = filter();
            let fp = libc::sock_fprog { len: prog.len() as u16, filter: prog.as_mut_ptr() };
            let r = libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, &fp as *const _ as *const libc::c_void, std::mem::size_of::<libc::sock_fprog>() as u32);
            libc::close(fd);
            assert_eq!(r, 0, "{}", std::io::Error::last_os_error());
        }
    }

    #[test]
    fn skips_other_traffic() {
        let mut f = frame(5, [0; 4], &[]);
        f[14 + 20 + 1] = 80;
        assert!(parse(&f).is_none());
    }

    #[test]
    fn host_names_count_only_from_the_client_itself() {
        let mut f = frame(3, [0; 4], &[12, 4, b'E', b'v', b'i', b'l']);
        assert!(!parse(&f).unwrap().own, "a server reply never names a device");
        f[42] = 1; // BOOTREQUEST from the client's own address
        let d = parse(&f).unwrap();
        assert!(d.own && d.host == "Evil");
        f[6] = 0x02; // the same request sent by another device
        assert!(!parse(&f).unwrap().own);
    }

    #[test]
    fn broken_frames_never_crash() {
        let good = frame(5, [10, 10, 10, 67], &[]);
        // Every cut-off length of a real frame is skipped or read, never a panic.
        for n in 0..good.len() {
            let _ = parse(&good[..n]);
        }
        // IP header right up to the UDP ports, with nothing after.
        assert!(parse(&good[..14 + 20 + 1]).is_none());
        // A header length under 20 bytes is refused.
        let mut f = good.clone();
        f[14] = 0x41;
        assert!(parse(&f).is_none());
        f[14] = 0x40;
        assert!(parse(&f).is_none());
    }
}
