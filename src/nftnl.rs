mod key;

pub use key::{addr, fields, mac, value};

const SUBSYS: u16 = 10 << 8;
const GETTABLE: u16 = 1;
const GETRULE: u16 = 7;
const GETSET: u16 = 10;
const GETSETELEM: u16 = 13;
const GETOBJ: u16 = 19;
const F_REQUEST: u16 = 1;
const F_ACK: u16 = 4;
const F_DUMP: u16 = 0x300;
const MSG_ERROR: u16 = 2;
const MSG_DONE: u16 = 3;
const OBJ_COUNTER: u32 = 1;
const ELEM_INTERVAL_END: u32 = 1;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Elem {
    pub key: Vec<u8>,
    pub packets: Option<u64>,
    pub bytes: Option<u64>,
    pub expires_ms: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rule {
    pub chain: String,
    pub comment: Option<String>,
    pub packets: Option<u64>,
}

fn family(name: &str) -> u8 {
    match name {
        "inet" => 1,
        "ip" => 2,
        "netdev" => 5,
        "bridge" => 7,
        "ip6" => 10,
        _ => 0,
    }
}

struct Sock(i32);

impl Drop for Sock {
    fn drop(&mut self) {
        unsafe { libc::close(self.0) };
    }
}

fn os_err() -> String {
    std::io::Error::last_os_error().to_string()
}

fn open() -> Result<Sock, String> {
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_NETFILTER) };
    if fd < 0 {
        return Err(os_err());
    }
    let s = Sock(fd);
    let tv = libc::timeval { tv_sec: 3, tv_usec: 0 };
    let size = std::mem::size_of::<libc::timeval>() as libc::socklen_t;
    if unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO, &tv as *const _ as *const libc::c_void, size) } < 0 {
        return Err(os_err());
    }
    Ok(s)
}

fn put(buf: &mut Vec<u8>, ty: u16, val: &[u8]) {
    buf.extend_from_slice(&((4 + val.len()) as u16).to_ne_bytes());
    buf.extend_from_slice(&ty.to_ne_bytes());
    buf.extend_from_slice(val);
    buf.resize(buf.len().div_ceil(4) * 4, 0);
}

fn name(s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    v
}

fn request(msg: u16, flags: u16, fam: &str, args: &[(u16, Vec<u8>)]) -> Result<Vec<Vec<u8>>, i32> {
    talk(SUBSYS, msg, flags, family(fam), args)
}

const RECV_BYTES: usize = 1 << 18;

fn talk(subsys: u16, msg: u16, flags: u16, fam: u8, args: &[(u16, Vec<u8>)]) -> Result<Vec<Vec<u8>>, i32> {
    let s = open().map_err(|_| libc::EIO)?;
    let mut body = vec![fam, 0, 0, 0];
    for (t, v) in args {
        put(&mut body, *t, v);
    }
    let mut m = Vec::with_capacity(16 + body.len());
    m.extend_from_slice(&((16 + body.len()) as u32).to_ne_bytes());
    m.extend_from_slice(&(subsys | msg).to_ne_bytes());
    m.extend_from_slice(&(F_REQUEST | flags).to_ne_bytes());
    m.extend_from_slice(&1u32.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    m.extend_from_slice(&body);
    if unsafe { libc::send(s.0, m.as_ptr() as *const libc::c_void, m.len(), 0) } < 0 {
        return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO));
    }
    let mut out = Vec::new();
    let mut buf: Vec<u8> = Vec::with_capacity(RECV_BYTES);
    loop {
        let n = unsafe { libc::recv(s.0, buf.as_mut_ptr() as *mut libc::c_void, buf.capacity(), 0) };
        if n <= 0 {
            return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO));
        }
        unsafe { buf.set_len((n as usize).min(buf.capacity())) };
        let mut b = &buf[..];
        while b.len() >= 16 {
            let len = u32::from_ne_bytes(b[0..4].try_into().unwrap()) as usize;
            let ty = u16::from_ne_bytes(b[4..6].try_into().unwrap());
            if len < 16 || len > b.len() {
                return Err(libc::EPROTO);
            }
            match ty {
                MSG_DONE => return Ok(out),
                MSG_ERROR if len < 20 => return Err(libc::EPROTO),
                MSG_ERROR => {
                    let code = i32::from_ne_bytes(b[16..20].try_into().unwrap());
                    return if code == 0 { Ok(out) } else { Err(-code) };
                }
                _ if ty & 0xff00 == subsys && len >= 20 => out.push(b[20..len].to_vec()),
                _ => {}
            }
            b = &b[len.div_ceil(4).saturating_mul(4).min(b.len())..];
        }
    }
}

fn attrs(mut b: &[u8]) -> Vec<(u16, &[u8])> {
    let mut v = Vec::new();
    while b.len() >= 4 {
        let len = u16::from_ne_bytes([b[0], b[1]]) as usize;
        let ty = u16::from_ne_bytes([b[2], b[3]]) & 0x3fff;
        if len < 4 || len > b.len() {
            break;
        }
        v.push((ty, &b[4..len]));
        b = &b[len.div_ceil(4).saturating_mul(4).min(b.len())..];
    }
    v
}

fn get<'a>(a: &[(u16, &'a [u8])], ty: u16) -> Option<&'a [u8]> {
    a.iter().find(|(t, _)| *t == ty).map(|(_, v)| *v)
}

fn be32(b: Option<&[u8]>) -> Option<u32> {
    Some(u32::from_be_bytes(b?.get(..4)?.try_into().ok()?))
}

fn be64(b: Option<&[u8]>) -> Option<u64> {
    Some(u64::from_be_bytes(b?.get(..8)?.try_into().ok()?))
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b.split(|c| *c == 0).next().unwrap_or(b)).into_owned()
}

fn counter_expr(e: &[u8]) -> Option<(u64, u64)> {
    let a = attrs(e);
    if text(get(&a, 1)?) != "counter" {
        return None;
    }
    let d = attrs(get(&a, 2)?);
    Some((be64(get(&d, 2))?, be64(get(&d, 1))?))
}

fn first_counter(list: Option<&[u8]>) -> Option<(u64, u64)> {
    attrs(list?).iter().filter(|(t, _)| *t == 1).find_map(|(_, e)| counter_expr(e))
}

fn errno_text(code: i32) -> String {
    std::io::Error::from_raw_os_error(code).to_string()
}

const CT_SUBSYS: u16 = 1 << 8;
const CT_GET: u16 = 1;

fn ct_addr(ip: &[(u16, &[u8])], v4: u16, v6: u16) -> Option<String> {
    if let Some(b) = get(ip, v4) {
        let a: [u8; 4] = b.get(..4)?.try_into().ok()?;
        return Some(std::net::Ipv4Addr::from(a).to_string());
    }
    let a: [u8; 16] = get(ip, v6)?.get(..16)?.try_into().ok()?;
    Some(std::net::Ipv6Addr::from(a).to_string())
}

fn ct_port(p: &[(u16, &[u8])], ty: u16) -> u16 {
    get(p, ty).and_then(|b| Some(u16::from_be_bytes(b.get(..2)?.try_into().ok()?))).unwrap_or(0)
}

fn ct_bytes(c: Option<&[u8]>) -> u64 {
    c.and_then(|c| be64(get(&attrs(c), 2))).unwrap_or(0)
}

pub fn ct_entry(body: &[u8]) -> Option<crate::net::Conn> {
    let a = attrs(body);
    let orig = attrs(get(&a, 1)?);
    let ip = attrs(get(&orig, 1)?);
    let p = attrs(get(&orig, 2)?);
    let num = *get(&p, 1)?.first()?;
    let proto = match num {
        1 => "icmp",
        6 => "tcp",
        17 => "udp",
        33 => "dccp",
        47 => "gre",
        58 => "icmpv6",
        132 => "sctp",
        136 => "udplite",
        _ => "unknown",
    }
    .to_string();
    let state = if num == 6 {
        let tcp = get(&a, 4).map(attrs).and_then(|i| get(&i, 1).map(attrs)).and_then(|t| get(&t, 1).and_then(|s| s.first().copied()));
        ["NONE", "SYN_SENT", "SYN_RECV", "ESTABLISHED", "FIN_WAIT", "CLOSE_WAIT", "LAST_ACK", "TIME_WAIT", "CLOSE", "SYN_SENT2"].get(tcp.unwrap_or(0) as usize).copied().unwrap_or("").to_string()
    } else {
        String::new()
    };
    let (orig_bytes, reply_bytes) = (ct_bytes(get(&a, 9)), ct_bytes(get(&a, 10)));
    Some(crate::net::Conn {
        src: ct_addr(&ip, 1, 3)?,
        dst: ct_addr(&ip, 2, 4)?,
        sport: ct_port(&p, 2),
        dport: ct_port(&p, 3),
        proto,
        state,
        bytes: orig_bytes + reply_bytes,
        orig_bytes,
        reply_bytes,
    })
}

pub fn conntrack() -> Result<Vec<crate::net::Conn>, String> {
    let mut out = Vec::new();
    for fam in [2u8, 10] {
        out.extend(talk(CT_SUBSYS, CT_GET, F_DUMP, fam, &[]).map_err(errno_text)?.iter().filter_map(|b| ct_entry(b)));
    }
    Ok(out)
}

pub fn table_present(fam: &str, table: &str) -> Result<bool, String> {
    match request(GETTABLE, F_ACK, fam, &[(1, name(table))]) {
        Ok(_) => Ok(true),
        Err(libc::ENOENT) => Ok(false),
        Err(e) => Err(errno_text(e)),
    }
}

pub fn table_exists(fam: &str, table: &str) -> bool {
    table_present(fam, table).unwrap_or(false)
}

pub fn counter(fam: &str, table: &str, obj: &str) -> Result<(u64, u64), String> {
    let m = request(GETOBJ, F_ACK, fam, &[(1, name(table)), (2, name(obj)), (3, OBJ_COUNTER.to_be_bytes().to_vec())]).map_err(errno_text)?;
    let a = attrs(m.first().ok_or("no counter")?);
    let d = attrs(get(&a, 4).ok_or("no counter data")?);
    Ok((be64(get(&d, 2)).unwrap_or(0), be64(get(&d, 1)).unwrap_or(0)))
}

pub fn set(fam: &str, table: &str, set: &str) -> Result<(u64, Vec<Elem>), String> {
    let head = request(GETSET, F_ACK, fam, &[(1, name(table)), (2, name(set))]).map_err(errno_text)?;
    let handle = head.first().and_then(|m| be64(get(&attrs(m), 16))).ok_or("no set handle")?;
    let msgs = request(GETSETELEM, F_DUMP, fam, &[(1, name(table)), (2, name(set))]).map_err(errno_text)?;
    let mut out = Vec::new();
    for m in &msgs {
        let a = attrs(m);
        for (_, e) in attrs(get(&a, 3).unwrap_or(&[])).into_iter().filter(|(t, _)| *t == 1) {
            let ea = attrs(e);
            if be32(get(&ea, 3)).unwrap_or(0) & ELEM_INTERVAL_END != 0 {
                continue;
            }
            let Some(key) = get(&ea, 1).and_then(|k| get(&attrs(k), 1)) else { continue };
            let c = get(&ea, 7).and_then(counter_expr).or_else(|| first_counter(get(&ea, 10)));
            out.push(Elem { key: key.to_vec(), packets: c.map(|c| c.0), bytes: c.map(|c| c.1), expires_ms: be64(get(&ea, 5)) });
        }
    }
    Ok((handle, out))
}

pub fn rules(fam: &str, table: &str) -> Result<Vec<Rule>, String> {
    let msgs = request(GETRULE, F_DUMP, fam, &[(1, name(table))]).map_err(errno_text)?;
    Ok(msgs
        .iter()
        .map(|m| {
            let a = attrs(m);
            Rule { chain: get(&a, 2).map(text).unwrap_or_default(), comment: get(&a, 7).and_then(comment), packets: first_counter(get(&a, 4)).map(|c| c.0) }
        })
        .collect())
}

fn comment(mut u: &[u8]) -> Option<String> {
    while u.len() >= 2 {
        let (ty, len) = (u[0], u[1] as usize);
        let v = u.get(2..2 + len)?;
        if ty == 0 {
            return Some(text(v));
        }
        u = &u[2 + len..];
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr(ty: u16, v: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        put(&mut b, ty, v);
        b
    }

    #[test]
    fn reads_a_conntrack_entry_like_the_text_listing() {
        let ip = [attr(1, &[10, 10, 10, 42]), attr(2, &[142, 250, 72, 14])].concat();
        let pr = [attr(1, &[6]), attr(2, &51544u16.to_be_bytes()), attr(3, &443u16.to_be_bytes())].concat();
        let orig = [attr(1, &ip), attr(2, &pr)].concat();
        let info = attr(1, &attr(1, &[3]));
        let co = [attr(1, &10u64.to_be_bytes()), attr(2, &1800u64.to_be_bytes())].concat();
        let cr = [attr(1, &12u64.to_be_bytes()), attr(2, &9000u64.to_be_bytes())].concat();
        let body = [attr(1 | 0x8000, &orig), attr(4 | 0x8000, &info), attr(9 | 0x8000, &co), attr(10 | 0x8000, &cr)].concat();
        let text = crate::net::parse_conntrack("ipv4     2 tcp      6 431999 ESTABLISHED src=10.10.10.42 dst=142.250.72.14 sport=51544 dport=443 packets=10 bytes=1800 src=142.250.72.14 dst=10.10.10.42 sport=443 dport=51544 packets=12 bytes=9000 [ASSURED] mark=0 use=1").unwrap();
        assert_eq!(ct_entry(&body), Some(text));
        let ip6 = [attr(3, &"2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap().octets()), attr(4, &"2606:4700::1111".parse::<std::net::Ipv6Addr>().unwrap().octets())].concat();
        let udp = [attr(1, &[17]), attr(2, &5353u16.to_be_bytes()), attr(3, &53u16.to_be_bytes())].concat();
        let c = ct_entry(&attr(1, &[attr(1, &ip6), attr(2, &udp)].concat())).unwrap();
        assert_eq!((c.proto.as_str(), c.src.as_str(), c.dst.as_str(), c.sport, c.dport, c.state.as_str(), c.bytes), ("udp", "2001:db8::1", "2606:4700::1111", 5353, 53, "", 0));
        assert!(ct_entry(&attr(2, &orig)).is_none());
    }

    #[test]
    #[ignore]
    fn netlink_conntrack_matches_the_conntrack_tool() {
        let mut ours: Vec<String> = conntrack().unwrap().iter().map(|c| format!("{} {} {} {} {}", c.proto, c.src, c.dst, c.sport, c.dport)).collect();
        let out = std::process::Command::new("conntrack").args(["-L", "-o", "extended"]).output().unwrap();
        let mut tool: Vec<String> = String::from_utf8_lossy(&out.stdout).lines().filter_map(crate::net::parse_conntrack).map(|c| format!("{} {} {} {} {}", c.proto, c.src, c.dst, c.sport, c.dport)).collect();
        ours.sort();
        tool.sort();
        let common = ours.iter().filter(|x| tool.binary_search(x).is_ok()).count();
        assert!(common * 10 >= tool.len() * 9, "netlink {} tool {} common {}", ours.len(), tool.len(), common);
    }

    #[test]
    fn reads_counter_expressions_and_rule_comments() {
        let data = [attr(1, &700u64.to_be_bytes()), attr(2, &7u64.to_be_bytes())].concat();
        let expr = [attr(1, &name("counter")), attr(2, &data)].concat();
        assert_eq!(counter_expr(&expr), Some((7, 700)));
        let other = [attr(1, &name("lookup")), attr(2, &data)].concat();
        assert_eq!(first_counter(Some(&[attr(1, &other), attr(1, &expr)].concat())), Some((7, 700)));
        assert_eq!(comment(&[1, 2, 9, 9, 0, 5, b'a', b'b', b'c', b'd', 0]), Some("abcd".into()));
        assert_eq!(comment(&[0, 9, b'x']), None);
    }

    fn nft(script: &str) {
        let mut c = std::process::Command::new("nft").args(["-f", "-"]).stdin(std::process::Stdio::piped()).spawn().unwrap();
        std::io::Write::write_all(c.stdin.as_mut().unwrap(), script.as_bytes()).unwrap();
        drop(c.stdin.take());
        assert!(c.wait().unwrap().success());
    }

    fn json(args: &[&str]) -> serde_json::Value {
        let o = std::process::Command::new("nft").arg("-j").args(args).output().unwrap();
        serde_json::from_slice(&o.stdout).unwrap()
    }

    fn nft_elems(fam: &str, table: &str, set: &str) -> Vec<(String, u64, u64, Option<u64>)> {
        let v = json(&["list", "set", fam, table, set]);
        let items = v["nftables"].as_array().unwrap();
        let s = items.iter().find_map(|i| i.get("set")).unwrap();
        let mut out: Vec<_> = s["elem"].as_array().into_iter().flatten().map(|e| {
            let e = &e["elem"];
            let val = &e["val"];
            let key = match val.get("concat") {
                Some(c) => c.as_array().unwrap().iter().map(|x| x.as_str().map(|s| s.to_lowercase()).unwrap_or_else(|| x.to_string())).collect::<Vec<_>>().join(" . "),
                None => val.as_str().unwrap().to_lowercase(),
            };
            (key, e["counter"]["packets"].as_u64().unwrap(), e["counter"]["bytes"].as_u64().unwrap(), e["expires"].as_u64())
        }).collect();
        out.sort();
        out
    }

    fn ours(fam: &str, table: &str, set: &str, lens: &[usize]) -> Vec<(String, u64, u64, Option<u64>)> {
        let (_, elems) = super::set(fam, table, set).unwrap();
        let mut out: Vec<_> = elems.iter().map(|e| {
            let key = if lens.len() == 1 { value(&e.key).unwrap() } else {
                let f = fields(&e.key, lens).unwrap();
                let parts: Vec<String> = f.iter().zip(lens).map(|(b, n)| match n {
                    6 => mac(b),
                    2 => u16::from_be_bytes([b[0], b[1]]).to_string(),
                    _ => addr(b).unwrap(),
                }).collect();
                parts.join(" . ")
            };
            (key, e.packets.unwrap(), e.bytes.unwrap(), e.expires_ms.map(|m| m / 1000))
        }).collect();
        out.sort();
        out
    }

    #[test]
    #[ignore = "needs root and nft; run in the lab VM"]
    fn netlink_reads_match_nft() {
        let _ = std::process::Command::new("nft").args(["delete", "table", "inet", "fgweq"]).status();
        let _ = std::process::Command::new("nft").args(["delete", "table", "netdev", "fgweq"]).status();
        nft(r#"table inet fgweq {
  counter blocked { packets 1234 bytes 98765 }
  set seen4 { type ether_addr . ipv4_addr; flags timeout; counter; elements = { 02:00:00:00:00:01 . 10.10.10.9 timeout 1h counter packets 3 bytes 300, 02:aa:00:00:00:02 . 169.254.3.4 timeout 10m counter packets 0 bytes 0 } }
  set seen6 { type ether_addr . ipv6_addr; counter; elements = { 02:00:00:00:00:0a . fd00::a counter packets 5 bytes 500, 02:00:00:00:00:0b . 2606:4700::1111 counter packets 1 bytes 64 } }
  set dev_up { type ipv4_addr; counter; elements = { 10.10.10.42 counter packets 3 bytes 420 } }
  set dev_down6 { type ipv6_addr; counter; elements = { fd00::42 counter packets 4 bytes 4200 } }
  set dev_down { type ether_addr; counter; elements = { aa:bb:cc:00:11:22 counter packets 6 bytes 60 } }
  chain input { type filter hook input priority 0; policy accept;
    ip saddr 192.0.2.1 counter packets 7 bytes 70 accept comment "foilgw-safety"
    ip saddr 192.0.2.2 counter packets 9 bytes 90 drop
  }
  chain forward { type filter hook forward priority 0; policy accept;
    ip saddr 192.0.2.3 accept comment "other"
  }
}
table netdev fgweq {
  set l2 { type ether_addr . ether_type; flags timeout; elements = { 02:00:00:00:00:77 . 0x88cc timeout 5m } }
}
"#);
        assert!(table_present("inet", "fgweq").unwrap());
        assert!(table_present("netdev", "fgweq").unwrap());
        assert!(!table_present("bridge", "fgweq").unwrap());
        assert!(!table_exists("inet", "fgweq_none"));
        let c = json(&["list", "counter", "inet", "fgweq", "blocked"]);
        let c = c["nftables"].as_array().unwrap().iter().find_map(|i| i.get("counter")).unwrap().clone();
        assert_eq!(counter("inet", "fgweq", "blocked").unwrap(), (c["packets"].as_u64().unwrap(), c["bytes"].as_u64().unwrap()));
        for (set, lens) in [("seen4", vec![6, 4]), ("seen6", vec![6, 16]), ("dev_up", vec![4]), ("dev_down6", vec![16]), ("dev_down", vec![6])] {
            let theirs = nft_elems("inet", "fgweq", set);
            let mine = ours("inet", "fgweq", set, &lens);
            assert_eq!(mine.len(), theirs.len(), "{set}");
            for (a, b) in mine.iter().zip(&theirs) {
                assert_eq!((&a.0, a.1, a.2), (&b.0, b.1, b.2), "{set}");
                if let (Some(x), Some(y)) = (a.3, b.3) {
                    assert!(x.abs_diff(y) <= 2, "{set} expiry {x} vs {y}");
                }
                assert_eq!(a.3.is_some(), b.3.is_some(), "{set}");
            }
            println!("{set}: {mine:?}");
        }
        let (_, l2) = super::set("netdev", "fgweq", "l2").unwrap();
        let f = fields(&l2[0].key, &[6, 2]).unwrap();
        assert_eq!((mac(&f[0]), u16::from_be_bytes([f[1][0], f[1][1]])), ("02:00:00:00:00:77".to_string(), 0x88cc));
        assert!(l2[0].expires_ms.unwrap() <= 300_000);
        let r = rules("inet", "fgweq").unwrap();
        let summary: Vec<_> = r.iter().map(|r| (r.chain.as_str(), r.comment.as_deref(), r.packets)).collect();
        assert_eq!(summary, vec![("input", Some("foilgw-safety"), Some(7)), ("input", None, Some(9)), ("forward", Some("other"), None)]);
        let _ = std::process::Command::new("nft").args(["delete", "table", "inet", "fgweq"]).status();
        let _ = std::process::Command::new("nft").args(["delete", "table", "netdev", "fgweq"]).status();
    }
}
