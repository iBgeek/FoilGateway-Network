pub const T_A: u16 = 1;
pub const T_CNAME: u16 = 5;
pub const T_SOA: u16 = 6;
pub const T_PTR: u16 = 12;
pub const T_AAAA: u16 = 28;
pub const T_OPT: u16 = 41;

pub const NOERROR: u8 = 0;
pub const SERVFAIL: u8 = 2;
pub const NXDOMAIN: u8 = 3;
pub const NOTIMP: u8 = 4;
pub const REFUSED: u8 = 5;

#[derive(Clone, Debug, PartialEq)]
pub struct Query {
    pub id: u16,
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    pub q_end: usize,
    pub cd: bool,
}

fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]))
}
fn u32_at(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_be_bytes([*b.get(i)?, *b.get(i + 1)?, *b.get(i + 2)?, *b.get(i + 3)?]))
}

pub fn read_name(b: &[u8], pos: &mut usize) -> Option<String> {
    let mut out = String::new();
    let mut i = *pos;
    let mut jumped = false;
    let mut hops = 0;
    loop {
        let len = *b.get(i)? as usize;
        if len & 0xC0 == 0xC0 {
            let ptr = (u16_at(b, i)? & 0x3FFF) as usize;
            if !jumped {
                *pos = i + 2;
            }
            jumped = true;
            hops += 1;
            if hops > 32 || ptr >= b.len() {
                return None;
            }
            i = ptr;
            continue;
        }
        if len & 0xC0 != 0 {
            return None;
        }
        if len == 0 {
            if !jumped {
                *pos = i + 1;
            }
            break;
        }
        let label = b.get(i + 1..i + 1 + len)?;
        if !out.is_empty() {
            out.push('.');
        }
        for &c in label {
            if c.is_ascii_graphic() && c != b'.' && c != b'\\' {
                out.push(c.to_ascii_lowercase() as char);
            } else {
                out.push_str(&format!("\\{:03}", c));
            }
        }
        if out.len() > 255 {
            return None;
        }
        i += 1 + len;
    }
    Some(out)
}

pub fn parse_query(b: &[u8]) -> Option<Query> {
    if b.len() < 12 {
        return None;
    }
    let flags = u16_at(b, 2)?;
    let qr = flags & 0x8000 != 0;
    let opcode = (flags >> 11) & 0xF;
    if qr || opcode != 0 || u16_at(b, 4)? != 1 {
        return None;
    }
    let mut pos = 12;
    let name = read_name(b, &mut pos)?;
    let qtype = u16_at(b, pos)?;
    let qclass = u16_at(b, pos + 2)?;
    Some(Query { id: u16_at(b, 0)?, name, qtype, qclass, q_end: pos + 4, cd: flags & 0x0010 != 0 })
}

pub fn rcode(b: &[u8]) -> Option<u8> {
    Some((*b.get(3)?) & 0x0F)
}
pub fn is_truncated(b: &[u8]) -> bool {
    b.get(2).is_some_and(|f| f & 0x02 != 0)
}
pub fn authentic(b: &[u8]) -> bool {
    b.get(3).is_some_and(|f| f & 0x20 != 0)
}
pub fn set_id(b: &mut [u8], id: u16) {
    if b.len() >= 2 {
        b[..2].copy_from_slice(&id.to_be_bytes());
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Rdata {
    A(std::net::Ipv4Addr),
    Aaaa(std::net::Ipv6Addr),
    Cname(String),
}

fn put_name(out: &mut Vec<u8>, name: &str) {
    for l in name.split('.').filter(|l| !l.is_empty()) {
        let l = &l.as_bytes()[..l.len().min(63)];
        out.push(l.len() as u8);
        out.extend_from_slice(l);
    }
    out.push(0);
}

pub fn answer(req: &[u8], q: &Query, rc: u8, recs: &[Rdata], ttl: u32) -> Vec<u8> {
    let rd = req.get(2).map(|f| f & 0x01).unwrap_or(0);
    let mut out = Vec::with_capacity(q.q_end + 32 * recs.len());
    out.extend_from_slice(&q.id.to_be_bytes());
    out.push(0x80 | rd);
    out.push(0x80 | (rc & 0x0F));
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(recs.len() as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&req[12..q.q_end]);
    for r in recs {
        out.extend_from_slice(&[0xC0, 0x0C]);
        let (t, data) = match r {
            Rdata::A(a) => (T_A, a.octets().to_vec()),
            Rdata::Aaaa(a) => (T_AAAA, a.octets().to_vec()),
            Rdata::Cname(n) => {
                let mut v = vec![];
                put_name(&mut v, n);
                (T_CNAME, v)
            }
        };
        out.extend_from_slice(&t.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(&data);
    }
    out
}

pub fn make_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    put_name(&mut out, name);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out
}

fn records(b: &[u8]) -> Option<Vec<(usize, u16, u32, std::ops::Range<usize>)>> {
    let qd = u16_at(b, 4)? as usize;
    let n = u16_at(b, 6)? as usize + u16_at(b, 8)? as usize + u16_at(b, 10)? as usize;
    let mut pos = 12;
    for _ in 0..qd {
        read_name(b, &mut pos)?;
        pos += 4;
    }
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        read_name(b, &mut pos)?;
        let t = u16_at(b, pos)?;
        let ttl = u32_at(b, pos + 4)?;
        let len = u16_at(b, pos + 8)? as usize;
        let start = pos + 10;
        if start + len > b.len() {
            return None;
        }
        v.push((pos + 4, t, ttl, start..start + len));
        pos = start + len;
    }
    Some(v)
}

pub fn cache_ttl(b: &[u8]) -> Option<u32> {
    let rc = rcode(b)?;
    if rc != NOERROR && rc != NXDOMAIN {
        return None;
    }
    if is_truncated(b) {
        return None;
    }
    let recs = records(b)?;
    let an = u16_at(b, 6)? as usize;
    let mut min: Option<u32> = None;
    for (i, (_, t, ttl, data)) in recs.iter().enumerate() {
        if *t == T_OPT {
            continue;
        }
        let mut ttl = *ttl;
        if i >= an && *t == T_SOA {
            if data.len() >= 4 {
                ttl = ttl.min(u32_at(b, data.end - 4)?);
            }
        } else if i >= an {
            continue;
        }
        min = Some(min.map_or(ttl, |m| m.min(ttl)));
    }
    Some(min.unwrap_or(0).min(86400))
}

pub fn age(b: &mut [u8], secs: u32) {
    if let Some(recs) = records(b) {
        for (at, t, ttl, _) in recs {
            if t != T_OPT {
                b[at..at + 4].copy_from_slice(&ttl.saturating_sub(secs).to_be_bytes());
            }
        }
    }
}

pub fn answer_addrs(b: &[u8]) -> Vec<std::net::IpAddr> {
    let an = u16_at(b, 6).unwrap_or(0) as usize;
    let mut out = vec![];
    if let Some(recs) = records(b) {
        for (_, t, _, d) in recs.into_iter().take(an) {
            if t == T_A && d.len() == 4 {
                if let Ok(a) = <[u8; 4]>::try_from(&b[d]) {
                    out.push(std::net::IpAddr::from(a));
                }
            } else if t == T_AAAA && d.len() == 16 {
                if let Ok(a) = <[u8; 16]>::try_from(&b[d]) {
                    out.push(std::net::IpAddr::from(a));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn query_round_trip_and_answer() {
        let q = make_query(0x1234, "Ads.Example.COM", T_A);
        let p = parse_query(&q).unwrap();
        assert_eq!((p.id, p.name.as_str(), p.qtype, p.qclass, p.q_end, p.cd), (0x1234, "ads.example.com", T_A, 1, q.len(), false));
        let a = answer(&q, &p, NOERROR, &[Rdata::A(Ipv4Addr::UNSPECIFIED)], 60);
        assert_eq!(rcode(&a), Some(NOERROR));
        assert_eq!(answer_addrs(&a), vec![std::net::IpAddr::from(Ipv4Addr::UNSPECIFIED)]);
        assert_eq!(cache_ttl(&a), Some(60));
        let mut b = a.clone();
        age(&mut b, 45);
        assert_eq!(cache_ttl(&b), Some(15));
        age(&mut b, 100);
        assert_eq!(cache_ttl(&b), Some(0));
    }

    #[test]
    fn rejects_bad_input() {
        assert!(parse_query(&[]).is_none());
        assert!(parse_query(&[0; 11]).is_none());
        let mut q = make_query(1, "a", T_A);
        q[12] = 0xC0;
        q[13] = 12;
        assert!(parse_query(&q).is_none());
        let mut r = make_query(1, "a", T_A);
        r[2] |= 0x80;
        assert!(parse_query(&r).is_none());
        let q = make_query(1, "example.com", T_A);
        assert!(parse_query(&q[..q.len() - 3]).is_none());
        assert!(cache_ttl(&q[..14]).is_none());
    }

    #[test]
    fn odd_bytes_are_escaped() {
        let mut q = make_query(1, "ab", T_A);
        q[13] = b'.';
        assert_eq!(parse_query(&q).unwrap().name, "\\046b");
    }

    #[test]
    fn servfail_is_not_cached_and_nxdomain_uses_soa_min() {
        let q = make_query(7, "x.test", T_A);
        let p = parse_query(&q).unwrap();
        assert_eq!(cache_ttl(&answer(&q, &p, SERVFAIL, &[], 0)), None);
        let mut r = answer(&q, &p, NXDOMAIN, &[], 0);
        r[9] = 1;
        r.extend_from_slice(&[0xC0, 0x0C, 0, 6, 0, 1]);
        r.extend_from_slice(&3600u32.to_be_bytes());
        let mut rd = vec![0, 0];
        for v in [1u32, 2, 3, 4, 300] {
            rd.extend_from_slice(&v.to_be_bytes());
        }
        r.extend_from_slice(&(rd.len() as u16).to_be_bytes());
        r.extend_from_slice(&rd);
        assert_eq!(cache_ttl(&r), Some(300));
    }
}
