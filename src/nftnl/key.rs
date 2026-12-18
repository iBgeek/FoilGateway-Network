use std::net::{Ipv4Addr, Ipv6Addr};

pub fn fields(key: &[u8], lens: &[usize]) -> Option<Vec<Vec<u8>>> {
    let mut at = 0;
    let mut out = Vec::new();
    for &n in lens {
        out.push(key.get(at..at + n)?.to_vec());
        at += n.div_ceil(4) * 4;
    }
    (at == key.len()).then_some(out)
}

pub fn mac(b: &[u8]) -> String {
    b.iter().take(6).map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(":")
}

pub fn addr(b: &[u8]) -> Option<String> {
    match b.len() {
        4 => Some(Ipv4Addr::from(<[u8; 4]>::try_from(b).ok()?).to_string()),
        16 => Some(Ipv6Addr::from(<[u8; 16]>::try_from(b).ok()?).to_string()),
        _ => None,
    }
}

pub fn value(b: &[u8]) -> Option<String> {
    match b.len() {
        6 | 8 => Some(mac(b)),
        _ => addr(b),
    }
}
