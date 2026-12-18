use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const SET: &str = "l2_seen";
pub const TIMEOUT_SECS: u64 = 7 * 86400;
pub const LLC: u16 = 0;
const CHECKED: [u16; 6] = [0x0800, 0x86dd, 0x0806, 0x8100, 0x8863, 0x8864];
const MAX_KEYS: usize = 2048;

pub fn key(raw: u16) -> u16 {
    if raw < 0x0600 { LLC } else { raw }
}

pub fn blockable(t: u16) -> bool {
    t == LLC || (t >= 0x0600 && !CHECKED.contains(&t) && t != 0x88a8)
}

pub fn name(t: u16) -> &'static str {
    match t {
        LLC => "802.3 LLC (Spanning Tree, NetBIOS and similar)",
        0x0842 => "Wake-on-LAN",
        0x22f0 => "AVTP (Audio Video Bridging)",
        0x22f3 => "TRILL",
        0x8035 => "Reverse ARP",
        0x809b => "AppleTalk",
        0x80f3 => "AppleTalk ARP",
        0x8137 | 0x8138 => "IPX",
        0x8808 => "Ethernet Flow Control",
        0x8809 => "LACP / Slow Protocols",
        0x8847 | 0x8848 => "MPLS",
        0x886d => "Intel ANS",
        0x887b => "HomePlug",
        0x888e => "802.1X (EAPOL)",
        0x8892 => "PROFINET",
        0x8899 => "Realtek RRCP",
        0x889a => "HyperSCSI",
        0x88a2 => "ATA over Ethernet",
        0x88a4 => "EtherCAT",
        0x88b5 | 0x88b6 => "Local Experimental",
        0x88b7 => "OUI Extended",
        0x88b8 => "GOOSE (IEC 61850)",
        0x88ba => "Sampled Values (IEC 61850)",
        0x88cc => "LLDP",
        0x88cd => "SERCOS III",
        0x88e1 => "HomePlug AV",
        0x88e3 => "Media Redundancy (MRP)",
        0x88e5 => "MACsec",
        0x88e7 => "Provider Backbone Bridging",
        0x88f7 => "Precision Time (PTP)",
        0x88fb => "Parallel Redundancy (PRP)",
        0x8902 => "Connectivity Fault Management",
        0x8906 => "Fibre Channel over Ethernet",
        0x8914 => "FCoE Initialization",
        0x8915 => "RoCE",
        0x891d => "TTEthernet",
        0x893a => "IEEE 1905.1 (EasyMesh)",
        0x892f => "HSR",
        0x9000 => "Loopback Test",
        _ => "",
    }
}

pub fn label(t: u16) -> String {
    match (t, name(t)) {
        (LLC, n) => n.to_string(),
        (_, "") => format!("Unknown Type (0x{t:04x})"),
        (_, n) => format!("{n} (0x{t:04x})"),
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Seen {
    pub packets: u64,
    pub bytes: u64,
    pub first: i64,
    pub last: i64,
}

pub type Elem = (String, u16, u64, u64, i64);

#[derive(Default)]
pub struct Tracker {
    pub seen: BTreeMap<String, Seen>,
    kernel: BTreeMap<String, (u64, u64)>,
    handle: Option<u64>,
    dirty: bool,
}

pub fn split(k: &str) -> Option<(&str, u16)> {
    let (m, t) = k.split_once(' ')?;
    Some((m, t.parse().ok()?))
}

impl Tracker {
    pub fn load(path: &str) -> Tracker {
        let seen = std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        Tracker { seen, ..Default::default() }
    }

    pub fn save(&mut self, path: &str) {
        if !self.dirty {
            return;
        }
        if let Ok(b) = serde_json::to_vec(&self.seen) {
            if crate::safefile::write(path, &b, false, false).is_ok() {
                self.dirty = false;
            }
        }
    }

    pub fn merge(&mut self, handle: Option<u64>, elems: &[Elem], now: i64) -> Vec<(String, u16)> {
        if handle != self.handle {
            self.kernel.clear();
            self.handle = handle;
        }
        let mut now_k: BTreeMap<String, (u64, u64, i64)> = BTreeMap::new();
        for (mac, raw, p, b, ago) in elems {
            let e = now_k.entry(format!("{mac} {}", key(*raw))).or_insert((0, 0, i64::MAX));
            e.0 += p;
            e.1 += b;
            e.2 = e.2.min((*ago).max(0));
        }
        let mut fresh = Vec::new();
        for (k, (p, b, ago)) in &now_k {
            let (kp, kb) = self.kernel.get(k).copied().unwrap_or((0, 0));
            let (dp, db) = if *p < kp { (*p, *b) } else { (p - kp, b.saturating_sub(kb)) };
            if dp == 0 {
                continue;
            }
            let at = now - ago;
            let s = self.seen.entry(k.clone()).or_insert_with(|| {
                if let Some((m, t)) = split(k) {
                    fresh.push((m.to_string(), t));
                }
                Seen { first: at, ..Default::default() }
            });
            s.packets += dp;
            s.bytes += db;
            s.last = s.last.max(at);
            self.dirty = true;
        }
        self.kernel = now_k.into_iter().map(|(k, (p, b, _))| (k, (p, b))).collect();
        while self.seen.len() > MAX_KEYS {
            let Some(oldest) = self.seen.iter().min_by_key(|(_, s)| s.last).map(|(k, _)| k.clone()) else { break };
            self.seen.remove(&oldest);
        }
        fresh
    }
}

pub fn elems(set: &[crate::nftnl::Elem]) -> Vec<Elem> {
    set.iter()
        .filter_map(|e| {
            let f = crate::nftnl::fields(&e.key, &[6, 2])?;
            let expires = e.expires_ms.map_or(TIMEOUT_SECS, |ms| ms / 1000);
            Some((crate::nftnl::mac(&f[0]), u16::from_be_bytes([f[1][0], f[1][1]]), e.packets.unwrap_or(0), e.bytes.unwrap_or(0), TIMEOUT_SECS.saturating_sub(expires) as i64))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read() -> Vec<crate::nftnl::Elem> {
        let el = |ty: u16, exp: u64, p: u64, b: u64| {
            let mut key = vec![2, 0, 0, 0, 0, 0x77, 0, 0];
            key.extend_from_slice(&ty.to_be_bytes());
            key.extend_from_slice(&[0, 0]);
            crate::nftnl::Elem { key, packets: Some(p), bytes: Some(b), expires_ms: Some(exp * 1000 + 400) }
        };
        vec![el(48, 604799, 1, 48), el(35020, 604790, 3, 138)]
    }

    #[test]
    fn reads_the_kernel_set_and_keeps_totals_across_reloads() {
        let (h, e) = (Some(2), elems(&read()));
        assert_eq!(e[1], ("02:00:00:00:00:77".into(), 0x88cc, 3, 138, 10));
        let mut t = Tracker::default();
        let fresh = t.merge(h, &e, 1000);
        assert_eq!(fresh, vec![("02:00:00:00:00:77".into(), LLC), ("02:00:00:00:00:77".into(), 0x88cc)]);
        assert_eq!(t.seen["02:00:00:00:00:77 35020"], Seen { packets: 3, bytes: 138, first: 990, last: 990 });
        assert!(t.merge(h, &e, 1005).is_empty());
        assert_eq!(t.seen["02:00:00:00:00:77 35020"].packets, 3);
        let e2 = vec![("02:00:00:00:00:77".to_string(), 0x88cc, 2, 92, 0)];
        assert!(t.merge(Some(9), &e2, 2000).is_empty());
        assert_eq!(t.seen["02:00:00:00:00:77 35020"], Seen { packets: 5, bytes: 230, first: 990, last: 2000 });
    }

    #[test]
    fn names_and_what_can_be_blocked() {
        assert_eq!(label(0x88cc), "LLDP (0x88cc)");
        assert_eq!(label(0x1234), "Unknown Type (0x1234)");
        assert_eq!(key(0x0030), LLC);
        assert!(blockable(LLC) && blockable(0x88cc) && !blockable(0x0800) && !blockable(0x8100) && !blockable(0x0300));
    }
}
