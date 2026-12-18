use super::*;

#[derive(Debug, PartialEq)]
pub struct Block {
    pub reason: String,
    pub audit: bool,
    pub inif: String,
    pub physin: String,
    pub smac: String,
    pub dmac: String,
    pub src: String,
    pub dst: String,
    pub proto: String,
    pub dport: u16,
}

pub fn parse_block(line: &str) -> Option<Block> {
    let msg = line.split_once(';').map(|x| x.1).unwrap_or(line);
    let rest = msg.trim_start().strip_prefix(rules::LOG_PREFIX)?;
    let word = rest.split_whitespace().next()?;
    let (audit, reason) = match word.strip_prefix("audit:") {
        Some(r) => (true, r.to_string()),
        None => (false, word.to_string()),
    };
    if !rules::REASONS.iter().any(|r| r.0 == reason) {
        return None;
    }
    let field = |k: &str| rest.split_whitespace().find_map(|w| w.strip_prefix(k)).unwrap_or("").to_string();
    let mac = field("MAC=");
    let pairs: Vec<&str> = mac.split(':').collect();
    let (dmac, smac) = if pairs.len() >= 12 { (pairs[..6].join(":"), pairs[6..12].join(":")) } else { (String::new(), String::new()) };
    Some(Block {
        reason,
        audit,
        inif: field("IN="),
        physin: field("PHYSIN="),
        smac,
        dmac,
        src: field("SRC="),
        dst: field("DST="),
        proto: field("PROTO=").to_ascii_lowercase(),
        dport: field("DPT=").parse().unwrap_or(0),
    })
}

pub fn retry_after(tries: u32) -> i64 {
    (120i64 << tries.min(5)).min(3600)
}

pub(super) fn in_net(ip: std::net::Ipv4Addr, net: &str) -> bool {
    let (a, len) = net.split_once('/').unwrap_or((net, "32"));
    let (Ok(a), Ok(len)) = (a.parse::<std::net::Ipv4Addr>(), len.parse::<u32>()) else { return false };
    let m = if len == 0 { 0 } else { u32::MAX << (32 - len.min(32)) };
    u32::from(ip) & m == u32::from(a) & m
}

pub(super) fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

pub(super) fn missing_port(router: bool, wan: &str, lan: &[String], members: &[String]) -> Option<String> {
    let name = crate::bridge::NAME;
    let has = members.join(", ");
    if !lan.iter().any(|l| members.iter().any(|m| m == l)) {
        return Some(format!("the bridge is missing its LAN port ({name} has {}; it needs {})", if has.is_empty() { "none".into() } else { has }, lan.join(" or ")));
    }
    let wan_on = members.iter().any(|m| m == wan);
    if router && wan_on {
        return Some(format!("the WAN port {wan} is still on the bridge, so Router mode isn't set up ({name} has {has})"));
    }
    if !router && !wan_on {
        return Some(format!("the bridge is missing its WAN port ({name} has {has}; it needs {wan})"));
    }
    None
}

pub(super) fn sticky_name_hint(
    devices: &std::collections::BTreeMap<String, Device>,
    new_mac: &str,
    ip: &str,
    host: &str,
    now: i64,
    strong: bool,
) -> Option<(String, String)> {
    if !crate::oui::is_private(new_mac) {
        return None;
    }
    let quiet_need = if strong { 30 } else { 60 };
    let mut best: Option<(i64, String, String)> = None;
    for (mac, d) in devices {
        if mac == new_mac {
            continue;
        }
        if now.saturating_sub(d.last_seen) < quiet_need {
            continue;
        }
        let ip_hit = !ip.is_empty() && d.ip == ip;
        let host_hit = !host.is_empty()
            && ((!d.hostname.is_empty() && d.hostname.eq_ignore_ascii_case(host))
                || (!d.name.is_empty() && d.name.eq_ignore_ascii_case(host)));
        if !(ip_hit || host_hit) {
            continue;
        }
        let name = if !d.name.is_empty() {
            d.name.clone()
        } else if !d.hostname.is_empty() {
            d.hostname.clone()
        } else {
            continue;
        };
        let score = d.last_seen;
        if best.as_ref().map(|(s, _, _)| score >= *s).unwrap_or(true) {
            best = Some((score, name, mac.clone()));
        }
    }
    best.map(|(_, name, mac)| (name, mac))
}
