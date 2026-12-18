use super::*;

pub fn port_risk(proto: &str, port: u16) -> Option<&'static str> {
    Some(match (proto, port) {
        ("tcp", 3389) => "Not recommended from outside: Remote Desktop is heavily scanned. Home-network use is fine under Normal.",
        ("tcp", 445) | ("tcp", 139) => "Not recommended: Windows file sharing, a favourite of ransomware.",
        ("udp", 137) | ("udp", 138) => "Not recommended: old Windows name service, leaks device names.",
        ("tcp", 23) => "Not recommended: Telnet sends passwords in plain text.",
        ("tcp", 21) => "Not recommended: FTP sends passwords in plain text.",
        ("tcp", 5900..=5903) => "Not recommended: VNC is often attacked and weakly protected.",
        ("tcp", 22) => "Use with care: SSH gets constant password guessing. Use keys.",
        ("udp", 1900) | ("tcp", 1900) => "Not recommended: UPnP lets devices open ports on their own.",
        ("tcp", 3306) | ("tcp", 1433) | ("tcp", 5432) | ("tcp", 27017) | ("tcp", 6379) => "Not recommended: databases shouldn't be reachable from outside their machine.",
        ("tcp", 9100) | ("tcp", 631) | ("tcp", 515) => "Not recommended: printers are easy to take over.",
        ("tcp", 80) | ("tcp", 8080) => "Use with care: plain HTTP isn't encrypted.",
        ("udp", 161) => "Not recommended: SNMP often has default passwords.",
        ("tcp", 135) => "Not recommended: Windows RPC, often attacked.",
        ("tcp", 5985) | ("tcp", 5986) => "Not recommended: remote PowerShell, a common way in.",
        _ => return None,
    })
}

pub(super) fn own_note(mine: Option<&str>, global: Option<&str>) -> Option<(String, bool)> {
    let (mine, global) = (mine?, global?);
    Some(if mine == global {
        (format!("This device's own setting is used instead of the Global setting ({}).", choice_name(global)), false)
    } else {
        (format!("This device's own setting ({}) is used instead of the Global setting ({}).", choice_name(mine), choice_name(global)), true)
    })
}

pub(super) fn port_name(proto: &str, port: u16) -> &'static str {
    match (proto, port) {
        ("tcp", 3389) => "Remote Desktop",
        ("tcp", 22) => "SSH",
        ("tcp", 80) => "Web (HTTP)",
        ("tcp", 443) => "Web (HTTPS)",
        ("tcp", 445) => "File sharing (SMB)",
        ("tcp", 139) | ("udp", 137) | ("udp", 138) => "NetBIOS",
        ("tcp", 21) => "FTP",
        ("tcp", 23) => "Telnet",
        ("tcp", 5900..=5903) => "VNC",
        ("udp", 1900) => "UPnP",
        ("tcp", 3306) => "MySQL",
        ("tcp", 1433) => "SQL Server",
        ("tcp", 5432) => "PostgreSQL",
        ("tcp", 27017) => "MongoDB",
        ("tcp", 6379) => "Redis",
        ("tcp", 9100) | ("tcp", 631) | ("tcp", 515) => "Printer",
        ("tcp", 8080) => "Web (alternate)",
        ("udp", 161) => "SNMP",
        ("tcp", 5985) | ("tcp", 5986) => "Remote PowerShell",
        ("udp", 53) | ("tcp", 53) => "DNS",
        _ => "",
    }
}

pub(super) fn port_label(proto: &str, port: u16) -> String {
    format!("{} {port}", proto.to_uppercase())
}

pub(super) fn direction(inbound: bool, outbound: bool) -> &'static str {
    match (inbound, outbound) {
        (true, true) => "Both",
        (true, false) => "Inbound",
        (false, true) => "Outbound",
        _ => "Not seen yet",
    }
}

#[derive(Default)]
pub(super) struct PortRow {
    set: Option<&'static str>,
    hits: u64,
    last_seen: i64,
    from: String,
    new: bool,
    custom: bool,
    group: bool,
    outbound: bool,
    overrides: usize,
    own: Vec<(String, &'static str)>,
}

pub(super) fn ports(app: &App, user: &str, req: &Req) -> Value {
    let q = qs(req, "q").to_lowercase();
    let (offset, limit) = (qn(req, "offset", 0, i64::MAX) as usize, qn(req, "limit", 100, 500) as usize);
    let devices_tab = qs(req, "tab") == "devices";
    let out = {
        let pol = read_lock(&app.policy);
        let mut rows: std::collections::BTreeMap<(String, u16), PortRow> = Default::default();
        for i in &pol.inbound {
            let r = rows.entry((i.proto.clone(), i.port)).or_default();
            if i.mac.is_empty() {
                r.set = Some(i.choice());
                r.custom |= i.custom;
                r.group = i.on && i.group;
            } else if i.is_own() {
                r.overrides += 1;
                r.own.push((i.mac.clone(), i.choice()));
            }
            r.hits += i.hits;
            r.new |= i.new;
            if i.last_seen > r.last_seen {
                r.last_seen = i.last_seen;
                r.from = i.from.clone();
            }
        }
        for (k, t) in &pol.out_seen {
            let Some((proto, port)) = k.split_once(' ').and_then(|(a, b)| Some((a.to_string(), b.parse::<u16>().ok()?))) else { continue };
            let r = rows.entry((proto, port)).or_default();
            r.outbound = true;
            r.last_seen = r.last_seen.max(*t);
        }
        let known: Vec<Value> = rows.iter().map(|((proto, port), r)| json!({ "proto": proto, "port": port, "label": port_label(proto, *port), "name": port_name(proto, *port), "set": r.set })).collect();
        if !devices_tab {
            let list: Vec<Value> = rows
                .iter()
                .filter(|((proto, port), _)| q.is_empty() || format!("{} {}", port_label(proto, *port), port_name(proto, *port)).to_lowercase().contains(&q))
                .map(|((proto, port), r)| {
                    json!({
                        "proto": proto, "port": port, "label": port_label(proto, *port), "name": port_name(proto, *port), "risk": port_risk(proto, *port),
                        "choice": r.set.unwrap_or("default"), "set": r.set.is_some(), "custom": r.custom, "group": r.group, "new": r.new,
                        "direction": direction(r.hits > 0, r.outbound), "hits": r.hits, "last_seen": r.last_seen, "from": r.from, "overrides": r.overrides,
                        "own_devices": r.own.iter().map(|(mac, c)| json!({ "mac": mac, "label": pol.devices.get(mac).map(|d| App::device_label(d, mac)).unwrap_or_else(|| mac.clone()), "choice": c })).collect::<Vec<_>>(),
                    })
                })
                .collect();
            json!({ "tab": "global", "total": list.len(), "ports": list, "known": known, "mode": pol.mode })
        } else {
            let global: HashMap<(&str, u16), &'static str> = pol.inbound.iter().filter(|i| i.mac.is_empty()).map(|i| ((i.proto.as_str(), i.port), i.choice())).collect();
            let mut own: HashMap<&str, Vec<&crate::policy::InPort>> = HashMap::new();
            for i in pol.inbound.iter().filter(|i| i.is_own()) {
                own.entry(i.mac.as_str()).or_default().push(i);
            }
            let show = qs(req, "show");
            let open = qs(req, "open");
            let count = |m: &str| own.get(m).map_or(0, |v| v.len());
            let mut macs: Vec<(&String, &crate::policy::Device)> = pol
                .devices
                .iter()
                .filter(|(m, _)| match show.as_str() {
                    "own" => count(m) > 0,
                    "none" => count(m) == 0,
                    _ => true,
                })
                .filter(|(m, d)| q.is_empty() || device_words(m, d).contains(&q))
                .collect();
            match qs(req, "sort").as_str() {
                "name" => macs.sort_by_cached_key(|(m, d)| App::device_label(d, m).to_lowercase()),
                "ip" => macs.sort_by_cached_key(|(_, d)| (d.ip.parse::<std::net::Ipv4Addr>().map(u32::from).unwrap_or(u32::MAX), d.ip.clone())),
                "seen" => macs.sort_by_key(|(_, d)| std::cmp::Reverse(d.last_seen)),
                _ => macs.sort_by_cached_key(|(m, d)| (count(m) == 0, App::device_label(d, m).to_lowercase())),
            }
            let total = macs.len();
            let list: Vec<Value> = macs
                .into_iter()
                .skip(offset)
                .take(limit)
                .map(|(m, d)| {
                    let shut = matches!(d.policy, DevicePolicy::Block | DevicePolicy::LanOnly).then_some(d.policy);
                    let mut v = json!({ "mac": m, "label": App::device_label(d, m), "ip": d.ip, "shut": shut, "own": count(m) });
                    if *m == open {
                        let mine: HashMap<(&str, u16), &crate::policy::InPort> = own.get(m.as_str()).map(|v| v.iter().map(|i| ((i.proto.as_str(), i.port), *i)).collect()).unwrap_or_default();
                        let ports: Vec<Value> = rows
                            .iter()
                            .map(|((proto, port), r)| {
                                let g = global.get(&(proto.as_str(), *port)).copied();
                                let mine = mine.get(&(proto.as_str(), *port));
                                json!({
                                    "proto": proto, "port": port, "label": port_label(proto, *port), "name": port_name(proto, *port), "risk": port_risk(proto, *port),
                                    "direction": direction(r.hits > 0, r.outbound), "new": r.new,
                                    "choice": mine.map_or("global", |i| i.choice()), "global": g.unwrap_or("block_wan"),
                                    "note": own_note(mine.map(|i| i.choice()), g).map(|(t, _)| t), "note_warn": own_note(mine.map(|i| i.choice()), g).is_some_and(|(_, w)| w),
                                })
                            })
                            .collect();
                        v["ports"] = json!(ports);
                    }
                    v
                })
                .collect();
            json!({ "tab": "devices", "total": total, "offset": offset, "devices": list, "known": known, "with_own": own.len(), "mode": pol.mode })
        }
    };
    let mut out = out;
    out["status"] = status(app, user);
    out
}
