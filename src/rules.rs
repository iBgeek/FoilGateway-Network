use crate::config::Config;

pub const TABLE: &str = "foilgateway";
pub const SAFETY_TAG: &str = "foilgw-safety";

fn set(items: impl IntoIterator<Item = String>) -> String {
    format!("{{ {} }}", items.into_iter().collect::<Vec<_>>().join(", "))
}

pub fn safety(cfg: &Config, chain: &str) -> Vec<String> {
    if !cfg.safety {
        return Vec::new();
    }
    let v4: Vec<String> = cfg.safety_hosts.iter().filter(|h| h.is_ipv4()).map(|h| h.to_string()).collect();
    let v6: Vec<String> = cfg.safety_hosts.iter().filter(|h| h.is_ipv6()).map(|h| h.to_string()).collect();
    let ports = set(cfg.safety_ports.iter().map(|p| p.to_string()));
    let tag = format!("comment \"{SAFETY_TAG}\"");
    let mut r = Vec::new();
    match chain {
        "input" => {
            if !v4.is_empty() {
                let hosts = set(v4.iter().cloned());
                r.push(format!("ip saddr {hosts} tcp dport {ports} accept {tag}"));
                r.push(format!("ip saddr {hosts} icmp type echo-request accept {tag}"));
            }
            if !v6.is_empty() {
                let hosts = set(v6.iter().cloned());
                r.push(format!("ip6 saddr {hosts} tcp dport {ports} accept {tag}"));
                r.push(format!("ip6 saddr {hosts} icmpv6 type echo-request accept {tag}"));
            }
        }
        "output" => {
            if !v4.is_empty() {
                let hosts = set(v4.iter().cloned());
                r.push(format!("ip daddr {hosts} tcp sport {ports} accept {tag}"));
                r.push(format!("ip daddr {hosts} icmp type echo-reply accept {tag}"));
            }
            if !v6.is_empty() {
                let hosts = set(v6.iter().cloned());
                r.push(format!("ip6 daddr {hosts} tcp sport {ports} accept {tag}"));
                r.push(format!("ip6 daddr {hosts} icmpv6 type echo-reply accept {tag}"));
            }
        }
        "forward" => {}
        _ => {}
    }
    r
}

pub fn ruleset(cfg: &Config, blocks: &[(&str, Vec<String>)]) -> String {
    let mut out = format!("table inet {TABLE}\ndelete table inet {TABLE}\ntable inet {TABLE} {{\n");
    for chain in ["input", "forward", "output"] {
        out += &format!("  chain {chain} {{\n    type filter hook {chain} priority filter; policy accept;\n");
        for r in safety(cfg, chain) {
            out += &format!("    {r}\n");
        }
        for (c, rules) in blocks {
            if *c == chain {
                for r in rules {
                    out += &format!("    {r}\n");
                }
            }
        }
        out += "  }\n";
    }
    out + "}\n"
}

pub fn safety_first(cfg: &Config, listed: &str) -> Result<(), String> {
    if !cfg.safety {
        return Ok(());
    }
    let mut chain = "";
    let mut seen_other = false;
    let mut found = std::collections::HashMap::new();
    for line in listed.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("chain ") {
            chain = rest.split_whitespace().next().unwrap_or("");
            seen_other = false;
            continue;
        }
        if line.is_empty() || line == "}" || line.starts_with("type ") || line.starts_with("table ") {
            continue;
        }
        if line.contains(SAFETY_TAG) {
            if seen_other {
                return Err(format!("{chain}: a rule sits ahead of the safety rules"));
            }
            *found.entry(chain.to_string()).or_insert(0) += 1;
        } else {
            seen_other = true;
        }
    }
    for c in ["input", "forward", "output"] {
        let want = safety(cfg, c).len();
        if found.get(c).copied().unwrap_or(0) != want {
            return Err(format!("{c}: safety rules missing"));
        }
    }
    Ok(())
}


#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Normal,
    LanOnly,
    BlockAll,
    Audit,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Nets {
    pub v4: Vec<String>,
    pub v6: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Elems {
    pub v4: String,
    pub v6: String,
    pub n4: usize,
    pub n6: usize,
    pub hidden: bool,
}

impl Nets {
    pub fn add(&mut self, net: &str) {
        let list = if net.contains(':') { &mut self.v6 } else { &mut self.v4 };
        list.push(net.to_string());
    }
    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }
    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Match {
    Nets(Nets),
    Port(&'static str, u16),
}

#[derive(Clone, Debug, Default)]
pub struct DeviceRules {
    pub mac: String,
    pub policy: crate::policy::DevicePolicy,
    pub telemetry: bool,
    pub telemetry_off: bool,
    pub allow: Vec<Match>,
    pub deny: Vec<Match>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Inbound {
    pub proto: &'static str,
    pub port: u16,
    pub mac: Option<String>,
    pub on: bool,
    pub lan_off: bool,
    pub group: bool,
}

#[derive(Clone, Debug)]
pub struct Plan {
    pub mode: Mode,
    pub telemetry_all: bool,
    pub white: Nets,
    pub black: Nets,
    pub telemetry: Nets,
    pub threats: Nets,
    pub countries: std::sync::Arc<Elems>,
    pub devices: Vec<DeviceRules>,
    pub local: Nets,
    pub router: Nets,
    pub dns: Nets,
    pub inbound: Vec<Inbound>,
    pub audit: Vec<String>,
    pub strict_outbound: bool,
    pub strict_ports: Vec<(String, u16)>,
    pub ipv6_enabled: bool,
    pub block_vpn: bool,
    pub block_dot: bool,
    pub dns_proxy: bool,
    pub deep_detect: bool,
    pub l2_block: Vec<u16>,
    pub dns_port: Option<u16>,
    pub upnp_port: Option<u16>,
    pub vpn_port: Option<u16>,
    pub routed: bool,
    pub lan_bridge: bool,
    pub known: Vec<(String, String)>,
}

impl Default for Plan {
    fn default() -> Self {
        Plan {
            mode: Mode::Normal,
            telemetry_all: false,
            white: Nets::default(),
            black: Nets::default(),
            telemetry: Nets::default(),
            threats: Nets::default(),
            countries: std::sync::Arc::default(),
            devices: vec![],
            local: Nets::default(),
            router: Nets::default(),
            dns: Nets::default(),
            inbound: vec![],
            audit: vec![],
            strict_outbound: false,
            strict_ports: vec![],
            ipv6_enabled: true,
            block_vpn: false,
            block_dot: false,
            dns_proxy: false,
            deep_detect: false,
            l2_block: vec![],
            dns_port: None,
            upnp_port: None,
            vpn_port: None,
            routed: false,
            lan_bridge: false,
            known: vec![],
        }
    }
}

pub const REASONS: &[(&str, &str)] = &[
    ("mode", "Block everything is on"),
    ("lanonly", "LAN only is on"),
    ("ipv6", "Block IPv6 is on"),
    ("devblock", "device is set to Block all"),
    ("devlan", "device is set to LAN only"),
    ("devdeny", "on this device's deny list"),
    ("telemetry", "telemetry"),
    ("black", "on the Black list"),
    ("threat", "on a threat list"),
    ("country", "blocked country"),
    ("wan", "new connection from the router side"),
    ("lanport", "port blocked on the LAN side"),
    ("dot", "encrypted DNS on port 853"),
    ("vpn", "VPN / WireGuard port"),
    ("strict", "strict outbound"),
    ("l2", "a frame the gateway can't check (extra VLAN tag or not plain IP)"),
];
pub const LOG_PREFIX: &str = "fgw:";
const NOISY: &[&str] = &["telemetry", "devlan", "devblock"];
const REFUSED: &[&str] = &["telemetry"];
pub const BLOCK_COUNTER: &str = "blocked";
const NOT_AUDITED: &[&str] = &["mode", "lanonly", "ipv6"];

fn audited(rules: Vec<String>, plan: &Plan) -> Vec<String> {
    if plan.mode != Mode::Audit && plan.audit.is_empty() {
        return rules;
    }
    rules
        .into_iter()
        .map(|r| {
            for (reason, _) in REASONS {
                if NOT_AUDITED.contains(reason) {
                    continue;
                }
                let from = format!("jump drop_{reason}");
                if r.ends_with(&from) {
                    return format!("{}jump chk_{reason}", &r[..r.len() - from.len()]);
                }
            }
            r
        })
        .collect()
}

fn audit_chains(plan: &Plan, routed: Option<usize>) -> String {
    if plan.mode != Mode::Audit && plan.audit.is_empty() {
        return String::new();
    }
    let macs = set(plan.audit.iter().cloned());
    let pass=if plan.deep_detect {"dd_audit"}else{"pass"};
    let mut out = String::new();
    for (reason, _) in REASONS.iter().filter(|(r, _)| !NOT_AUDITED.contains(r)) {
        out += &format!("  chain chk_{reason} {{
");
        if plan.mode == Mode::Audit {
            out += &format!("    goto audit_{reason}
");
        } else {
            out += &format!("    ether saddr {macs} goto audit_{reason}
    ether daddr {macs} goto audit_{reason}
");
            if let Some(n) = routed {
                out += &format!("    ip daddr @rdev{n}4 goto audit_{reason}
    ip6 daddr @rdev{n}6 goto audit_{reason}
");
            }
            out += &format!("    goto drop_{reason}
");
        }
        out += "  }
";
        out += &format!(
            "  chain audit_{reason} {{
    ct direction original limit rate 20/second burst 40 packets log prefix \"{LOG_PREFIX}audit:{reason} \" level info
    goto {pass}
  }}
"
        );
    }
    out
}

pub const MARK_WAN: &str = "0x00466710";
pub const MARK_LAN: &str = "0x00466720";
const FROM_WAN: &str = "meta mark 0x00466710";
const FROM_LAN: &str = "meta mark 0x00466720";

const PRIVATE4: &[&str] = &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"];

fn q(name: &str) -> String {
    format!("\"{name}\"")
}

fn ipset(name: &str, kind: &str, items: &[String]) -> String {
    let mut items: Vec<&str> = items.iter().map(String::as_str).collect();
    items.sort_unstable();
    items.dedup();
    raw_set(name, kind, &items.join(", "), items.len(), false)
}

fn raw_set(name: &str, kind: &str, elems: &str, n: usize, hidden: bool) -> String {
    let mut out = format!("  set {name} {{\n    type {kind}; flags interval; auto-merge;\n");
    if hidden && n > 0 {
        out += &format!("    # {n} ranges from Geo-Blocking, not listed here\n");
    } else if !elems.is_empty() {
        out += &format!("    elements = {{ {elems} }}\n");
    }
    out + "  }\n"
}

fn sets(name: &str, nets: &Nets) -> String {
    ipset(&format!("{name}4"), "ipv4_addr", &nets.v4) + &ipset(&format!("{name}6"), "ipv6_addr", &nets.v6)
}

fn both_ways(set: &str, verdict: &str, only: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (fam, f) in [("ip", "4"), ("ip6", "6")] {
        out.push(format!("{only}{fam} daddr @{set}{f} {verdict}"));
        out.push(format!("{only}{fam} saddr @{set}{f} {verdict}"));
    }
    out.into_iter().map(|r| r.trim().to_string()).collect()
}

fn match_rules(mac: &str, m: &Match, verdict: &str) -> Vec<String> {
    match m {
        Match::Port(proto, port) => vec![
            format!("ether saddr {mac} {proto} dport {port} {verdict}"),
            format!("ether daddr {mac} {proto} sport {port} {verdict}"),
        ],
        Match::Nets(n) => {
            let mut out = Vec::new();
            for (fam, list) in [("ip", &n.v4), ("ip6", &n.v6)] {
                if !list.is_empty() {
                    let s = set(list.iter().cloned());
                    out.push(format!("ether saddr {mac} {fam} daddr {s} {verdict}"));
                    out.push(format!("ether daddr {mac} {fam} saddr {s} {verdict}"));
                }
            }
            out
        }
    }
}

fn lan_only(who_s: &str, who_d: &str, verdict: &str) -> Vec<String> {
    let (s, d) = (format!("{who_s} ").trim_start().to_string(), format!("{who_d} ").trim_start().to_string());
    vec![
        format!("{s}ip daddr @dns4 meta l4proto {{ tcp, udp }} th dport 53 accept"),
        format!("{d}ip saddr @dns4 meta l4proto {{ tcp, udp }} th sport 53 accept"),
        format!("{s}ip6 daddr @dns6 meta l4proto {{ tcp, udp }} th dport 53 accept"),
        format!("{d}ip6 saddr @dns6 meta l4proto {{ tcp, udp }} th sport 53 accept"),
        format!("{s}ip daddr @router4 {verdict}"),
        format!("{d}ip saddr @router4 {verdict}"),
        format!("{s}ip6 daddr @router6 {verdict}"),
        format!("{d}ip6 saddr @router6 {verdict}"),
        format!("{s}ip daddr != @local4 {verdict}"),
        format!("{d}ip saddr != @local4 {verdict}"),
        format!("{s}ip6 daddr != @local6 {verdict}"),
        format!("{d}ip6 saddr != @local6 {verdict}"),
    ]
}

fn inbound_rules(plan: &Plan) -> Vec<String> {
    use crate::policy::DevicePolicy as P;
    let shut: Vec<&str> = plan.devices.iter().filter(|d| matches!(d.policy, P::Block | P::LanOnly)).map(|d| d.mac.as_str()).collect();
    let new = format!("{FROM_WAN} ct state new");
    let lan = format!("{FROM_LAN} ct state new");
    let mut r = Vec::new();
    for i in &plan.inbound {
        let Some(mac) = i.mac.as_deref() else { continue; };
        if i.lan_off {
            r.push(format!("{lan} ether saddr {mac} {} dport {} jump drop_lanport", i.proto, i.port));
            r.push(format!("{lan} ether daddr {mac} {} dport {} jump drop_lanport", i.proto, i.port));
        }
        if !i.on {
            r.push(format!("{new} ether daddr {mac} {} dport {} jump drop_wan", i.proto, i.port));
        } else if !shut.contains(&mac) {
            r.push(format!("{new} ether daddr {mac} {} dport {} accept", i.proto, i.port));
        }
    }
    for proto in ["tcp", "udp"] {
        let mine = |f: fn(&Inbound) -> bool| plan.inbound.iter().filter(|i| i.mac.is_none() && i.proto == proto && f(i)).map(|i| i.port.to_string()).collect::<Vec<_>>();
        let off = mine(|i| i.lan_off);
        let keep = |port: &str| -> Vec<String> {
            plan.inbound.iter().filter(|d| d.proto == proto && d.port.to_string() == port && !d.lan_off).filter_map(|d| d.mac.clone()).collect()
        };
        let (plain, kept): (Vec<String>, Vec<String>) = off.into_iter().partition(|p| keep(p).is_empty());
        if !plain.is_empty() {
            r.push(format!("{lan} {proto} dport {} jump drop_lanport", set(plain)));
        }
        for port in kept {
            let macs = set(keep(&port));
            r.push(format!("{lan} ether saddr != {macs} ether daddr != {macs} {proto} dport {port} jump drop_lanport"));
        }
        let not = if shut.is_empty() { String::new() } else { format!(" ether daddr != {}", set(shut.iter().map(|m| m.to_string()))) };
        let ports = mine(|i| i.on && !i.group);
        if !ports.is_empty() {
            r.push(format!("{new}{not} {proto} dport {} accept", set(ports)));
        }
        let group = mine(|i| i.on && i.group);
        if !group.is_empty() {
            r.push(format!("{new}{not} meta pkttype multicast {proto} dport {} accept", set(group)));
        }
    }
    r.push(format!("{new} meta pkttype {{ broadcast, multicast }} drop"));
    r.push(format!("{new} jump drop_wan"));
    r
}

pub fn forward_rules(_cfg: &Config, plan: &Plan) -> Vec<String> {
    use crate::policy::DevicePolicy as P;
    let mut r = Vec::new();
    if !plan.ipv6_enabled {
        r.push("meta nfproto ipv6 jump drop_ipv6".to_string());
    }
    r.push("udp sport { 67, 68 } udp dport { 67, 68 } accept".to_string());
    r.extend([
        "icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert } accept".to_string(),
        "udp sport { 546, 547 } udp dport { 546, 547 } accept".to_string(),
    ]);
    match plan.mode {
        Mode::BlockAll => r.push("jump drop_mode".to_string()),
        Mode::LanOnly => r.extend(lan_only("", "", "jump drop_lanonly")),
        Mode::Normal | Mode::Audit => {}
    }
    let devs = &plan.devices;
    for d in devs {
        for m in &d.deny {
            r.extend(match_rules(&d.mac, m, "jump drop_devdeny"));
        }
    }
    if plan.block_dot {
        r.push(format!("{FROM_LAN} meta l4proto {{ tcp, udp }} th dport 853 jump drop_dot"));
        r.push(format!("{FROM_WAN} meta l4proto {{ tcp, udp }} th sport 853 jump drop_dot"));
    }
    if plan.block_vpn {
        r.push(format!("{FROM_LAN} udp dport {{ 51820, 1194, 500, 4500 }} jump drop_vpn"));
        r.push(format!("{FROM_WAN} udp sport {{ 51820, 1194, 500, 4500 }} jump drop_vpn"));
    }
    r.extend(inbound_rules(plan));
    for d in devs {
        for m in &d.allow {
            r.extend(match_rules(&d.mac, m, "accept"));
        }
    }
    let pick = |p: P| set(devs.iter().filter(|d| d.policy == p).map(|d| d.mac.clone()));
    if devs.iter().any(|d| d.policy == P::Block) {
        let s = pick(P::Block);
        r.push(format!("ether saddr {s} jump drop_devblock"));
        r.push(format!("ether daddr {s} jump drop_devblock"));
    }
    if devs.iter().any(|d| d.policy == P::LanOnly) {
        let s = pick(P::LanOnly);
        r.extend(lan_only(&format!("ether saddr {s}"), &format!("ether daddr {s}"), "jump drop_devlan"));
    }
    r.extend(both_ways("white", "accept", ""));
    if plan.telemetry_all && devs.iter().any(|d| d.telemetry_off) {
        let s = set(devs.iter().filter(|d| d.telemetry_off).map(|d| d.mac.clone()));
        for (fam, f) in [("ip", "4"), ("ip6", "6")] {
            r.push(format!("ether saddr != {s} {fam} daddr @telemetry{f} jump drop_telemetry"));
            r.push(format!("ether daddr != {s} {fam} saddr @telemetry{f} jump drop_telemetry"));
        }
    } else if plan.telemetry_all {
        r.extend(both_ways("telemetry", "jump drop_telemetry", ""));
    } else if devs.iter().any(|d| d.telemetry) {
        let s = set(devs.iter().filter(|d| d.telemetry).map(|d| d.mac.clone()));
        for (fam, f) in [("ip", "4"), ("ip6", "6")] {
            r.push(format!("ether saddr {s} {fam} daddr @telemetry{f} jump drop_telemetry"));
            r.push(format!("ether daddr {s} {fam} saddr @telemetry{f} jump drop_telemetry"));
        }
    }
    if devs.iter().any(|d| d.policy == P::Trusted) {
        let s = pick(P::Trusted);
        r.push(format!("ether saddr {s} accept"));
        r.push(format!("ether daddr {s} accept"));
    }
    r.extend(both_ways("black", "jump drop_black", ""));
    r.extend(both_ways("threat", "jump drop_threat", ""));
    r.extend(both_ways("country", "jump drop_country", ""));
    if plan.dns_proxy {
        r.push(format!("{FROM_LAN} meta l4proto {{ tcp, udp }} th dport 53 jump dns_proxy"));
    }

    if plan.strict_outbound {
        let new = format!("{FROM_LAN} ct state new");
        r.push(format!("{new} ip daddr @dns4 meta l4proto {{ tcp, udp }} th dport 53 accept"));
        r.push(format!("{new} ip6 daddr @dns6 meta l4proto {{ tcp, udp }} th dport 53 accept"));
        r.push(format!("{new} ip daddr @router4 meta l4proto {{ tcp, udp }} th dport 53 accept"));
        r.push(format!("{new} ip6 daddr @router6 meta l4proto {{ tcp, udp }} th dport 53 accept"));
        for proto in ["tcp", "udp"] {
            let mut ports: Vec<u16> = plan.strict_ports.iter().filter(|(p, _)| p == proto).map(|(_, n)| *n).collect();
            ports.sort_unstable();
            ports.dedup();
            if !ports.is_empty() {
                let list = ports.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(", ");
                r.push(format!("{new} {proto} dport {{ {list} }} accept"));
            }
        }
        r.push(format!("{new} jump drop_strict"));
    }
    r
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WanOpen {
    pub proto: &'static str,
    pub port: u16,
    pub what: &'static str,
    pub link: &'static str,
}

pub fn wan_open(cfg: &Config, plan: &Plan) -> Vec<WanOpen> {
    let internet = cfg.placement == crate::presets::Placement::InternetSwitch || plan.routed;
    let mut v = Vec::new();
    if !internet {
        return v;
    }
    if cfg.admin_from_wan {
        v.push(WanOpen { proto: "tcp", port: cfg.admin_port, what: "Settings Page", link: "/settings" });
    }
    if cfg.ssh_wan_on(true) {
        v.push(WanOpen { proto: "tcp", port: 22, what: "SSH", link: "/settings" });
    }
    if let Some(port) = plan.vpn_port {
        v.push(WanOpen { proto: "udp", port, what: "WireGuard VPN", link: "/router/vpn" });
    }
    v
}

pub fn input_rules(cfg: &Config, plan: &Plan) -> Vec<String> {
    let internet = cfg.placement == crate::presets::Placement::InternetSwitch || plan.routed;
    let ssh_wan = cfg.ssh_wan_on(internet);
    let admin = match (cfg.admin_from_wan, ssh_wan) {
        (true, true) => vec![format!("tcp dport {{ 22, {} }} accept", cfg.admin_port)],
        (false, false) => vec![format!("{FROM_LAN} tcp dport {{ 22, {} }} accept", cfg.admin_port)],
        (true, false) => vec![format!("{FROM_LAN} tcp dport 22 accept"), format!("tcp dport {} accept", cfg.admin_port)],
        (false, true) => vec![format!("tcp dport 22 accept"), format!("{FROM_LAN} tcp dport {} accept", cfg.admin_port)],
    };
    let mut r = audited(vec!["ip saddr @black4 jump drop_black".to_string(), "ip6 saddr @black6 jump drop_black".to_string()], plan);
    if cfg.safety {
        let ports = format!("tcp dport {{ 22, {} }} ct state new", cfg.admin_port);
        let v4: Vec<String> = cfg.safety_hosts.iter().filter(|h| h.is_ipv4()).map(|h| h.to_string()).collect();
        let v6: Vec<String> = cfg.safety_hosts.iter().filter(|h| h.is_ipv6()).map(|h| h.to_string()).collect();
        let not_safe = |only: &str| -> Vec<String> {
            vec![
                if v4.is_empty() { format!("{only}meta nfproto ipv4 {ports}") } else { format!("{only}ip saddr != {} {ports}", set(v4.iter().cloned())) },
                if v6.is_empty() { format!("{only}meta nfproto ipv6 {ports}") } else { format!("{only}ip6 saddr != {} {ports}", set(v6.iter().cloned())) },
            ]
        };
        if plan.mode == Mode::BlockAll {
            r.extend(not_safe("").into_iter().map(|m| format!("{m} jump drop_mode")));
        }
        let blocked: Vec<String> = plan.devices.iter().filter(|d| d.policy == crate::policy::DevicePolicy::Block).map(|d| d.mac.clone()).collect();
        if !blocked.is_empty() {
            r.extend(not_safe(&format!("ether saddr {} ", set(blocked))).into_iter().map(|m| format!("{m} jump drop_devblock")));
        }
    }
    r.extend(admin);
    if internet {
        r.extend([
            format!("{FROM_LAN} udp dport {{ 67, 68 }} accept"),
            format!("{FROM_WAN} udp sport 67 udp dport 68 accept"),
            format!("{FROM_LAN} udp dport 5353 accept"),
            "icmp type echo-request accept".into(),
        ]);
    } else {
        r.extend([
            "udp dport { 67, 68 } accept".into(),
            "udp dport 5353 accept".into(),
            "icmp type echo-request accept".into(),
        ]);
    }
    if plan.ipv6_enabled {
        r.push("icmpv6 type { echo-request, echo-reply, nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert } accept".into());
    }
    if let Some(port) = plan.dns_port {
        r.push(format!("{FROM_LAN} meta l4proto {{ tcp, udp }} th dport {port} accept"));
    }
    if let Some(port) = plan.upnp_port {
        r.push(format!("{FROM_LAN} udp dport 1900 accept"));
        r.push(format!("{FROM_LAN} tcp dport {port} accept"));
    }
    if let Some(port) = plan.vpn_port {
        r.push(format!("udp dport {port} accept comment \"foilgw-vpn\""));
    }
    r.push("ct state established,related accept".into());
    r.push(format!("{FROM_WAN} ct state new jump drop_wan"));
    r
}

#[cfg(test)]
pub fn side_table(cfg: &Config) -> String {
    side_table_for(cfg, &Plan::default())
}

const L2_CHECKED: &str = "{ ip, ip6, arp, 8021q, 0x8863, 0x8864 }";

pub fn side_table_for(cfg: &Config, plan: &Plan) -> String {
    use crate::policy::DevicePolicy as P;
    let verdict = if plan.mode == Mode::Audit { "jump l2_audit" } else { "jump l2_drop" };
    let mut always = vec![
        format!("ether type 8021ad {verdict}"),
        format!("ether type 8021q vlan type != {{ ip, ip6, arp }} {verdict}"),
    ];
    if plan.mode == Mode::BlockAll {
        always.push(format!("ether type != {L2_CHECKED} {verdict}"));
    } else {
        let mut types: Vec<u16> = plan.l2_block.iter().copied().filter(|t| crate::l2::blockable(*t)).collect();
        types.sort_unstable();
        types.dedup();
        if types.first() == Some(&crate::l2::LLC) {
            always.push(format!("ether type < 0x0600 {verdict}"));
            types.remove(0);
        }
        if !types.is_empty() {
            let list = types.iter().map(|t| format!("0x{t:04x}")).collect::<Vec<_>>().join(", ");
            always.push(format!("ether type {{ {list} }} {verdict}"));
        }
    }
    always.insert(0, format!("ether type != {L2_CHECKED} update @{} {{ ether saddr . ether type }}", crate::l2::SET));
    let blocked: Vec<String> = plan.devices.iter().filter(|d| d.policy == P::Block && !plan.audit.contains(&d.mac)).map(|d| d.mac.clone()).collect();
    let mut wan = always.clone();
    let mut lan = always;
    if !blocked.is_empty() && plan.mode != Mode::BlockAll {
        let s = set(blocked);
        lan.push(format!("ether saddr {s} ether type != {L2_CHECKED} {verdict}"));
        wan.push(format!("ether daddr {s} ether type != {L2_CHECKED} {verdict}"));
    }
    let body = |rules: &[String]| rules.iter().map(|r| format!("    {r}\n")).collect::<String>();
    format!(
        "table netdev {TABLE}\ndelete table netdev {TABLE}\ntable netdev {TABLE} {{\n  set {} {{\n    type ether_addr . ether_type; flags dynamic,timeout; timeout 7d; size 4096; counter;\n  }}\n  chain wan_side {{\n    type filter hook ingress devices = {{ {} }} priority -500; policy accept;\n    meta mark set {MARK_WAN}\n{}  }}\n  chain lan_side {{\n    type filter hook ingress devices = {{ {} }} priority -500; policy accept;\n    meta mark set {MARK_LAN}\n{}  }}\n  chain l2_drop {{\n    limit rate 20/second burst 40 packets log prefix \"{LOG_PREFIX}l2 \" level info\n    drop\n  }}\n{}}}\n",
        crate::l2::SET,
        q(&cfg.wan),
        body(&wan),
        cfg.lan.iter().map(|l| q(l)).collect::<Vec<_>>().join(", "),
        body(&lan),
        if plan.mode == Mode::Audit { format!("  chain l2_audit {{\n    limit rate 20/second burst 40 packets log prefix \"{LOG_PREFIX}audit:l2 \" level info\n  }}\n") } else { String::new() },
    )
}

fn daddr_macs(rule: &str) -> Option<(bool, String, Vec<String>)> {
    let i = rule.find("ether daddr ")? + "ether daddr ".len();
    let rest = &rule[i..];
    let (neg, rest) = match rest.strip_prefix("!= ") { Some(r) => (true, r), None => (false, rest) };
    let text = if rest.starts_with('{') { &rest[..rest.find('}')? + 1] } else { rest.split(' ').next()? };
    let mut macs: Vec<String> = text.trim_matches(|c| c == '{' || c == '}').split(',').map(|m| m.trim().to_lowercase()).filter(|m| !m.is_empty()).collect();
    macs.sort();
    macs.dedup();
    let whole = if neg { format!("ether daddr != {text}") } else { format!("ether daddr {text}") };
    Some((neg, whole, macs))
}

fn routed_forward(rules: Vec<String>) -> (Vec<String>, Vec<Vec<String>>) {
    let mut groups: Vec<Vec<String>> = Vec::new();
    let mut out = Vec::new();
    for r in rules {
        let Some((neg, whole, macs)) = daddr_macs(&r) else {
            out.push(r);
            continue;
        };
        let wan = r.contains(FROM_WAN);
        if r.contains(FROM_LAN) || (neg && !wan) || macs.is_empty() {
            out.push(r);
            continue;
        }
        let n = match groups.iter().position(|g| *g == macs) {
            Some(n) => n,
            None => {
                groups.push(macs);
                groups.len() - 1
            }
        };
        if !wan {
            out.push(r.clone());
        }
        let words: Vec<&str> = r.split(' ').collect();
        let op = if neg { "!= " } else { "" };
        for (fam, f) in [("ip", "4"), ("ip6", "6")] {
            let other = if fam == "ip" { "ip6" } else { "ip" };
            if words.contains(&other) {
                continue;
            }
            out.push(r.replacen(&whole, &format!("{fam} daddr {op}@rdev{n}{f}"), 1));
        }
    }
    (out, groups)
}

fn device_addr_sets(groups: &[Vec<String>], known: &[(String, String)]) -> (String, Vec<String>) {
    let mut sets = String::new();
    let mut learn = Vec::new();
    for (n, g) in groups.iter().enumerate() {
        for (fam, f, ty, skip) in [("ip", "4", "ipv4_addr", "0.0.0.0"), ("ip6", "6", "ipv6_addr", "fe80::/10")] {
            let mut have: Vec<String> = known
                .iter()
                .filter(|(m, a)| g.contains(&m.to_lowercase()) && a.contains(':') == (f == "6") && a.parse::<std::net::IpAddr>().is_ok())
                .map(|(_, a)| a.clone())
                .collect();
            have.sort();
            have.dedup();
            let elems = if have.is_empty() { String::new() } else { format!(" elements = {};", set(have)) };
            sets += &format!("  set rdev{n}{f} {{\n    type {ty}; size 65535; flags dynamic, timeout; timeout 1h;{elems}\n  }}\n");
            learn.push(format!("{FROM_LAN} ether saddr {} {fam} saddr != {skip} update @rdev{n}{f} {{ {fam} saddr }}", set(g.iter().cloned())));
        }
    }
    (sets, learn)
}

fn list_sets(plan: &Plan) -> String {
    let mut out = String::new();
    out += &sets("white", &plan.white);
    out += &sets("black", &plan.black);
    out += &sets("telemetry", &plan.telemetry);
    out += &sets("threat", &plan.threats);
    let c = &plan.countries;
    out += &raw_set("country4", "ipv4_addr", &c.v4, c.n4, c.hidden);
    out += &raw_set("country6", "ipv6_addr", &c.v6, c.n6, c.hidden);
    let mut local = plan.local.clone();
    if local.v4.is_empty() {
        PRIVATE4.iter().for_each(|n| local.add(n));
    }
    local.add("224.0.0.0/4");
    local.add("255.255.255.255");
    local.add("fe80::/10");
    local.add("fc00::/7");
    local.add("ff00::/8");
    out += &sets("local", &local);
    out += &sets("router", &plan.router);
    out += &sets("dns", &plan.dns);
    out
}

fn drop_chains() -> String {
    let mut out = String::new();
    out += &format!("  counter {BLOCK_COUNTER} {{\n  }}\n");
    for (reason, _) in REASONS {
        let rate = if NOISY.contains(reason) { "2/second burst 10" } else { "20/second burst 40" };
        let refuse = if REFUSED.contains(reason) {
            format!("    {FROM_LAN} meta l4proto tcp reject with tcp reset\n    {FROM_LAN} reject with icmpx type admin-prohibited\n")
        } else {
            String::new()
        };
        out += &format!(
            "  chain drop_{reason} {{\n    counter name \"{BLOCK_COUNTER}\"\n    limit rate {rate} packets log prefix \"{LOG_PREFIX}{reason} \" level info\n{refuse}    drop\n  }}\n"
        );
    }
    out
}

pub fn lan_ruleset(cfg: &Config, plan: &Plan) -> String {
    if !plan.lan_bridge {
        return String::new();
    }
    let t = format!("table bridge {TABLE}\ndelete table bridge {TABLE}\n");
    let rules: Vec<String> = forward_rules(cfg, plan)
        .into_iter()
        .filter(|r| !r.contains(FROM_WAN) && !["@country", "@telemetry", "@threat"].iter().any(|s| r.contains(s)))
        .map(|r| r.replace("meta nfproto ipv6", "ether type ip6").replace("meta nfproto ipv4", "ether type ip"))
        .collect();
    let mut forward = vec!["meta protocol != { ip, ip6 } accept".to_string()];
    forward.extend(fast_forward(audited(rules, plan)));
    let mut out = format!("{t}table bridge {TABLE} {{\n  chain forward {{\n    type filter hook forward priority filter; policy accept;\n");
    for r in &forward {
        out += &format!("    {r}\n");
    }
    out += "  }\n";
    out += &list_sets(&Plan { countries: Default::default(), telemetry: Nets::default(), threats: Nets::default(), ..plan.clone() });
    out += &drop_chains();
    out += "  chain dns_proxy {\n    return\n  }\n";
    out += &audit_chains(&Plan { deep_detect: false, ..plan.clone() }, None);
    out += FAST_CHAIN;
    out += "  chain pass {\n    ct mark and 0x00fffffc != @@GEN@@ ct mark set ct mark and 0xff000000 or @@GEN@@\n    ct direction original ct mark set ct mark or 0x1 accept\n    ct mark set ct mark or 0x2 accept\n  }\n";
    out + "}\n"
}

pub fn policy_ruleset(cfg: &Config, plan: &Plan) -> String {
    let (fwd, mut groups) = if plan.routed { routed_forward(forward_rules(cfg, plan)) } else { (forward_rules(cfg, plan), vec![]) };
    let audit_group = (plan.routed && plan.mode != Mode::Audit && !plan.audit.is_empty()).then(|| {
        let mut macs: Vec<String> = plan.audit.iter().map(|m| m.to_lowercase()).collect();
        macs.sort();
        macs.dedup();
        groups.iter().position(|g| *g == macs).unwrap_or_else(|| {
            groups.push(macs);
            groups.len() - 1
        })
    });
    let (addr_sets, learn) = device_addr_sets(&groups, &plan.known);
    let learn: String = learn.iter().map(|l| format!("    {l}\n")).collect();
    let mut forward=fast_forward(audited(fwd,plan));
    if plan.deep_detect { if let Some(last) = forward.last_mut() { *last = "goto dd_unhandled".into(); } }
    let blocks = vec![("input", input_rules(cfg, plan)), ("forward", forward), ("output", vec![])];
    let mut out = ruleset(cfg, &blocks);
    out.truncate(out.len() - 2);
    out += &list_sets(plan);
    if plan.routed {
        out += "  set dev_down4 {\n    type ipv4_addr; size 65535; flags dynamic, timeout; timeout 1h;\n  }\n";
        out += "  set dev_down6 {\n    type ipv6_addr; size 65535; flags dynamic, timeout; timeout 1h;\n  }\n";
    }
    for name in ["dev_up", "dev_down"] {
        out += &format!("  set {name} {{\n    type ether_addr; size 65535; flags dynamic, timeout; timeout 1h;\n  }}\n");
    }
    out += "  set seen4 {\n    type ether_addr . ipv4_addr; size 65535; flags dynamic, timeout; timeout 1h;\n  }\n";
    out += "  set seen6 {\n    type ether_addr . ipv6_addr; size 65535; flags dynamic, timeout; timeout 1h;\n  }\n";
    out += &addr_sets;
    out += &drop_chains();
    out += "  chain dns_proxy {\n    return\n  }\n";
    let down = if plan.routed {
        format!("{FROM_WAN} update @dev_down4 {{ ip daddr counter }}\n    {FROM_WAN} update @dev_down6 {{ ip6 daddr counter }}")
    } else {
        format!("{FROM_WAN} update @dev_down {{ ether daddr counter }}")
    };
    out += &format!(
        "  chain acct_fwd {{\n    type filter hook forward priority -10; policy accept;\n    {FROM_LAN} update @dev_up {{ ether saddr counter }}\n    {down}\n    {FROM_LAN} ct state new ip saddr != 0.0.0.0 update @seen4 {{ ether saddr . ip saddr }}\n    {FROM_LAN} ct state new ip6 saddr != :: update @seen6 {{ ether saddr . ip6 saddr }}\n{learn}  }}\n"
    );
    out += &format!("  chain acct_in {{\n    type filter hook input priority -10; policy accept;\n    {FROM_LAN} update @dev_up {{ ether saddr counter }}\n    {FROM_LAN} ct state new ip saddr != 0.0.0.0 update @seen4 {{ ether saddr . ip saddr }}\n{learn}  }}\n");
    out += &map_observer();
    if plan.deep_detect {out+=&detection_observer();}
    out += &audit_chains(plan, audit_group);
    out += FAST_CHAIN;
    out += "  chain pass {\n    ct mark and 0x00fffffc != @@GEN@@ ct mark set ct mark and 0xff000000 or @@GEN@@\n    ct direction original ct mark set ct mark or 0x1 accept\n    ct mark set ct mark or 0x2 accept\n  }\n";
    out += "}\n";
    let full = side_table_for(cfg, plan) + &out + &lan_ruleset(cfg, plan);
    let g = generation(&full);
    full.replace("@@GEN1@@", &format!("0x{:08x}", g | 1)).replace("@@GEN2@@", &format!("0x{:08x}", g | 2)).replace("@@GEN@@", &format!("0x{g:08x}"))
}

pub fn element_update(prev: &str, next: &str) -> Option<String> {
    let (a, b) = (Parsed::of(prev)?, Parsed::of(next)?);
    if a.skeleton != b.skeleton || a.sets.len() != b.sets.len() || a.chains.len() != b.chains.len() {
        return None;
    }
    let mut out = String::new();
    for ((key, new), (key0, old)) in b.sets.iter().zip(&a.sets) {
        if key != key0 {
            return None;
        }
        if new == old {
            continue;
        }
        let have: std::collections::HashSet<&str> = old.iter().map(String::as_str).collect();
        let want: std::collections::HashSet<&str> = new.iter().map(String::as_str).collect();
        let add: Vec<&str> = if have.iter().all(|e| want.contains(e)) {
            new.iter().map(String::as_str).filter(|e| !have.contains(e)).collect()
        } else {
            out += &format!("flush set {} {}\n", key.0, key.1);
            new.iter().map(String::as_str).collect()
        };
        if !add.is_empty() {
            out += &format!("add element {} {} {{ {} }}\n", key.0, key.1, add.join(", "));
        }
    }
    for ((key, rules), (key0, old)) in b.chains.iter().zip(&a.chains) {
        if key != key0 {
            return None;
        }
        if rules != old {
            out += &format!("flush chain {} {}\n", key.0, key.1);
            for r in rules {
                out += &format!("add rule {} {} {r}\n", key.0, key.1);
            }
        }
    }
    Some(out)
}

type Named = ((String, String), Vec<String>);

struct Parsed {
    skeleton: String,
    sets: Vec<Named>,
    chains: Vec<Named>,
}

impl Parsed {
    fn of(text: &str) -> Option<Parsed> {
        let mut p = Parsed { skeleton: String::with_capacity(text.len().min(1 << 16)), sets: vec![], chains: vec![] };
        let (mut table, mut set, mut chain, mut interval) = (String::new(), None::<String>, false, false);
        for line in text.lines() {
            let head = |pre: &str| line.strip_prefix(pre).and_then(|l| l.strip_suffix(" {")).map(str::to_string);
            if let Some(t) = head("table ") {
                table = t;
            } else if let Some(n) = head("  set ") {
                (set, interval) = (Some(n), false);
            } else if let Some(n) = head("  chain ").filter(|n| n == "fast" || n == "pass") {
                p.chains.push(((table.clone(), n), vec![]));
                chain = true;
                p.skeleton += line;
                p.skeleton.push('\n');
                continue;
            } else if line == "  }" {
                (set, chain) = (None, false);
            } else if chain {
                p.chains.last_mut()?.1.push(line.trim().to_string());
                continue;
            } else if let Some(n) = &set {
                if line.trim_start().starts_with('#') {
                    return None;
                }
                if !interval && line.contains("flags interval") {
                    interval = true;
                    p.sets.push(((table.clone(), n.clone()), vec![]));
                } else if let Some(e) = line.strip_prefix("    elements = { ").and_then(|l| l.strip_suffix(" }")).filter(|_| interval) {
                    p.sets.last_mut()?.1 = e.split(", ").map(str::to_string).collect();
                    continue;
                }
            }
            p.skeleton += line;
            p.skeleton.push('\n');
        }
        Some(p)
    }
}

pub fn generation_mark(text: &str) -> Option<&str> {
    let i = text.find("0x00fffffc != 0x")? + 14;
    text.get(i..i + 10).filter(|g| g[2..].chars().all(|c| c.is_ascii_hexdigit()))
}

fn generation(text: &str) -> u32 {
    let h = text.bytes().fold(0xcbf29ce484222325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100000001b3));
    ((h ^ (h >> 32)) as u32 & 0x00fffffc).max(4)
}

const FAST_CHAIN: &str = "  chain fast {\n    ct direction original ct mark and 0x00fffffd == @@GEN1@@ accept\n    ct direction reply ct mark and 0x00fffffe == @@GEN2@@ accept\n  }\n";

fn fast_forward(rules: Vec<String>) -> Vec<String> {
    let mut out = vec!["jump fast".to_string()];
    out.extend(rules.into_iter().map(|r| match r.strip_suffix(" accept") {
        Some(m) if !r.contains("ct state new") => format!("{m} goto pass"),
        _ => r,
    }));
    out.push("goto pass".into());
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn noisy_drops_log_slowly() {
        let d = drop_chains();
        assert!(d.contains("chain drop_telemetry {\n    counter name \"blocked\"\n    limit rate 2/second burst 10 packets log prefix \"fgw:telemetry \""));
        assert!(d.contains("chain drop_devlan {\n    counter name \"blocked\"\n    limit rate 2/second burst 10 packets"));
        assert!(d.contains("chain drop_wan {\n    counter name \"blocked\"\n    limit rate 20/second burst 40 packets"));
    }

    use super::*;
    use crate::policy::DevicePolicy;

    #[test]
    fn telemetry_refuses_lan_side_connections_and_drops_replies() {
        let d = drop_chains();
        let tel = d.split("chain drop_telemetry {").nth(1).unwrap().split("  }").next().unwrap().to_string();
        assert!(tel.contains(&format!("{FROM_LAN} meta l4proto tcp reject with tcp reset")), "{tel}");
        assert!(tel.contains(&format!("{FROM_LAN} reject with icmpx type admin-prohibited")), "{tel}");
        assert!(tel.trim_end().ends_with("drop"), "{tel}");
        let wan = d.split("chain drop_wan {").nth(1).unwrap().split("  }").next().unwrap().to_string();
        assert!(!wan.contains("reject"), "{wan}");
    }


    fn cfg() -> Config {
        Config::parse("lan=eth3\nwan=eth2\nsafety_hosts=10.10.10.42\nsafety_ports=22,8443").unwrap()
    }

    fn dev(mac: &str, policy: DevicePolicy) -> DeviceRules {
        DeviceRules { mac: mac.into(), policy, ..Default::default() }
    }

    fn pos(rules: &[String], needle: &str) -> usize {
        rules.iter().position(|r| r.contains(needle)).unwrap_or_else(|| panic!("no rule with {needle}"))
    }

    fn rdp() -> Inbound {
        Inbound { proto: "tcp", port: 3389, mac: None, on: true, lan_off: false, group: false }
    }

    fn listed(threats: &[&str], countries: &str) -> Plan {
        let mut threat = Nets::default();
        threats.iter().for_each(|n| threat.add(n));
        let mut tel = Nets::default();
        tel.add("203.0.113.9");
        Plan {
            routed: true,
            lan_bridge: true,
            threats: threat,
            telemetry: tel,
            devices: vec![DeviceRules { telemetry: true, ..dev(A, DevicePolicy::Normal) }],
            countries: std::sync::Arc::new(Elems { v4: countries.into(), n4: countries.split(", ").count(), ..Default::default() }),
            ..Default::default()
        }
    }

    #[test]
    fn list_growth_adds_only_the_new_elements() {
        let a = policy_ruleset(&cfg(), &listed(&["198.51.100.1", "2001:db8::1"], "1.0.0.0-1.0.0.255"));
        let b = policy_ruleset(&cfg(), &listed(&["198.51.100.1", "198.51.100.7", "2001:db8::1"], "1.0.0.0-1.0.0.255"));
        let batch = element_update(&a, &b).expect("element-only change");
        let t = TABLE;
        assert!(batch.contains(&format!("add element inet {t} threat4 {{ 198.51.100.7 }}\n")), "{batch}");
        assert!(!batch.contains("flush set") && !batch.contains("country") && !batch.contains("threat6"), "{batch}");
        assert!(!batch.contains("table") && !batch.contains("delete"), "no table rebuild: {batch}");
        assert!(!batch.contains(&format!("bridge {t} threat")), "bridge table has no threat list: {batch}");
        assert!(batch.contains(&format!("flush chain inet {t} fast\n")) && batch.contains(&format!("flush chain inet {t} pass\n")), "new generation re-checks open connections: {batch}");
        let g = generation_hex(&b);
        assert!(batch.contains(&format!("add rule inet {t} pass ct mark and 0x00fffffc != {g} ct mark set ct mark and 0xff000000 or {g}")), "{batch}");
        assert!(batch.contains(&format!("add rule bridge {t} fast ")), "{batch}");
    }

    fn generation_hex(text: &str) -> String {
        let i = text.find("ct mark and 0x00fffffc != ").unwrap() + 26;
        text[i..i + 10].to_string()
    }

    #[test]
    fn list_shrink_refills_only_that_set() {
        let a = policy_ruleset(&cfg(), &listed(&["198.51.100.1", "198.51.100.7"], "1.0.0.0-1.0.0.255"));
        let b = policy_ruleset(&cfg(), &listed(&["198.51.100.1"], "1.0.0.0-1.0.0.255, 2.0.0.0-2.0.0.255"));
        let batch = element_update(&a, &b).unwrap();
        let t = TABLE;
        assert!(batch.contains(&format!("flush set inet {t} threat4\nadd element inet {t} threat4 {{ 198.51.100.1 }}\n")), "{batch}");
        assert!(batch.contains(&format!("add element inet {t} country4 {{ 2.0.0.0-2.0.0.255 }}\n")), "{batch}");
        assert!(!batch.contains("flush set inet foilgateway country4"), "{batch}");
        let empty = policy_ruleset(&cfg(), &listed(&[], "1.0.0.0-1.0.0.255"));
        assert!(element_update(&a, &empty).unwrap().contains(&format!("flush set inet {t} threat4\n")));
    }

    #[test]
    fn structure_changes_still_reload() {
        let p = listed(&["198.51.100.1"], "");
        let a = policy_ruleset(&cfg(), &p);
        assert_eq!(element_update(&a, &a).as_deref(), Some(""));
        for b in [Plan { block_dot: true, ..p.clone() }, Plan { mode: Mode::Audit, ..p.clone() }, Plan { lan_bridge: false, ..p.clone() }, Plan { known: vec![(A.into(), "192.168.50.10".into())], ..p.clone() }] {
            assert_eq!(element_update(&a, &policy_ruleset(&cfg(), &b)), None);
        }
        let mut c = p.clone();
        c.devices.clear();
        assert_eq!(element_update(&a, &policy_ruleset(&cfg(), &c)), None, "rule set change");
    }

    #[test]
    #[ignore = "writes the in-place batch for two rule files (FGW_ITEM4_A/B/OUT), for the nft timing check"]
    fn element_update_batch_for_files() {
        let r = |k: &str| std::fs::read_to_string(std::env::var(k).unwrap()).unwrap();
        let batch = element_update(&r("FGW_ITEM4_A"), &r("FGW_ITEM4_B")).expect("element-only change");
        std::fs::write(std::env::var("FGW_ITEM4_OUT").unwrap(), batch).unwrap();
    }

    #[test]
    fn generation_mark_reads_text_and_nft_listing() {
        let text = policy_ruleset(&cfg(), &listed(&["198.51.100.1"], ""));
        let g = generation_hex(&text);
        assert_eq!(generation_mark(&text), Some(g.as_str()));
        let listing = format!("table inet foilgateway {{\n\tchain pass {{\n\t\tct mark & 0x00fffffc != {g} ct mark set ct mark & 0xff000000 | {g}\n\t}}\n}}\n");
        assert_eq!(generation_mark(&listing), Some(g.as_str()));
        assert_eq!(generation_mark("table inet foilgateway {\n}\n"), None);
        assert_eq!(generation_mark("ct mark & 0x00fffffc != 0xzz"), None);
    }

    #[test]
    fn bridge_table_has_no_internet_lists() {
        let p = listed(&["198.51.100.1"], "1.0.0.0-1.0.0.255");
        let full = policy_ruleset(&cfg(), &p);
        let lan = &full[full.find(&format!("table bridge {TABLE} {{")).unwrap()..];
        assert!(!lan.contains("@threat") && !lan.contains("@telemetry") && !lan.contains("@country"), "{lan}");
        assert!(!lan.contains("198.51.100.1") && !lan.contains("203.0.113.9") && !lan.contains("1.0.0.0"), "{lan}");
        let inet = &full[..full.find(&format!("table bridge {TABLE} {{")).unwrap()];
        assert!(inet.contains("@threat4") && inet.contains("@telemetry4") && inet.contains("198.51.100.1") && inet.contains("203.0.113.9"));
        assert!(lan.contains("jump fast") && lan.contains("chain fast {"));
    }

    const A: &str = "02:00:00:00:00:0a";
    const B: &str = "02:00:00:00:00:0b";

    #[test]
    fn routed_device_rules_match_addresses() {
        let c = "02:00:00:00:00:0c";
        let ssh = Inbound { proto: "tcp", port: 22, mac: Some(B.into()), on: true, lan_off: false, group: false };
        let mut plan = Plan {
            devices: vec![dev(A, DevicePolicy::Block), dev(B, DevicePolicy::Trusted), dev(c, DevicePolicy::LanOnly)],
            inbound: vec![ssh, rdp()],
            known: vec![(B.to_uppercase(), "192.168.50.20".into()), (B.into(), "fd00::20".into()), (A.into(), "192.168.50.10".into()), (c.into(), "junk".into())],
            ..Default::default()
        };
        let bridged = policy_ruleset(&cfg(), &plan);
        assert!(!bridged.contains("rdev"));
        plan.routed = true;
        let (r, groups) = routed_forward(forward_rules(&cfg(), &plan));
        let g = |m: &[&str]| groups.iter().position(|x| x.iter().map(|s| s.as_str()).collect::<Vec<_>>() == m).unwrap_or_else(|| panic!("no group {m:?} in {groups:?}"));
        let (a, b) = (g(&[A]), g(&[B]));
        assert!(!r.iter().any(|x| x.contains(FROM_WAN) && x.contains("ether daddr")), "{r:#?}");
        assert!(r.contains(&format!("{FROM_WAN} ct state new ip daddr @rdev{b}4 tcp dport 22 accept")), "{r:#?}");
        assert!(r.contains(&format!("{FROM_WAN} ct state new ip6 daddr @rdev{b}6 tcp dport 22 accept")));
        let shut = g(&[A, c]);
        assert!(r.contains(&format!("{FROM_WAN} ct state new ip daddr != @rdev{shut}4 tcp dport {{ 3389 }} accept")), "{r:#?}");
        assert!(r.contains(&format!("{FROM_WAN} ct state new ip6 daddr != @rdev{shut}6 tcp dport {{ 3389 }} accept")));
        let blk = pos(&r, &format!("ether daddr {{ {A} }} jump drop_devblock"));
        assert_eq!(r[blk + 1], format!("ip daddr @rdev{a}4 jump drop_devblock"));
        assert_eq!(r[blk + 2], format!("ip6 daddr @rdev{a}6 jump drop_devblock"));
        let lo = g(&[c]);
        assert!(r.contains(&format!("ip daddr @rdev{lo}4 ip saddr != @local4 jump drop_devlan")));
        assert!(!r.iter().any(|x| x.contains(&format!("@rdev{lo}6")) && x.contains("@local4")));
        assert!(!r.iter().any(|x| x.contains(FROM_LAN) && x.contains("@rdev")));
        let full = policy_ruleset(&cfg(), &plan);
        assert!(full.contains(&format!("set rdev{b}4 {{\n    type ipv4_addr; size 65535; flags dynamic, timeout; timeout 1h; elements = {{ 192.168.50.20 }};")), "{full}");
        assert!(full.contains(&format!("set rdev{b}6 {{\n    type ipv6_addr; size 65535; flags dynamic, timeout; timeout 1h; elements = {{ fd00::20 }};")));
        assert!(full.contains(&format!("set rdev{lo}4 {{\n    type ipv4_addr; size 65535; flags dynamic, timeout; timeout 1h;\n")));
        assert!(full.contains(&format!("{FROM_WAN} update @dev_down4 {{ ip daddr counter }}")) && !full.contains("update @dev_down { ether daddr"));
        assert!(bridged.contains("update @dev_down { ether daddr counter }") && !bridged.contains("dev_down4"));
        plan.audit = vec![A.into()];
        let aud = policy_ruleset(&cfg(), &plan);
        assert!(aud.contains(&format!("    ether daddr {{ {A} }} goto audit_black\n    ip daddr @rdev{a}4 goto audit_black\n    ip6 daddr @rdev{a}6 goto audit_black\n    goto drop_black\n")), "{aud}");
        plan.audit = vec![];
        let learn = format!("{FROM_LAN} ether saddr {{ {B} }} ip saddr != 0.0.0.0 update @rdev{b}4 {{ ip saddr }}");
        assert_eq!(full.matches(&learn).count(), 2, "forward and input");
        if let Ok(path) = std::env::var("FOILGW_DUMP_ROUTED") {
            std::fs::write(&path, &full).unwrap();
            std::fs::write(format!("{path}.bridged"), &bridged).unwrap();
            plan.lan_bridge = true;
            std::fs::write(format!("{path}.lan"), policy_ruleset(&cfg(), &plan)).unwrap();
        }
    }

    #[test]
    fn safety_comes_before_blocks() {
        let r = ruleset(&cfg(), &[("input", vec!["drop".into()])]);
        let input = r.split("chain input").nth(1).unwrap();
        assert!(input.find(SAFETY_TAG).unwrap() < input.find("    drop").unwrap());
    }

    #[test]
    fn router_lan_table_checks_lan_to_lan_traffic() {
        use crate::policy::DevicePolicy;
        let mut plan = Plan { routed: true, devices: vec![dev(A, DevicePolicy::Block)], ..Default::default() };
        plan.black.add("192.168.50.9");
        let off = policy_ruleset(&cfg(), &plan);
        assert!(!off.contains("table bridge"), "no LAN table unless the kernel takes it");
        let v6off = lan_ruleset(&cfg(), &Plan { lan_bridge: true, ipv6_enabled: false, ..Default::default() });
        assert!(v6off.contains("ether type ip6 jump drop_ipv6") && !v6off.contains("meta nfproto"), "table bridge rejects meta nfproto");
        let lo = lan_ruleset(&cfg(), &Plan { lan_bridge: true, mode: Mode::LanOnly, ..Default::default() });
        assert!(!lo.contains("meta nfproto"), "table bridge rejects meta nfproto in lan_only");
        plan.lan_bridge = true;
        let text = policy_ruleset(&cfg(), &plan);
        let lan = &text[text.find("\ntable bridge foilgateway {").expect("LAN table")..];
        assert!(text.contains("table bridge foilgateway\ndelete table bridge foilgateway\n"), "replaced whole on each load");
        let fwd = lan.split("chain forward {").nth(1).unwrap().split("\n  }").next().unwrap();
        assert!(fwd.trim_start().lines().nth(1).unwrap().contains("meta protocol != { ip, ip6 } accept"));
        assert!(fwd.contains(&format!("ether saddr {{ {A} }} jump drop_devblock")));
        assert!(fwd.contains("@black4"));
        assert!(!fwd.contains(FROM_WAN) && !fwd.contains("@country"));
        assert!(fwd.trim_end().ends_with("goto pass"));
        assert!(lan.contains(&format!("counter {BLOCK_COUNTER}")) && lan.contains("chain drop_devblock"));
        assert!(lan.contains("chain pass") && !lan.contains("@@GEN"), "same fingerprint as the inet table");
        assert!(lan.contains("set black4") && lan.contains("set local4"));
        assert!(!lan.contains("hook input") && !lan.contains("acct_") && !lan.contains("dd_"));
        safety_first(&cfg(), &text).unwrap();
        plan.audit = vec![A.to_string()];
        plan.deep_detect = true;
        let aud = policy_ruleset(&cfg(), &plan);
        let lan = &aud[aud.find("\ntable bridge foilgateway {").unwrap()..];
        assert!(lan.contains("jump chk_devblock") && lan.contains("chain audit_devblock"));
        assert!(!lan.contains("dd_audit") && !lan.contains("dd_unhandled"));
        if let Ok(path) = std::env::var("FGW_DUMP_LAN") {
            std::fs::write(path, &aud).unwrap();
        }
    }

    #[test]
    fn safety_first_in_full_policy() {
        let plan = Plan { mode: Mode::BlockAll, devices: vec![dev(A, DevicePolicy::Trusted)], ..Default::default() };
        let text = policy_ruleset(&cfg(), &plan);
        let input = text.split("chain input").nth(1).unwrap().split("\n  }").next().unwrap();
        assert!(input.contains(SAFETY_TAG), "safety hosts still reach the gateway");
        let fwd = text.split("chain forward").nth(1).unwrap().split("\n  }").next().unwrap();
        assert!(!fwd.contains(SAFETY_TAG), "safety must not get a free pass through forward");
        assert!(fwd.contains("jump drop_mode"));
        safety_first(&cfg(), &text).unwrap();
    }

    #[test]
    fn audit_logs_instead_of_dropping() {
        let mut plan = Plan { devices: vec![dev(A, DevicePolicy::Normal)], inbound: vec![rdp()], ..Default::default() };
        plan.black.add("9.9.9.9");
        let off = policy_ruleset(&cfg(), &plan);
        assert!(off.contains("jump drop_black") && !off.contains("chk_") && !off.contains("audit:"));
        plan.mode = Mode::Audit;
        let all = policy_ruleset(&cfg(), &plan);
        let fwd = all.split("chain forward").nth(1).unwrap().split("
  }").next().unwrap();
        assert!(fwd.contains("jump chk_black") && !fwd.contains("jump drop_black"));
        assert!(all.contains("chain chk_black {
    goto audit_black
"));
        assert!(all.contains("log prefix \"fgw:audit:black \"") && all.contains("chain audit_black {"));
        assert!(!all.contains("chk_mode") && !all.contains("chk_lanonly"));
        safety_first(&cfg(), &all).unwrap();
        plan.mode = Mode::Normal;
        plan.audit = vec![A.into()];
        let one = policy_ruleset(&cfg(), &plan);
        let chk = one.split("chain chk_black {").nth(1).unwrap().split("
  }").next().unwrap();
        assert!(chk.contains(&format!("ether saddr {{ {A} }} goto audit_black")) && chk.contains(&format!("ether daddr {{ {A} }} goto audit_black")));
        assert!(chk.trim_end().ends_with("goto drop_black"));
        let gen = |t: &str| t.lines().find(|l| l.contains("ct mark and 0xff000000 or 0x")).map(String::from);
        assert_ne!(gen(&off), gen(&one));
        assert_ne!(gen(&one), gen(&all));
        plan.mode = Mode::BlockAll;
        let blk = policy_ruleset(&cfg(), &plan);
        assert!(blk.contains("jump drop_mode"));
    }

    #[test]
    fn connections_skip_the_lists_until_the_policy_changes() {
        let mut plan = Plan { devices: vec![dev(A, DevicePolicy::Trusted)], inbound: vec![rdp()], ..Default::default() };
        plan.black.add("9.9.9.9");
        let text = policy_ruleset(&cfg(), &plan);
        let fwd = text.split("chain forward").nth(1).unwrap().split("\n  }").next().unwrap();
        assert!(!text.contains("@@GEN"));
        assert!(fwd.find("jump fast").unwrap() < fwd.find("@black4").unwrap());
        let fast = text.split("chain fast {").nth(1).unwrap().split("\n  }").next().unwrap();
        assert!(fast.contains("ct direction original ct mark and 0x00fffffd == 0x") && fast.contains("ct direction reply ct mark and 0x00fffffe == 0x"), "{fast}");
        assert!(fwd.contains(&format!("ether saddr {{ {A} }} goto pass")) && fwd.trim_end().ends_with("goto pass"));
        assert!(fwd.contains("ct state new tcp dport { 3389 } accept"));
        safety_first(&cfg(), &text).unwrap();
        plan.black.add("8.8.4.4");
        let gen = |t: &str| t.lines().find(|l| l.contains("ct mark and 0xff000000 or 0x")).map(String::from);
        assert_ne!(gen(&text), gen(&policy_ruleset(&cfg(), &plan)));
        if let Ok(path) = std::env::var("FGW_DUMP_RULES") {
            std::fs::write(path, policy_ruleset(&cfg(), &plan)).unwrap();
        }
    }

    #[test]
    fn ipv6_off_drops_non_nd() {
        let plan = Plan { ipv6_enabled: false, ..Default::default() };
        let r = forward_rules(&cfg(), &plan);
        assert!(r.iter().any(|x| x.contains("meta nfproto ipv6") && x.ends_with("jump drop_ipv6")), "B-18: its own reason");
        assert!(!r.iter().any(|x| x.contains("meta nfproto ipv6") && x.contains("drop_mode")));
        assert!(r.iter().any(|x| x.contains("nd-neighbor-solicit")));
    }

    #[test]
    fn strict_and_dot_and_vpn_rules() {
        let plan = Plan { strict_outbound: true, block_dot: true, block_vpn: true, ..Default::default() };
        let r = forward_rules(&cfg(), &plan);
        assert!(r.iter().any(|x| x.contains("dport 853") && x.contains("drop_dot")));
        assert!(r.iter().any(|x| x.contains("51820") && x.contains("drop_vpn")));
        assert!(r.iter().any(|x| x.contains("drop_strict")));
    }

    #[test]
    fn encrypted_dns_and_vpn_blocks_beat_trusted_white_and_allows_but_strict_does_not() {
        let mut d = dev(A, DevicePolicy::Trusted);
        let mut one = Nets::default();
        one.add("1.1.1.1");
        d.allow = vec![Match::Nets(one)];
        let plan = Plan { strict_outbound: true, block_dot: true, block_vpn: true, devices: vec![d], inbound: vec![rdp()], ..Default::default() };
        let r = forward_rules(&cfg(), &plan);
        let first = |needle: &str| r.iter().position(|x| x.contains(needle)).unwrap_or_else(|| panic!("missing {needle}"));
        for block in ["drop_dot", "drop_vpn"] {
            let trusted = format!("ether saddr {{ {A} }} accept");
            for pass in ["@white", trusted.as_str(), "1.1.1.1", "3389"] {
                assert!(first(block) < first(pass), "{block} must come before {pass}");
            }
        }
        assert!(first("@white") < first("drop_strict") && first("1.1.1.1") < first("drop_strict"), "Allows still skip Strict");
    }

    #[test]
    fn strict_keeps_dns_and_seen_ports_after_the_hard_blocks() {
        let plan = Plan {
            strict_outbound: true, block_dot: true, block_vpn: true,
            strict_ports: vec![("tcp".into(), 443), ("udp".into(), 3478), ("tcp".into(), 80), ("tcp".into(), 443)],
            ..Default::default()
        };
        let r = forward_rules(&cfg(), &plan);
        let pos = |needle: &str| r.iter().position(|x| x.contains(needle)).unwrap_or_else(|| panic!("missing {needle}"));
        let ports = pos("tcp dport { 80, 443 } accept");
        assert!(r.iter().any(|x| x.contains("udp dport { 3478 } accept")));
        let dns = pos("ip daddr @dns4 meta l4proto { tcp, udp } th dport 53 accept");
        let jump = pos("jump drop_strict");
        assert!(dns < jump && ports < jump, "keeps go before the Strict drop");
        assert!(pos("drop_dot") < dns && pos("drop_vpn") < ports, "DoT/VPN blocks still win");
        assert!(r[dns].contains("ct state new") && r[ports].contains("ct state new"));
        let off = forward_rules(&cfg(), &Plan { strict_ports: vec![("tcp".into(), 443)], ..Default::default() });
        assert!(!off.iter().any(|x| x.contains("dport { 443 } accept") || x.contains("drop_strict")), "nothing when Strict is off");
    }

    
    #[test]
    fn dns_proxy_hook_off_by_default_and_jumps_when_on() {
        let off = forward_rules(&cfg(), &Plan::default());
        assert!(!off.iter().any(|x| x.contains("jump dns_proxy")));
        let on = forward_rules(&cfg(), &Plan { dns_proxy: true, ..Default::default() });
        assert!(on.iter().any(|x| x.contains("dport 53") && x.contains("jump dns_proxy")));
        let full = policy_ruleset(&cfg(), &Plan { dns_proxy: true, ..Default::default() });
        assert!(full.contains("chain dns_proxy"), "hook chain must exist so nft apply stays valid");
    }

#[test]
    fn ports_get_their_side() {
        let two = Config::parse("lan=eth0,eth1\nwan=eth3\nsafety=off").unwrap();
        let t = side_table(&two);
        assert!(t.contains("devices = { \"eth3\" }"));
        assert!(t.contains("devices = { \"eth0\", \"eth1\" }"));
    }

    #[test]
    fn extra_vlan_tags_and_unchecked_frames_are_dropped_at_the_ports() {
        let normal = policy_ruleset(&cfg(), &Plan::default());
        assert!(normal.contains("ether type 8021ad jump l2_drop"));
        assert!(normal.contains("ether type 8021q vlan type != { ip, ip6, arp } jump l2_drop"));
        assert!(!normal.lines().any(|l| l.contains("ether type != {") && l.contains("jump")), "Normal keeps other frame types working");
        let count = format!("ether type != {L2_CHECKED} update @l2_seen {{ ether saddr . ether type }}");
        assert_eq!(normal.matches(&count).count(), 2, "counted on both sides");
        assert!(normal.contains("set l2_seen {") && normal.find("set l2_seen").unwrap() < normal.find("chain wan_side").unwrap());
        let picked = policy_ruleset(&cfg(), &Plan { l2_block: vec![0x88cc, 0, 0x0800, 0x888e], ..Default::default() });
        assert!(picked.contains("ether type < 0x0600 jump l2_drop"));
        assert!(picked.contains("ether type { 0x888e, 0x88cc } jump l2_drop"), "IPv4 can't be blocked here");
        assert!(picked.find(&count).unwrap() < picked.find("ether type < 0x0600").unwrap(), "counted before dropped");
        let all_picked = policy_ruleset(&cfg(), &Plan { mode: Mode::BlockAll, l2_block: vec![0x88cc], ..Default::default() });
        assert!(!all_picked.contains("0x88cc"), "Block Everything already drops every type");
        let all = policy_ruleset(&cfg(), &Plan { mode: Mode::BlockAll, ..Default::default() });
        assert!(all.contains(&format!("ether type != {L2_CHECKED} jump l2_drop")));
        let dev = policy_ruleset(&cfg(), &Plan { devices: vec![dev(A, DevicePolicy::Block)], ..Default::default() });
        assert!(dev.contains(&format!("ether saddr {{ {A} }} ether type != {L2_CHECKED} jump l2_drop")));
        assert!(dev.contains(&format!("ether daddr {{ {A} }} ether type != {L2_CHECKED} jump l2_drop")));
        let audit = policy_ruleset(&cfg(), &Plan { mode: Mode::Audit, ..Default::default() });
        assert!(audit.contains("ether type 8021ad jump l2_audit") && !audit.contains("8021ad jump l2_drop"));
    }

    #[test]
    fn absolute_modes_beat_trusted_white_list_and_open_ports() {
        let mut plan = Plan { devices: vec![dev(A, DevicePolicy::Trusted)], inbound: vec![rdp()], ..Default::default() };
        plan.white.add("1.1.1.1");
        for mode in [Mode::BlockAll, Mode::LanOnly] {
            plan.mode = mode;
            let r = forward_rules(&cfg(), &plan);
            let first = if mode == Mode::BlockAll { "jump drop_mode" } else { "jump drop_lanonly" };
            assert!(pos(&r, first) < pos(&r, "@white4"));
            assert!(pos(&r, first) < pos(&r, "tcp dport { 3389 } accept"));
            assert!(pos(&r, first) < pos(&r, &format!("ether saddr {{ {A} }} accept")));
        }
        plan.mode = Mode::Normal;
        assert!(!forward_rules(&cfg(), &plan).iter().any(|r| r.contains("drop_mode") || r.contains("drop_lanonly")));
    }

    #[test]
    fn dhcp_passes_before_everything() {
        let r = forward_rules(&cfg(), &Plan { mode: Mode::BlockAll, ..Default::default() });
        assert!(r[0].contains("udp dport { 67, 68 } accept"));
        assert_eq!(pos(&r, "drop_mode"), 3);
    }

    #[test]
    fn management_from_both_sides_in_every_mode() {
        for mode in [Mode::Normal, Mode::LanOnly, Mode::BlockAll] {
            let r = input_rules(&cfg(), &Plan { mode, ..Default::default() });
            let first = BLACK_IN + if mode == Mode::BlockAll { 2 } else { 0 };
            assert_eq!(r[first], "tcp dport { 22, 8443 } accept");
            assert!(first < pos(&r, "drop_wan"));
        }
    }

    #[test]
    fn lan_only_allows_dns_to_the_router() {
        let r = forward_rules(&cfg(), &Plan { mode: Mode::LanOnly, ..Default::default() });
        assert!(pos(&r, "@dns4 meta l4proto { tcp, udp } th dport 53 accept") < pos(&r, "ip daddr @router4 jump drop_lanonly"));
        assert!(pos(&r, "ip daddr @router4") < pos(&r, "ip daddr != @local4"));
    }

    #[test]
    fn profile_discovery_lets_only_multicast_through() {
        let disc = |port| Inbound { proto: "udp", port, mac: None, on: true, lan_off: false, group: true };
        let plan = Plan { inbound: vec![disc(1900), disc(5353), Inbound { proto: "udp", port: 5000, mac: None, on: true, lan_off: false, group: false }], ..Default::default() };
        let r = forward_rules(&cfg(), &plan);
        assert!(r.iter().any(|x| x == &format!("{FROM_WAN} ct state new meta pkttype multicast udp dport {{ 1900, 5353 }} accept")), "{r:#?}");
        assert!(r.iter().any(|x| x == &format!("{FROM_WAN} ct state new udp dport {{ 5000 }} accept")));
        assert!(!r.iter().any(|x| x.contains("accept") && (x.contains("1900") || x.contains("5353")) && !x.contains("pkttype multicast")));
        assert!(pos(&r, "pkttype multicast udp dport") < pos(&r, "ct state new jump drop_wan"));
    }

    #[test]
    fn new_from_router_side_only_to_open_ports() {
        let mut plan = Plan { inbound: vec![rdp(), Inbound { proto: "tcp", port: 22, mac: None, on: false, lan_off: false, group: false }], ..Default::default() };
        let r = forward_rules(&cfg(), &plan);
        assert!(r.iter().any(|x| x == &format!("{FROM_WAN} ct state new tcp dport {{ 3389 }} accept")));
        assert!(pos(&r, "dport { 3389 } accept") < pos(&r, "ct state new jump drop_wan"));
        assert!(!r.iter().any(|x| x.contains("dport 22")));
        plan.inbound.push(Inbound { proto: "tcp", port: 3389, mac: Some(A.into()), on: false, lan_off: false, group: false });
        plan.inbound.push(Inbound { proto: "tcp", port: 22, mac: Some(B.into()), on: true, lan_off: false, group: false });
        let r = forward_rules(&cfg(), &plan);
        assert!(r.iter().any(|x| x == &format!("{FROM_WAN} ct state new ether daddr {A} tcp dport 3389 jump drop_wan")));
        assert!(pos(&r, &format!("ether daddr {A} tcp dport 3389 jump drop_wan")) < pos(&r, "dport { 3389 } accept"));
        assert!(r.iter().any(|x| x == &format!("{FROM_WAN} ct state new ether daddr {B} tcp dport 22 accept")));
        assert!(pos(&r, &format!("ether daddr {B} tcp dport 22 accept")) < pos(&r, "ct state new jump drop_wan"));
        plan.inbound.retain(|i| !(i.mac.is_none() && i.port == 22));
        let r = forward_rules(&cfg(), &plan);
        assert!(r.iter().any(|x| x.contains(&format!("ether daddr {B} tcp dport 22 accept"))));
        plan.inbound.clear();
        assert_eq!(inbound_rules(&plan).len(), 2);
    }

    #[test]
    fn ports_blocked_from_the_lan_side() {
        let both = Inbound { proto: "tcp", port: 445, mac: None, on: false, lan_off: true, group: false };
        let mine = Inbound { proto: "udp", port: 5000, mac: Some(A.into()), on: true, lan_off: true, group: false };
        let over = Inbound { proto: "tcp", port: 445, mac: Some(B.into()), on: true, lan_off: false, group: false };
        let plan = Plan { inbound: vec![rdp(), both.clone(), mine.clone()], ..Default::default() };
        let r = forward_rules(&cfg(), &plan);
        assert!(r.iter().any(|x| x == &format!("{FROM_LAN} ct state new tcp dport {{ 445 }} jump drop_lanport")));
        let plan = Plan { inbound: vec![rdp(), both, mine, over], ..Default::default() };
        let r = forward_rules(&cfg(), &plan);
        assert!(r.iter().any(|x| x == &format!("{FROM_LAN} ct state new ether saddr != {{ {B} }} ether daddr != {{ {B} }} tcp dport 445 jump drop_lanport")));
        assert!(r.iter().any(|x| x == &format!("{FROM_WAN} ct state new ether daddr {B} tcp dport 445 accept")));
        assert!(r.iter().any(|x| x == &format!("{FROM_LAN} ct state new ether saddr {A} udp dport 5000 jump drop_lanport")));
        assert!(r.iter().any(|x| x == &format!("{FROM_LAN} ct state new ether daddr {A} udp dport 5000 jump drop_lanport")));
        assert!(r.iter().any(|x| x == &format!("{FROM_WAN} ct state new ether daddr {A} udp dport 5000 accept")));
        assert!(!r.iter().any(|x| x.contains("dport { 3389, 445 }") || x.contains("445 } accept")));
        assert!(pos(&r, "drop_lanport") < pos(&r, "ct state new jump drop_wan"));
    }

    #[test]
    fn blocked_devices_get_no_open_ports() {
        let plan = Plan { devices: vec![dev(A, DevicePolicy::Block), dev(B, DevicePolicy::LanOnly)], inbound: vec![rdp(), Inbound { proto: "tcp", port: 80, mac: Some(A.into()), on: true, lan_off: false, group: false }], ..Default::default() };
        let r = forward_rules(&cfg(), &plan);
        assert!(r.iter().any(|x| x.contains(&format!("ether daddr != {{ {A}, {B} }} tcp dport {{ 3389 }} accept"))));
        assert!(!r.iter().any(|x| x.contains("dport 80 accept")));
    }

    #[test]
    fn trusted_beats_black_list_and_countries_not_telemetry() {
        let mut plan = Plan { telemetry_all: true, devices: vec![dev(A, DevicePolicy::Trusted)], ..Default::default() };
        plan.black.add("9.9.9.0/24");
        let r = forward_rules(&cfg(), &plan);
        let trusted = pos(&r, &format!("ether saddr {{ {A} }} accept"));
        assert!(trusted < pos(&r, "@black4"));
        assert!(trusted < pos(&r, "@country4"));
        assert!(trusted < pos(&r, "@threat4"));
        assert!(pos(&r, "@telemetry4") < trusted);
    }

    #[test]
    fn per_device_telemetry_follow_on_and_off_with_the_firewall_switch() {
        let mut on = dev(A, DevicePolicy::Normal);
        on.telemetry = true;
        let mut off = dev(B, DevicePolicy::Normal);
        off.telemetry_off = true;
        let all = forward_rules(&cfg(), &Plan { telemetry_all: true, devices: vec![on.clone(), off.clone()], ..Default::default() });
        assert!(all.iter().any(|x| x == &format!("ether saddr != {{ {B} }} ip daddr @telemetry4 jump drop_telemetry")));
        assert!(all.iter().any(|x| x == &format!("ether daddr != {{ {B} }} ip6 saddr @telemetry6 jump drop_telemetry")));
        assert!(!all.iter().any(|x| x == "ip daddr @telemetry4 jump drop_telemetry"));
        let plain = forward_rules(&cfg(), &Plan { telemetry_all: true, devices: vec![on.clone(), dev(B, DevicePolicy::Normal)], ..Default::default() });
        assert!(plain.iter().any(|x| x == "ip daddr @telemetry4 jump drop_telemetry"));
        let some = forward_rules(&cfg(), &Plan { telemetry_all: false, devices: vec![on, off], ..Default::default() });
        assert!(some.iter().any(|x| x == &format!("ether saddr {{ {A} }} ip daddr @telemetry4 jump drop_telemetry")));
        assert!(!some.iter().any(|x| x.contains(B) && x.contains("telemetry")));
        let none = forward_rules(&cfg(), &Plan { telemetry_all: false, devices: vec![dev(A, DevicePolicy::Normal)], ..Default::default() });
        assert!(!none.iter().any(|x| x.contains("@telemetry")));
    }

    #[test]
    fn device_lists_and_policies_ordered() {
        let mut d = dev(A, DevicePolicy::Block);
        let mut n = Nets::default();
        n.add("8.8.8.8");
        d.allow.push(Match::Nets(n));
        d.deny.push(Match::Port("tcp", 23));
        let plan = Plan { devices: vec![d, dev(B, DevicePolicy::LanOnly)], ..Default::default() };
        let r = forward_rules(&cfg(), &plan);
        assert!(pos(&r, "tcp dport 23 jump drop_devdeny") < pos(&r, "ip daddr { 8.8.8.8 } accept"));
        assert!(pos(&r, "ip daddr { 8.8.8.8 } accept") < pos(&r, "drop_devblock"));
        assert!(r.iter().any(|x| x == &format!("ether saddr {{ {B} }} ip daddr != @local4 jump drop_devlan")));
    }

    const BLACK_IN: usize = 2;

    #[test]
    fn black_list_shuts_out_of_the_gateway_too_but_not_safety_computers() {
        let c = cfg();
        let r = input_rules(&c, &Plan::default());
        assert_eq!(&r[..BLACK_IN], ["ip saddr @black4 jump drop_black", "ip6 saddr @black6 jump drop_black"]);
        let text = policy_ruleset(&c, &Plan::default());
        let input = text.split("chain input").nth(1).unwrap().split("\n  }").next().unwrap();
        assert!(input.find(SAFETY_TAG).unwrap() < input.find("@black4").unwrap(), "safety computers first");
        assert!(input.find("@black4").unwrap() < input.find("\n    tcp dport { 22, 8443 } accept\n").unwrap(), "before the sign-in page");
        let audit = input_rules(&c, &Plan { mode: Mode::Audit, ..Default::default() });
        assert_eq!(audit[0], "ip saddr @black4 jump chk_black");
        assert!(audit.iter().any(|x| x.ends_with("jump drop_wan")), "audit doesn't open the gateway itself");
    }

    #[test]
    fn internet_placement_keeps_ssh_mdns_and_dhcp_off_the_internet() {
        let c = Config::parse("lan=eth3\nwan=eth2\nsafety_hosts=10.10.10.42\nadmin_from=lan\nplacement=internet_switch").unwrap();
        let r = input_rules(&c, &Plan::default());
        assert!(r.contains(&format!("{FROM_LAN} tcp dport {{ 22, 8443 }} accept")));
        assert!(!r.iter().any(|x| x.starts_with("tcp dport 22") || x.starts_with("udp dport")), "{r:?}");
        assert!(r.contains(&format!("{FROM_WAN} udp sport 67 udp dport 68 accept")));
        assert!(r.contains(&format!("{FROM_LAN} udp dport 5353 accept")));
        let both = Config::parse("lan=eth3\nwan=eth2\nsafety=off\nadmin_from=both\nssh_from=both\nplacement=internet_switch").unwrap();
        assert!(input_rules(&both, &Plan::default()).contains(&"tcp dport { 22, 8443 } accept".to_string()));
        let page = Config::parse("lan=eth3\nwan=eth2\nsafety=off\nadmin_from=both\nplacement=internet_switch").unwrap();
        let r = input_rules(&page, &Plan::default());
        assert!(r.contains(&format!("{FROM_LAN} tcp dport 22 accept")) && r.contains(&"tcp dport 8443 accept".to_string()), "{r:?}");
        assert_eq!(Config::parse(&both.to_text()).unwrap().ssh_from_wan, Some(true), "ssh_from is saved");
        let router = Config::parse("lan=eth3\nwan=eth2\nsafety=off\nadmin_from=lan").unwrap();
        assert!(input_rules(&router, &Plan::default()).contains(&"udp dport 5353 accept".to_string()));
    }

    #[test]
    fn ssh_follows_who_can_open_the_page() {
        let c = Config::parse("lan=eth3\nwan=eth2\nsafety_hosts=10.10.10.42\nadmin_from=lan").unwrap();
        let r = input_rules(&c, &Plan::default())[BLACK_IN..].join("\n");
        assert!(r.starts_with("meta mark 0x00466720 tcp dport { 22, 8443 } accept"), "{r}");
        assert!(!r.lines().any(|l| l.starts_with("tcp dport 22")));
        let full = ruleset(&c, &[("input", input_rules(&c, &Plan::default()))]);
        assert!(full.contains("10.10.10.42") && full.find("10.10.10.42").unwrap() < full.find("tcp dport { 22, 8443 } accept").unwrap());
        let both = Config::parse("lan=eth3\nwan=eth2\nsafety_hosts=10.10.10.42\nadmin_from=both").unwrap();
        assert!(input_rules(&both, &Plan::default()).iter().any(|l| l == "tcp dport { 22, 8443 } accept"));
        assert!(c.to_text().contains("admin_from = lan"));
    }

    #[test]
    fn block_everything_lets_only_safety_computers_reach_settings_and_ssh() {
        let c = cfg();
        let normal = input_rules(&c, &Plan::default());
        assert!(!normal.iter().any(|r| r.contains("drop_mode") || r.contains("drop_devblock")));
        let all = input_rules(&c, &Plan { mode: Mode::BlockAll, ..Default::default() });
        assert_eq!(all[BLACK_IN], "ip saddr != { 10.10.10.42 } tcp dport { 22, 8443 } ct state new jump drop_mode");
        assert_eq!(all[BLACK_IN + 1], "meta nfproto ipv6 tcp dport { 22, 8443 } ct state new jump drop_mode");
        let dev_block = input_rules(&c, &Plan { devices: vec![dev(A, DevicePolicy::Block), dev(B, DevicePolicy::LanOnly)], ..Default::default() });
        assert_eq!(dev_block[BLACK_IN], format!("ether saddr {{ {A} }} ip saddr != {{ 10.10.10.42 }} tcp dport {{ 22, 8443 }} ct state new jump drop_devblock"));
        assert!(!dev_block.iter().any(|r| r.contains(B)));
        let text = ruleset(&c, &[("input", all)]);
        assert!(text.find("comment").unwrap() < text.find("jump drop_mode").unwrap());
        let off = Config::parse("lan=eth3\nwan=eth2\nsafety=off").unwrap();
        assert_eq!(input_rules(&off, &Plan { mode: Mode::BlockAll, ..Default::default() }), input_rules(&off, &Plan::default()));
    }

    #[test]
    fn safety_hosts_ipv6_on_input() {
        let c = Config::parse("lan=eth3\nwan=eth2\nsafety_hosts=10.10.10.42,2001:db8::1\nsafety_ports=22,8443").unwrap();
        let plan = Plan::default();
        let text = policy_ruleset(&c, &plan);
        assert!(text.contains("ip6 saddr"), "{text}");
        assert!(text.contains("2001:db8::1"), "{text}");
        assert!(text.contains(SAFETY_TAG));
    }

    #[test]
    fn lan_only_allows_dns6() {
        let r = lan_only("", "", "jump drop_lanonly");
        assert!(r.iter().any(|x| x.contains("@dns6") && x.contains("dport 53")));
        assert!(r.iter().any(|x| x.contains("@router6")));
    }

    #[test]
    fn local_includes_ula() {
        let c = Config::parse("lan=eth3\nwan=eth2\nsafety_hosts=10.10.10.42").unwrap();
        let plan = Plan::default();
        let text = policy_ruleset(&c, &plan);
        assert!(text.contains("fc00::/7"), "{text}");
    }

    #[test]
    fn ipv4_discovery_counts_as_local_like_ipv6() {
        let c = Config::parse("lan=eth3\nwan=eth2\nsafety_hosts=10.10.10.42").unwrap();
        let text = policy_ruleset(&c, &Plan::default());
        let set = &text[text.find("set local4").unwrap()..];
        let set = &set[..set.find('}').unwrap()];
        assert!(set.contains("224.0.0.0/4") && set.contains("255.255.255.255"), "{set}");
    }


    #[test]
    fn ssh_choice_behind_a_router_defaults_to_the_page_and_then_follows_the_switch() {
        let auto = Config::parse("lan=eth3\nwan=eth2\nsafety=off\nadmin_from=both\nplacement=router_switch").unwrap();
        assert_eq!(auto.ssh_from_wan, None);
        assert!(auto.ssh_wan(), "never set: same as the settings page behind a router");
        assert_eq!(Config::parse(&auto.to_text()).unwrap().ssh_from_wan, None, "auto is saved as auto");
        let mut off = auto.clone();
        off.ssh_from_wan = Some(false);
        let r = input_rules(&off, &Plan::default());
        assert!(r.iter().any(|x| x == &format!("{FROM_LAN} tcp dport 22 accept")), "{r:?}");
        assert!(r.iter().any(|x| x == "tcp dport 8443 accept"), "{r:?}");
        let inet = Config::parse("lan=eth3\nwan=eth2\nsafety=off\nadmin_from=both\nplacement=internet_switch").unwrap();
        assert!(!inet.ssh_wan(), "never set: off on the internet");
    }

    #[test]
    fn wan_open_lists_exactly_what_the_internet_side_reaches() {
        let behind = cfg();
        assert!(wan_open(&behind, &Plan { vpn_port: None, ..Default::default() }).is_empty(), "behind a router the WAN side is the home network");
        let routed = Plan { routed: true, vpn_port: Some(51820), ..Default::default() };
        let l = wan_open(&behind, &routed);
        assert_eq!(l.iter().map(|w| (w.proto, w.port)).collect::<Vec<_>>(), vec![("tcp", 8443), ("udp", 51820)], "SSH from outside is off unless turned on");
        assert_eq!(l[1].link, "/router/vpn");
        let mut ssh = cfg();
        ssh.ssh_from_wan = Some(true);
        assert_eq!(wan_open(&ssh, &routed).iter().map(|w| (w.what, w.port)).collect::<Vec<_>>(), vec![("Settings Page", 8443), ("SSH", 22), ("WireGuard VPN", 51820)]);
        let r = input_rules(&ssh, &routed);
        assert!(r.iter().any(|x| x == "tcp dport { 22, 8443 } accept"));
        let mut lan_only = cfg();
        lan_only.admin_from_wan = false;
        let l = wan_open(&lan_only, &routed);
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].what, "WireGuard VPN");
        assert!(wan_open(&lan_only, &Plan { routed: true, ..Default::default() }).is_empty(), "VPN off, settings LAN only: none");
        let r = input_rules(&behind, &routed);
        assert!(r.iter().any(|x| x == &format!("{FROM_LAN} tcp dport 22 accept")), "SSH only from the LAN by default on the internet");
        assert!(r.iter().any(|x| x == "tcp dport 8443 accept"));
        assert!(!r.iter().any(|x| x.contains("dport { 22")));
        assert!(input_rules(&behind, &Plan::default()).iter().any(|x| x == "tcp dport { 22, 8443 } accept"), "behind a router SSH follows the settings page");
        assert!(r.iter().any(|x| x.starts_with("udp dport 51820 accept")));
        let r = input_rules(&lan_only, &routed);
        assert!(r.iter().any(|x| x.starts_with(FROM_LAN) && x.contains("tcp dport { 22, 8443 } accept")));
    }

    #[test]
    fn router_mode_answers_dhcp_and_mdns_only_on_the_lan() {
        let r = input_rules(&cfg(), &Plan { routed: true, ..Default::default() });
        assert!(r.iter().any(|x| x == &format!("{FROM_LAN} udp dport {{ 67, 68 }} accept")));
        assert!(r.iter().any(|x| x == &format!("{FROM_LAN} udp dport 5353 accept")));
        assert!(r.iter().any(|x| x == &format!("{FROM_WAN} udp sport 67 udp dport 68 accept")), "its own WAN address still comes by DHCP");
        assert!(!r.iter().any(|x| x == "udp dport { 67, 68 } accept" || x == "udp dport 5353 accept"));
        let b = input_rules(&cfg(), &Plan::default());
        assert!(b.iter().any(|x| x == "udp dport { 67, 68 } accept"), "behind a router nothing changes");
    }

    #[test]
    fn rule_ahead_of_safety_is_caught() {
        let listed = "table inet foilgateway {\n chain input {\n type filter hook input priority filter; policy accept;\n drop # handle 9\n ip saddr 10.10.10.42 tcp dport { 22, 8443 } accept comment \"foilgw-safety\" # handle 2\n }\n}";
        assert!(safety_first(&cfg(), listed).is_err());
    }
}

#[cfg(test)]
mod map_regressions {
    use super::*;
    #[test]
    fn observer_is_after_filter_and_bounded() {
        let cfg=Config::parse("lan=eth1\nwan=eth0\nsafety_hosts=192.168.1.2").unwrap();
        let text=policy_ruleset(&cfg,&Plan::default());
        assert!(text.contains("chain observed"));
        assert!(text.contains("hook postrouting priority 300"));
        assert!(text.contains("size 4096; flags dynamic, timeout; timeout 8s"));
    }
    #[test]
    fn ipv6_block_precedes_nd_and_dhcp6() {
        let cfg=Config::parse("lan=eth1\nwan=eth0\nsafety_hosts=192.168.1.2").unwrap();
        let r=forward_rules(&cfg,&Plan{ipv6_enabled:false,..Default::default()});
        let drop=r.iter().position(|s|s.contains("meta nfproto ipv6 jump drop_ipv6")).unwrap();
        assert!(drop<r.iter().position(|s|s.contains("nd-neighbor-solicit")).unwrap());
        assert!(drop<r.iter().position(|s|s.contains("546, 547")).unwrap());
        assert!(drop<r.iter().position(|s|s.contains("67, 68")).unwrap(),"the family-agnostic DHCP-port exception must not admit IPv6 either");
    }
}

fn map_observer() -> String {
    let mut out=String::new();
    for (family,kind) in [(4,"ipv4_addr"),(6,"ipv6_addr")] {
        for dir in ["out","in"] {
            out+=&format!(" set map_{dir}{family} {{ type ether_addr . {kind}; size 4096; flags dynamic, timeout; timeout 8s; }}\n");
        }
    }
    out+=" chain observed { type filter hook postrouting priority 300; policy accept;\n";
    for (f,ip) in [(4,"ip"),(6,"ip6")] {
        out+=&format!("  {FROM_LAN} update @map_out{f} {{ ether saddr . {ip} daddr counter }}\n");
        out+=&format!("  {FROM_WAN} update @map_in{f} {{ ether daddr . {ip} saddr counter }}\n");
    }
    out+" }\n"
}

#[cfg(test)]
mod isolated_fixture_rules {
    use super::*;
    #[test]
    #[ignore = "Writes policy fixtures only for the isolated namespace harness"]
    fn emit_isolated_policy_fixtures() {
        let out=std::env::var("FOILGW_NFT_FIXTURES").expect("fixture output directory required");std::fs::create_dir_all(&out).unwrap();
        let cfg=Config::parse("lan=eth1\nwan=eth0\nsafety_hosts=192.168.1.2").unwrap();
        let countries=std::sync::Arc::new(Elems{v4:"8.8.8.8".into(),v6:"2606:4700::1".into(),n4:1,n6:1,hidden:false});
        for name in ["allowed","allowed-off","incoming-audit","device-block","device-lan","threat-block","hardening-block","ipv6-blocked","country-blocked","country-audit","country-trusted","country-allow","country-open-port","country-whitelist","country-device-audit","country-safety","ipv6-safety"] {
            let mut p=Plan::default();p.deep_detect=std::env::var_os("FOILGW_DETECTION_FIXTURES").is_some();if name=="ipv6-blocked"||name=="ipv6-safety"{p.ipv6_enabled=false;}
            if name=="allowed-off"{p.deep_detect=false;}
            if name=="incoming-audit"{p.mode=Mode::Audit;}
            if name=="threat-block"{p.threats=Nets{v4:vec!["8.8.8.8".into()],v6:vec!["2606:4700::1".into()]};}
            if name=="hardening-block"{p.strict_outbound=true;}
            if name=="device-block"||name=="device-lan"{p.devices.push(DeviceRules{mac:"02:00:00:00:00:02".into(),policy:if name=="device-block"{crate::policy::DevicePolicy::Block}else{crate::policy::DevicePolicy::LanOnly},..Default::default()});}
            if name.starts_with("country"){p.countries=countries.clone();}
            if name=="country-audit"{p.mode=Mode::Audit;}
            if name=="country-whitelist"{p.white=Nets{v4:vec!["8.8.8.8".into()],v6:vec!["2606:4700::1".into()]};}
            if name=="country-device-audit"{p.audit=vec!["02:00:00:00:00:02".into()];}
            if name=="country-open-port"{p.inbound.push(Inbound{proto:"udp",port:8084,mac:None,on:true,lan_off:false,group:false});}
            if name=="country-trusted"||name=="country-allow"{p.devices.push(DeviceRules{mac:"02:00:00:00:00:02".into(),policy:if name=="country-trusted"{crate::policy::DevicePolicy::Trusted}else{crate::policy::DevicePolicy::Normal},allow:if name=="country-allow"{vec![Match::Nets(Nets{v4:vec!["8.8.8.8".into()],v6:vec!["2606:4700::1".into()]})]}else{vec![]},..Default::default()});}
            let mut c=cfg.clone();if name.ends_with("-safety"){c.safety_hosts=vec!["8.8.8.9".parse().unwrap(),"2606:4700::2".parse().unwrap()];}
            std::fs::write(format!("{out}/{name}.nft"),policy_ruleset(&c,&p)).unwrap();
        }
    }
}

fn detection_observer()->String {
    let mut out=String::new();
    for(f,addresses)in [(4,"@nh,96,64"),(6,"@nh,64,256")] {
        for n in ["eligible","syn","ack","rst"] {
            let tail=if n=="eligible"||n=="syn" {"@th,0,64 . meta mark"}else{"@th,0,32 . tcp ackseq"};
            out+=&format!(" set dd_{n}{f} {{ typeof ether saddr . {addresses} . {tail}; size 512; flags dynamic, timeout; timeout 20s; }}\n");
        }
    }
    for(name,audit)in [("unhandled",false),("audit",true)] {
        out+=&format!(" chain dd_{name} {{\n");
        for(f,addresses)in [(4,"@nh,96,64"),(6,"@nh,64,256")] {for(side,mac,dir)in [(FROM_LAN,"saddr",1),(FROM_WAN,"daddr",2)] {
            let tag=dir+if audit{2}else{0};
            out+=&format!("  {side} meta nfproto ipv{f} tcp flags & (syn | ack) == syn update @dd_eligible{f} {{ ether {mac} . {addresses} . @th,0,64 . {tag} }}\n");
        }}
        out+="  goto pass\n }\n";
    }
    out+=" chain dd_observed { type filter hook postrouting priority 301; policy accept;\n";
    for(f,addresses)in [(4,"@nh,96,64"),(6,"@nh,64,256")] {for(side,mac,dir)in [(FROM_LAN,"saddr",1),(FROM_WAN,"daddr",2)] {
        let key=format!("ether {mac} . {addresses} . @th,0,64");
        for tag in [dir,dir+2] {out+=&format!("  {side} meta nfproto ipv{f} tcp flags & (syn | ack) == syn {key} . {tag} @dd_eligible{f} update @dd_syn{f} {{ {key} . {tag} }}\n");}
        let reply=format!("ether {mac} . {addresses} . @th,0,32 . tcp ackseq");
        for(n,flag)in [("ack","syn"),("rst","rst")] {out+=&format!("  {side} meta nfproto ipv{f} tcp flags & ({flag} | ack) == ({flag} | ack) update @dd_{n}{f} {{ {reply} }}\n");}
    }}
    out+" }\n"
}
