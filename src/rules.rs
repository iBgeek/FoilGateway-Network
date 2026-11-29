use crate::config::Config;

pub const TABLE: &str = "foilgateway";
// Every safety rule carries this comment so a loaded ruleset can be checked.
pub const SAFETY_TAG: &str = "foilgw-safety";

fn set(items: impl IntoIterator<Item = String>) -> String {
    format!("{{ {} }}", items.into_iter().collect::<Vec<_>>().join(", "))
}

/// Safety rules for one chain. They go first, ahead of every block rule.
fn safety(cfg: &Config, chain: &str) -> Vec<String> {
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
        // Safety hosts reach the gateway only (input/output above).
        // They do not get a free pass through forward: in Block Everything
        // or Local Network Only they stay cut off from the internet, which
        // is what you want on a compromised network.
        "forward" => {}
        _ => {}
    }
    r
}

/// Builds the full table. `blocks` holds the rest of the rules per chain.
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

/// Checks a loaded table (output of `nft -a list table inet foilgateway`):
/// with safety on, each chain must start with its safety rules.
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


/// Whole-network modes. The two blocking ones are absolute: only the
/// safety rules above them get through.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Normal,
    LanOnly,
    BlockAll,
    /// Like Normal, but what would be blocked is logged and let through.
    Audit,
}

/// Addresses split by family, as nft wants them.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Nets {
    pub v4: Vec<String>,
    pub v6: Vec<String>,
}

/// Set elements written once, as nft wants them ("a-b, c-d"), with how
/// many ranges each family has. `hidden` leaves them out of the text shown
/// on the Rules page.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Elems {
    pub v4: String,
    pub v6: String,
    pub n4: usize,
    pub n6: usize,
    pub hidden: bool,
}

impl Nets {
    /// Duplicates are dropped when the set is written, so adding stays
    /// cheap for long lists.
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

/// One entry on a device's own allow or deny list, already resolved.
#[derive(Clone, Debug, PartialEq)]
pub enum Match {
    Nets(Nets),
    Port(&'static str, u16),
}

/// Devices are known by MAC: in bridge mode that's what every packet
/// carries, whatever address the router handed out.
#[derive(Clone, Debug, Default)]
pub struct DeviceRules {
    pub mac: String,
    pub policy: crate::policy::DevicePolicy,
    pub telemetry: bool,
    pub allow: Vec<Match>,
    pub deny: Vec<Match>,
}

/// One port that may (or may not) be reached from the router side.
/// `mac` None means every LAN device.
#[derive(Clone, Debug, PartialEq)]
pub struct Inbound {
    pub proto: &'static str,
    pub port: u16,
    pub mac: Option<String>,
    pub on: bool,
    pub lan_off: bool,
    /// Only multicast from the router side (profile discovery, B-13).
    pub group: bool,
}

/// Everything the rules are built from, with names already turned into
/// addresses.
#[derive(Clone, Debug)]
pub struct Plan {
    pub mode: Mode,
    pub telemetry_all: bool,
    pub white: Nets,
    pub black: Nets,
    pub telemetry: Nets,
    pub threats: Nets,
    /// Country ranges, already merged and written out, shared and cached.
    pub countries: std::sync::Arc<Elems>,
    pub devices: Vec<DeviceRules>,
    /// The network the bridge is on (what the router hands out).
    pub local: Nets,
    /// The router itself, and the DNS servers its DHCP names.
    pub router: Nets,
    pub dns: Nets,
    pub inbound: Vec<Inbound>,
    /// Devices in audit right now (MACs).
    pub audit: Vec<String>,
    /// Fail-closed new outbound from the LAN side.
    pub strict_outbound: bool,
    /// With strict: ports devices already used before it was turned on.
    pub strict_ports: Vec<(String, u16)>,
    /// When false, block all IPv6 forwarding across the bridge.
    pub ipv6_enabled: bool,
    /// Block WireGuard / common VPN UDP ports.
    pub block_vpn: bool,
    /// Block DoT on TCP+UDP 853.
    pub block_dot: bool,
    /// Wave D: DNS proxy intercept armed (ordinary DNS). Default Off.
    /// When On, LAN DNS is marked for the local forwarder hook. Full DoH
    /// on 443 is still not solved by this flag alone.
    pub dns_proxy: bool,
    pub deep_detect: bool,
    /// Ethernet types that aren't IP, blocked on every port (l2.rs; 0 = 802.3 LLC).
    pub l2_block: Vec<u16>,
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
        }
    }
}

// Why a packet was dropped. Each has its own chain that logs (rate limited)
// and drops, so the daemon can tell blocks apart in the kernel log.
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
/// Named counter every drop chain bumps (C-3).
pub const BLOCK_COUNTER: &str = "blocked";
/// Reasons that are never audited: the whole-network modes are absolute.
const NOT_AUDITED: &[&str] = &["mode", "lanonly", "ipv6"];

/// In audit, a block jumps to chk_<reason> instead of drop_<reason>: the
/// device (or everybody, in whole-network Audit) goes to audit_<reason>,
/// which logs once per connection and lets it through; others still drop.
/// With no audit on, the rules are exactly as before.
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

fn audit_chains(plan: &Plan) -> String {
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
    goto drop_{reason}
");
        }
        out += "  }
";
        // Logged on the connection's first direction only; the connection
        // then takes the fast path until the policy changes.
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

// Set at ingress on each bridge port so the inet rules know which side a
// bridged packet came from (inside the bridge every packet is on br-fgw).
pub const MARK_WAN: &str = "0x00466710";
pub const MARK_LAN: &str = "0x00466720";
const FROM_WAN: &str = "meta mark 0x00466710";
const FROM_LAN: &str = "meta mark 0x00466720";

/// When the bridge has no address yet, "local" means the private ranges.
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

/// Rules matching traffic to or from any address in a set pair, both ways.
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

/// LAN only, for everybody (`who` empty) or for some devices: only the
/// local network, and from the router only DHCP (always let through) and
/// DNS. DNS to the servers the router names works too, so names resolve.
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

/// New connections to a port, from either side. A device's own entry wins
/// over the entry for everybody; devices without one go by the entry for
/// everybody. From the router side only open ports get in, and
/// devices set to Block all or LAN only never get any (their own rules
/// come later, and an accept here would skip them). From the LAN side
/// everything passes unless a port says otherwise.
fn inbound_rules(plan: &Plan) -> Vec<String> {
    use crate::policy::DevicePolicy as P;
    let shut: Vec<&str> = plan.devices.iter().filter(|d| matches!(d.policy, P::Block | P::LanOnly)).map(|d| d.mac.as_str()).collect();
    // A device's own entry wins over the entry for every device (D-1): its
    // rules go first, and the every-device LAN-side stop skips devices whose
    // own entry leaves that port open.
    let new = format!("{FROM_WAN} ct state new");
    let lan = format!("{FROM_LAN} ct state new");
    let mut r = Vec::new();
    for i in plan.inbound.iter().filter(|i| i.mac.is_some()) {
        let mac = i.mac.as_deref().unwrap();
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
        // Devices whose own entry keeps this port open from the LAN side.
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
        // Discovery a profile opened: group messages only, never unicast.
        let group = mine(|i| i.on && i.group);
        if !group.is_empty() {
            r.push(format!("{new}{not} meta pkttype multicast {proto} dport {} accept", set(group)));
        }
    }
    // Broadcasts and multicast from the router side stay there, quietly.
    r.push(format!("{new} meta pkttype {{ broadcast, multicast }} drop"));
    r.push(format!("{new} jump drop_wan"));
    r
}

/// The forward rules (traffic crossing the bridge) in the order that makes
/// the precedence work. Each line's position is the policy, so keep it:
/// DHCP and neighbour discovery, absolute modes, device deny, new
/// connections from the router side, device allow, device Block all /
/// LAN only, White list, telemetry, Trusted, Black list, threat lists,
/// countries.
pub fn forward_rules(_cfg: &Config, plan: &Plan) -> Vec<String> {
    use crate::policy::DevicePolicy as P;
    // Block IPv6 drops every forwarded IPv6 packet, neighbour discovery
    // and DHCPv6 included, under its own reason (B-18). Otherwise the
    // router's DHCP passes untouched, and so does neighbour discovery,
    // which IPv6 can't work without.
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
    // B-9: Block Encrypted DNS and Block VPN Ports are absolute: they come
    // before port openings, device Allows, the White list and Trusted.
    if plan.block_dot {
        r.push(format!("{FROM_LAN} meta l4proto {{ tcp, udp }} th dport 853 jump drop_dot"));
        r.push(format!("{FROM_WAN} meta l4proto {{ tcp, udp }} th sport 853 jump drop_dot"));
    }
    if plan.block_vpn {
        // WireGuard default and a few common VPN UDP ports.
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
    if plan.telemetry_all {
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
    // Wave D: when DNS Proxy is On, mark ordinary DNS from the LAN so a
    // local forwarder (or a later redirect) can hold name lists. Packets
    // still pass today — DoH on 443 is not claimed solved.
    if plan.dns_proxy {
        r.push(format!("{FROM_LAN} meta l4proto {{ tcp, udp }} th dport 53 jump dns_proxy"));
    }

    if plan.strict_outbound {
        // B-2: DNS always works (to the servers the router names, and to the
        // router), and so do the ports devices were already using when Strict
        // was turned on. Black, Threat, Country, VPN and DoT drops above still
        // win; Allows, the White list and Trusted still skip Strict.
        // Everything else new from the LAN side is dropped.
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

/// Input rules after the safety ones: traffic to the gateway itself.
/// DHCP, mDNS and ping answer from both sides. Nothing else new comes in
/// from the router side. SSH follows the page's choice (D-2): with
/// admin_from = lan both only answer your devices. Safety computers reach
/// both via the safety rules above, whatever this says.
/// Between Internet And Switch, the WAN side is the internet: mDNS and
/// DHCP answer only your devices too (B-9).
pub fn input_rules(cfg: &Config, plan: &Plan) -> Vec<String> {
    let internet = cfg.placement == crate::presets::Placement::InternetSwitch;
    let admin = if cfg.admin_from_wan {
        format!("tcp dport {{ 22, {} }} accept", cfg.admin_port)
    } else {
        format!("{FROM_LAN} tcp dport {{ 22, {} }} accept", cfg.admin_port)
    };
    // D-1: an address on the Black list can't reach the gateway itself
    // either (sign-in page, SSH, anything else). The safety rules come
    // before this, so a safety computer is never shut out. Audit logs
    // instead, as it does for traffic through the gateway.
    let mut r = audited(vec!["ip saddr @black4 jump drop_black".to_string(), "ip6 saddr @black6 jump drop_black".to_string()], plan);
    // B-7: in Block Everything, and for devices set to Block All, only the
    // safety computers may open the settings page or SSH. Only while safety
    // is on, so there is always someone who can get back in.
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
    if internet {
        r.extend([
            admin,
            format!("{FROM_LAN} udp dport {{ 67, 68 }} accept"),
            // The gateway's own address comes from the provider by DHCP.
            format!("{FROM_WAN} udp sport 67 udp dport 68 accept"),
            format!("{FROM_LAN} udp dport 5353 accept"),
            "icmp type echo-request accept".into(),
        ]);
    } else {
        r.extend([
            admin,
            "udp dport { 67, 68 } accept".into(),
            "udp dport 5353 accept".into(),
            "icmp type echo-request accept".into(),
        ]);
    }
    if plan.ipv6_enabled {
        // Narrow ICMPv6: echo + neighbour/router discovery (not every icmpv6 type).
        r.push("icmpv6 type { echo-request, echo-reply, nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert } accept".into());
    }
    r.push("ct state established,related accept".into());
    r.push(format!("{FROM_WAN} ct state new jump drop_wan"));
    r
}

/// Marks each bridge port's packets with its side as they arrive.
#[cfg(test)]
pub fn side_table(cfg: &Config) -> String {
    side_table_for(cfg, &Plan::default())
}

/// Ethernet frame types the inet rules can check: plain IPv4, IPv6 and
/// ARP. VLAN-tagged and PPPoE frames carrying IP are checked too (the
/// bridge hands them to the same rules, see bridge::filtering_on).
const L2_CHECKED: &str = "{ ip, ip6, arp, 8021q, 0x8863, 0x8864 }";

/// The side marks, plus the frame checks the inet rules can't do: a
/// second VLAN tag, or something other than IP inside a VLAN tag, would
/// carry traffic past every rule, so it is dropped on every port. In
/// Block Everything, and for devices on Block All, every frame type the
/// rules can't check is dropped too. Whole-network Audit only logs them.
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
    // Counted first, before anything is dropped: who sends which non-IP type (l2.rs).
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

/// The full rules for a plan: the port marks, then the inet table with
/// safety rules first in every base chain, then the policy. Drop chains
/// and traffic counters sit beside them.
pub fn policy_ruleset(cfg: &Config, plan: &Plan) -> String {
    let mut forward=fast_forward(audited(forward_rules(cfg,plan),plan));
    if plan.deep_detect {*forward.last_mut().unwrap()="goto dd_unhandled".into();}
    let blocks = vec![("input", input_rules(cfg, plan)), ("forward", forward), ("output", vec![])];
    let mut out = ruleset(cfg, &blocks);
    out.truncate(out.len() - 2); // reopen the table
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
    // Discovery and broadcasts count as local on IPv4 as they do on IPv6
    // (B-11).
    local.add("224.0.0.0/4");
    local.add("255.255.255.255");
    local.add("fe80::/10");
    local.add("fc00::/7"); // ULA
    local.add("ff00::/8");
    out += &sets("local", &local);
    out += &sets("router", &plan.router);
    out += &sets("dns", &plan.dns);
    for name in ["dev_up", "dev_down"] {
        // Entries go after an hour without traffic, so MACs that came and
        // went (private addresses change) don't pile up until a reload.
        out += &format!("  set {name} {{\n    type ether_addr; size 65535; flags dynamic, timeout; timeout 1h;\n  }}\n");
    }
    // Which addresses each device uses, learned from its own packets.
    out += "  set seen4 {\n    type ether_addr . ipv4_addr; size 65535; flags dynamic, timeout; timeout 1h;\n  }\n";
    out += "  set seen6 {\n    type ether_addr . ipv6_addr; size 65535; flags dynamic, timeout; timeout 1h;\n  }\n";
    // Every drop is counted here before the log limit, so the Blocked
    // Today card can show the true number, not only the logged lines (C-3).
    out += &format!("  counter {BLOCK_COUNTER} {{\n  }}\n");
    for (reason, _) in REASONS {
        out += &format!(
            "  chain drop_{reason} {{\n    counter name \"{BLOCK_COUNTER}\"\n    limit rate 20/second burst 40 packets log prefix \"{LOG_PREFIX}{reason} \" level info\n    drop\n  }}\n"
        );
    }
    // Wave D hook: jump target when dns_proxy is On. Returns so ordinary DNS
    // still flows until a local forwarder claims these packets. DoH on 443
    // is not solved by this chain alone.
    out += "  chain dns_proxy {\n    return\n  }\n";
    // Counting only, never a verdict, so it can't get ahead of the safety rules.
    // Byte counters stay per packet (they are the in/out totals); learning
    // a device's addresses only needs a connection's first packet.
    out += &format!(
        "  chain acct_fwd {{\n    type filter hook forward priority -10; policy accept;\n    {FROM_LAN} update @dev_up {{ ether saddr counter }}\n    {FROM_WAN} update @dev_down {{ ether daddr counter }}\n    {FROM_LAN} ct state new ip saddr != 0.0.0.0 update @seen4 {{ ether saddr . ip saddr }}\n    {FROM_LAN} ct state new ip6 saddr != :: update @seen6 {{ ether saddr . ip6 saddr }}\n  }}\n"
    );
    out += &format!("  chain acct_in {{\n    type filter hook input priority -10; policy accept;\n    {FROM_LAN} update @dev_up {{ ether saddr counter }}\n    {FROM_LAN} ct state new ip saddr != 0.0.0.0 update @seen4 {{ ether saddr . ip saddr }}\n  }}\n");
    out += &map_observer();
    if plan.deep_detect {out+=&detection_observer();}
    out += &audit_chains(plan);
    out += "  chain pass {\n    ct mark and 0xfffffffc != @@GEN@@ ct mark set @@GEN@@\n    ct direction original ct mark set ct mark or 0x1 accept\n    ct mark set ct mark or 0x2 accept\n  }\n";
    out += "}\n";
    let full = side_table_for(cfg, plan) + &out;
    let g = generation(&full);
    full.replace("@@GEN1@@", &format!("0x{:08x}", g | 1)).replace("@@GEN2@@", &format!("0x{:08x}", g | 2)).replace("@@GEN@@", &format!("0x{g:08x}"))
}

/// The policy's fingerprint, as a ct mark with the two low bits free.
fn generation(text: &str) -> u32 {
    let h = text.bytes().fold(0xcbf29ce484222325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100000001b3));
    ((h ^ (h >> 32)) as u32 & 0xfffffffc).max(4)
}

/// Remembers, per connection and direction, that its packets passed the
/// whole policy, so the rest of that connection's packets in that
/// direction skip the set lookups. The mark carries the policy's
/// fingerprint: any change to the rules or the lists re-checks every
/// connection on its next packet. Accepts that depend on `ct state new`
/// aren't remembered, because the connection's later packets used to go
/// on down the list and must still do so.
fn fast_forward(rules: Vec<String>) -> Vec<String> {
    let mut out = vec![
        "ct direction original ct mark and 0xfffffffd == @@GEN1@@ accept".to_string(),
        "ct direction reply ct mark and 0xfffffffe == @@GEN2@@ accept".to_string(),
    ];
    out.extend(rules.into_iter().map(|r| match r.strip_suffix(" accept") {
        Some(m) if !r.contains("ct state new") => format!("{m} goto pass"),
        _ => r,
    }));
    out.push("goto pass".into());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::DevicePolicy;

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

    const A: &str = "02:00:00:00:00:0a";
    const B: &str = "02:00:00:00:00:0b";

    #[test]
    fn safety_comes_before_blocks() {
        let r = ruleset(&cfg(), &[("input", vec!["drop".into()])]);
        let input = r.split("chain input").nth(1).unwrap();
        assert!(input.find(SAFETY_TAG).unwrap() < input.find("    drop").unwrap());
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
        // Off: the drop chains are used straight away and no audit chain exists.
        let off = policy_ruleset(&cfg(), &plan);
        assert!(off.contains("jump drop_black") && !off.contains("chk_") && !off.contains("audit:"));
        // The whole network: every list block becomes a logged pass, but
        // the modes and safety rules don't.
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
        // One device: only its traffic, either way, is let through.
        plan.mode = Mode::Normal;
        plan.audit = vec![A.into()];
        let one = policy_ruleset(&cfg(), &plan);
        let chk = one.split("chain chk_black {").nth(1).unwrap().split("
  }").next().unwrap();
        assert!(chk.contains(&format!("ether saddr {{ {A} }} goto audit_black")) && chk.contains(&format!("ether daddr {{ {A} }} goto audit_black")));
        assert!(chk.trim_end().ends_with("goto drop_black"));
        // Audit on or off is a new policy version, so connections let
        // through while auditing are looked at again afterwards.
        let gen = |t: &str| t.lines().find(|l| l.contains("ct mark set 0x")).map(String::from);
        assert_ne!(gen(&off), gen(&one));
        assert_ne!(gen(&one), gen(&all));
        // Lock-down modes still drop with audit on.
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
        // Fast path before any list; remembered accepts go through `pass`.
        // (Safety hosts no longer get a forward free-pass.)
        assert!(fwd.find("ct direction original ct mark").unwrap() < fwd.find("@black4").unwrap());
        assert!(fwd.find("ct direction reply ct mark").unwrap() < fwd.find("@black4").unwrap());
        assert!(fwd.contains(&format!("ether saddr {{ {A} }} goto pass")) && fwd.trim_end().ends_with("goto pass"));
        // An accept that only holds for a connection's first packet isn't remembered.
        assert!(fwd.contains("ct state new tcp dport { 3389 } accept"));
        safety_first(&cfg(), &text).unwrap();
        // Any change to the lists is a new fingerprint.
        plan.black.add("8.8.4.4");
        let gen = |t: &str| t.lines().find(|l| l.contains("ct mark set 0x")).map(String::from);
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
        // B-9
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
        // B-1: non-IP types are counted by sender first, then any blocked ones dropped.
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
            // B-7: Block Everything lets only the safety computers in, ahead
            // of this; the other modes keep it first.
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
        // The owner's own open port still takes unicast.
        assert!(r.iter().any(|x| x == &format!("{FROM_WAN} ct state new udp dport {{ 5000 }} accept")));
        // Nothing opens 1900 or 5353 to packets sent to one device.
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
        // one device keeps RDP shut, another gets SSH
        plan.inbound.push(Inbound { proto: "tcp", port: 3389, mac: Some(A.into()), on: false, lan_off: false, group: false });
        plan.inbound.push(Inbound { proto: "tcp", port: 22, mac: Some(B.into()), on: true, lan_off: false, group: false });
        let r = forward_rules(&cfg(), &plan);
        // A device's own entry wins over the one for everybody (D-1):
        // A keeps RDP shut although RDP is open for everyone...
        assert!(r.iter().any(|x| x == &format!("{FROM_WAN} ct state new ether daddr {A} tcp dport 3389 jump drop_wan")));
        assert!(pos(&r, &format!("ether daddr {A} tcp dport 3389 jump drop_wan")) < pos(&r, "dport { 3389 } accept"));
        // ...and B gets SSH although SSH is shut for everyone.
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
        // B's own Allow on 445 wins over the block for everybody (D-1).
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
        // The LAN side stops come before anything that could accept.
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

    /// The Black list lines at the top of the input chain (D-1).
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
        // The owner can still open both on purpose.
        let both = Config::parse("lan=eth3\nwan=eth2\nsafety=off\nadmin_from=both\nplacement=internet_switch").unwrap();
        assert!(input_rules(&both, &Plan::default()).contains(&"tcp dport { 22, 8443 } accept".to_string()));
        // Between Router And Switch is unchanged.
        let router = Config::parse("lan=eth3\nwan=eth2\nsafety=off\nadmin_from=lan").unwrap();
        assert!(input_rules(&router, &Plan::default()).contains(&"udp dport 5353 accept".to_string()));
    }

    #[test]
    fn ssh_follows_who_can_open_the_page() {
        // D-2: Only Devices Behind the Gateway closes SSH to the router side too.
        let c = Config::parse("lan=eth3\nwan=eth2\nsafety_hosts=10.10.10.42\nadmin_from=lan").unwrap();
        let r = input_rules(&c, &Plan::default())[BLACK_IN..].join("\n");
        assert!(r.starts_with("meta mark 0x00466720 tcp dport { 22, 8443 } accept"), "{r}");
        assert!(!r.lines().any(|l| l.starts_with("tcp dport 22")));
        // Safety computers still get SSH, ahead of these rules.
        let full = ruleset(&c, &[("input", input_rules(&c, &Plan::default()))]);
        assert!(full.contains("10.10.10.42") && full.find("10.10.10.42").unwrap() < full.find("tcp dport { 22, 8443 } accept").unwrap());
        let both = Config::parse("lan=eth3\nwan=eth2\nsafety_hosts=10.10.10.42\nadmin_from=both").unwrap();
        assert!(input_rules(&both, &Plan::default()).iter().any(|l| l == "tcp dport { 22, 8443 } accept"));
        assert!(c.to_text().contains("admin_from = lan"));
    }

    #[test]
    fn block_everything_lets_only_safety_computers_reach_settings_and_ssh() {
        // B-7
        let c = cfg();
        let normal = input_rules(&c, &Plan::default());
        assert!(!normal.iter().any(|r| r.contains("drop_mode") || r.contains("drop_devblock")));
        let all = input_rules(&c, &Plan { mode: Mode::BlockAll, ..Default::default() });
        assert_eq!(all[BLACK_IN], "ip saddr != { 10.10.10.42 } tcp dport { 22, 8443 } ct state new jump drop_mode");
        assert_eq!(all[BLACK_IN + 1], "meta nfproto ipv6 tcp dport { 22, 8443 } ct state new jump drop_mode");
        let dev_block = input_rules(&c, &Plan { devices: vec![dev(A, DevicePolicy::Block), dev(B, DevicePolicy::LanOnly)], ..Default::default() });
        assert_eq!(dev_block[BLACK_IN], format!("ether saddr {{ {A} }} ip saddr != {{ 10.10.10.42 }} tcp dport {{ 22, 8443 }} ct state new jump drop_devblock"));
        assert!(!dev_block.iter().any(|r| r.contains(B)));
        // Safety rules still come first in the loaded table.
        let text = ruleset(&c, &[("input", all)]);
        assert!(text.find("comment").unwrap() < text.find("jump drop_mode").unwrap());
        // Safety off: nobody would be let back in, so nothing changes.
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
        // B-11
        let c = Config::parse("lan=eth3\nwan=eth2\nsafety_hosts=10.10.10.42").unwrap();
        let text = policy_ruleset(&c, &Plan::default());
        let set = &text[text.find("set local4").unwrap()..];
        let set = &set[..set.find('}').unwrap()];
        assert!(set.contains("224.0.0.0/4") && set.contains("255.255.255.255"), "{set}");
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

/// Observation only, after inet forwarding filters; ingress marks retain the bridge side.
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

/// Canonical default/Audit acceptance is tagged before pass; only post-filter
/// evidence is published. Every update is a separate non-verdict rule, so a
/// full metadata set cannot prevent the final goto pass.
fn detection_observer()->String {
    // nft 1.0.9 serializes typeof metadata for at most four concat fields.
    // Group the contiguous IP pair; padding/offsets are unchanged. Replies
    // retain wire-order addresses and are normalized by the decoder.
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
