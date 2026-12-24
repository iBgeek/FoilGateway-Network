use super::cfg::{check_lan, Lan, Reach, RouterCfg, Vlan, MAIN_VLAN};
use crate::bridge::NAME;
use crate::locks::mutex;
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::sync::Mutex;

pub const MAX: usize = 32;
pub const TABLE: &str = "foilgw_vlan";
pub const WAN: &str = "wan";

pub fn iface(tag: u16) -> String {
    format!("fgw-v{tag}")
}

pub fn iface_of(r: &RouterCfg, id: u32) -> Option<String> {
    if id == MAIN_VLAN {
        return Some(NAME.to_string());
    }
    r.vlans.iter().find(|v| v.id == id).map(|v| iface(v.tag))
}

pub fn ids(r: &RouterCfg) -> Vec<u32> {
    std::iter::once(MAIN_VLAN).chain(r.vlans.iter().map(|v| v.id)).collect()
}

pub fn name_of(r: &RouterCfg, id: u32) -> String {
    if id == MAIN_VLAN { r.main_name.clone() } else { r.vlans.iter().find(|v| v.id == id).map(|v| v.name.clone()).unwrap_or_default() }
}

pub fn lan_of(r: &RouterCfg, id: u32) -> Option<&Lan> {
    if id == MAIN_VLAN { Some(&r.lan) } else { r.vlans.iter().find(|v| v.id == id).map(|v| &v.lan) }
}

fn mask(len: u8) -> u32 {
    if len == 0 { 0 } else { u32::MAX << (32 - len as u32) }
}

pub fn parse_subnet(t: &str) -> Option<(Ipv4Addr, u8)> {
    let (a, l) = t.trim().split_once('/')?;
    let a: Ipv4Addr = a.trim().parse().ok()?;
    let l: u8 = l.trim().parse().ok()?;
    if !(8..=30).contains(&l) {
        return None;
    }
    let m = mask(l);
    let net = u32::from(a) & m;
    let host = if u32::from(a) == net { net + 1 } else { u32::from(a) };
    Some((Ipv4Addr::from(host), l))
}

pub fn subnet_text(l: &Lan) -> String {
    format!("{}/{}", Ipv4Addr::from(u32::from(l.lan_ip) & mask(l.prefix_len)), l.prefix_len)
}

fn overlaps(a: &Lan, b: &Lan) -> bool {
    let m = mask(a.prefix_len.min(b.prefix_len));
    u32::from(a.lan_ip) & m == u32::from(b.lan_ip) & m
}

#[derive(Debug, Clone, Default)]
pub struct Edit {
    pub id: Option<u32>,
    pub name: String,
    pub tag: u16,
    pub subnet: String,
    pub dhcp_start: String,
    pub dhcp_end: String,
}

type Bad = (&'static str, String);

pub fn apply_edit(r: &mut RouterCfg, e: &Edit, wan_net: Option<(Ipv4Addr, u8)>) -> Result<u32, Bad> {
    let name = e.name.trim().to_string();
    if name.is_empty() {
        return Err(("name", "Give the VLAN a name.".into()));
    }
    if name.chars().count() > 24 || name.chars().any(|c| c.is_control()) {
        return Err(("name", "Use a name of up to 24 characters.".into()));
    }
    let me = e.id.unwrap_or(0);
    if ids(r).into_iter().any(|i| i != me && name_of(r, i).eq_ignore_ascii_case(&name)) {
        return Err(("name", format!("Another VLAN is already called {name}.")));
    }
    if me == MAIN_VLAN {
        let rename_only = e.subnet.trim().is_empty() && e.dhcp_start.trim().is_empty() && e.dhcp_end.trim().is_empty();
        let same = rename_only || parse_subnet(&e.subnet).is_some_and(|(ip, l)| subnet_text(&Lan { lan_ip: ip, prefix_len: l, ..r.lan.clone() }) == subnet_text(&r.lan))
            && e.dhcp_start.trim() == r.lan.start.to_string()
            && e.dhcp_end.trim() == r.lan.end.to_string();
        if !same {
            return Err(("subnet", "The main LAN's subnet and DHCP range are set on DHCP, so only its name changes here.".into()));
        }
        r.main_name = name;
        return Ok(MAIN_VLAN);
    }
    if !(2..=4094).contains(&e.tag) {
        return Err(("tag", "Use a tag from 2 to 4094.".into()));
    }
    if r.vlans.iter().any(|v| v.id != me && v.tag == e.tag) {
        return Err(("tag", format!("Tag {} is already used.", e.tag)));
    }
    let Some((lan_ip, prefix_len)) = parse_subnet(&e.subnet) else {
        return Err(("subnet", "Enter a private subnet like 192.168.20.0/24, from /8 to /30.".into()));
    };
    let ip = |f: &'static str, t: &str| t.trim().parse::<Ipv4Addr>().map_err(|_| (f, "Enter an address like 192.168.20.100.".to_string()));
    let old = r.vlans.iter().find(|v| v.id == me).cloned();
    if e.id.is_some() && old.is_none() {
        return Err(("name", "That VLAN is gone. Reload the page.".into()));
    }
    let lan = Lan {
        lan_ip,
        prefix_len,
        start: ip("dhcp_start", &e.dhcp_start)?,
        end: ip("dhcp_end", &e.dhcp_end)?,
        lease_secs: old.as_ref().map_or(r.lan.lease_secs, |v| v.lan.lease_secs),
        reservations: old.as_ref().map(|v| v.lan.reservations.iter().filter(|(_, a)| u32::from(**a) & mask(prefix_len) == u32::from(lan_ip) & mask(prefix_len) && **a != lan_ip).map(|(m, a)| (m.clone(), *a)).collect()).unwrap_or_default(),
        dns_ip: None,
    };
    check_lan(&lan).map_err(|(f, m)| (match f { "start" => "dhcp_start", "end" => "dhcp_end", "reserve" => "dhcp_start", _ => "subnet" }, m))?;
    if overlaps(&lan, &r.lan) {
        return Err(("subnet", format!("That overlaps {} ({}).", r.main_name, subnet_text(&r.lan))));
    }
    if let Some(v) = r.vlans.iter().find(|v| v.id != me && overlaps(&lan, &v.lan)) {
        return Err(("subnet", format!("That overlaps {} ({}).", v.name, subnet_text(&v.lan))));
    }
    if let Some((w, l)) = wan_net {
        if overlaps(&lan, &Lan { lan_ip: w, prefix_len: l, ..Lan::default() }) {
            return Err(("subnet", "That overlaps the WAN network.".into()));
        }
    }
    if let Some(v) = r.vlans.iter_mut().find(|v| v.id == me) {
        v.name = name;
        v.tag = e.tag;
        v.lan = lan;
        return Ok(me);
    }
    if r.vlans.len() >= MAX {
        return Err(("name", format!("The gateway holds up to {MAX} VLANs.")));
    }
    let id = (r.vlans.iter().map(|v| v.id).max().unwrap_or(MAIN_VLAN).max(MAIN_VLAN) + 1).max(r.next_vlan_id);
    r.next_vlan_id = id + 1;
    let k = id.to_string();
    for other in ids(r) {
        let o = other.to_string();
        r.vlan_rules.entry(k.clone()).or_default().insert(o.clone(), Reach::Blocked);
        r.vlan_rules.entry(o).or_default().insert(k.clone(), if other == MAIN_VLAN { Reach::Allowed } else { Reach::Blocked });
    }
    r.vlan_rules.entry(k).or_default().insert(WAN.into(), Reach::Allowed);
    r.vlans.push(Vlan { id, name, tag: e.tag, lan });
    Ok(id)
}

pub fn remove(r: &mut RouterCfg, id: u32) -> bool {
    let Some(i) = r.vlans.iter().position(|v| v.id == id) else { return false };
    r.vlans.remove(i);
    let k = id.to_string();
    r.vlan_rules.remove(&k);
    for m in r.vlan_rules.values_mut() {
        m.remove(&k);
    }
    r.vlan_of.retain(|_, v| *v != id);
    true
}

pub fn keep_dns_choices(lists: &mut BTreeMap<String, Vec<String>>, old: &RouterCfg, new: &RouterCfg) -> bool {
    let before = ids(old);
    let after = ids(new);
    let n = lists.len();
    lists.retain(|id, _| id.parse::<u32>().is_ok_and(|i| before.contains(&i) && after.contains(&i)));
    lists.len() != n
}

pub fn reach(r: &RouterCfg, from: u32, to: &str) -> Reach {
    r.vlan_rules.get(&from.to_string()).and_then(|m| m.get(to)).copied().unwrap_or(if to == WAN { Reach::Allowed } else { Reach::Blocked })
}

pub fn matrix(r: &RouterCfg) -> BTreeMap<String, BTreeMap<String, Reach>> {
    let all = ids(r);
    all.iter().map(|&f| {
        let row = all.iter().filter(|&&t| t != f).map(|t| t.to_string()).chain(std::iter::once(WAN.to_string())).map(|t| { let v = reach(r, f, &t); (t, v) }).collect();
        (f.to_string(), row)
    }).collect()
}

pub fn set_rules(r: &mut RouterCfg, rules: &BTreeMap<String, BTreeMap<String, Reach>>) -> Result<(), String> {
    let known: BTreeSet<String> = ids(r).iter().map(|i| i.to_string()).collect();
    for (f, row) in rules {
        if !known.contains(f) {
            return Err(format!("There's no VLAN {f}. Reload the page."));
        }
        for t in row.keys() {
            if t == f || (t != WAN && !known.contains(t)) {
                return Err(format!("There's no rule from VLAN {f} to {t}. Reload the page."));
            }
        }
    }
    for (f, row) in rules {
        let mine = r.vlan_rules.entry(f.clone()).or_default();
        for (t, v) in row {
            mine.insert(t.clone(), *v);
        }
    }
    Ok(())
}

pub fn assign(r: &mut RouterCfg, mac: &str, id: u32) -> Result<(), String> {
    let mac = mac.to_ascii_lowercase();
    if id == MAIN_VLAN {
        r.vlan_of.remove(&mac);
        return Ok(());
    }
    if !r.vlans.iter().any(|v| v.id == id) {
        return Err("That VLAN is gone. Reload the page.".into());
    }
    r.vlan_of.insert(mac, id);
    Ok(())
}

pub fn assigned(r: &RouterCfg, mac: &str) -> u32 {
    r.vlan_of.get(&mac.to_ascii_lowercase()).copied().filter(|id| r.vlans.iter().any(|v| v.id == *id)).unwrap_or(MAIN_VLAN)
}

pub fn mac_tags(r: &RouterCfg) -> Vec<(String, u16)> {
    r.vlan_of.iter().filter_map(|(m, id)| Some((m.clone(), r.vlans.iter().find(|v| v.id == *id)?.tag))).collect()
}

pub fn nft(r: &RouterCfg, uplink: &str, closed_tcp: &[u16]) -> String {
    if r.vlans.is_empty() {
        return String::new();
    }
    let q = |n: &str| format!("\"{n}\"");
    let mut fwd = String::new();
    for f in ids(r) {
        let Some(fi) = iface_of(r, f) else { continue; };
        let tos = ids(r).into_iter().filter(|t| *t != f).filter_map(|t| iface_of(r, t).map(|i| (t.to_string(), i))).chain(std::iter::once((WAN.to_string(), uplink.to_string())));
        for (t, ti) in tos {
            match reach(r, f, &t) {
                Reach::Allowed => {}
                Reach::Blocked => {
                    let with_vpn = |i: &str| if r.vpn.on && f_or_t_main(r, i) { format!("{{ {}, {} }}", q(i), q(super::vpn::IFACE)) } else { q(i) };
                    fwd += &format!("\t\tiifname {} oifname {} ct state != {{ established, related }} drop\n", with_vpn(&fi), with_vpn(&ti))
                }
            }
        }
    }
    let mut inp = String::new();
    let ports = closed_tcp.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ");
    for v in &r.vlans {
        if reach(r, v.id, &MAIN_VLAN.to_string()) != Reach::Allowed {
            let i = q(&iface(v.tag));
            if !ports.is_empty() {
                inp += &format!("\t\tiifname {i} tcp dport {{ {ports} }} drop\n");
            }
            inp += &format!("\t\tiifname {i} udp dport 1900 drop\n");
        }
    }
    format!(
        "table inet {TABLE} {{\n\tchain forward {{\n\t\ttype filter hook forward priority filter - 6; policy accept;\n{fwd}\t}}\n\tchain input {{\n\t\ttype filter hook input priority filter - 6; policy accept;\n{inp}\t}}\n}}\n"
    )
}

fn f_or_t_main(r: &RouterCfg, i: &str) -> bool {
    iface_of(r, MAIN_VLAN).as_deref() == Some(i)
}

pub fn only_name_changed(old: &RouterCfg, new: &RouterCfg, id: u32) -> bool {
    if id == MAIN_VLAN {
        return true;
    }
    let (Some(a), Some(b)) = (old.vlans.iter().find(|v| v.id == id), new.vlans.iter().find(|v| v.id == id)) else { return false };
    a.tag == b.tag && serde_json::to_value(&a.lan).ok() == serde_json::to_value(&b.lan).ok()
}

pub fn networkd(r: &RouterCfg, v6: bool, pd: bool, uplink: &str) -> Vec<(String, String)> {
    let mut out = vec![];
    for v in &r.vlans {
        let i = iface(v.tag);
        out.push((format!("vlan{}.netdev", v.tag), format!("# FoilGateway router mode: VLAN {}.\n[NetDev]\nName={i}\nKind=vlan\n\n[VLAN]\nId={}\n", v.tag, v.tag)));
        let mut n = format!(
            "# FoilGateway router mode: VLAN {}.\n[Match]\nName={i}\n\n[Network]\nAddress={}/{}\nConfigureWithoutCarrier=yes\nLinkLocalAddressing=ipv6\nIPv6AcceptRA=no\n",
            v.tag, v.lan.lan_ip, v.lan.prefix_len
        );
        if v6 {
            n += "IPv6SendRA=yes\n";
        }
        if pd {
            n += &format!("DHCPPrefixDelegation=yes\n\n[DHCPPrefixDelegation]\nUplinkInterface={uplink}\nSubnetId={}\nAnnounce=yes\n", v.id);
        }
        if v6 {
            n += super::net::RA_SECTION;
        }
        out.push((format!("vlan{}.network", v.tag), n));
    }
    out
}

pub fn bridge_lines(r: &RouterCfg) -> (String, String) {
    if r.vlans.is_empty() {
        return (String::new(), String::new());
    }
    let mut br = String::new();
    let mut ports = String::from("\n[BridgeVLAN]\nPVID=1\nEgressUntagged=1\n");
    let mut self_vlans = String::new();
    for v in &r.vlans {
        br += &format!("VLAN={}\n", iface(v.tag));
        self_vlans += &format!("\n[BridgeVLAN]\nVLAN={}\n", v.tag);
        ports += &format!("\n[BridgeVLAN]\nVLAN={}\n", v.tag);
    }
    (br + "\n" + self_vlans.trim_start_matches('\n') , ports)
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MacVlanCaps {
    pub supported: bool,
    pub missing: Vec<String>,
}

pub fn mac_vlan_caps_from(p: &super::kcap::Probe) -> MacVlanCaps {
    let mut missing = vec![];
    if !p.has_tc { missing.push("tc".to_string()); }
    if !p.cls_act { missing.push("cls_act".to_string()); }
    if !p.cls_matchall { missing.push("cls_matchall".to_string()); }
    if !p.cls_flower { missing.push("cls_flower".to_string()); }
    if !p.act_vlan { missing.push("act_vlan".to_string()); }
    if !p.act_gact { missing.push("act_gact".to_string()); }
    MacVlanCaps { supported: missing.is_empty(), missing }
}

pub fn mac_vlan_caps() -> MacVlanCaps {
    mac_vlan_caps_from(&super::kcap::probe())
}

pub fn tc_batch(ports: &[String], tags: &[(String, u16)]) -> String {
    let mut b = String::new();
    for p in ports {
        b += &format!("qdisc add dev {p} clsact\n");
        b += &format!("filter add dev {p} ingress pref 1 protocol 802.1Q matchall action pass\n");
        for (m, t) in tags {
            b += &format!("filter add dev {p} ingress pref 10 protocol all flower src_mac {m} action vlan push id {t}\n");
            b += &format!("filter add dev {p} egress pref 10 protocol 802.1Q flower vlan_id {t} dst_mac {m} action vlan pop\n");
        }
    }
    b
}

pub fn unicast_macs(r: &RouterCfg, id: u32) -> BTreeSet<[u8; 6]> {
    r.vlan_of.iter().filter(|(_, v)| **v == id).filter_map(|(m, _)| crate::dhcp::mac_bytes(m)).collect()
}

fn run(cmd: &str, args: &[&str], stdin: Option<&str>) -> Result<String, String> {
    use std::io::Write;
    let mut c = std::process::Command::new(cmd);
    c.args(args).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    if stdin.is_some() {
        c.stdin(std::process::Stdio::piped());
    }
    let mut ch = c.spawn().map_err(|e| format!("can't run {cmd}: {e}"))?;
    if let (Some(t), Some(mut i)) = (stdin, ch.stdin.take()) {
        let _ = i.write_all(t.as_bytes());
    }
    let o = ch.wait_with_output().map_err(|e| e.to_string())?;
    if o.status.success() { Ok(String::from_utf8_lossy(&o.stdout).into_owned()) } else { Err(format!("{cmd} {}: {}", args.join(" "), String::from_utf8_lossy(&o.stderr).trim())) }
}

fn bridge_vids() -> BTreeSet<(String, u16)> {
    let Ok(t) = run("bridge", &["-j", "vlan", "show"], None) else { return Default::default() };
    let v: serde_json::Value = serde_json::from_str(&t).unwrap_or_default();
    let mut out = BTreeSet::new();
    for d in v.as_array().cloned().unwrap_or_default() {
        let n = d["ifname"].as_str().unwrap_or_default().to_string();
        for x in d["vlans"].as_array().cloned().unwrap_or_default() {
            let a = x["vlan"].as_u64().unwrap_or(0) as u16;
            let b = x["vlanEnd"].as_u64().map(|e| e as u16).unwrap_or(a);
            for vid in a..=b {
                if vid > 1 {
                    out.insert((n.clone(), vid));
                }
            }
        }
    }
    out
}

fn sysctl(iface: &str, key: &str, val: &str) {
    let p = format!("/proc/sys/net/ipv4/conf/{iface}/{key}");
    if std::fs::read_to_string(&p).is_ok_and(|t| t.trim() != val) {
        let _ = std::fs::write(&p, val);
    }
}

static LAST: Mutex<(String, String)> = Mutex::new((String::new(), String::new()));
static FAILED: Mutex<Option<String>> = Mutex::new(None);

pub fn failed() -> Option<String> {
    mutex(&FAILED).clone()
}

pub fn sync(r: &RouterCfg, ports: &[String], uplink: &str, closed_tcp: &[u16], want: bool) {
    let mut errs = vec![];
    let mut last = mutex(&LAST);
    let on = want && !r.vlans.is_empty();
    let table = if on { nft(r, uplink, closed_tcp) } else { String::new() };
    if table != last.0 {
        let res = if table.is_empty() {
            crate::nft(&["-f", "-"], Some(&format!("table inet {TABLE}\ndelete table inet {TABLE}\n"))).map(|_| ())
        } else {
            crate::nft(&["-f", "-"], Some(&format!("table inet {TABLE}\ndelete table inet {TABLE}\n{table}"))).map(|_| ())
        };
        match res {
            Ok(()) => last.0 = table,
            Err(e) => errs.push(format!("VLAN rules: {e}")),
        }
    }
    if crate::bridge::exists() && on {
        let filtering = std::fs::read_to_string(format!("/sys/class/net/{NAME}/bridge/vlan_filtering")).unwrap_or_default();
        if filtering.trim() != "1" {
            if let Err(e) = run("ip", &["link", "set", NAME, "type", "bridge", "vlan_filtering", "1"], None) {
                errs.push(e);
            }
        }
        let want_vids: BTreeSet<(String, u16)> = r.vlans.iter().flat_map(|v| ports.iter().cloned().chain(std::iter::once(NAME.to_string())).map(move |p| (p, v.tag))).collect();
        let have = bridge_vids();
        for (d, vid) in want_vids.difference(&have) {
            let vs = vid.to_string();
            let mut a = vec!["vlan", "add", "vid", &vs, "dev", d.as_str()];
            if d == NAME {
                a.push("self");
            }
            if let Err(e) = run("bridge", &a, None) {
                errs.push(e);
            }
        }
        for (d, vid) in have.difference(&want_vids) {
            if d == NAME || ports.contains(d) {
                let vs = vid.to_string();
                let mut a = vec!["vlan", "del", "vid", &vs, "dev", d.as_str()];
                if d == NAME {
                    a.push("self");
                }
                let _ = run("bridge", &a, None);
            }
        }
        for v in &r.vlans {
            let i = iface(v.tag);
            if !std::path::Path::new(&format!("/sys/class/net/{i}")).exists() {
                continue;
            }
            let by_mac = r.vlan_of.values().any(|x| *x == v.id);
            sysctl(&i, "proxy_arp_pvlan", if by_mac { "1" } else { "0" });
            sysctl(&i, "proxy_arp", if by_mac { "1" } else { "0" });
            sysctl(&i, "send_redirects", "0");
        }
    }
    let keep: BTreeSet<String> = if on { r.vlans.iter().map(|v| iface(v.tag)).collect() } else { BTreeSet::new() };
    for e in std::fs::read_dir("/sys/class/net").into_iter().flatten().flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if n.starts_with("fgw-v") && !keep.contains(&n) {
            if let Err(e) = run("ip", &["link", "del", &n], None) {
                errs.push(e);
            }
        }
    }
    if crate::bridge::exists() && !on && std::fs::read_to_string(format!("/sys/class/net/{NAME}/bridge/vlan_filtering")).is_ok_and(|t| t.trim() == "1") {
        if let Err(e) = run("ip", &["link", "set", NAME, "type", "bridge", "vlan_filtering", "0"], None) {
            errs.push(e);
        }
    }
    let tags = if on { mac_tags(r) } else { vec![] };
    let caps = if tags.is_empty() { MacVlanCaps { supported: true, missing: vec![] } } else { mac_vlan_caps() };
    if !tags.is_empty() && !caps.supported {
        errs.push(format!("Per-MAC VLAN assignment isn't supported by this kernel (missing: {}). Tagged 802.1Q VLANs still work.", caps.missing.join(", ")));
    } else {
        let batch = if tags.is_empty() { String::new() } else { tc_batch(ports, &tags) };
        let key = format!("{}|{batch}", ports.join(","));
        if key != last.1 {
            for p in ports {
                let _ = run("tc", &["qdisc", "del", "dev", p, "clsact"], None);
            }
            let res = if batch.is_empty() { Ok(String::new()) } else { run("tc", &["-batch", "-"], Some(&batch)) };
            match res {
                Ok(_) => last.1 = key,
                Err(e) => errs.push(format!("VLAN by MAC: {e}")),
            }
        }
    }
    *mutex(&FAILED) = if errs.is_empty() { None } else { Some(errs.join("; ")) };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn edit(name: &str, tag: u16, subnet: &str, a: &str, b: &str) -> Edit {
        Edit { id: None, name: name.into(), tag, subnet: subnet.into(), dhcp_start: a.into(), dhcp_end: b.into() }
    }

    #[test]
    fn removing_a_vlan_drops_its_dns_blocklist_choice() {
        let old = with_iot();
        let mut r = old.clone();
        assert!(remove(&mut r, 2));
        let mut lists = BTreeMap::from([("2".to_string(), vec!["l2".to_string()]), ("1".to_string(), vec!["l1".to_string()])]);
        assert!(keep_dns_choices(&mut lists, &old, &r));
        assert_eq!(lists.keys().cloned().collect::<Vec<_>>(), vec!["1".to_string()]);
        assert!(!keep_dns_choices(&mut lists, &r, &r));
    }

    #[test]
    fn a_new_vlan_with_a_reused_id_does_not_inherit_an_old_choice() {
        let mut old = RouterCfg::default();
        old.next_vlan_id = 0;
        let mut r = old.clone();
        assert_eq!(apply_edit(&mut r, &edit("Guest", 30, "192.168.30.0/24", "192.168.30.100", "192.168.30.200"), None), Ok(2));
        let mut lists = BTreeMap::from([("2".to_string(), vec!["old".to_string()]), ("x".to_string(), vec![])]);
        assert!(keep_dns_choices(&mut lists, &old, &r));
        assert!(lists.is_empty());
        let kept = with_iot();
        let mut edited = kept.clone();
        edited.vlans[0].name = "Things".into();
        let mut lists = BTreeMap::from([("2".to_string(), vec!["l2".to_string()])]);
        assert!(!keep_dns_choices(&mut lists, &kept, &edited));
        assert_eq!(lists.len(), 1);
    }

    fn with_iot() -> RouterCfg {
        let mut r = RouterCfg::default();
        assert_eq!(apply_edit(&mut r, &edit("IoT", 20, "192.168.20.0/24", "192.168.20.100", "192.168.20.200"), None), Ok(2));
        r
    }

    #[test]
    fn subnets_parse_to_the_gateway_address() {
        assert_eq!(parse_subnet("192.168.20.0/24"), Some((Ipv4Addr::new(192, 168, 20, 1), 24)));
        assert_eq!(parse_subnet(" 10.9.0.254/16 "), Some((Ipv4Addr::new(10, 9, 0, 254), 16)));
        assert_eq!(parse_subnet("10.9.0.0/31"), None);
        assert_eq!(parse_subnet("10.9.0.0"), None);
        assert_eq!(parse_subnet("x/24"), None);
    }

    #[test]
    fn a_new_vlan_reaches_the_internet_and_main_reaches_it() {
        let r = with_iot();
        assert_eq!(r.vlans[0].lan.lan_ip, Ipv4Addr::new(192, 168, 20, 1));
        assert_eq!(reach(&r, 2, WAN), Reach::Allowed);
        assert_eq!(reach(&r, 2, "1"), Reach::Blocked);
        assert_eq!(reach(&r, 1, "2"), Reach::Allowed);
        assert_eq!(reach(&r, 1, WAN), Reach::Allowed, "the main LAN keeps the internet");
        let mut r2 = r.clone();
        apply_edit(&mut r2, &edit("Guests", 30, "192.168.30.0/24", "192.168.30.10", "192.168.30.50"), None).unwrap();
        assert_eq!((reach(&r2, 3, "2"), reach(&r2, 2, "3"), reach(&r2, 1, "3")), (Reach::Blocked, Reach::Blocked, Reach::Allowed));
        let m = matrix(&r2);
        assert_eq!(m["1"].len(), 3, "two other VLANs and the internet");
        assert!(!m["2"].contains_key("2"));
    }

    #[test]
    fn bad_vlans_name_their_field() {
        let mut r = with_iot();
        let e = |r: &mut RouterCfg, x: Edit| apply_edit(r, &x, Some((Ipv4Addr::new(10, 0, 0, 5), 24))).unwrap_err().0;
        assert_eq!(e(&mut r, edit("", 21, "192.168.21.0/24", "192.168.21.10", "192.168.21.20")), "name");
        assert_eq!(e(&mut r, edit("iot", 21, "192.168.21.0/24", "192.168.21.10", "192.168.21.20")), "name");
        assert_eq!(e(&mut r, edit("Main lan", 21, "192.168.21.0/24", "192.168.21.10", "192.168.21.20")), "name");
        assert_eq!(e(&mut r, edit("Cams", 20, "192.168.21.0/24", "192.168.21.10", "192.168.21.20")), "tag");
        assert_eq!(e(&mut r, edit("Cams", 1, "192.168.21.0/24", "192.168.21.10", "192.168.21.20")), "tag");
        assert_eq!(e(&mut r, edit("Cams", 4095, "192.168.21.0/24", "192.168.21.10", "192.168.21.20")), "tag");
        assert_eq!(e(&mut r, edit("Cams", 21, "192.168.20.0/25", "192.168.20.10", "192.168.20.20")), "subnet");
        assert_eq!(e(&mut r, edit("Cams", 21, "192.168.50.0/24", "192.168.50.10", "192.168.50.20")), "subnet");
        assert_eq!(e(&mut r, edit("Cams", 21, "10.0.0.0/24", "10.0.0.10", "10.0.0.20")), "subnet");
        assert_eq!(e(&mut r, edit("Cams", 21, "8.8.8.0/24", "8.8.8.10", "8.8.8.20")), "subnet");
        assert_eq!(e(&mut r, edit("Cams", 21, "192.168.21.0/24", "192.168.22.10", "192.168.21.20")), "dhcp_start");
        assert_eq!(e(&mut r, edit("Cams", 21, "192.168.21.0/24", "192.168.21.30", "192.168.21.20")), "dhcp_end");
        assert_eq!(e(&mut r, edit("Cams", 21, "192.168.21.0/24", "192.168.21.1", "192.168.21.20")), "dhcp_start");
        assert_eq!(e(&mut r, edit("Cams", 21, "192.168.21.0/24", "nope", "192.168.21.20")), "dhcp_start");
        assert_eq!(r.vlans.len(), 1, "nothing bad was added");
    }

    #[test]
    fn the_main_lan_only_renames_here() {
        let mut r = with_iot();
        let mut e = Edit { id: Some(MAIN_VLAN), name: "Home".into(), tag: 1, subnet: "192.168.50.0/24".into(), dhcp_start: "192.168.50.100".into(), dhcp_end: "192.168.50.250".into() };
        assert_eq!(apply_edit(&mut r, &e, None), Ok(MAIN_VLAN));
        assert_eq!(r.main_name, "Home");
        e.subnet = "192.168.60.0/24".into();
        assert_eq!(apply_edit(&mut r, &e, None).unwrap_err().0, "subnet");
        assert_eq!(r.lan, Lan::default());
    }

    #[test]
    fn editing_keeps_the_id_and_reservations_inside() {
        let mut r = with_iot();
        r.vlans[0].lan.reservations.insert("02:00:00:00:00:0a".into(), Ipv4Addr::new(192, 168, 20, 50));
        let mut e = edit("IoT devices", 25, "192.168.20.0/24", "192.168.20.100", "192.168.20.150");
        e.id = Some(2);
        assert_eq!(apply_edit(&mut r, &e, None), Ok(2));
        assert_eq!((r.vlans[0].tag, r.vlans[0].name.as_str(), r.vlans[0].lan.reservations.len()), (25, "IoT devices", 1));
        e.subnet = "192.168.21.0/24".into();
        e.dhcp_start = "192.168.21.100".into();
        e.dhcp_end = "192.168.21.150".into();
        apply_edit(&mut r, &e, None).unwrap();
        assert!(r.vlans[0].lan.reservations.is_empty(), "an address outside the new subnet can't stay");
        e.id = Some(9);
        assert_eq!(apply_edit(&mut r, &e, None).unwrap_err().0, "name");
    }

    #[test]
    fn removing_sends_devices_home_and_drops_its_rules() {
        let mut r = with_iot();
        assign(&mut r, "02:00:00:00:00:AA", 2).unwrap();
        assert_eq!(assigned(&r, "02:00:00:00:00:aa"), 2);
        assert_eq!(mac_tags(&r), vec![("02:00:00:00:00:aa".to_string(), 20)]);
        assert!(remove(&mut r, 2));
        assert!(!remove(&mut r, 2));
        assert_eq!(assigned(&r, "02:00:00:00:00:aa"), MAIN_VLAN);
        assert!(r.vlan_of.is_empty() && !r.vlan_rules.contains_key("2") && !r.vlan_rules.values().any(|m| m.contains_key("2")));
        assert!(assign(&mut r, "02:00:00:00:00:aa", 2).is_err());
    }

    #[test]
    fn a_removed_vlans_id_is_never_given_again() {
        let mut r = with_iot();
        let last = *ids(&r).last().unwrap();
        r.vlans.retain(|v| v.id != last);
        let got = apply_edit(&mut r, &edit("Guest", 30, "192.168.30.0/24", "192.168.30.100", "192.168.30.200"), None).unwrap();
        assert!(got > last, "got {got} after removing {last}");
    }

    #[test]
    fn rules_take_known_pairs_only() {
        let mut r = with_iot();
        let mut t = matrix(&r);
        t.get_mut("2").unwrap().insert("1".into(), Reach::Allowed);
        t.get_mut("2").unwrap().insert(WAN.into(), Reach::Blocked);
        set_rules(&mut r, &t).unwrap();
        assert_eq!((reach(&r, 2, "1"), reach(&r, 2, WAN)), (Reach::Allowed, Reach::Blocked));
        let old: BTreeMap<String, Reach> = serde_json::from_str(r#"{"1":"established"}"#).unwrap();
        assert_eq!(old["1"], Reach::Blocked);
        assert_eq!(serde_json::to_string(&Reach::Blocked).unwrap(), "\"blocked\"");
        let mut bad = BTreeMap::new();
        bad.insert("2".to_string(), BTreeMap::from([("2".to_string(), Reach::Allowed)]));
        assert!(set_rules(&mut r, &bad).is_err());
        let mut bad = BTreeMap::new();
        bad.insert("7".to_string(), BTreeMap::from([("1".to_string(), Reach::Allowed)]));
        assert!(set_rules(&mut r, &bad).is_err());
        let rr: BTreeMap<String, BTreeMap<String, Reach>> = serde_json::from_str(r#"{"1":{"2":"blocked"}}"#).unwrap();
        set_rules(&mut r, &rr).unwrap();
        assert_eq!(reach(&r, 1, "2"), Reach::Blocked);
        assert!(serde_json::from_str::<BTreeMap<String, BTreeMap<String, Reach>>>(r#"{"1":{"2":"maybe"}}"#).is_err());
    }

    #[test]
    fn the_table_enforces_each_rule() {
        let mut r = with_iot();
        assert_eq!(nft(&RouterCfg::default(), "eth0", &[22]), "", "no VLANs, no table");
        let t = nft(&r, "eth0", &[22, 8443, 49152]);
        assert!(t.contains("iifname \"fgw-v20\" oifname \"br-fgw\" ct state != { established, related } drop\n"));
        assert!(!t.contains("iifname \"br-fgw\" oifname \"fgw-v20\""), "main reaches IoT");
        assert!(!t.contains("oifname \"eth0\""), "both reach the internet");
        assert!(t.contains("iifname \"fgw-v20\" tcp dport { 22, 8443, 49152 } drop\n") && t.contains("iifname \"fgw-v20\" udp dport 1900 drop\n"));
        assert!(!t.contains("iifname \"br-fgw\" tcp dport"), "the main LAN keeps the admin page");
        r.vlan_rules.get_mut("2").unwrap().insert("1".into(), Reach::Blocked);
        r.vlan_rules.get_mut("2").unwrap().insert(WAN.into(), Reach::Blocked);
        let t = nft(&r, "ppp-fgw", &[22]);
        assert!(t.contains("iifname \"fgw-v20\" oifname \"br-fgw\" ct state != { established, related } drop\n"));
        assert!(t.contains("iifname \"fgw-v20\" oifname \"ppp-fgw\" ct state != { established, related } drop\n"));
        r.vlan_rules.get_mut("2").unwrap().insert("1".into(), Reach::Allowed);
        assert!(!nft(&r, "eth0", &[22]).contains("tcp dport"), "a VLAN that may reach the main LAN may reach the gateway");
    }

    #[test]
    fn renaming_a_vlan_with_tag_and_subnet_unchanged_needs_no_network_change() {
        let old = with_iot();
        let id = old.vlans[0].id;
        let mut r = old.clone();
        let mut e = edit("Cameras", 20, "192.168.20.0/24", "192.168.20.100", "192.168.20.200");
        e.id = Some(id);
        apply_edit(&mut r, &e, None).unwrap();
        assert_eq!(name_of(&r, id), "Cameras");
        assert_eq!((r.vlans[0].lan.start, r.vlans[0].lan.end), (old.vlans[0].lan.start, old.vlans[0].lan.end));
        assert!(only_name_changed(&old, &r, id), "same tag, subnet and range: only the name changed");
        assert_eq!(networkd(&old, true, true, "eth0"), networkd(&r, true, true, "eth0"), "a rename leaves networkd's files as they were");
        let mut moved = old.clone();
        let mut e2 = edit("Cameras", 21, "192.168.20.0/24", "192.168.20.100", "192.168.20.200");
        e2.id = Some(id);
        apply_edit(&mut moved, &e2, None).unwrap();
        assert!(!only_name_changed(&old, &moved, id), "a new tag is a network change");
        let mut sub = old.clone();
        let mut e3 = edit("Cameras", 20, "192.168.21.0/24", "192.168.21.100", "192.168.21.200");
        e3.id = Some(id);
        apply_edit(&mut sub, &e3, None).unwrap();
        assert!(!only_name_changed(&old, &sub, id), "a new subnet is a network change");
        assert!(only_name_changed(&old, &r, MAIN_VLAN));
        assert!(!only_name_changed(&old, &r, 999));
    }

    #[test]
    fn networkd_and_tc_carry_every_vlan() {
        let mut r = with_iot();
        let f = networkd(&r, true, true, "eth0");
        assert_eq!(f.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(), ["vlan20.netdev", "vlan20.network"]);
        assert!(f[0].1.contains("Name=fgw-v20\nKind=vlan\n") && f[0].1.contains("Id=20\n"));
        assert!(f[1].1.contains("Address=192.168.20.1/24\n") && f[1].1.contains("SubnetId=2\n") && f[1].1.contains("IPv6SendRA=yes\n"));
        assert!(f[1].1.ends_with(super::super::net::RA_SECTION));
        assert!(!networkd(&r, false, false, "eth0")[1].1.contains("IPv6SendRA"));
        let (br, ports) = bridge_lines(&r);
        assert!(br.starts_with("VLAN=fgw-v20\n") && br.contains("[BridgeVLAN]\nVLAN=20\n"));
        assert!(ports.contains("PVID=1\nEgressUntagged=1\n") && ports.contains("[BridgeVLAN]\nVLAN=20\n"));
        assert_eq!(bridge_lines(&RouterCfg::default()), (String::new(), String::new()));
        assign(&mut r, "02:00:00:00:00:0a", 2).unwrap();
        let b = tc_batch(&["eth2".into(), "eth3".into()], &mac_tags(&r));
        assert!(b.contains("filter add dev eth2 ingress pref 10 protocol all flower src_mac 02:00:00:00:00:0a action vlan push id 20\n"));
        assert!(b.contains("filter add dev eth3 egress pref 10 protocol 802.1Q flower vlan_id 20 dst_mac 02:00:00:00:00:0a action vlan pop\n"));
        assert_eq!(b.matches("matchall action pass").count(), 2);
        assert_eq!(unicast_macs(&r, 2).len(), 1);
        assert!(unicast_macs(&r, 1).is_empty());
    }
    #[test]
    fn mac_vlan_capability_probe_reports_missing_kernel_modules() {
        let full = crate::router::kcap::Probe {
            has_tc: true, cls_act: true, cls_matchall: true, cls_flower: true, act_vlan: true, act_gact: true,
            ..Default::default()
        };
        let c1 = mac_vlan_caps_from(&full);
        assert!(c1.supported && c1.missing.is_empty());

        let mut no_flower = full.clone();
        no_flower.cls_flower = false;
        no_flower.act_vlan = false;
        let c2 = mac_vlan_caps_from(&no_flower);
        assert!(!c2.supported);
        assert_eq!(c2.missing, vec!["cls_flower".to_string(), "act_vlan".to_string()]);

        let minimal = crate::router::kcap::Probe { has_tc: true, ..Default::default() };
        let c3 = mac_vlan_caps_from(&minimal);
        assert!(!c3.supported && c3.missing.len() == 5);
    }

}
