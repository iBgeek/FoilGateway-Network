use super::cfg::{RouterCfg, V6Mode};
use std::collections::HashMap;
use std::sync::Mutex;

const DIR: &str = "/etc/systemd/network";
const MISSES_BEFORE_WITHDRAW: u32 = 2;
static MISSES: Mutex<Option<HashMap<String, u32>>> = Mutex::new(None);

pub fn ra_section(has_prefix: bool, dns_module: bool) -> String {
    match (has_prefix, dns_module) {
        (false, _) => "\n[IPv6SendRA]\nEmitDNS=no\nEmitDomains=no\nRouterLifetimeSec=0\n".into(),
        (true, true) => "\n[IPv6SendRA]\nEmitDNS=yes\nDNS=_link_local\nEmitDomains=no\n".into(),
        (true, false) => super::net::RA_SECTION.into(),
    }
}

fn set_announce(text: &str, on: bool) -> String {
    if on {
        text.replace("\nAnnounce=no\n", "\nAnnounce=yes\n")
    } else {
        text.replace("\nAnnounce=yes\n", "\nAnnounce=no\n")
    }
}

pub fn wanted(text: &str, has_prefix: bool, misses: u32, dns_module: bool, block_ipv6: bool) -> Option<String> {
    let base = set_announce(text, !block_ipv6);
    let start = base.find("\n[IPv6SendRA]\n")?;
    let rest = &base[start + 1..];
    let end = rest.find("\n[").map(|i| start + 1 + i).unwrap_or(base.len());
    let withdrawn = base[start..end].contains("RouterLifetimeSec=0");
    let section = if block_ipv6 {
        ra_section(false, dns_module)
    } else if has_prefix {
        ra_section(true, dns_module)
    } else if withdrawn || misses >= MISSES_BEFORE_WITHDRAW {
        ra_section(false, dns_module)
    } else {
        return (base != text).then_some(base);
    };
    let next = format!("{}{}{}", &base[..start], section, &base[end..]);
    (next != text).then_some(next)
}

pub fn global_v6(if_inet6: &str, iface: &str) -> bool {
    if_inet6.lines().any(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        f.len() == 6 && f[5] == iface && f[3] == "00" && !f[0].starts_with("fe80")
    })
}

pub fn targets(r: &RouterCfg) -> Vec<(String, String)> {
    let mut out = vec![(format!("{DIR}/05-foilgw-bridge.network"), crate::bridge::NAME.to_string())];
    out.extend(r.vlans.iter().map(|v| (format!("{DIR}/05-foilgw-vlan{}.network", v.tag), super::vlans::iface(v.tag))));
    out
}

pub fn tick(r: &RouterCfg, dns_module: bool, block_ipv6: bool) {
    if r.ipv6.mode == V6Mode::Off {
        return;
    }
    let inet6 = if r.ipv6.mode == V6Mode::Pd { std::fs::read_to_string("/proc/net/if_inet6").unwrap_or_default() } else { String::new() };
    let mut reload = false;
    for (file, iface) in targets(r) {
        let Ok(text) = std::fs::read_to_string(&file) else { continue };
        let has = if block_ipv6 {
            false
        } else if r.ipv6.mode == V6Mode::Pd {
            global_v6(&inet6, &iface)
        } else {
            true
        };
        let misses = {
            let mut g = crate::locks::mutex(&MISSES);
            let m = g.get_or_insert_with(HashMap::new).entry(iface.clone()).or_insert(0);
            *m = if has { 0 } else { m.saturating_add(1) };
            *m
        };
        let Some(next) = wanted(&text, has, misses, dns_module, block_ipv6) else { continue };
        if crate::safefile::write(&file, next.as_bytes(), false, false).is_ok() {
            eprintln!("router: IPv6 adverts on {iface} {} ({})", if has { "name this gateway as router" } else { "withdrawn as default router" }, if block_ipv6 { "IPv6 blocked" } else if has { "LAN prefix present" } else { "LAN prefix missing" });
            reload = true;
        }
    }
    if reload {
        crate::bridge::networkctl(&["reload"]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file() -> String {
        format!("[Match]\nName=br-fgw\n\n[Network]\nIPv6SendRA=yes\nDHCPPrefixDelegation=yes\n\n[DHCPPrefixDelegation]\nUplinkInterface=eth3\nSubnetId=0\nAnnounce=yes\n{}", super::super::net::RA_SECTION)
    }

    #[test]
    fn no_lan_prefix_withdraws_the_default_router_after_two_ticks_and_a_prefix_restores_it() {
        let f = file();
        assert_eq!(wanted(&f, false, 1, true, false), None);
        let off = wanted(&f, false, 2, true, false).unwrap();
        assert!(off.ends_with("[IPv6SendRA]\nEmitDNS=no\nEmitDomains=no\nRouterLifetimeSec=0\n"), "{off}");
        assert!(off.starts_with("[Match]\nName=br-fgw\n") && off.contains("Announce=yes\n"));
        assert_eq!(wanted(&off, false, 9, true, false), None);
        let on = wanted(&off, true, 0, true, false).unwrap();
        assert!(on.ends_with("[IPv6SendRA]\nEmitDNS=yes\nDNS=_link_local\nEmitDomains=no\n"), "{on}");
        assert!(!on.contains("RouterLifetimeSec"));
        assert_eq!(wanted(&on, true, 0, true, false), None);
        let plain = wanted(&off, true, 0, false, false).unwrap();
        assert_eq!(plain, f);
        assert_eq!(wanted("[Match]\nName=br-fgw\n", false, 5, true, false), None);
    }

    #[test]
    fn ra_section_in_the_middle_keeps_the_sections_after_it() {
        let f = format!("[Network]\nIPv6SendRA=yes\n{}\n[Link]\nMACAddress=aa:bb:cc:dd:ee:ff\n", super::super::net::RA_SECTION.trim_end());
        let off = wanted(&f, false, 2, true, false).unwrap();
        assert!(off.contains("RouterLifetimeSec=0\n\n[Link]\nMACAddress=aa:bb:cc:dd:ee:ff\n"), "{off}");
    }

    #[test]
    fn every_vlan_network_file_gets_the_same_advert_guard_as_the_bridge() {
        let mut r = RouterCfg::default();
        let lan = r.lan.clone();
        r.vlans = vec![super::super::cfg::Vlan { id: 2, name: "iot".into(), tag: 20, lan }];
        let t = targets(&r);
        assert_eq!(t[0], ("/etc/systemd/network/05-foilgw-bridge.network".to_string(), "br-fgw".to_string()));
        assert_eq!(t[1], ("/etc/systemd/network/05-foilgw-vlan20.network".to_string(), super::super::vlans::iface(20)));
        assert_eq!(t.len(), 2);
    }

    #[test]
    fn a_vlan_network_file_withdraws_the_default_router_without_a_prefix_and_restores_it_when_one_appears() {
        let mut r = RouterCfg::default();
        let lan = r.lan.clone();
        r.vlans = vec![super::super::cfg::Vlan { id: 2, name: "iot".into(), tag: 20, lan }];
        let files = super::super::vlans::networkd(&r, true, true, "eth0");
        let (_, text) = files.iter().find(|(n, _)| n == "vlan20.network").unwrap();
        assert!(text.contains("[IPv6SendRA]") && !text.contains("RouterLifetimeSec=0"));
        assert_eq!(wanted(text, false, 1, true, false), None);
        let off = wanted(text, false, 2, true, false).unwrap();
        assert!(off.contains("RouterLifetimeSec=0\n") && off.contains("EmitDNS=no\n"));
        assert_eq!(off.matches("[IPv6SendRA]").count(), 1);
        assert_eq!(wanted(&off, false, 3, true, false), None);
        let on = wanted(&off, true, 0, true, false).unwrap();
        assert!(!on.contains("RouterLifetimeSec=0") && on.contains("EmitDNS=yes\nDNS=_link_local\n"));
        assert_eq!(on.split("\n[IPv6SendRA]\n").next(), text.split("\n[IPv6SendRA]\n").next());
        let ra = text.split("\n[IPv6SendRA]\n").nth(1).unwrap();
        assert_eq!(on.split("\n[IPv6SendRA]\n").nth(1).unwrap().find("\n[").map(|i| &on[on.len() - (on.split("\n[IPv6SendRA]\n").nth(1).unwrap().len() - i)..]), ra.find("\n[").map(|i| &text[text.len() - (ra.len() - i)..]));
    }

    #[test]
    fn block_ipv6_immediately_withdraws_ra_and_prefix_announcement_and_unblocking_restores_them() {
        let f = file();
        let blocked = wanted(&f, true, 0, true, true).unwrap();
        assert!(blocked.contains("Announce=no\n") && !blocked.contains("Announce=yes\n"), "{blocked}");
        assert!(blocked.contains("RouterLifetimeSec=0\n") && blocked.contains("EmitDNS=no\n"), "{blocked}");
        assert_eq!(wanted(&blocked, true, 0, true, true), None);
        let unblocked = wanted(&blocked, true, 0, true, false).unwrap();
        assert!(unblocked.contains("Announce=yes\n") && !unblocked.contains("Announce=no\n"), "{unblocked}");
        assert!(unblocked.contains("EmitDNS=yes\nDNS=_link_local\n") && !unblocked.contains("RouterLifetimeSec=0"), "{unblocked}");
        let mut r = RouterCfg::default();
        let lan = r.lan.clone();
        r.vlans = vec![super::super::cfg::Vlan { id: 2, name: "iot".into(), tag: 20, lan }];
        let files = super::super::vlans::networkd(&r, true, true, "eth0");
        let (_, vtext) = files.iter().find(|(n, _)| n == "vlan20.network").unwrap();
        let vblocked = wanted(vtext, true, 0, true, true).unwrap();
        assert!(vblocked.contains("Announce=no\n") && vblocked.contains("RouterLifetimeSec=0\n"), "{vblocked}");
        let vback = wanted(&vblocked, true, 0, true, false).unwrap();
        assert!(vback.contains("Announce=yes\n") && vback.contains("DNS=_link_local\n") && !vback.contains("RouterLifetimeSec=0"), "{vback}");
    }

    #[test]
    fn only_global_or_ula_addresses_on_the_bridge_count_as_a_lan_prefix() {
        let t = "fe80000000000000c2742bfffefa4256 06 40 20 80 br-fgw\n260559c0225c8a08c2742bfffefa4257 05 40 00 00 eth3\n";
        assert!(!global_v6(t, "br-fgw"));
        assert!(global_v6(&format!("{t}260559c0225c8a10c2742bfffefa4256 06 40 00 00 br-fgw\n"), "br-fgw"));
        assert!(global_v6(&format!("{t}fd256dd4df5e0010c2742bfffefa4256 06 40 00 80 br-fgw\n"), "br-fgw"));
    }
}
