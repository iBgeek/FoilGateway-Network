use crate::router::cfg::{Reach, RouterCfg, MAIN_VLAN};
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Local,
    Safety,
    Lan,
    Vlan(u16),
    Wan,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Seen {
    pub route_dev: Option<String>,
    pub port: Option<String>,
}

pub struct Ports<'a> {
    pub lan: &'a [String],
    pub routed: bool,
}

pub fn classify(ip: IpAddr, safety: &[IpAddr], ports: &Ports, seen: &Seen) -> Side {
    if ip.is_loopback() || seen.route_dev.as_deref() == Some("lo") {
        return Side::Local;
    }
    if safety.contains(&ip) {
        return Side::Safety;
    }
    if ports.routed {
        return match seen.route_dev.as_deref() {
            Some(d) if d == crate::bridge::NAME || d == crate::router::vpn::IFACE => Side::Lan,
            Some(d) => d.strip_prefix("fgw-v").and_then(|t| t.parse().ok()).map_or(Side::Wan, Side::Vlan),
            None => Side::Wan,
        };
    }
    match seen.port.as_deref() {
        Some(p) if ports.lan.iter().any(|l| l == p) => Side::Lan,
        _ => Side::Wan,
    }
}

pub fn wan_side(ip: IpAddr, ports: &Ports, seen: &Seen) -> bool {
    classify(ip, &[], ports, seen) == Side::Wan
}

pub fn admin_ok(side: Side, r: &RouterCfg) -> bool {
    match side {
        Side::Local | Side::Safety | Side::Lan => true,
        Side::Vlan(tag) => r.vlans.iter().find(|v| v.tag == tag).is_some_and(|v| crate::router::vlans::reach(r, v.id, &MAIN_VLAN.to_string()) == Reach::Allowed),
        Side::Wan => false,
    }
}

pub fn dns_ok(side: Side) -> bool {
    side != Side::Wan
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router::vlans::{apply_edit, Edit};

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }
    fn seen(route: Option<&str>, port: Option<&str>) -> Seen {
        Seen { route_dev: route.map(String::from), port: port.map(String::from) }
    }
    fn side(c: &str, routed: bool, s: Seen) -> Side {
        let lan = vec!["eth2".to_string(), "eth4".to_string()];
        classify(ip(c), &[ip("10.10.10.42"), ip("2001:db8::42")], &Ports { lan: &lan, routed }, &s)
    }
    fn with_iot(main_allowed: bool) -> RouterCfg {
        let mut r = RouterCfg::default();
        let e = Edit { id: None, name: "IoT".into(), tag: 20, subnet: "192.168.20.0/24".into(), dhcp_start: "192.168.20.100".into(), dhcp_end: "192.168.20.200".into() };
        let id = apply_edit(&mut r, &e, None).unwrap();
        let to = if main_allowed { Reach::Allowed } else { Reach::Blocked };
        r.vlan_rules.entry(id.to_string()).or_default().insert(MAIN_VLAN.to_string(), to);
        r
    }

    #[test]
    fn the_gateway_itself_and_safety_hosts_always_pass() {
        for routed in [false, true] {
            assert_eq!(side("127.0.0.1", routed, Seen::default()), Side::Local);
            assert_eq!(side("::1", routed, Seen::default()), Side::Local);
            assert_eq!(side("10.10.10.100", routed, seen(Some("lo"), None)), Side::Local, "own address");
            assert_eq!(side("10.10.10.42", routed, seen(Some("eth3"), Some("eth3"))), Side::Safety);
            assert_eq!(side("2001:db8::42", routed, Seen::default()), Side::Safety);
        }
    }

    #[test]
    fn bridge_mode_goes_by_the_port_the_device_is_on() {
        assert_eq!(side("10.10.10.20", false, seen(Some("br-fgw"), Some("eth2"))), Side::Lan);
        assert_eq!(side("10.10.10.21", false, seen(Some("br-fgw"), Some("eth4"))), Side::Lan);
        assert_eq!(side("fe80::21", false, seen(Some("br-fgw"), Some("eth4"))), Side::Lan, "IPv6 neighbour");
        assert_eq!(side("10.10.10.1", false, seen(Some("br-fgw"), Some("eth3"))), Side::Wan, "router side port");
        assert_eq!(side("8.8.8.8", false, seen(Some("br-fgw"), None)), Side::Wan, "routed, not a neighbour");
        assert_eq!(side("10.10.10.22", false, Seen::default()), Side::Wan, "unknown fails closed");
        assert_eq!(side("10.10.10.23", false, seen(Some("br-fgw"), Some("br-fgw"))), Side::Wan, "no port known");
    }

    #[test]
    fn router_mode_goes_by_the_interface_back_to_the_device() {
        assert_eq!(side("192.168.50.20", true, seen(Some("br-fgw"), Some("eth2"))), Side::Lan);
        assert_eq!(side("fd00::20", true, seen(Some("br-fgw"), None)), Side::Lan, "IPv6 on the LAN");
        assert_eq!(side("10.99.0.2", true, seen(Some("fgw-wg"), None)), Side::Lan, "VPN peer");
        assert_eq!(side("192.168.20.5", true, seen(Some("fgw-v20"), None)), Side::Vlan(20));
        assert_eq!(side("10.10.10.1", true, seen(Some("eth3"), None)), Side::Wan);
        assert_eq!(side("8.8.8.8", true, seen(Some("ppp-fgw"), None)), Side::Wan, "PPPoE uplink");
        assert_eq!(side("192.168.50.21", true, Seen::default()), Side::Wan, "no route fails closed");
        assert_eq!(side("192.168.50.22", true, seen(Some("fgw-vx"), None)), Side::Wan, "odd name fails closed");
    }

    #[test]
    fn a_switch_over_or_wan_change_places_safety_hosts_by_where_they_are() {
        let lan = vec!["eth2".to_string()];
        let (bridge, router) = (Ports { lan: &lan, routed: false }, Ports { lan: &lan, routed: true });
        assert!(wan_side(ip("10.10.10.42"), &bridge, &seen(Some("br-fgw"), Some("eth3"))), "safety host on the router side");
        assert!(wan_side(ip("10.10.10.42"), &router, &seen(Some("eth3"), None)), "safety host through the WAN port");
        assert!(wan_side(ip("10.10.10.42"), &router, &seen(Some("ppp-fgw"), None)), "safety host through PPPoE");
        assert!(!wan_side(ip("10.10.10.20"), &bridge, &seen(Some("br-fgw"), Some("eth2"))), "LAN neighbour");
        assert!(!wan_side(ip("fe80::20"), &bridge, &seen(Some("br-fgw"), Some("eth2"))), "IPv6 LAN neighbour");
        assert!(!wan_side(ip("192.168.50.20"), &router, &seen(Some("br-fgw"), None)), "LAN in Router mode");
        assert!(wan_side(ip("10.10.10.1"), &router, &seen(Some("eth3"), Some("eth3"))), "WAN neighbour in Router mode");
        assert!(wan_side(ip("8.8.8.8"), &bridge, &seen(Some("br-fgw"), None)), "routed from the internet");
        assert!(!wan_side(ip("127.0.0.1"), &bridge, &Seen::default()), "the gateway itself");
    }

    #[test]
    fn settings_page_lets_in_lan_vpn_safety_and_vlans_that_reach_the_main_lan() {
        let open = with_iot(true);
        let shut = with_iot(false);
        for s in [Side::Local, Side::Safety, Side::Lan] {
            assert!(admin_ok(s, &shut), "{s:?}");
        }
        assert!(admin_ok(Side::Vlan(20), &open));
        assert!(!admin_ok(Side::Vlan(20), &shut));
        assert!(!admin_ok(Side::Vlan(20), &RouterCfg::default()), "VLAN never set is blocked");
        assert!(!admin_ok(Side::Vlan(30), &open), "unknown tag");
        assert!(!admin_ok(Side::Wan, &open));
    }

    #[test]
    fn dns_answers_every_side_but_the_wan() {
        for s in [Side::Local, Side::Safety, Side::Lan, Side::Vlan(20)] {
            assert!(dns_ok(s), "{s:?}");
        }
        assert!(!dns_ok(Side::Wan));
    }
}
