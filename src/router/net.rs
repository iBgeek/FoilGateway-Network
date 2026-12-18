use super::cfg::{RouterCfg, V6Mode, WanMode};
use crate::bridge::NAME;

pub const WAN_FILE: &str = "05-foilgw-wan.network";
pub const PPP: &str = "ppp-fgw";
pub const NAT_TABLE: &str = "foilgw_router";

pub fn uplink(wan: &str, r: &RouterCfg) -> String {
    if r.wan.mode == WanMode::Pppoe { PPP.into() } else { wan.into() }
}

pub const RA_SECTION: &str = "\n[IPv6SendRA]\nEmitDNS=no\nEmitDomains=no\n";

pub fn networkd(wan: &str, lan: &[String], lan_mac: &str, r: &RouterCfg) -> Vec<(String, String)> {
    let mac = if lan_mac.is_empty() { String::new() } else { format!("MACAddress={lan_mac}\n") };
    let pd = r.ipv6.mode == V6Mode::Pd;
    let up = uplink(wan, r);
    let mut br = format!(
        "# FoilGateway router mode: the LAN side.\n[Match]\nName={NAME}\n\n[Network]\nAddress={}/{}\nConfigureWithoutCarrier=yes\nLinkLocalAddressing=ipv6\nIPv6AcceptRA=no\n",
        r.lan.lan_ip, r.lan.prefix_len
    );
    let mut olds: String = r.old_lans.iter().filter(|o| o.lan_ip != r.lan.lan_ip && Some(o.lan_ip) != r.lan.dns_ip).map(|o| format!("Address={}/{}\n", o.lan_ip, o.prefix_len)).collect();
    if r.lan.dns_addr() != r.lan.lan_ip {
        olds += &format!("Address={}/{}\n", r.lan.dns_addr(), r.lan.prefix_len);
    }
    br = br.replacen("ConfigureWithoutCarrier=yes\n", &format!("{olds}ConfigureWithoutCarrier=yes\n"), 1);
    let (vl, vports) = super::vlans::bridge_lines(r);
    let (vnet, vself) = vl.split_once("\n\n").map(|(a, b)| (a.to_string() + "\n", b.to_string())).unwrap_or_default();
    br += &vnet;
    if r.ipv6.mode != V6Mode::Off {
        br += "IPv6SendRA=yes\n";
    }
    if pd {
        br += &format!("DHCPPrefixDelegation=yes\n\n[DHCPPrefixDelegation]\nUplinkInterface={up}\nSubnetId=0\nAnnounce=yes\n");
    }
    if !vself.is_empty() {
        br += &format!("\n{vself}");
    }
    if r.ipv6.mode != V6Mode::Off {
        br += RA_SECTION;
    }
    let mut w = String::from("# FoilGateway router mode: the internet side.\n");
    w += &format!("[Match]\nName={wan}\n\n");
    let mut link = String::new();
    if r.wan.mtu > 0 && r.wan.mode != WanMode::Pppoe {
        link += &format!("MTUBytes={}\n", r.wan.mtu);
    }
    if !r.wan.mac_clone.is_empty() {
        link += &format!("MACAddress={}\n", r.wan.mac_clone);
    }
    if !link.is_empty() {
        w += &format!("[Link]\n{link}\n");
    }
    w += "[Network]\nConfigureWithoutCarrier=yes\n";
    match r.wan.mode {
        WanMode::Dhcp => {
            w += if pd { "DHCP=yes\nIPv6AcceptRA=yes\n" } else { "DHCP=ipv4\n" };
            if r.ipv6.mode == V6Mode::Off {
                w += "LinkLocalAddressing=no\nIPv6AcceptRA=no\n";
            }
        }
        WanMode::Fixed => {
            w += "DHCP=no\n";
            if let Some(ip) = r.wan.ip {
                w += &format!("Address={ip}/{}\n", r.wan.prefix_len);
            }
            if let Some(g) = r.wan.gateway {
                w += &format!("Gateway={g}\n");
            }
            for d in &r.wan.dns {
                w += &format!("DNS={d}\n");
            }
            if pd {
                w += "IPv6AcceptRA=yes\n";
            }
        }
        WanMode::Pppoe => w += "DHCP=no\nLinkLocalAddressing=no\nIPv6AcceptRA=no\n",
    }
    if r.ipv6.mode == V6Mode::Static && r.wan.mode != WanMode::Pppoe {
        if !r.ipv6.addr.is_empty() {
            w += &format!("Address={}\n", r.ipv6.addr);
        }
        if !r.ipv6.gateway.is_empty() {
            w += &format!("Gateway={}\n", r.ipv6.gateway);
        }
    }
    if r.wan.mode == WanMode::Dhcp {
        w += "\n[DHCPv4]\nClientIdentifier=mac\nUseDNS=yes\nUseMTU=yes\nRouteMetric=100\n";
    }
    if pd && r.wan.mode != WanMode::Pppoe {
        w += &format!("\n[DHCPv6]\nPrefixDelegationHint=::/{}\nWithoutRA=solicit\n", r.ipv6.pd_len);
    }
    let mut files: Vec<(String, String)> = vec![
        ("05-foilgw-bridge.netdev".into(), format!("# FoilGateway router mode.\n[NetDev]\nName={NAME}\nKind=bridge\n{mac}\n[Bridge]\nSTP=no\nForwardDelaySec=0\n{}", if r.vlans.is_empty() { "" } else { "VLANFiltering=yes\nDefaultPVID=1\n" })),
        ("05-foilgw-bridge.network".into(), br),
        ("05-foilgw-ports.network".into(), format!("[Match]\nName={}\n\n[Network]\nBridge={NAME}\nLinkLocalAddressing=no\nDHCP=no\nIPv6AcceptRA=no\n{vports}", lan.join(" "))),
        (WAN_FILE.into(), w),
    ];
    if r.wan.mode == WanMode::Pppoe {
        files.push((PPP_FILE.into(), ppp_network(r)));
    }
    for (n, t) in super::vlans::networkd(r, r.ipv6.mode != V6Mode::Off, pd, &up) {
        files.push((format!("05-foilgw-{n}"), t));
    }
    files
}

pub const PPP_FILE: &str = "05-foilgw-ppp.network";

fn ppp_network(r: &RouterCfg) -> String {
    let mut t = format!("# FoilGateway router mode: the PPPoE link.\n[Match]\nName={PPP}\n\n[Network]\nKeepConfiguration=yes\n");
    match r.ipv6.mode {
        V6Mode::Off => t += "LinkLocalAddressing=no\nIPv6AcceptRA=no\n",
        V6Mode::Pd => t += &format!("LinkLocalAddressing=ipv6\nIPv6AcceptRA=yes\nDHCP=ipv6\n\n[DHCPv6]\nPrefixDelegationHint=::/{}\nWithoutRA=solicit\nUseDNS=yes\n", r.ipv6.pd_len),
        V6Mode::Static => {
            t += "LinkLocalAddressing=ipv6\nIPv6AcceptRA=no\n";
            if !r.ipv6.addr.is_empty() {
                t += &format!("Address={}\n", r.ipv6.addr);
            }
            if !r.ipv6.gateway.is_empty() {
                t += &format!("Gateway={}\n", r.ipv6.gateway);
            }
        }
    }
    t
}

pub fn nft(uplink: &str) -> String {
    format!(
        "table inet {NAT_TABLE} {{\n\
         \tchain forward {{\n\
         \t\ttype filter hook forward priority filter - 5; policy accept;\n\
         \t\toifname \"{uplink}\" tcp flags syn tcp option maxseg size set rt mtu\n\
         \t\tct state established,related accept\n\
         \t\tct state invalid drop\n\
         \t\tiifname \"{uplink}\" ct status dnat accept\n\
         \t\tiifname \"{uplink}\" drop\n\
         \t}}\n\
         \tchain postrouting {{\n\
         \t\ttype nat hook postrouting priority srcnat; policy accept;\n\
         \t\toifname \"{uplink}\" masquerade\n\
         \t}}\n\
         }}\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn lan() -> Vec<String> {
        vec!["eth2".into(), "eth3".into()]
    }

    #[test]
    fn old_lan_addresses_stay_on_the_bridge() {
        let mut r = RouterCfg::default();
        r.old_lans.push(super::super::cfg::OldLan { lan_ip: Ipv4Addr::new(192, 168, 40, 1), prefix_len: 24, until: 9 });
        let f = networkd("eth1", &lan(), "", &r);
        let br = &f.iter().find(|(n, _)| n.contains("bridge.network")).unwrap().1;
        assert!(br.contains("Address=192.168.50.1/24\nAddress=192.168.40.1/24\n"), "{br}");
        r.old_lans[0].lan_ip = r.lan.lan_ip;
        let f = networkd("eth1", &lan(), "", &r);
        assert_eq!(f.iter().find(|(n, _)| n.contains("bridge.network")).unwrap().1.matches("Address=").count(), 1);
    }

    fn file<'a>(f: &'a [(String, String)], name: &str) -> &'a str {
        &f.iter().find(|(n, _)| n == name).unwrap().1
    }

    #[test]
    fn dhcp_wan_with_prefix_delegation() {
        let r = RouterCfg::default();
        let f = networkd("eth0", &lan(), "aa:bb:cc:00:00:02", &r);
        let br = file(&f, "05-foilgw-bridge.network");
        assert!(br.contains("Name=br-fgw\n") && br.contains("Address=192.168.50.1/24\n"));
        assert!(br.contains("DHCPPrefixDelegation=yes\n") && br.contains("UplinkInterface=eth0\n") && br.contains("IPv6SendRA=yes\n"));
        assert!(br.contains("\n[IPv6SendRA]\nEmitDNS=no\n"), "LAN adverts must not pass the upstream router's DNS on");
        assert!(!br.contains("DHCP="), "the LAN side never asks for an address");
        let w = file(&f, WAN_FILE);
        assert!(w.contains("Name=eth0\n") && w.contains("DHCP=yes\n") && w.contains("PrefixDelegationHint=::/56\n"));
        assert!(!w.contains("[Link]"), "nothing to change on the port");
        let ports = file(&f, "05-foilgw-ports.network");
        assert!(ports.contains("Name=eth2 eth3\n") && !ports.contains("eth0"));
        assert!(file(&f, "05-foilgw-bridge.netdev").contains("MACAddress=aa:bb:cc:00:00:02\n"));
    }

    #[test]
    fn fixed_wan_with_mtu_mac_clone_and_no_ipv6() {
        let mut r = RouterCfg::default();
        r.wan.mode = WanMode::Fixed;
        r.wan.ip = Some(Ipv4Addr::new(203, 0, 113, 9));
        r.wan.prefix_len = 29;
        r.wan.gateway = Some(Ipv4Addr::new(203, 0, 113, 1));
        r.wan.dns = vec![Ipv4Addr::new(9, 9, 9, 9)];
        r.wan.mtu = 1492;
        r.wan.mac_clone = "02:11:22:33:44:55".into();
        r.ipv6.mode = V6Mode::Off;
        let f = networkd("eth0", &lan(), "", &r);
        let w = file(&f, WAN_FILE);
        for want in ["MTUBytes=1492\n", "MACAddress=02:11:22:33:44:55\n", "DHCP=no\n", "Address=203.0.113.9/29\n", "Gateway=203.0.113.1\n", "DNS=9.9.9.9\n"] {
            assert!(w.contains(want), "missing {want:?} in\n{w}");
        }
        assert!(!w.contains("[DHCPv6]") && !w.contains("[DHCPv4]"));
        let br = file(&f, "05-foilgw-bridge.network");
        assert!(!br.contains("IPv6SendRA") && !br.contains("PrefixDelegation"));
        assert!(!file(&f, "05-foilgw-bridge.netdev").contains("MACAddress"));
    }

    #[test]
    fn pppoe_leaves_the_port_bare_and_uses_the_ppp_link() {
        let mut r = RouterCfg::default();
        r.wan.mode = WanMode::Pppoe;
        r.wan.mtu = 1492;
        let f = networkd("eth0", &lan(), "", &r);
        let w = file(&f, WAN_FILE);
        assert!(w.contains("DHCP=no\n") && w.contains("LinkLocalAddressing=no\n"));
        assert!(!w.contains("MTUBytes"), "pppd sets the MTU on its own link");
        assert!(file(&f, "05-foilgw-bridge.network").contains(&format!("UplinkInterface={PPP}\n")));
        assert_eq!(uplink("eth0", &r), PPP);
        assert!(nft(PPP).contains(&format!("oifname \"{PPP}\" masquerade")));
        let p = file(&f, PPP_FILE);
        assert!(p.contains("Name=ppp-fgw\n") && p.contains("KeepConfiguration=yes\n") && p.contains("DHCP=ipv6\n") && p.contains("PrefixDelegationHint=::/56\n"));
        assert!(!p.contains("DHCP=yes"), "pppd, not DHCP, gives the IPv4 address");
        r.ipv6.mode = V6Mode::Off;
        assert!(file(&networkd("eth0", &lan(), "", &r), PPP_FILE).contains("LinkLocalAddressing=no\n"));
        r.wan.mode = WanMode::Dhcp;
        assert!(!networkd("eth0", &lan(), "", &r).iter().any(|(n, _)| n == PPP_FILE), "only PPPoE gets the link file");
    }

    #[test]
    fn firewall_drops_unasked_internet_traffic_and_clamps_mss() {
        let t = nft("eth0");
        let pos = |s: &str| t.find(s).unwrap_or_else(|| panic!("no {s}"));
        assert!(pos("ct state established,related accept") < pos("iifname \"eth0\" drop"));
        assert!(pos("ct status dnat accept") < pos("iifname \"eth0\" drop"));
        assert!(t.contains("tcp option maxseg size set rt mtu"));
        assert!(t.contains("type nat hook postrouting priority srcnat"));
    }

    #[test]
    #[ignore]
    fn write_ppp_networkd() {
        let mut r = RouterCfg::default();
        r.wan.mode = WanMode::Pppoe;
        let d = std::env::var("FGW_NETD_DIR").unwrap();
        for (n, t) in networkd("wan0", &["lan0".to_string()], "", &r) {
            std::fs::write(format!("{d}/{n}"), t).unwrap();
        }
    }

    #[test]
    #[ignore]
    fn write_ruleset() {
        std::fs::write(std::env::var("FGW_NFT_OUT").unwrap(), nft(&std::env::var("FGW_UPLINK").unwrap_or("eth0".into()))).unwrap();
    }

    #[test]
    fn dns_address_is_added_to_the_lan_side() {
        let lan_side = |r: &RouterCfg| networkd("eth3", &["eth2".into()], "", r).into_iter().find(|(_, t)| t.contains("the LAN side")).unwrap().1;
        let mut r = RouterCfg::default();
        assert_eq!(lan_side(&r).matches("Address=").count(), 1);
        r.lan.dns_ip = Some(Ipv4Addr::new(192, 168, 50, 3));
        assert!(lan_side(&r).contains("Address=192.168.50.3/24\n"));
    }
}
