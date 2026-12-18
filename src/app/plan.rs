use super::*;

pub fn is_telemetry_name(name: &str, hosts: &[String]) -> bool {
    let n = name.trim_end_matches('.').to_lowercase();
    let mut rest = n.as_str();
    loop {
        if hosts.binary_search_by(|h| h.as_str().cmp(rest)).is_ok() {
            return true;
        }
        match rest.find('.') {
            Some(i) => rest = &rest[i + 1..],
            None => return false,
        }
    }
}

pub fn shared_addrs(seen: &crate::lists::SeenAddrs, hosts: &[String]) -> std::collections::HashSet<String> {
    seen.sites.iter().filter(|(site, _)| !is_telemetry_name(site, hosts)).flat_map(|(_, a)| a.keys().cloned()).collect()
}

pub fn learn_shared(seen: &mut crate::lists::SeenAddrs, learned: &[(String, String)], t: i64) -> bool {
    let mut new = false;
    for (n, a) in learned {
        new |= seen.merge(n, std::slice::from_ref(a), t);
    }
    new
}

pub fn is_shared(addr: &str, hosts: &[String], others: &std::collections::HashSet<String>, last_name: Option<&str>) -> bool {
    others.contains(addr) || last_name.is_some_and(|n| !is_telemetry_name(n, hosts))
}

impl App {
    pub fn telemetry_exceptions(&self, blocked_ips: &std::collections::HashSet<String>) -> Vec<(String, String)> {
        let pol = read_lock(&self.policy).clone();
        let feeds = read_lock(&self.feeds);
        let hosts = &feeds.telemetry_hosts;
        let seen = mutex(&self.seen);
        let tel_ips: std::collections::HashSet<&String> = seen.sites.iter().filter(|(s, _)| is_telemetry_name(s, hosts)).flat_map(|(_, a)| a.keys()).collect();
        let hit = |e: &String| is_telemetry_name(e, hosts) || tel_ips.contains(e) || blocked_ips.contains(e);
        let mut out: Vec<(String, String)> = pol.white.iter().filter(|e| hit(e)).map(|e| (String::new(), e.clone())).collect();
        for (mac, d) in &pol.devices {
            out.extend(d.allow.iter().filter(|e| hit(e)).map(|e| (mac.clone(), e.clone())));
        }
        out
    }

    pub fn telemetry_shared_count(&self, ips: &[String]) -> usize {
        let feeds = read_lock(&self.feeds);
        let others = shared_addrs(&mutex(&self.seen), &feeds.telemetry_hosts);
        ips.iter().filter(|ip| others.contains(*ip)).count()
    }
}

impl App {

    pub(super) fn resolve_entries(&self, list: &[String]) -> Nets {
        let seen = mutex(&self.seen);
        let mut n = Nets::default();
        for e in list {
            match parse_entry(e) {
                Ok(Entry::Net(x)) => n.add(&x),
                Ok(Entry::Site(s)) => seen.of(&s).iter().for_each(|a| n.add(a)),
                _ => {}
            }
        }
        n
    }

    pub(super) fn device_matches(&self, list: &[String]) -> Vec<Match> {
        let mut nets = Nets::default();
        let mut out = Vec::new();
        let seen = mutex(&self.seen);
        for e in list {
            match parse_entry(e) {
                Ok(Entry::Net(x)) => nets.add(&x),
                Ok(Entry::Site(s)) => seen.of(&s).iter().for_each(|a| nets.add(a)),
                Ok(Entry::Port(p, n)) => out.push(Match::Port(p, n)),
                Err(_) => {}
            }
        }
        if !nets.is_empty() {
            out.insert(0, Match::Nets(nets));
        }
        out
    }

    pub fn plan(&self, p: &Policy) -> Plan {
        self.plan_with(p, true)
    }

    pub(super) fn plan_with(&self, p: &Policy, build_geo: bool) -> Plan {
        let feeds = read_lock(&self.feeds);
        let at = now();
        let white_live: Vec<String> = p.white.iter().filter(|e| p.white_live(e, at)).cloned().collect();
        let white = self.resolve_entries(&white_live);
        let mut telemetry = Nets::default();
        let own = own_macs();
        let tele_on = p.telemetry_all || p.devices.iter().any(|(m, d)| d.telemetry && !d.telemetry_off && !own.contains(&m.to_lowercase()));
        if tele_on {
            let mut seen = mutex(&self.seen);
            let others = shared_addrs(&seen, &feeds.telemetry_hosts);
            let mut pdns = mutex(&self.pdns);
            let mut learned: Vec<(String, String)> = Vec::new();
            let mut keep = |a: &str| {
                let name = a.parse::<std::net::IpAddr>().ok().and_then(|ip| pdns.name_for(None, ip, at));
                if let Some(n) = name.as_deref().filter(|n| !is_telemetry_name(n, &feeds.telemetry_hosts) && !others.contains(a)) {
                    learned.push((n.trim_end_matches('.').to_string(), a.to_string()));
                }
                !white.v4.iter().any(|w| w == a) && !white.v6.iter().any(|w| w == a) && !is_shared(a, &feeds.telemetry_hosts, &others, name.as_deref())
            };
            for a in feeds.telemetry.v4.iter().chain(&feeds.telemetry.v6) {
                if keep(a) {
                    telemetry.add(a);
                }
            }
            for h in &feeds.telemetry_hosts {
                for a in seen.of(h) {
                    if keep(&a) {
                        telemetry.add(&a);
                    }
                }
            }
            drop(keep);
            if learn_shared(&mut seen, &learned, at) {
                seen.save(&format!("{}/addresses.json", self.dir));
            }
        }
        let countries = self.geo_elems(p, build_geo).unwrap_or_default();
        let (local, router, dns) = self.local_nets();
        let t = now();
        let routed = read_lock(&self.cfg).as_ref().is_some_and(|c| c.mode == crate::config::NetMode::Router);
        Plan {
            upnp_port: (routed && crate::router::cfg::load(&self.dir).upnp).then_some(crate::router::upnpd::HTTP_PORT),
            vpn_port: Self::vpn_port(&self.dir, routed),
            routed,
            lan_bridge: routed && crate::bridge::lan_table_supported(),
            known: if routed { self.known_addrs() } else { vec![] },
            audit: p.devices.iter().filter(|(_, d)| d.auditing(t)).map(|(m, _)| m.clone()).collect(),
            mode: p.mode,
            telemetry_all: p.telemetry_all,
            black: self.resolve_entries(&p.black),
            white,
            telemetry,
            threats: if p.threats { feeds.threats.clone() } else { Nets::default() },
            countries,
            local,
            router,
            dns,
            strict_outbound: p.strict_outbound,
            strict_ports: p.strict_ports.iter().flatten().filter_map(|k| crate::policy::port_key(k).map(|(a, b)| (a.to_string(), b))).collect(),
            ipv6_enabled: !p.block_ipv6,
            block_vpn: p.block_vpn,
            block_dot: p.block_dot,
            dns_proxy: p.dns_proxy,
            dns_port: p.dns_on.then_some(crate::dnsmod::capture::PORT),
            deep_detect: p.deep_detect,
            l2_block: p.l2_block.clone(),
            inbound: p
                .inbound
                .iter()
                .filter(|i| !i.follow)
                .filter(|i| i.mac.is_empty() || i.is_own())
                .filter(|i| i.mac.is_empty() || !own.contains(&i.mac.to_lowercase()))
                .filter_map(|i| {
                    let proto = match i.proto.as_str() {
                        "tcp" => "tcp",
                        "udp" => "udp",
                        _ => return None,
                    };
                    Some(rules::Inbound { proto, port: i.port, mac: (!i.mac.is_empty()).then(|| i.mac.clone()), on: i.on, lan_off: i.lan_off, group: i.group })
                })
                .collect(),
            devices: p
                .devices
                .iter()
                .filter(|(mac, _)| !own.contains(&mac.to_lowercase()))
                .map(|(mac, d)| {
                    let allow: Vec<String> = d.allow.iter().filter(|e| d.allow_live(e, at)).cloned().collect();
                    DeviceRules {
                        mac: mac.clone(),
                        policy: d.policy,
                        telemetry: d.telemetry && !d.telemetry_off,
                        telemetry_off: d.telemetry_off,
                        allow: self.device_matches(&allow),
                        deny: self.device_matches(&d.deny),
                    }
                })
                .collect(),
        }
    }

    pub(super) fn known_addrs(&self) -> Vec<(String, String)> {
        let at = crate::router::dhcpd::now();
        let pool = crate::router::dhcpd::Pool::load(&self.dir);
        let mut out: Vec<(String, String)> = pool.leases.iter().filter(|(_, l)| !l.offered && l.until > at).map(|(m, l)| (m.to_lowercase(), l.ip.to_string())).collect();
        out.extend(crate::net::learned());
        out
    }

    pub fn local_nets(&self) -> (Nets, Nets, Nets) {
        let (mut local, mut router, mut dns) = (Nets::default(), Nets::default(), Nets::default());
        let o = self.anyport.owned();
        let name = crate::bridge::NAME;
        let cidrs: Vec<String> = match o.leases.get(name) {
            Some(c) => vec![c.clone()],
            None => net::bridge_port().map(|p| p.ips).unwrap_or_default(),
        };
        for c in cidrs {
            if let Some(n) = crate::policy::parse_net(&c) {
                local.add(&n);
            }
        }
        match o.routes.get(name) {
            Some(r) => router.add(r),
            None => net::default_gateways().iter().for_each(|g| router.add(g)),
        }
        for g in net::default_gateways6() {
            if !router.v6.contains(&g) {
                router.add(&g);
            }
        }
        let named = o.dns.get(name).cloned().unwrap_or_default();
        for d in if named.is_empty() { net::resolvers() } else { named } {
            dns.add(&d);
        }
        if dns.is_empty() {
            router.v4.iter().chain(router.v6.iter()).for_each(|r| dns.add(r));
        }
        (local, router, dns)
    }

    pub fn ruleset(&self, cfg: &Config) -> String {
        let p = read_lock(&self.policy).clone();
        let mut plan = self.plan(&p);
        self.route_plan(&mut plan, cfg);
        rules::policy_ruleset(cfg, &plan)
    }
}

#[cfg(test)]
mod shared_tests {
    use super::*;

    fn hosts() -> Vec<String> {
        let mut h = vec!["androidtvchannels-pa.googleapis.com".to_string(), "vortex.data.microsoft.com".to_string(), "telemetry.example".to_string()];
        h.sort();
        h
    }

    #[test]
    fn telemetry_names_match_exact_and_subdomains_only() {
        let h = hosts();
        assert!(is_telemetry_name("vortex.data.microsoft.com.", &h));
        assert!(is_telemetry_name("a.b.telemetry.example", &h));
        assert!(!is_telemetry_name("www.googleapis.com", &h));
        assert!(!is_telemetry_name("login.live.com", &h));
        assert!(!is_telemetry_name("example", &h));
    }

    #[test]
    fn a_shared_sign_in_address_stays_out_of_the_telemetry_block_after_a_restart() {
        let h = hosts();
        let dir = std::env::temp_dir().join(format!("fgw-shared-restart-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("addresses.json").display().to_string();
        let mut seen = crate::lists::SeenAddrs::default();
        seen.merge("vortex.data.microsoft.com", &["150.171.22.11".into(), "20.42.65.92".into()], now());
        assert!(!is_shared("150.171.22.11", &h, &shared_addrs(&seen, &h), None), "before any device asked for the sign-in name");
        let learned = vec![("login.live.com".to_string(), "150.171.22.11".to_string())];
        assert!(learn_shared(&mut seen, &learned, now()));
        assert!(!learn_shared(&mut seen, &learned, now()), "learning it again writes nothing");
        seen.save(&path);
        let after_restart = crate::lists::SeenAddrs::load(&path);
        let others = shared_addrs(&after_restart, &h);
        assert!(is_shared("150.171.22.11", &h, &others, None), "the sign-in address is still shared after a restart with no live DNS memory");
        assert!(!is_shared("20.42.65.92", &h, &others, None), "a telemetry-only address is still blocked");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_address_that_also_serves_other_names_is_shared() {
        let h = hosts();
        let mut seen = crate::lists::SeenAddrs::default();
        seen.merge("vortex.data.microsoft.com", &["150.171.22.11".into(), "20.42.65.92".into()], 100);
        seen.merge("login.live.com", &["150.171.22.11".into()], 100);
        let others = shared_addrs(&seen, &h);
        assert!(is_shared("150.171.22.11", &h, &others, None));
        assert!(!is_shared("20.42.65.92", &h, &others, None));
        assert!(is_shared("172.217.116.4", &h, &others, Some("www.youtube.com")));
        assert!(!is_shared("172.217.116.4", &h, &others, Some("androidtvchannels-pa.googleapis.com")));
        assert!(!is_shared("203.0.113.9", &h, &others, None));
    }
}
