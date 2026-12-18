use super::*;

type OwnLeases = std::collections::HashMap<String, (u64, std::net::Ipv4Addr, String)>;

static OWN_LEASES: Mutex<Option<(Instant, (String, Vec<String>), OwnLeases)>> = Mutex::new(None);

fn leases_reusable(at: Instant, now: Instant) -> bool {
    now.checked_duration_since(at).is_some_and(|d| d < Duration::from_millis(1000))
}

impl App {
    pub fn own_leases(&self, r: &crate::router::cfg::RouterCfg) -> OwnLeases {
        let files: Vec<String> = std::iter::once(crate::router::run::leases_file(crate::router::cfg::MAIN_VLAN)).chain(r.vlans.iter().map(|v| crate::router::run::leases_file(v.id))).collect();
        let key = (self.dir.clone(), files);
        let now = Instant::now();
        let mut g = mutex(&OWN_LEASES);
        if let Some((at, k, v)) = g.as_ref() {
            if *k == key && leases_reusable(*at, now) {
                return v.clone();
            }
        }
        let v = self.read_own_leases(&key.1);
        *g = Some((now, key, v.clone()));
        v
    }

    fn read_own_leases(&self, files: &[String]) -> OwnLeases {
        let mut leases = std::collections::HashMap::new();
        for f in files {
            for (mac, l) in crate::router::dhcpd::Pool::load_from(&self.dir, f).leases {
                if !l.offered {
                    let e = leases.entry(mac.to_ascii_lowercase()).or_insert((0u64, l.ip, String::new()));
                    if l.until > e.0 {
                        *e = (l.until, l.ip, crate::router::dhcpd::clean_host(&l.host));
                    }
                }
            }
        }
        leases
    }

    pub fn names_tick(&self) {
        let r = crate::router::cfg::load(&self.dir);
        let routed = read_lock(&self.cfg).as_ref().is_some_and(|c| c.mode == crate::config::NetMode::Router);
        let own = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
        let mut lans = vec![&r.lan];
        lans.extend(r.vlans.iter().map(|v| &v.lan));
        let own_ips = own_addrs(&std::fs::read_to_string("/proc/net/fib_trie").unwrap_or_default());
        let max_age = lans.iter().map(|l| l.lease_secs as i64).max().unwrap_or(86400);
        let leases = self.own_leases(&r);
        let m = device_names_with(&read_lock(&self.policy).devices, &lans, own.trim(), routed, &own_ips, crate::dnsmod::server::now(), max_age, &leases);
        self.dns.engine.set_names(m);
    }

    pub fn vlan_tick(&self, wan: &str) {
        let Some(c) = read_lock(&self.cfg).clone() else { return };
        let r = crate::router::cfg::load(&self.dir);
        let want = c.mode == crate::config::NetMode::Router && crate::router::run::lan_up(&r);
        let closed = [22, c.admin_port, crate::router::upnpd::HTTP_PORT];
        crate::router::vlans::sync(&r, &c.lan, &crate::router::net::uplink(wan, &r), &closed, want);
        let mut nets = vec![];
        if want {
            let net = |l: &crate::router::cfg::Lan| { let m = if l.prefix_len == 0 { 0 } else { u32::MAX << (32 - l.prefix_len as u32) }; (u32::from(l.lan_ip) & m, m) };
            let (n, m) = net(&r.lan);
            nets.push((n, m, crate::router::cfg::MAIN_VLAN.to_string()));
            if r.vpn.on {
                let m = if r.vpn.prefix_len == 0 { 0 } else { u32::MAX << (32 - r.vpn.prefix_len as u32) };
                nets.push((u32::from(r.vpn.subnet) & m, m, crate::router::cfg::MAIN_VLAN.to_string()));
            }
            for v in &r.vlans {
                let (n, m) = net(&v.lan);
                nets.push((n, m, v.id.to_string()));
            }
        }
        *write_lock(&self.dns.engine.vlans) = nets;
    }

    pub fn upnp_tick(&self, wan: &str) {
        let Some(c) = read_lock(&self.cfg).clone() else { return };
        let routed = c.mode == crate::config::NetMode::Router;
        let r = crate::router::cfg::load(&self.dir);
        let want = routed && r.upnp && crate::router::run::lan_up(&r);
        let mut info = crate::router::upnpd::Info::default();
        let mut addrs = std::collections::HashMap::new();
        if want {
            let w = crate::router::wanstat::view(&self.dir, wan, &r);
            info = crate::router::upnpd::Info {
                dir: self.dir.clone(),
                wan: wan.to_string(),
                lan_ip: Some(r.lan.lan_ip),
                prefix: r.lan.prefix_len,
                wan_ip: w["ip"].as_str().and_then(|i| i.parse().ok()),
                wan_up: w["state"] == "up",
                blocked: read_lock(&self.policy).devices.iter().filter(|(_, d)| matches!(d.policy, crate::policy::DevicePolicy::Block | crate::policy::DevicePolicy::LanOnly)).map(|(m, _)| m.to_lowercase()).collect(),
                taken: crate::router::upnpd::taken_ports(&r, c.admin_port),
                uuid: String::new(),
            };
            addrs = crate::router::forwards::addrs(&self.dir, &r);
            for n in crate::net::neighbours().into_iter().filter(|n| n.dev == crate::bridge::NAME) {
                if let Ok(ip) = n.ip.parse() {
                    addrs.insert(n.mac.to_lowercase(), ip);
                }
            }
        }
        crate::router::upnpd::tick(info, want, &|m| addrs.get(m).copied());
    }

    pub(super) fn route_plan(&self, plan: &mut Plan, cfg: &Config) {
        let routed = cfg.mode == crate::config::NetMode::Router;
        if routed != plan.routed {
            plan.routed = routed;
            plan.lan_bridge = routed && crate::bridge::lan_table_supported();
            plan.known = if routed { self.known_addrs() } else { vec![] };
            plan.upnp_port = (routed && crate::router::cfg::load(&self.dir).upnp).then_some(crate::router::upnpd::HTTP_PORT);
            plan.vpn_port = Self::vpn_port(&self.dir, routed);
        }
    }

    pub fn wan_plan(&self, cfg: &Config) -> rules::Plan {
        let routed = cfg.mode == crate::config::NetMode::Router;
        rules::Plan { routed, vpn_port: Self::vpn_port(&self.dir, routed), ..Default::default() }
    }

    pub(super) fn vpn_port(dir: &str, routed: bool) -> Option<u16> {
        let v = crate::router::cfg::load(dir).vpn;
        (routed && v.on).then_some(v.port)
    }

    pub fn vpn_tick(&self) {
        let Some(c) = read_lock(&self.cfg).clone() else { return };
        let r = crate::router::cfg::load(&self.dir);
        let want = c.mode == crate::config::NetMode::Router && crate::router::run::lan_up(&r);
        crate::router::vpn::sync(&self.dir, &r.vpn, crate::bridge::NAME, want);
    }

    pub fn geo_elems(&self, p: &Policy, build: bool) -> Option<Arc<rules::Elems>> {
        if !p.geo || p.countries.is_empty() {
            return Some(Arc::default());
        }
        if build {
            self.geo_wait();
        }
        let gen = self.geo_gen.load(Ordering::Relaxed);
        let ready = |c: &(Vec<String>, u64, Arc<rules::Elems>)| (c.0 == p.countries && c.1 == gen).then(|| c.2.clone());
        if !build {
            return self.geo_cache.try_lock().ok().and_then(|c| ready(&c));
        }
        let mut c = mutex(&self.geo_cache);
        if let Some(e) = ready(&c) {
            return Some(e);
        }
        let geo = read_lock(&self.geo);
        if !geo.loaded() {
            return Some(Arc::default());
        }
        let e = Arc::new(geo.block_ranges(&p.countries));
        *c = (p.countries.clone(), gen, e.clone());
        Some(e)
    }

    pub fn ruleset_view(&self, cfg: &Config) -> String {
        let p = read_lock(&self.policy).clone();
        let mut plan = self.plan_with(&p, false);
        self.route_plan(&mut plan, cfg);
        let c = &plan.countries;
        plan.countries = Arc::new(rules::Elems { v4: String::new(), v6: String::new(), n4: c.n4, n6: c.n6, hidden: true });
        rules::policy_ruleset(cfg, &plan)
    }

    pub fn geo_reloaded(&self) {
        self.geo_gen.fetch_add(1, Ordering::Relaxed);
    }

    pub fn geo_apply(self: &Arc<Self>) {
        self.geo_dirty.store(true, Ordering::Release);
        if self.geo_running.swap(true, Ordering::AcqRel) {
            return;
        }
        let a = self.clone();
        std::thread::spawn(move || loop {
            while a.geo_dirty.swap(false, Ordering::AcqRel) {
                let n = read_lock(&a.policy).countries.len();
                *mutex(&a.geo_job) = GeoJob { state: "applying".into(), countries: n, at: now(), ..Default::default() };
                while mutex(&a.pending).is_some() {
                    std::thread::sleep(Duration::from_millis(500));
                }
                let t = Instant::now();
                let res = a.load_rules();
                if res.as_ref().is_err_and(|e| e == WAITING) {
                    a.geo_dirty.store(true, Ordering::Release);
                    continue;
                }
                let p = read_lock(&a.policy).clone();
                let ranges = a.geo_elems(&p, false).map(|e| e.n4 + e.n6).unwrap_or(0);
                let ms = t.elapsed().as_millis() as u64;
                let job = match res {
                    Ok(_) => GeoJob { state: "done".into(), countries: n, ranges, ms, at: now(), ..Default::default() },
                    Err(e) => GeoJob { state: "failed".into(), countries: n, ranges, ms, error: e, at: now() },
                };
                a.log.note("setting", &match job.state.as_str() {
                    "done" => format!("Geo-Blocking: {n} countries blocked ({ranges} ranges), loaded in {:.1} s.", ms as f64 / 1000.0),
                    _ => format!("Geo-Blocking: couldn't load the country rules: {}", job.error),
                });
                *mutex(&a.geo_job) = job;
            }
            a.geo_running.store(false, Ordering::Release);
            if !a.geo_dirty.load(Ordering::Acquire) || a.geo_running.swap(true, Ordering::AcqRel) {
                return;
            }
        });
    }
}

pub fn own_addrs(fib_trie: &str) -> Vec<std::net::IpAddr> {
    let mut out = vec![];
    let mut last: Option<std::net::Ipv4Addr> = None;
    for line in fib_trie.lines() {
        let t = line.trim_start_matches(|c: char| c == ' ' || c == '|' || c == '-' || c == '+');
        if let Ok(a) = t.trim().parse::<std::net::Ipv4Addr>() {
            last = Some(a);
        } else if t.trim() == "/32 host LOCAL" {
            if let Some(a) = last.filter(|a| !a.is_loopback()) {
                let a = std::net::IpAddr::V4(a);
                if !out.contains(&a) {
                    out.push(a);
                }
            }
        }
    }
    out
}

pub fn device_names(devices: &std::collections::BTreeMap<String, crate::policy::Device>, lans: &[&crate::router::cfg::Lan], own: &str, routed: bool, own_ips: &[std::net::IpAddr], now: i64, max_age: i64) -> std::collections::HashMap<std::net::IpAddr, String> {
    device_names_with(devices, lans, own, routed, own_ips, now, max_age, &std::collections::HashMap::new())
}

#[allow(clippy::too_many_arguments)]
pub fn device_names_with(devices: &std::collections::BTreeMap<String, crate::policy::Device>, lans: &[&crate::router::cfg::Lan], own: &str, routed: bool, own_ips: &[std::net::IpAddr], now: i64, max_age: i64, leases: &std::collections::HashMap<String, (u64, std::net::Ipv4Addr, String)>) -> std::collections::HashMap<std::net::IpAddr, String> {
    use crate::dnsmod::server::host_label;
    let label = |d: &crate::policy::Device| host_label(&d.hostname).or_else(|| host_label(&d.name));
    let mut m = std::collections::HashMap::new();
    let by_mac: std::collections::HashMap<String, &crate::policy::Device> = devices.iter().map(|(k, d)| (k.to_ascii_lowercase(), d)).collect();
    let mut best: std::collections::HashMap<String, (std::net::IpAddr, (u64, i64))> = std::collections::HashMap::new();
    for (mac, (until, ip, host)) in leases {
        if *until <= now.max(0) as u64 {
            continue;
        }
        let d = by_mac.get(mac).copied();
        if d.is_some_and(|d| d.last_seen.saturating_add(max_age) < now) {
            continue;
        }
        if let Some(l) = host_label(host).or_else(|| d.and_then(label)) {
            let rank = (*until, d.map_or(0, |d| d.last_seen));
            if best.get(&l).is_none_or(|(_, r)| rank > *r) {
                best.insert(l, (std::net::IpAddr::V4(*ip), rank));
            }
        }
    }
    for (l, (ip, _)) in best {
        m.insert(ip, l);
    }
    for l in lans {
        for (mac, a) in &l.reservations {
            if let Some(n) = by_mac.get(&mac.to_ascii_lowercase()).and_then(|d| label(d)) {
                if !m.values().any(|v| *v == n) {
                    m.insert(std::net::IpAddr::V4(*a), n);
                }
            }
        }
    }
    if let Some(n) = host_label(own) {
        let lan_ips = lans.iter().filter(|_| routed).map(|l| std::net::IpAddr::V4(l.lan_ip));
        for a in lan_ips.chain(own_ips.iter().copied()) {
            m.insert(a, n.clone());
        }
    }
    m
}

#[cfg(test)]
mod names_tests {
    use super::*;

    #[test]
    fn device_names_come_from_leases_reservations_and_the_gateway() {
        let mut devs = std::collections::BTreeMap::new();
        devs.insert("aa:aa:aa:aa:aa:01".to_string(), crate::policy::Device { ip: "10.10.10.20".into(), hostname: "homeassistant".into(), ..Default::default() });
        devs.insert("aa:aa:aa:aa:aa:02".to_string(), crate::policy::Device { ip: "10.10.10.99".into(), name: "Living Room TV".into(), ..Default::default() });
        devs.insert("aa:aa:aa:aa:aa:03".to_string(), crate::policy::Device { ip: String::new(), name: "Garage NAS".into(), ..Default::default() });
        devs.insert("aa:aa:aa:aa:aa:04".to_string(), crate::policy::Device { ip: "10.10.10.40".into(), ..Default::default() });
        let mut lan = crate::router::cfg::RouterCfg::default().lan;
        lan.lan_ip = "10.10.10.3".parse().unwrap();
        lan.reservations.insert("AA:AA:AA:AA:AA:03".into(), "10.10.10.50".parse().unwrap());
        for d in devs.values_mut() {
            d.last_seen = 1_000_000;
        }
        let mut leases = std::collections::HashMap::new();
        leases.insert("aa:aa:aa:aa:aa:01".to_string(), (1_000_100u64, "10.10.10.20".parse().unwrap(), String::new()));
        leases.insert("aa:aa:aa:aa:aa:02".to_string(), (1_000_100u64, "10.10.10.99".parse().unwrap(), String::new()));
        leases.insert("aa:aa:aa:aa:aa:04".to_string(), (1_000_100u64, "10.10.10.40".parse().unwrap(), String::new()));
        let m = device_names_with(&devs, &[&lan], "foilgateway", true, &[], 1_000_000, 86400, &leases);
        let get = |a: &str| m.get(&a.parse::<std::net::IpAddr>().unwrap()).cloned();
        assert_eq!(get("10.10.10.20").as_deref(), Some("homeassistant"));
        assert_eq!(get("10.10.10.99").as_deref(), Some("living-room-tv"));
        assert_eq!(get("10.10.10.50").as_deref(), Some("garage-nas"));
        assert_eq!(get("10.10.10.3").as_deref(), Some("foilgateway"));
        assert_eq!(get("10.10.10.40"), None);
        assert_eq!(m.len(), 4);
        assert!(!device_names(&devs, &[&lan], "foilgateway", false, &[], 1_000_000, 86400).contains_key(&"10.10.10.3".parse::<std::net::IpAddr>().unwrap()));
    }

    #[test]
    fn own_addresses_win_and_stale_records_are_skipped() {
        let ip = |a: &str| a.parse::<std::net::IpAddr>().unwrap();
        let mut devs = std::collections::BTreeMap::new();
        devs.insert("aa:aa:aa:aa:aa:01".to_string(), crate::policy::Device { ip: "10.10.10.3".into(), hostname: "pihole".into(), last_seen: 1_000_000, ..Default::default() });
        devs.insert("aa:aa:aa:aa:aa:02".to_string(), crate::policy::Device { ip: "10.10.10.60".into(), hostname: "oldphone".into(), last_seen: 1_000_000 - 86401, ..Default::default() });
        devs.insert("aa:aa:aa:aa:aa:03".to_string(), crate::policy::Device { ip: "10.10.10.61".into(), hostname: "newphone".into(), last_seen: 1_000_000 - 86400, ..Default::default() });
        let lan = crate::router::cfg::RouterCfg::default().lan;
        let mut leases = std::collections::HashMap::new();
        for (mac, a) in [("aa:aa:aa:aa:aa:01", "10.10.10.3"), ("aa:aa:aa:aa:aa:02", "10.10.10.60"), ("aa:aa:aa:aa:aa:03", "10.10.10.61")] {
            leases.insert(mac.to_string(), (1_000_100u64, a.parse().unwrap(), String::new()));
        }
        let m = device_names_with(&devs, &[&lan], "foilgateway", false, &[ip("10.10.10.3")], 1_000_000, 86400, &leases);
        assert_eq!(m.get(&ip("10.10.10.3")).map(String::as_str), Some("foilgateway"), "bridge mode: own address, not the old device record");
        assert_eq!(m.get(&ip("10.10.10.60")), None, "not seen within the lease time");
        assert_eq!(m.get(&ip("10.10.10.61")).map(String::as_str), Some("newphone"));
        let fib = "Main:\n  +-- 0.0.0.0/0 3 0 5\nLocal:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 10.10.10.3\n        /32 host LOCAL\n     |-- 10.10.10.255\n        /32 link BROADCAST\n     |-- 127.0.0.1\n        /32 host LOCAL\n     |-- 10.10.10.3\n        /32 host LOCAL\n";
        assert_eq!(own_addrs(fib), vec![ip("10.10.10.3")]);
    }

    #[test]
    fn a_name_with_two_adapters_answers_only_the_newest_live_lease() {
        let ip = |a: &str| a.parse::<std::net::IpAddr>().unwrap();
        let now = 1_796_950_801i64;
        let mut devs = std::collections::BTreeMap::new();
        devs.insert("98:43:fa:92:32:2c".to_string(), crate::policy::Device { ip: "10.10.10.43".into(), hostname: "Tony-Carbon".into(), last_seen: now - 12261, ..Default::default() });
        devs.insert("50:1a:c5:ff:2b:10".to_string(), crate::policy::Device { ip: "10.10.10.66".into(), hostname: "Tony-Carbon".into(), last_seen: now - 461, ..Default::default() });
        devs.insert("aa:aa:aa:aa:aa:09".to_string(), crate::policy::Device { ip: "10.10.10.77".into(), hostname: "gone-laptop".into(), last_seen: now - 60, ..Default::default() });
        devs.insert("aa:aa:aa:aa:aa:0a".to_string(), crate::policy::Device { ip: "10.10.10.88".into(), hostname: "static-nas".into(), last_seen: now - 60, ..Default::default() });
        let lan = crate::router::cfg::RouterCfg::default().lan;
        let mut leases = std::collections::HashMap::new();
        let v4 = |a: &str| a.parse::<std::net::Ipv4Addr>().unwrap();
        leases.insert("98:43:fa:92:32:2c".to_string(), ((now + 3242) as u64, v4("10.10.10.43"), String::new()));
        leases.insert("50:1a:c5:ff:2b:10".to_string(), ((now + 13918) as u64, v4("10.10.10.66"), String::new()));
        leases.insert("aa:aa:aa:aa:aa:09".to_string(), ((now - 1) as u64, v4("10.10.10.77"), String::new()));
        let m = device_names_with(&devs, &[&lan], "", false, &[], now, 86400, &leases);
        assert_eq!(crate::dnsmod::server::device_ips(&m, "tony-carbon"), vec![ip("10.10.10.66")]);
        assert_eq!(crate::dnsmod::server::device_ips(&m, "Tony-Carbon.lan"), vec![ip("10.10.10.66")]);
        assert!(!m.contains_key(&ip("10.10.10.43")), "the older adapter's address is not answered");
        assert!(crate::dnsmod::server::device_ips(&m, "gone-laptop").is_empty(), "an expired lease is never answered");
        assert!(crate::dnsmod::server::device_ips(&m, "static-nas").is_empty(), "a device with no lease is not answered");
        assert_eq!(m.values().filter(|v| v.as_str() == "tony-carbon").count(), 1, "one A record per name");
        leases.insert("50:1a:c5:ff:2b:10".to_string(), ((now - 5) as u64, v4("10.10.10.66"), String::new()));
        let m = device_names_with(&devs, &[&lan], "", false, &[], now, 86400, &leases);
        assert_eq!(crate::dnsmod::server::device_ips(&m, "tony-carbon"), vec![ip("10.10.10.43")], "falls back to the other live lease");
        let m = device_names(&devs, &[&lan], "", false, &[], now, 86400);
        assert!(crate::dnsmod::server::device_ips(&m, "tony-carbon").is_empty(), "without lease data no device name is answered");
    }

    #[test]
    fn a_host_that_moves_mac_or_address_answers_only_its_new_lease() {
        let ip = |a: &str| a.parse::<std::net::IpAddr>().unwrap();
        let v4 = |a: &str| a.parse::<std::net::Ipv4Addr>().unwrap();
        let now = 1_796_950_801i64;
        let lan = crate::router::cfg::RouterCfg::default().lan;
        let mut devs = std::collections::BTreeMap::new();
        devs.insert("98:43:fa:92:32:2c".to_string(), crate::policy::Device { ip: "10.10.10.43".into(), hostname: "Tony-Carbon".into(), last_seen: now - 30, ..Default::default() });
        let mut leases = std::collections::HashMap::new();
        leases.insert("98:43:fa:92:32:2c".to_string(), ((now + 3600) as u64, v4("10.10.10.43"), String::new()));
        let m = device_names_with(&devs, &[&lan], "", false, &[], now, 86400, &leases);
        assert_eq!(crate::dnsmod::server::device_ips(&m, "tony-carbon"), vec![ip("10.10.10.43")], "on Wi-Fi");
        devs.insert("50:1a:c5:ff:2b:10".to_string(), crate::policy::Device { ip: "10.10.10.66".into(), hostname: "Tony-Carbon".into(), last_seen: now, ..Default::default() });
        leases.insert("50:1a:c5:ff:2b:10".to_string(), ((now + 86400) as u64, v4("10.10.10.66"), String::new()));
        let m = device_names_with(&devs, &[&lan], "", false, &[], now, 86400, &leases);
        assert_eq!(crate::dnsmod::server::device_ips(&m, "tony-carbon"), vec![ip("10.10.10.66")], "moved to the wired adapter: the new lease wins");
        assert!(!m.contains_key(&ip("10.10.10.43")), "the old Wi-Fi mapping is dropped while its lease is still live");
        leases.insert("50:1a:c5:ff:2b:10".to_string(), ((now + 86400) as u64, v4("10.10.10.70"), String::new()));
        let m = device_names_with(&devs, &[&lan], "", false, &[], now, 86400, &leases);
        assert_eq!(crate::dnsmod::server::device_ips(&m, "tony-carbon"), vec![ip("10.10.10.70")], "same MAC, new address: the lease address is answered");
        assert!(!m.contains_key(&ip("10.10.10.66")), "the old address is dropped");
    }

    #[test]
    fn hostile_lease_hostnames_only_ever_become_safe_dns_labels() {
        let v4 = |a: &str| a.parse::<std::net::Ipv4Addr>().unwrap();
        let now = 1_796_950_801i64;
        let lan = crate::router::cfg::RouterCfg::default().lan;
        let devs = std::collections::BTreeMap::new();
        let hostile = ["<script>alert(1)</script>", "\"onmouseover=\"alert('x')", "a\nb\r\nc", "nul\0host\0", "\u{202e}exe.txt", "\x1b[31m;rm -rf /`id`", &"z".repeat(400), "<>\"'\0\n"];
        let mut leases = std::collections::HashMap::new();
        for (n, h) in hostile.iter().enumerate() {
            leases.insert(format!("aa:bb:cc:dd:ee:{n:02x}"), ((now + 3600) as u64, v4(&format!("192.168.50.{}", 110 + n)), h.to_string()));
        }
        let m = device_names_with(&devs, &[&lan], "", true, &[], now, 86400, &leases);
        assert!(!m.is_empty());
        for l in m.values() {
            assert!(!l.is_empty() && l.len() <= 63, "{l:?}");
            assert!(l.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'), "{l:?}");
            assert!(!l.starts_with('-') && !l.ends_with('-'), "{l:?}");
        }
        assert_eq!(crate::dnsmod::server::device_ips(&m, "script-alert-1-script"), vec![std::net::IpAddr::V4(v4("192.168.50.110"))]);
        assert_eq!(crate::dnsmod::server::device_ips(&m, "nul-host"), vec![std::net::IpAddr::V4(v4("192.168.50.113"))]);
        assert!(!m.contains_key(&std::net::IpAddr::V4(v4("192.168.50.117"))), "a hostname with no letters or digits gets no name");
    }

    #[test]
    fn router_mode_names_come_from_the_dhcp_hostname_in_the_lease() {
        let ip = |a: &str| a.parse::<std::net::IpAddr>().unwrap();
        let v4 = |a: &str| a.parse::<std::net::Ipv4Addr>().unwrap();
        let now = 1_796_950_801i64;
        let lan = crate::router::cfg::RouterCfg::default().lan;
        let mut devs = std::collections::BTreeMap::new();
        devs.insert("98:43:fa:92:32:2c".to_string(), crate::policy::Device { ip: "192.168.50.100".into(), last_seen: now - 30, ..Default::default() });
        let mut leases = std::collections::HashMap::new();
        leases.insert("98:43:fa:92:32:2c".to_string(), ((now + 3600) as u64, v4("192.168.50.100"), "Tony-Carbon".to_string()));
        let m = device_names_with(&devs, &[&lan], "", true, &[], now, 86400, &leases);
        assert_eq!(crate::dnsmod::server::device_ips(&m, "tony-carbon"), vec![ip("192.168.50.100")], "a device with no hostname of its own is named by its lease");
        leases.insert("02:1a:c5:ff:2b:10".to_string(), ((now + 7200) as u64, v4("192.168.50.101"), "Tony-Carbon".to_string()));
        let m = device_names_with(&devs, &[&lan], "", true, &[], now, 86400, &leases);
        assert_eq!(crate::dnsmod::server::device_ips(&m, "tony-carbon"), vec![ip("192.168.50.101")], "a MAC the device list has not seen yet still answers from its lease, newest wins");
        assert!(!m.contains_key(&ip("192.168.50.100")));
        leases.insert("aa:aa:aa:aa:aa:0b".to_string(), ((now + 7200) as u64, v4("192.168.50.102"), String::new()));
        let m = device_names_with(&devs, &[&lan], "", true, &[], now, 86400, &leases);
        assert!(!m.contains_key(&ip("192.168.50.102")), "no hostname anywhere: no name");
    }

    #[test]
    fn the_lease_files_are_read_once_per_poll_tick_not_once_per_job() {
        let t = Instant::now();
        assert!(leases_reusable(t, t + Duration::from_millis(10)));
        assert!(!leases_reusable(t, t + Duration::from_millis(1000)));
        assert!(!leases_reusable(t, t + Duration::from_secs(2)));
        assert!(!leases_reusable(t + Duration::from_secs(1), t));
    }
}

