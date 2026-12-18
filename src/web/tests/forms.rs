use super::*;

#[test]
#[ignore]
fn scale() {
    use std::time::Instant;
    let dir = std::env::temp_dir().join(format!("fg-scale-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mac = |n: usize| format!("02:00:00:00:{:02x}:{:02x}", n / 256, n % 256);
    let ip = |n: usize| format!("10.10.{}.{}", 10 + n / 250, 1 + n % 250);
    let mut pol = Policy::default();
    for n in 0..500 {
        let d = crate::policy::Device { name: if n % 3 == 0 { format!("Laptop {n}") } else { String::new() }, ip: ip(n), vendor: "Raspberry Pi".into(), first_seen: 1, last_seen: now() - (n as i64 % 600), new: n % 50 == 0, ..Default::default() };
        pol.devices.insert(mac(n), d);
        if n % 5 == 0 {
            pol.inbound.push(crate::policy::InPort { proto: "tcp".into(), port: 8000 + (n % 40) as u16, mac: mac(n), on: true, own: true, ..Default::default() });
        }
    }
    for p in 0..60u16 {
        pol.inbound.push(crate::policy::InPort { proto: "tcp".into(), port: 8000 + p, on: p % 2 == 0, lan_off: p % 3 == 0, hits: 3, ..Default::default() });
    }
    std::fs::write(dir.join("policy.json"), serde_json::to_string(&pol).unwrap()).unwrap();
    let mut ct = String::new();
    for n in 0..5000 {
        let d = n % 500;
        ct += &format!("ipv4     2 tcp      6 431999 ESTABLISHED src={} dst=93.184.{}.{} sport={} dport=443 packets=10 bytes={} src=93.184.{}.{} dst={} sport=443 dport={} packets=12 bytes={} [ASSURED] mark=0 use=1\n", ip(d), n % 200, n % 250, 30000 + n, 1000 + n, n % 200, n % 250, ip(d), 30000 + n, 5000 + n);
    }
    std::fs::write(dir.join("conntrack"), ct).unwrap();
    std::fs::write(dir.join("gateway.conf"), "mode=bridge\nlan=eth1\nwan=eth0\nsafety_hosts=10.10.10.42\nadmin_port=8443\n").unwrap();
    std::env::set_var("FOILGW_STATE", &dir);
    std::env::set_var("FOILGW_CONNTRACK", dir.join("conntrack"));
    let conf = dir.join("gateway.conf").display().to_string();
    let app = Arc::new(App::open(&conf));
    let t = Instant::now();
    for n in 0..20000 {
        app.log.note("block", &format!("{} tried tcp {} from 1.2.{}.{}", ip(n % 500), 8000 + n % 90, n % 200, n % 250));
    }
    eprintln!("20000 log lines written in {:?}", t.elapsed());
    let req = |q: &[(&str, &str)]| Req { method: "GET".into(), path: "/".into(), query: q.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect(), headers: HashMap::new(), body: vec![], ip: "10.10.10.42".into(), local: String::new(), local_port: 8443 };
    let time = |what: &str, f: &dyn Fn() -> usize| {
        f();
        let t = Instant::now();
        let mut size = 0;
        for _ in 0..10 {
            size = f();
        }
        eprintln!("{what:<34} {:>8.2} ms  (size {size})", t.elapsed().as_secs_f64() * 100.0);
        let rss = || std::fs::read_to_string("/proc/self/status").unwrap_or_default().lines().find(|l| l.starts_with("VmRSS")).unwrap_or("").split_whitespace().nth(1).unwrap_or("0").parse::<u64>().unwrap_or(0);
        let before = rss();
        for _ in 0..std::env::var("SOAK_RUNS").ok().and_then(|v| v.parse().ok()).unwrap_or(0) {
            f();
        }
        eprintln!("{:<34} rss {} -> {} kB", "", before, rss());
    };
    let len = |v: Value| v.to_string().len();
    time("poll_traffic (5000 conntrack)", &|| { app.poll_traffic(); 0 });
    time("net::connections parse", &|| net::connections().len());
    time("/api/dashboard", &|| len(dashboard(&app, "t")));
    time("/api/devices first 100", &|| len(devices(&app, "t", &req(&[]))));
    time("/api/devices q=laptop sort=traffic", &|| len(devices(&app, "t", &req(&[("q", "laptop"), ("sort", "traffic")]))));
    time("/api/ports global", &|| len(ports(&app, "t", &req(&[("tab", "global")]))));
    time("/api/ports per device", &|| len(ports(&app, "t", &req(&[("tab", "devices")]))));
    time("/api/log first 200", &|| app.log.page("", "", 0, i64::MAX, "new", 0, 200).1 as usize);
    time("/api/log search", &|| app.log.page("block", "10.10.10.7 ", 0, i64::MAX, "count", 0, 200).1 as usize);
    let cfg = Config::load(&conf).unwrap();
    time("nft ruleset build", &|| app.ruleset(&cfg).len());
    let _ = std::fs::remove_dir_all(&dir);
}



#[test]
fn risky_ports_say_why() {
    assert!(port_risk("tcp", 3389).unwrap().starts_with("Not recommended"));
    assert!(port_risk("tcp", 445).is_some());
    assert!(port_risk("udp", 1900).is_some());
    assert!(port_risk("tcp", 443).is_none());
    assert_eq!(port_name("tcp", 3389), "Remote Desktop");
}

#[test]
fn stamps_and_query() {
    assert_eq!(stamp(0), "1970-01-01 00:00:00");
    assert_eq!(stamp(1_793_586_896), "2026-11-02 02:34:56");
    assert_eq!(unescape("a%20b+c%2F"), "a b c/");
    assert_eq!(unescape("100%"), "100%");
}

#[test]
fn dates_masks_and_fixed_addresses() {
    assert_eq!(day_start("2026-11-02", 0), Some(1_793_577_600));
    assert_eq!(day_start("2026-11-02", -8 * 3600), Some(1_793_577_600 + 8 * 3600));
    assert_eq!(day_start("nope", 0), None);
    assert_eq!((prefix_of("255.255.255.0"), prefix_of("24"), prefix_of("255.0.255.0")), (Some(24), Some(24), None));
    let f = fixed_from(&json!({"ip": "10.10.10.5", "mask": "255.255.255.0", "gateway": "10.10.10.1", "dns": "10.10.10.1, 9.9.9.9"})).unwrap();
    assert_eq!((f.cidr(), f.dns.len()), ("10.10.10.5/24".into(), 2));
    assert!(fixed_from(&json!({"ip": "10.10.10.5", "mask": "255.255.255.0", "gateway": "10.10.11.1"})).is_err());
    let old = build_cfg(&json!({"lan": "eth3", "wan": "eth0", "safety": false}), None).unwrap();
    let mut with = old.clone();
    with.fixed = Some(f);
    assert!(build_cfg(&json!({"admin_port": 9000}), Some(&with)).unwrap().fixed.is_some());
}

#[test]
fn config_from_form() {
    let b = json!({"lan": "eth3", "wan": "eth0", "safety_hosts": "10.10.10.42", "admin_port": 9443});
    let c = build_cfg(&b, None).unwrap();
    assert_eq!(c.safety_ports, vec![22, 9443]);
    assert!(build_cfg(&json!({"lan": "eth3", "wan": "eth3", "safety_hosts": "10.0.0.1"}), None).is_err());
    assert!(build_cfg(&json!({"lan": "eth3", "wan": "eth0", "safety_hosts": "nope"}), None).is_err());
    let v6 = build_cfg(&json!({"lan": "eth3", "wan": "eth0", "safety_hosts": "10.0.0.1, 2001:db8::1"}), None).unwrap();
    assert_eq!(v6.safety_hosts.len(), 2, "IPv6 safety hosts can be saved from the page (A-27)");
    let c2 = build_cfg(&json!({"admin_port": 8444}), Some(&c)).unwrap();
    assert_eq!((c2.lan.clone(), c2.admin_port), (vec!["eth3".to_string()], 8444));
    let c3 = build_cfg(&json!({"lan": ["eth0", "eth1"], "wan": "eth3", "safety": false}), None).unwrap();
    assert_eq!(c3.lan, vec!["eth0", "eth1"]);
    assert!(build_cfg(&json!({"lan": ["eth0", "eth3"], "wan": "eth3", "safety": false}), None).is_err());
}

#[test]
fn a_settings_change_keeps_router_mode_and_wan2() {
    let mut r = build_cfg(&json!({"lan": "eth3", "wan": "eth2", "safety": false}), None).unwrap();
    r.mode = crate::config::NetMode::Router;
    r.wan2 = "eth1".into();
    let c = build_cfg(&json!({"action": "ssh_from_wan", "ssh_from_wan": true}), Some(&r)).unwrap();
    assert_eq!((c.mode, c.wan2.as_str(), c.ssh_from_wan), (crate::config::NetMode::Router, "eth1", Some(true)));
    assert_eq!(build_cfg(&json!({"admin_from": "lan"}), Some(&r)).unwrap().mode, crate::config::NetMode::Router);
    assert_eq!(build_cfg(&json!({"action": "ports", "lan": "eth3", "wan": "eth2", "wan2": ""}), Some(&r)).unwrap().wan2, "");
    assert!(build_cfg(&json!({"action": "ports", "lan": "eth3", "wan": "eth2", "wan2": "eth3"}), Some(&r)).is_err());
}

#[test]
fn facing_the_internet_starts_with_the_page_and_ssh_local_only() {
    let c = build_cfg(&json!({"lan": "eth3", "wan": "eth0", "safety": false, "placement": "internet_switch"}), None).unwrap();
    assert!(!c.admin_from_wan);
    let r = build_cfg(&json!({"lan": "eth3", "wan": "eth0", "safety": false}), None).unwrap();
    assert!(r.admin_from_wan);
    assert!(!build_cfg(&json!({"placement": "internet_switch"}), Some(&r)).unwrap().admin_from_wan);
    let both = build_cfg(&json!({"admin_from": "both"}), Some(&c)).unwrap();
    assert!(both.admin_from_wan);
    assert!(build_cfg(&json!({"admin_port": 9000}), Some(&both)).unwrap().admin_from_wan, "an owner's choice is kept");
}

#[test]
fn a_device_setting_that_differs_from_the_global_one_is_flagged() {
    let (text, warn) = own_note(Some("block_wan"), Some("block_both")).unwrap();
    assert!(warn);
    assert_eq!(text, "This device's own setting (Block Incoming) is used instead of the Global setting (Block Both).");
    let (text, warn) = own_note(Some("block_both"), Some("block_both")).unwrap();
    assert!(!warn);
    assert!(text.contains("(Block Both)"));
    assert!(own_note(None, Some("allow")).is_none());
    assert!(own_note(Some("allow"), None).is_none());
}
