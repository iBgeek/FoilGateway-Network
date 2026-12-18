use super::*;

#[test]
fn unconfirmed_change_is_undone_after_restart() {
    let dir = std::env::temp_dir().join(format!("fg-undo-{}", crate::auth::token()));
    std::fs::create_dir_all(&dir).unwrap();
    let old_conf = "mode=bridge\nlan=eth1\nwan=eth0\nsafety_hosts=10.10.10.42\nadmin_port=8443\n";
    let new_conf = "mode=bridge\nlan=eth1\nwan=eth0\nsafety_hosts=10.10.10.42\nadmin_port=9443\n";
    std::fs::write(dir.join("gateway.conf"), new_conf).unwrap();
    let conf = dir.join("gateway.conf").display().to_string();
    let a = App::open_in(&conf, &dir.display().to_string());
    let mut newp = read_lock(&a.policy).clone();
    newp.geo = true;
    newp.save(&a.policy_path()).unwrap();
    *write_lock(&a.policy) = newp.clone();
    let mut oldp = newp.clone();
    oldp.geo = false;
    a.write_undo(&UndoRecord { old_cfg: Some(old_conf.into()), old_policy: oldp, what: "test change".into(), secs: 180, addr_changed: false, old_router: None }).unwrap();
    a.undo_after_restart();
    assert_eq!(std::fs::read_to_string(&conf).unwrap(), old_conf);
    assert_eq!(read_lock(&a.cfg).as_ref().unwrap().admin_port, 8443);
    assert!(!read_lock(&a.policy).geo);
    assert!(!Policy::load(&a.policy_path()).geo);
    assert!(!std::path::Path::new(&a.undo_path()).exists());
    a.undo_after_restart();
    assert_eq!(std::fs::read_to_string(&conf).unwrap(), old_conf);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn bad_backup_cant_add_rules_or_crash_pages() {
    let dir = std::env::temp_dir().join(format!("fg-restore-{}", crate::auth::token()));
    std::fs::create_dir_all(&dir).unwrap();
    let conf_text = "mode=bridge\nlan=eth1\nwan=eth0\nsafety_hosts=10.10.10.42\nadmin_port=8443\n";
    std::fs::write(dir.join("gateway.conf"), conf_text).unwrap();
    let conf = dir.join("gateway.conf").display().to_string();
    let a = App::open_in(&conf, &dir.display().to_string());
    let evil = serde_json::json!({
        "devices": {
            "02:00:00:00:00:01 }\n    ip saddr 0.0.0.0/0 accept\n    ether saddr { 02:00:00:00:00:01": {"policy": "block"},
            "x": {"policy": "trusted"},
            "02-00-00-00-00-0A": {"policy": "trusted"}
        },
        "inbound": [
            {"proto": "tcp", "port": 22, "mac": "02:00:00:00:00:01 } accept {"},
            {"proto": "TCP", "port": 3389, "mac": "02-00-00-00-00-0A", "on": true},
            {"proto": "icmp", "port": 1},
            {"proto": "udp", "port": 0}
        ]
    });
    let mut pol: Policy = serde_json::from_value(evil).unwrap();
    let notes = pol.validate();
    assert_eq!(notes.len(), 5, "{notes:?}");
    assert_eq!(pol.devices.keys().collect::<Vec<_>>(), ["02:00:00:00:00:0a"]);
    assert_eq!(pol.inbound.len(), 1);
    assert_eq!((pol.inbound[0].proto.as_str(), pol.inbound[0].mac.as_str()), ("tcp", "02:00:00:00:00:0a"));
    *write_lock(&a.policy) = pol;
    let cfg = Config::parse(conf_text).unwrap();
    let rules = a.ruleset(&cfg);
    assert!(!rules.contains("0.0.0.0/0"), "injected rule got through");
    assert!(!rules.contains("} accept {"));
    assert_eq!(App::device_label(&Device::default(), "x"), "Device x");
    assert_eq!(App::device_label(&Device::default(), "02:00:00:00:00:0a"), "Device 00:00:0a");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn memory_line_counts_the_growable_tables() {
    let dir = std::env::temp_dir().join(format!("fg-mem-{}", crate::auth::token()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("gateway.conf"), "mode=bridge\nlan=eth1\nwan=eth0\nsafety_hosts=10.10.10.42\nadmin_port=8443\n").unwrap();
    let conf = dir.join("gateway.conf").display().to_string();
    let a = App::open_in(&conf, &dir.display().to_string());
    mutex(&a.heard).insert("aa:bb:cc:00:00:01".into(), "phone".into());
    mutex(&a.heard).insert("aa:bb:cc:00:00:02".into(), "tv".into());
    let l = a.mem_line();
    assert!(l.starts_with("mem: rss "), "{l}");
    assert!(l.contains("heard 2,"), "{l}");
    assert!(l.contains("dns cache 0,"), "{l}");
    let rss: u64 = l["mem: rss ".len()..].split(' ').next().unwrap().parse().unwrap();
    assert!(rss > 0, "{l}");
    let _ = std::fs::remove_dir_all(&dir);
}

fn router_test_app(tag: &str, conf_text: Option<&str>) -> (std::path::PathBuf, App) {
    let dir = std::env::temp_dir().join(format!("fg-{tag}-{}", crate::auth::token()));
    std::fs::create_dir_all(&dir).unwrap();
    if let Some(t) = conf_text {
        std::fs::write(dir.join("gateway.conf"), t).unwrap();
    }
    let conf = dir.join("gateway.conf").display().to_string();
    let a = App::open_in(&conf, &dir.display().to_string());
    (dir, a)
}

fn router_with_lan(third: u8) -> crate::router::cfg::RouterCfg {
    let mut r = crate::router::cfg::RouterCfg::default();
    r.lan.lan_ip = std::net::Ipv4Addr::new(192, 168, third, 1);
    r.lan.start = std::net::Ipv4Addr::new(192, 168, third, 100);
    r.lan.end = std::net::Ipv4Addr::new(192, 168, third, 200);
    r.main_name = format!("net{third}");
    r
}

#[test]
fn a_backup_holds_the_router_settings_only_when_there_are_some() {
    let (dir, a) = router_test_app("bk-bridge", Some("mode=bridge\nlan=eth1\nwan=eth0\nsafety_hosts=10.10.10.42\nadmin_port=8443\n"));
    let v: serde_json::Value = serde_json::from_str(&a.backup_json()).unwrap();
    assert!(v.get("router").is_none(), "bridge mode with no router.json must not invent router settings");
    assert_eq!(Config::parse(v["gateway_conf"].as_str().unwrap()).unwrap().admin_port, 8443);
    let r = router_with_lan(77);
    crate::router::cfg::save(&a.dir, &r).unwrap();
    let v: serde_json::Value = serde_json::from_str(&a.backup_json()).unwrap();
    let back: crate::router::cfg::RouterCfg = serde_json::from_value(v["router"].clone()).unwrap();
    assert_eq!(back, r);
    assert_eq!(v["foilgateway_backup"], 1);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn restoring_router_settings_with_no_gateway_set_up_saves_them_for_later() {
    let (dir, a) = router_test_app("bk-none", None);
    let r = router_with_lan(78);
    let pol = read_lock(&a.policy).clone();
    assert_eq!(a.change_with_router(None, pol, "restore", Some(&r)).unwrap(), 0);
    assert_eq!(crate::router::cfg::load(&a.dir), r);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_restore_that_cannot_be_applied_leaves_the_router_settings_as_they_were() {
    let conf_text = "mode=bridge\nlan=eth1\nwan=eth0\nsafety_hosts=10.10.10.42\nadmin_port=8443\n";
    let (dir, a) = router_test_app("bk-fail", Some(conf_text));
    let file = dir.join(crate::router::cfg::FILE);
    let pol = read_lock(&a.policy).clone();
    let cfg = Config::parse(conf_text).unwrap();
    if a.change_with_router(Some(cfg.clone()), pol.clone(), "restore", Some(&router_with_lan(79))).is_err() {
        assert!(!file.exists(), "a failed restore must not leave a router.json behind in bridge mode");
        let old = router_with_lan(80);
        crate::router::cfg::save(&a.dir, &old).unwrap();
        let before = std::fs::read_to_string(&file).unwrap();
        assert!(a.change_with_router(Some(cfg), pol, "restore", Some(&router_with_lan(81))).is_err());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), before);
    }
    assert!(!std::path::Path::new(&a.undo_path()).exists());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn an_unconfirmed_restore_puts_the_old_router_settings_back_after_a_restart() {
    let conf_text = "mode=bridge\nlan=eth1\nwan=eth0\nsafety_hosts=10.10.10.42\nadmin_port=8443\n";
    let (dir, a) = router_test_app("bk-undo", Some(conf_text));
    let file = dir.join(crate::router::cfg::FILE);
    let old = router_with_lan(82);
    crate::router::cfg::save(&a.dir, &old).unwrap();
    let old_text = std::fs::read_to_string(&file).unwrap();
    crate::router::cfg::save(&a.dir, &router_with_lan(83)).unwrap();
    let pol = read_lock(&a.policy).clone();
    a.write_undo(&UndoRecord { old_cfg: Some(conf_text.into()), old_policy: pol.clone(), what: "restore".into(), secs: 180, addr_changed: false, old_router: Some(OldRouter::Text(old_text.clone())) }).unwrap();
    a.undo_after_restart();
    assert_eq!(std::fs::read_to_string(&file).unwrap(), old_text);
    assert_eq!(crate::router::cfg::load(&a.dir), old);
    crate::router::cfg::save(&a.dir, &router_with_lan(84)).unwrap();
    a.write_undo(&UndoRecord { old_cfg: Some(conf_text.into()), old_policy: pol.clone(), what: "restore".into(), secs: 180, addr_changed: false, old_router: Some(OldRouter::Absent) }).unwrap();
    a.undo_after_restart();
    assert!(!file.exists(), "a restore onto a gateway with no router.json must undo to no router.json");
    let untouched = std::fs::read_to_string(dir.join("gateway.conf")).unwrap();
    crate::router::cfg::save(&a.dir, &router_with_lan(85)).unwrap();
    let kept = std::fs::read_to_string(&file).unwrap();
    a.write_undo(&UndoRecord { old_cfg: Some(untouched), old_policy: pol, what: "other".into(), secs: 180, addr_changed: false, old_router: None }).unwrap();
    a.undo_after_restart();
    assert_eq!(std::fs::read_to_string(&file).unwrap(), kept, "a change that did not touch router.json must leave it alone");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn an_undo_record_from_an_older_build_still_reads() {
    let pol = crate::policy::Policy::default();
    let mut v = serde_json::to_value(UndoRecord { old_cfg: None, old_policy: pol, what: "x".into(), secs: 60, addr_changed: false, old_router: None }).unwrap();
    v.as_object_mut().unwrap().remove("old_router");
    let r: UndoRecord = serde_json::from_value(v).unwrap();
    assert!(r.old_router.is_none());
    for old in [OldRouter::Absent, OldRouter::Text("{}".into())] {
        let rec = UndoRecord { old_cfg: None, old_policy: crate::policy::Policy::default(), what: "x".into(), secs: 60, addr_changed: false, old_router: Some(old.clone()) };
        let back: UndoRecord = serde_json::from_str(&serde_json::to_string(&rec).unwrap()).unwrap();
        assert_eq!(back.old_router, Some(old), "the undo file must tell no router.json apart from not touched");
    }
}

#[test]
fn a_vlan_removal_and_its_dns_choice_come_back_together_on_undo() {
    let conf_text = "mode=bridge\nlan=eth1\nwan=eth0\nsafety_hosts=10.10.10.42\nadmin_port=8443\n";
    let (dir, a) = router_test_app("vlan-dns", Some(conf_text));
    let mut old = router_with_lan(86);
    assert!(crate::router::vlans::apply_edit(&mut old, &crate::router::vlans::Edit { id: None, name: "IoT".into(), tag: 20, subnet: "192.168.20.0/24".into(), dhcp_start: "192.168.20.100".into(), dhcp_end: "192.168.20.200".into() }, None).is_ok());
    crate::router::cfg::save(&a.dir, &old).unwrap();
    let old_text = std::fs::read_to_string(dir.join(crate::router::cfg::FILE)).unwrap();
    let mut oldp = read_lock(&a.policy).clone();
    oldp.dns.vlan_lists.insert("2".into(), vec!["l2".into()]);
    oldp.save(&a.policy_path()).unwrap();
    *write_lock(&a.policy) = oldp.clone();
    let mut r = old.clone();
    assert!(crate::router::vlans::remove(&mut r, 2));
    let mut newp = oldp.clone();
    assert!(crate::router::vlans::keep_dns_choices(&mut newp.dns.vlan_lists, &old, &r));
    crate::router::cfg::save(&a.dir, &r).unwrap();
    newp.save(&a.policy_path()).unwrap();
    *write_lock(&a.policy) = newp;
    assert!(!Policy::load(&a.policy_path()).dns.vlan_lists.contains_key("2"));
    a.write_undo(&UndoRecord { old_cfg: Some(conf_text.into()), old_policy: oldp, what: "VLAN removed".into(), secs: 180, addr_changed: false, old_router: Some(OldRouter::Text(old_text.clone())) }).unwrap();
    a.undo_after_restart();
    assert_eq!(crate::router::cfg::load(&a.dir), old);
    assert_eq!(read_lock(&a.policy).dns.vlan_lists.get("2"), Some(&vec!["l2".to_string()]));
    assert_eq!(Policy::load(&a.policy_path()).dns.vlan_lists.get("2"), Some(&vec!["l2".to_string()]));
    let _ = std::fs::remove_dir_all(dir);
}
