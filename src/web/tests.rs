#[test]
fn a_strict_outbound_block_can_be_allowed_by_address() {
    let pol = crate::policy::Policy::default();
    assert_eq!(allow_action(&pol, "strict", "tcp", 5000)["allow"], "Allow This Address");
}

use super::*;

#[test]
#[ignore]
fn lab_storage_page() {
    let dir = std::env::temp_dir().join(format!("fgw-stor-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("gateway.conf"), "mode=bridge\nlan=eth1\nwan=eth0\nsafety_hosts=10.10.10.42\nadmin_port=8443\n").unwrap();
    std::env::set_var("FOILGW_STATE", &dir);
    let app = Arc::new(App::open(&dir.join("gateway.conf").display().to_string()));
    let dev = std::env::var("FGW_LAB_DEV").unwrap();
    let v = || storage_view(&app);
    let act = |b: Value| { let r = storage_action(&app, b, "lab"); (r.status, String::from_utf8_lossy(&r.body).to_string()) };
    let wait = |f: &dyn Fn(&Value) -> bool, secs: u64| { for _ in 0..secs * 4 { let x = v(); if f(&x) { return x; } std::thread::sleep(std::time::Duration::from_millis(250)); } v() };
    let lab = |k: &str, x: &dyn std::fmt::Display| println!("LAB {k} {x}");
    lab("off_state", &v()["state"]);
    lab("off_logs", &v()["dest"]["logs"]);
    act(json!({"action": "on"}));
    let x = v();
    lab("choose_state", &x["state"]);
    let id = format!("dev:{dev}");
    lab("blank_listed", &x["drives"].as_array().unwrap().iter().any(|d| d["uuid"] == id.as_str()));
    lab("blank_use_refused", &(act(json!({"action": "use", "uuid": id})).0 == 400));
    act(json!({"action": "format", "uuid": id}));
    lab("formatting_seen", &v()["state"]);
    let pcts = std::sync::Arc::new(std::sync::Mutex::new(Vec::<i64>::new()));
    for _ in 0..400 { let x = v(); if x["state"] != "formatting" { break; } if let Some(p) = x["format"]["pct"].as_i64() { mutex(&pcts).push(p); } std::thread::sleep(std::time::Duration::from_millis(25)); }
    let pv = mutex(&pcts).clone();
    lab("format_pct_seen", &!pv.is_empty());
    lab("format_pct_rises", &pv.windows(2).all(|w| w[0] <= w[1]));
    lab("format_pct_in_range", &pv.iter().all(|p| (0..=100).contains(p)));
    let x = wait(&|x| x["state"] == "in_use" && x["dest"]["logs"] == "drive", 60);
    lab("in_use_state", &x["state"]);
    lab("in_use_logs", &x["dest"]["logs"]);
    lab("in_use_backups", &x["dest"]["backups"]);
    lab("drive_fs", &x["drive"]["fs"]);
    lab("reserve_set", &(x["drive"]["reserve"].as_u64().unwrap_or(0) > 0));
    lab("space", &x["space"]);
    lab("log_on_drive", &std::path::Path::new("/run/foilgw-drive/foilgw/logs/capture.db").exists());
    app.log.note("alert", "lab line on the drive");
    lab("weekly_two_days_refused", &(act(json!({"action": "schedule", "on": true, "every": "weekly", "days": [1, 2], "time": "03:00", "keep": 2})).0 == 400));
    lab("schedule_saved", &(act(json!({"action": "schedule", "on": true, "every": "custom", "days": [1, 4], "time": "03:00", "keep": 2})).0 == 200));
    let x = v();
    lab("schedule_next", &x["schedule"]["next"].is_i64());
    lab("schedule_keep", &x["schedule"]["keep"]);
    let mut rc = crate::router::cfg::RouterCfg::default();
    rc.lan.lan_ip = std::net::Ipv4Addr::new(192, 168, 77, 1);
    rc.lan.start = std::net::Ipv4Addr::new(192, 168, 77, 100);
    rc.lan.end = std::net::Ipv4Addr::new(192, 168, 77, 200);
    rc.main_name = "LabLAN".into();
    rc.wan.mtu = 1440;
    crate::router::cfg::save(&dir.display().to_string(), &rc).unwrap();
    act(json!({"action": "backup_now"}));
    let x = wait(&|x| x["backups"]["list"].as_array().map(|l| l.len()).unwrap_or(0) == 1 && x["backups"]["running"] == false, 20);
    lab("backup_listed", &x["backups"]["list"].as_array().unwrap().len());
    lab("backup_kind", &x["backups"]["list"][0]["kind"]);
    lab("backup_last_ok", &x["backups"]["last"]["ok"]);
    let bid = x["backups"]["list"][0]["id"].as_str().unwrap_or("").to_string();
    let mut changed = rc.clone();
    changed.lan.lan_ip = std::net::Ipv4Addr::new(192, 168, 99, 1);
    changed.lan.start = std::net::Ipv4Addr::new(192, 168, 99, 100);
    changed.lan.end = std::net::Ipv4Addr::new(192, 168, 99, 200);
    changed.main_name = "Changed".into();
    changed.wan.mtu = 0;
    crate::router::cfg::save(&dir.display().to_string(), &changed).unwrap();
    lab("bad_restore_refused", &(act(json!({"action": "restore", "id": "../../etc/passwd"})).0 == 400));
    act(json!({"action": "restore", "id": bid}));
    let x = v();
    let restored = crate::router::cfg::load(&dir.display().to_string());
    lab("router_backup_restored", &(restored.lan.lan_ip == std::net::Ipv4Addr::new(192, 168, 77, 1) && restored.main_name == "LabLAN" && restored.wan.mtu == 1440));
    lab("restore_state", &x["backups"]["restore"]["state"]);
    lab("restore_error", &x["backups"]["restore"]["error"]);
    act(json!({"action": "restore_clear"}));
    lab("restore_cleared", &v()["backups"]["restore"].is_null());
    let real = std::fs::canonicalize(&dev).unwrap();
    let name = real.file_name().unwrap().to_string_lossy().to_string();
    let sh = |c: &str| { let _ = std::process::Command::new("sh").args(["-c", c]).output(); };
    let disk = {
        let d = std::path::Path::new("/sys/class/block").join(&name);
        if d.join("partition").exists() { std::fs::canonicalize(d.join("..")).unwrap() } else { std::fs::canonicalize(&d).unwrap() }
    };
    let hw = std::fs::canonicalize(disk.join("device")).unwrap();
    let virtio = hw.file_name().unwrap().to_string_lossy().to_string();
    let pulled_by_virtio = !hw.join("delete").exists() && virtio.starts_with("virtio");
    if pulled_by_virtio {
        sh(&format!("echo {virtio} > /sys/bus/virtio/drivers/virtio_blk/unbind; udevadm settle -t 10"));
    } else {
        sh(&format!("echo 1 > {}/delete; udevadm settle -t 10", hw.display()));
    }
    lab("pulled_for_real", &!std::path::Path::new(&dev).exists());
    app.storage_tick(0);
    let x = v();
    lab("gone_state", &x["state"]);
    lab("gone_logs", &x["dest"]["logs"]);
    app.log.note("alert", "lab line while the drive was gone");
    act(json!({"action": "backup_now"}));
    let x = wait(&|x| x["backups"]["running"] == false && x["backups"]["last"]["ok"] == true, 20);
    lab("gone_backup_builtin", &x["dest"]["backups"]);
    lab("gone_backup_ok", &x["backups"]["last"]["ok"]);
    if pulled_by_virtio {
        sh(&format!("echo {virtio} > /sys/bus/virtio/drivers/virtio_blk/bind; udevadm settle -t 10; sleep 1"));
    } else {
        sh("for h in /sys/class/scsi_host/host*/scan; do echo '- - -' > $h; done; udevadm settle -t 10; sleep 1");
    }
    app.storage_tick(0);
    let x = v();
    lab("back_state", &x["state"]);
    lab("back_logs", &x["dest"]["logs"]);
    let n = app.log.db_count_text("lab line while the drive was gone");
    lab("merged_line", &n);
    act(json!({"action": "off"}));
    app.storage_tick(0);
    let x = v();
    lab("off_again_state", &x["state"]);
    lab("off_again_logs", &x["dest"]["logs"]);
    lab("lines_kept_after_off", &app.log.db_count_text("lab line on the drive"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn troubleshooter_offers_a_device_port_even_with_a_global_entry() {
    let pol = crate::policy::Policy::default();
    assert!(pol.inbound.iter().any(|i| i.same("tcp", 3389, "")));
    assert_eq!(allow_action(&pol, "wan", "tcp", 3389)["allow"], "Open This Port for This Device");
    assert_eq!(allow_action(&pol, "lanport", "tcp", 3389)["allow"], "Let the LAN Side Use This Port");
}

#[test]
fn spa_routes_cover_every_submenu_path() {
    const PATHS: &[&str] = &[
        "/",
        "/devices", "/devices/troubleshoot",
        "/firewall", "/firewall/mode", "/firewall/presets", "/firewall/hardening", "/firewall/other",
        "/firewall/coach", "/firewall/geo", "/firewall/white", "/firewall/black",
        "/firewall/audit", "/firewall/rules",
        "/ports", "/ports/devices",
        "/log",
        "/settings", "/settings/certs", "/settings/general", "/settings/log",
        "/settings/account", "/settings/view", "/settings/setup",
        "/settings/updates", "/settings/help", "/settings/about",
    ];
    for p in PATHS {
        let r = spa_page(p).unwrap_or_else(|| panic!("SPA path {p} has no server shell"));
        assert_eq!(r.status, 200, "{p}");
        assert!(r.kind.starts_with("text/html"), "{p} kind {}", r.kind);
    }
    let app = JS;
    for p in app.split("[\"/").skip(1).filter_map(|t| t.split('"').next()).map(|t| format!("/{t}")) {
        assert!(spa_page(&p).is_some(), "sidebar page {p} has no server shell");
    }
    assert!(spa_page("/settings/nope").is_none());
    assert!(spa_page("/api/updates").is_none());
}


#[test]
fn map_direction_follows_the_data() {
    assert_eq!(map_dir(1_200_000, 40_000, false), "in");
    assert_eq!(map_dir(10, 900, false), "out");
    assert_eq!(map_dir(0, 0, false), "out");
    assert_eq!(map_dir(0, 0, true), "in");
    let by_ip: HashMap<String, (String, String)> = [("192.168.1.42".to_string(), ("laptop".to_string(), "aa:bb:cc:00:00:01".to_string()))].into();
    let download = net::parse_conntrack("ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.1.42 dst=142.250.72.14 sport=51544 dport=443 packets=410 bytes=24816 src=142.250.72.14 dst=192.168.1.42 sport=443 dport=51544 packets=2210 bytes=3145728 [ASSURED] mark=0 use=1").unwrap();
    assert_eq!(side(&by_ip, &download), ("laptop", "aa:bb:cc:00:00:01", "142.250.72.14", "in"));
    let upload = net::parse_conntrack("ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.1.42 dst=52.96.165.2 sport=50110 dport=443 packets=3100 bytes=4194304 src=52.96.165.2 dst=192.168.1.42 sport=443 dport=50110 packets=900 bytes=51200 [ASSURED] mark=0 use=1").unwrap();
    assert_eq!(side(&by_ip, &upload), ("laptop", "aa:bb:cc:00:00:01", "52.96.165.2", "out"));
    let served = net::parse_conntrack("ipv4     2 tcp      6 300 ESTABLISHED src=203.0.113.9 dst=192.168.1.42 sport=40022 dport=22 packets=60 bytes=4800 src=192.168.1.42 dst=203.0.113.9 sport=22 dport=40022 packets=80 bytes=96000 [ASSURED] mark=0 use=1").unwrap();
    assert_eq!(side(&by_ip, &served), ("laptop", "aa:bb:cc:00:00:01", "203.0.113.9", "out"));
}

#[test]
fn alerts_only_what_needs_the_owner() {
    let row = |device: &str, handled: bool, last: i64| crate::caplog::Row { outcome:"unknown".into(), id: last, first: last, last, reason: String::new(), kind: "device".into(), device: device.into(), text: format!("{device} {handled}"), count: 1, handled, remote: String::new(), dir: String::new(), ports: String::new(), domain: String::new() };
    let settled: std::collections::HashSet<String> = ["trusted-or-blocked".to_string()].into();
    let a = true_alerts(vec![row("open", false, 1), row("open", true, 2), row("trusted-or-blocked", false, 3), row("", false, 4)], &settled);
    let texts: Vec<&str> = a.iter().map(|v| v["text"].as_str().unwrap()).collect();
    assert_eq!(texts, [" false", "open false"]);
}

#[test]
#[ignore]
fn geo_worst_case() {
    use std::time::Instant;
    let rss = || std::fs::read_to_string("/proc/self/status").unwrap_or_default().lines().find(|l| l.starts_with("VmRSS")).unwrap_or("").split_whitespace().nth(1).unwrap_or("0").parse::<u64>().unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("fg-geoworst-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("geo")).unwrap();
    for f in ["geo4.bin", "geo6.bin", "geo.json"] {
        std::fs::copy(std::env::temp_dir().join("fg-geo-real/geo").join(f), dir.join("geo").join(f)).unwrap();
    }
    std::fs::write(dir.join("gateway.conf"), "mode=bridge\nlan=eth1\nwan=eth0\nsafety_hosts=10.10.10.42\nadmin_port=8443\n").unwrap();
    std::env::set_var("FOILGW_STATE", &dir);
    let conf = dir.join("gateway.conf").display().to_string();
    let r0 = rss();
    let t = Instant::now();
    let app = Arc::new(App::open(&conf));
    eprintln!("open with location db: {:?}, rss {} -> {} kB", t.elapsed(), r0, rss());
    {
        let mut p = write_lock(&app.policy);
        p.geo = true;
        p.countries = geo::countries().keys().filter(|c| **c != "US").map(|c| c.to_string()).collect();
    }
    let cfg = Config::load(&conf).unwrap();
    let (a, c2) = (app.clone(), cfg.clone());
    let t = Instant::now();
    let build = std::thread::spawn(move || a.ruleset(&c2));
    let (mut worst, mut n) = (std::time::Duration::ZERO, 0);
    while !build.is_finished() {
        let t = Instant::now();
        let _ = firewall(&app, "t", false);
        let _ = dashboard(&app, "t");
        worst = worst.max(t.elapsed());
        n += 1;
    }
    let text = build.join().unwrap();
    eprintln!("ruleset build (cold): {:?}; {n} firewall+dashboard calls meanwhile, slowest {:?}", t.elapsed(), worst);
    let t = Instant::now();
    let again = app.ruleset(&cfg);
    eprintln!("ruleset build (cached): {:?}, {} bytes, rss {} kB", t.elapsed(), again.len(), rss());
    let t = Instant::now();
    let fw = firewall(&app, "t", false).to_string().len();
    let fw_t = t.elapsed();
    let t = Instant::now();
    let view = app.ruleset_view(&cfg).len();
    eprintln!("firewall page after: {fw_t:?} ({fw} bytes); rules view {:?} ({view} bytes)", t.elapsed());
    let p = read_lock(&app.policy).clone();
    let e = app.geo_elems(&p, false).unwrap();
    eprintln!("{} countries -> {} v4 + {} v6 ranges", p.countries.len(), e.n4, e.n6);
    if let Ok(out) = std::env::var("GEO_OUT") {
        std::fs::write(out, &text).unwrap();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

mod forms;

#[test]
fn a_backup_router_part_is_checked_before_anything_changes() {
    assert!(router_part(&json!({ "policy": {} })).unwrap().is_none());
    assert!(router_part(&json!({ "router": null })).unwrap().is_none());
    let mut r = crate::router::cfg::RouterCfg::default();
    r.main_name = "home".into();
    let got = router_part(&json!({ "router": serde_json::to_value(&r).unwrap() })).unwrap().unwrap();
    assert_eq!(got, r);
    assert!(router_part(&json!({ "router": "nope" })).unwrap_err().contains("router part of the backup is broken"));
    let mut bad = serde_json::to_value(&r).unwrap();
    bad["lan"]["lan_ip"] = json!("8.8.8.8");
    assert!(router_part(&json!({ "router": bad })).unwrap_err().contains("bad LAN"));
    let mut badv = r.clone();
    let mut lan = crate::router::cfg::Lan::default();
    lan.lan_ip = std::net::Ipv4Addr::new(8, 8, 4, 4);
    badv.vlans.push(crate::router::cfg::Vlan { id: 2, name: "iot".into(), tag: 20, lan });
    assert!(router_part(&json!({ "router": serde_json::to_value(&badv).unwrap() })).unwrap_err().contains("VLAN \"iot\""));
    let mut clash = r.clone();
    let mut lan = crate::router::cfg::Lan::default();
    lan.lan_ip = std::net::Ipv4Addr::new(192, 168, 70, 1);
    lan.start = std::net::Ipv4Addr::new(192, 168, 70, 100);
    lan.end = std::net::Ipv4Addr::new(192, 168, 70, 200);
    clash.vlans.push(crate::router::cfg::Vlan { id: 2, name: "iot".into(), tag: 20, lan: lan.clone() });
    assert!(router_part(&json!({ "router": serde_json::to_value(&clash).unwrap() })).is_ok());
    clash.vlans.push(crate::router::cfg::Vlan { id: 3, name: "cams".into(), tag: 30, lan });
    assert!(router_part(&json!({ "router": serde_json::to_value(&clash).unwrap() })).unwrap_err().contains("overlapping networks"));
    let mut same = r.clone();
    let mut lan = r.lan.clone();
    lan.lan_ip = std::net::Ipv4Addr::new(lan.lan_ip.octets()[0], lan.lan_ip.octets()[1], lan.lan_ip.octets()[2], 2);
    same.vlans.push(crate::router::cfg::Vlan { id: 4, name: "dup".into(), tag: 40, lan });
    assert!(router_part(&json!({ "router": serde_json::to_value(&same).unwrap() })).unwrap_err().contains("the LAN and the VLAN \"dup\""));
}
