use super::*;
use crate::web::route::check_csrf;

fn make_test_app() -> Arc<App> {
    let dir = std::env::temp_dir().join(format!("fg-v3test-{}", crate::auth::token()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("gateway.conf"),
        "mode=bridge
lan=eth1
wan=eth0
safety_hosts=10.10.10.42
admin_port=8443
",
    )
    .unwrap();
    let app = Arc::new(App::open_in(dir.join("gateway.conf").to_str().unwrap(), dir.to_str().unwrap()));
    app.auth.add("admin", "very-strong-password-123").unwrap();
    app
}

fn make_req(method: &str, path: &str, headers: &[(&str, &str)], query: &[(&str, &str)], body_str: &str) -> Req {
    let mut h = HashMap::new();
    for (k, v) in headers {
        h.insert(k.to_ascii_lowercase(), (*v).to_string());
    }
    let mut q = HashMap::new();
    for (k, v) in query {
        q.insert((*k).to_string(), (*v).to_string());
    }
    Req {
        method: method.to_string(),
        path: path.to_string(),
        query: q,
        headers: h,
        body: body_str.as_bytes().to_vec(),
        ip: "10.10.10.42".to_string(),
        local: "10.10.10.1".to_string(),
        local_port: 8443,
    }
}

#[test]
fn ipv4_mask_handles_zero_and_all_prefix_lengths_without_panic() {
    assert_eq!(routerapi::ipv4_mask(0), 0);
    assert_eq!(routerapi::ipv4_mask(1), 0x8000_0000);
    assert_eq!(routerapi::ipv4_mask(24), 0xffff_ff00);
    assert_eq!(routerapi::ipv4_mask(32), u32::MAX);
    assert_eq!(routerapi::ipv4_mask(64), u32::MAX);
}

#[test]
fn csrf_guards_all_state_changing_methods_and_origin() {
    for m in ["POST", "PUT", "PATCH", "DELETE"] {
        let r = make_req(m, "/api/settings", &[], &[], "{}");
        assert_eq!(check_csrf(&r).map(|x| x.status), Some(403), "{m} without X-FG must be 403");
        let r_ok = make_req(m, "/api/settings", &[("x-fg", "1")], &[], "{}");
        assert!(check_csrf(&r_ok).is_none(), "{m} with X-FG=1 should pass");
        let r_cross = make_req(m, "/api/settings", &[("x-fg", "1"), ("sec-fetch-site", "cross-site")], &[], "{}");
        assert_eq!(check_csrf(&r_cross).map(|x| x.status), Some(403), "{m} cross-site must be 403");
        let r_bad_orig = make_req(
            m,
            "/api/settings",
            &[("x-fg", "1"), ("host", "10.10.10.1:8443"), ("origin", "https://evil.example")],
            &[],
            "{}",
        );
        assert_eq!(check_csrf(&r_bad_orig).map(|x| x.status), Some(403), "{m} bad origin must be 403");
        let r_good_orig = make_req(
            m,
            "/api/settings",
            &[("x-fg", "1"), ("host", "10.10.10.1:8443"), ("origin", "https://10.10.10.1:8443")],
            &[],
            "{}",
        );
        assert!(check_csrf(&r_good_orig).is_none(), "{m} matching origin should pass");
    }
    let get_req = make_req("GET", "/api/dashboard", &[], &[], "");
    assert!(check_csrf(&get_req).is_none());
}

#[test]
fn encrypted_backup_round_trip_and_wrong_passphrase() {
    let plain = json!({"policy": {"mode": "block"}, "gateway_conf": "mode=bridge
"}).to_string();
    assert!(storage::encrypt_backup(&plain, "short").is_err());
    let env = storage::encrypt_backup(&plain, "correct-horse-battery-staple").unwrap();
    assert_eq!(env["encrypted"], json!(true));
    assert_eq!(env["cipher"], json!("aes-256-gcm"));
    assert!(storage::decrypt_backup(&env, "wrong-passphrase-123").is_err());
    assert!(storage::decrypt_backup(&env, "").is_err());
    let dec = storage::decrypt_backup(&env, "correct-horse-battery-staple").unwrap();
    assert_eq!(dec["policy"]["mode"], json!("block"));
}

#[test]
fn updater_self_test_and_anti_downgrade_and_safe_tar() {
    assert!(crate::updater::check_not_downgrade("2.0.2", "2.0.3", false).is_ok());
    assert!(crate::updater::check_not_downgrade("2.0.2", "2.0.2", false).is_err());
    assert!(crate::updater::check_not_downgrade("2.0.2", "2.0.1", false).is_err());
    assert!(crate::updater::check_not_downgrade("2.0.2", "2.0.1", true).is_ok());

    let dir = std::env::temp_dir().join(format!("fg-selftest-{}", crate::auth::token()));
    std::fs::create_dir_all(&dir).unwrap();
    let conf = dir.join("gateway.conf");
    std::fs::write(&conf, "mode=bridge
lan=eth1
wan=eth0
safety_hosts=10.10.10.42
admin_port=8443
").unwrap();
    assert!(crate::run_self_test(conf.to_str().unwrap()).is_ok());

    let tar_path = dir.join("symlink.tar.gz");
    let mut hdr = [0u8; 512];
    hdr[..9].copy_from_slice(b"evil_link");
    hdr[124..135].copy_from_slice(b"00000000000");
    hdr[156] = b'2';
    hdr[157..168].copy_from_slice(b"/etc/passwd");
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    use std::io::Write;
    enc.write_all(&hdr).unwrap();
    enc.write_all(&[0u8; 1024]).unwrap();
    std::fs::write(&tar_path, enc.finish().unwrap()).unwrap();
    let out_dir = dir.join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    let err = crate::release::unpack_safe_tar_gz(&tar_path, &out_dir).unwrap_err();
    assert!(err.contains("unsafe tar entry"), "got: {err}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn new_v3_endpoints_bootstrap_health_events_telemetry_logs() {
    let app = make_test_app();
    let tok = app.auth.login("admin", "very-strong-password-123", "10.10.10.42").unwrap();
    let cookie = format!("fg_session={tok}");

    let boot = route::route(&app, &make_req("GET", "/api/bootstrap", &[("cookie", &cookie)], &[], ""));
    assert_eq!(boot.status, 200);
    let bv: Value = serde_json::from_slice(&boot.body).unwrap();
    assert_eq!(bv["user"]["name"], json!("admin"));
    assert!(bv["modules"]["dns"].is_boolean());
    assert!(bv["banners"]["held"].is_boolean());

    let hr = route::route(&app, &make_req("GET", "/api/health-report", &[("cookie", &cookie)], &[], ""));
    assert_eq!(hr.status, 200);
    let hv: Value = serde_json::from_slice(&hr.body).unwrap();
    assert!(hv["healthy"].is_boolean());
    assert!(hv["kernel"]["qos_tier"].is_string());
    assert!(hv["checks"].as_array().is_some_and(|a| !a.is_empty()));

    let ev = route::route(&app, &make_req("GET", "/api/events", &[("cookie", &cookie)], &[], ""));
    assert_eq!(ev.status, 200);
    assert!(ev.kind.contains("text/event-stream"));
    let ev_txt = String::from_utf8(ev.body).unwrap();
    assert!(ev_txt.contains("event: status"));
    assert!(ev_txt.contains("retry: 3000"));

    let tel = route::route(
        &app,
        &make_req("GET", "/api/firewall/telemetry", &[("cookie", &cookie)], &[("range", "24h"), ("offset", "0"), ("limit", "50")], ""),
    );
    assert_eq!(tel.status, 200);
    let tv: Value = serde_json::from_slice(&tel.body).unwrap();
    assert!(tv["by_service"].is_array());
    assert!(tv["by_device"].is_array());
    assert!(tv["total"].is_number());

    let dash = route::route(&app, &make_req("GET", "/api/dashboard", &[("cookie", &cookie)], &[], ""));
    assert_eq!(dash.status, 200);
    let dv: Value = serde_json::from_slice(&dash.body).unwrap();
    assert!(dv["telemetry"]["attempts_24h"].is_number());

    let upd = route::route(&app, &make_req("GET", "/api/updates", &[("cookie", &cookie)], &[], ""));
    assert_eq!(upd.status, 200);
    let uv: Value = serde_json::from_slice(&upd.body).unwrap();
    assert!(uv["check_ok"].is_boolean());
    assert!(uv["recent_notes"].is_array());

    let dlog = route::route(
        &app,
        &make_req("GET", "/api/dns/log", &[("cookie", &cookie)], &[("offset", "0"), ("limit", "25")], ""),
    );
    assert_eq!(dlog.status, 200);
    let dlv: Value = serde_json::from_slice(&dlog.body).unwrap();
    assert_eq!(dlv["offset"], json!(0));
    assert_eq!(dlv["limit"], json!(25));

    let _ = std::fs::remove_dir_all(&app.dir);
}

#[test]
fn sanitize_error_hides_dns_stack_and_loopback_urls() {
    let e1 = sanitize_error("dns error: failed to lookup address information: Try again");
    assert!(!e1.contains("lookup address"));
    let e2 = sanitize_error("failed connecting to http://127.0.0.1:8080/internal");
    assert!(!e2.contains("127.0.0.1"));
}

#[test]
fn tzif_parser_reads_utc_and_zoneinfo() {
    assert_eq!(crate::app::view::tzif_offset_at("UTC", 1_700_000_000), Some(0));
    if std::path::Path::new("/usr/share/zoneinfo/America/Los_Angeles").exists() {
        let off = crate::app::view::tzif_offset_at("America/Los_Angeles", 1_700_000_000).unwrap();
        assert!(off == -28800 || off == -25200);
    }
}


#[test]
fn multiwan_state_machine_failover_antiflap_and_override() {
    use crate::config::MultiWan;
    use crate::router::multiwan::{ActiveWan, MultiWanState};

    let cfg = MultiWan {
        enabled: true,
        backup_iface: "eth2".into(),
        fail_threshold: 3,
        recover_threshold: 5,
        auto_failback: true,
        ..MultiWan::default()
    };
    let mut st = MultiWanState::default();
    assert_eq!(st.active, ActiveWan::Primary);

    assert_eq!(st.step(&cfg, false, true, 100), None);
    assert_eq!(st.step(&cfg, false, true, 105), None);
    assert_eq!(st.step(&cfg, false, true, 110), Some(ActiveWan::Backup));
    assert_eq!(st.active, ActiveWan::Backup);
    assert_eq!(st.failover_count, 1);

    for i in 0..4 {
        assert_eq!(st.step(&cfg, true, true, 120 + i * 5), None);
    }
    assert_eq!(st.active, ActiveWan::Backup);
    assert_eq!(st.step(&cfg, true, true, 145), Some(ActiveWan::Primary));
    assert_eq!(st.active, ActiveWan::Primary);

    st.manual_override = Some(ActiveWan::Backup);
    assert_eq!(st.step(&cfg, true, true, 200), Some(ActiveWan::Backup));
    assert_eq!(st.step(&cfg, true, true, 205), None);
    st.manual_override = None;
    for i in 0..4 {
        assert_eq!(st.step(&cfg, true, true, 210 + i * 5), None);
    }
    assert_eq!(st.step(&cfg, true, true, 235), Some(ActiveWan::Primary));
}

#[test]
fn multiwan_config_roundtrip_and_api() {
    let text = "mode=router
lan=eth1
wan=eth0
safety_hosts=10.10.10.42
multiwan_enabled=on
multiwan_backup_iface=eth2
multiwan_backup_mode=static
multiwan_backup_ip=198.51.100.2
multiwan_backup_prefix=24
multiwan_backup_gateway=198.51.100.1
multiwan_probe_targets=1.1.1.1:53, 8.8.8.8:53
multiwan_probe_interval_secs=10
multiwan_fail_threshold=4
multiwan_recover_threshold=6
multiwan_auto_failback=off
";
    let c = crate::config::Config::parse(text).unwrap();
    assert!(c.multiwan.enabled);
    assert_eq!(c.multiwan.backup_iface, "eth2");
    assert_eq!(c.multiwan.backup_mode, "static");
    assert_eq!(c.multiwan.probe_interval_secs, 10);
    assert_eq!(c.multiwan.fail_threshold, 4);
    assert_eq!(c.multiwan.recover_threshold, 6);
    assert!(!c.multiwan.auto_failback);
    let again = crate::config::Config::parse(&c.to_text()).unwrap();
    assert_eq!(again.multiwan, c.multiwan);

    let app = make_test_app();
    let tok = app.auth.login("admin", "very-strong-password-123", "10.10.10.42").unwrap();
    let cookie = format!("fg_session={tok}");

    let g = route::route(&app, &make_req("GET", "/api/router/multiwan", &[("cookie", &cookie)], &[], ""));
    assert_eq!(g.status, 200);
    let gv: Value = serde_json::from_slice(&g.body).unwrap();
    assert_eq!(gv["config"]["enabled"], json!(false));

    let bad_if = route::route(
        &app,
        &make_req(
            "POST",
            "/api/router/multiwan",
            &[("cookie", &cookie), ("x-fg", "1")],
            &[],
            &json!({"enabled": true, "backup_iface": "eth1"}).to_string(),
        ),
    );
    assert_eq!(bad_if.status, 400);

    let save = route::route(
        &app,
        &make_req(
            "POST",
            "/api/router/multiwan",
            &[("cookie", &cookie), ("x-fg", "1")],
            &[],
            &json!({"enabled": true, "backup_iface": "eth2", "probe_interval_secs": 7, "fail_threshold": 3, "recover_threshold": 5}).to_string(),
        ),
    );
    assert_eq!(save.status, 200);
    let sv: Value = serde_json::from_slice(&save.body).unwrap();
    assert_eq!(sv["ok"], json!(true));
    assert_eq!(sv["config"]["backup_iface"], json!("eth2"));

    let sw = route::route(
        &app,
        &make_req(
            "POST",
            "/api/router/multiwan/switch",
            &[("cookie", &cookie), ("x-fg", "1")],
            &[],
            &json!({"target": "backup"}).to_string(),
        ),
    );
    assert_eq!(sw.status, 200);
    let swv: Value = serde_json::from_slice(&sw.body).unwrap();
    assert_eq!(swv["state"]["active"], json!("backup"));

    let auto = route::route(
        &app,
        &make_req(
            "POST",
            "/api/router/multiwan/switch",
            &[("cookie", &cookie), ("x-fg", "1")],
            &[],
            &json!({"target": "auto"}).to_string(),
        ),
    );
    assert_eq!(auto.status, 200);

    let _ = std::fs::remove_dir_all(&app.dir);
}

#[test]
fn persistent_sse_stream_raii_cap_and_clean_shutdown() {
    let app = make_test_app();
    let mut guards = Vec::new();
    for _ in 0..health::MAX_SSE_CLIENTS {
        guards.push(health::acquire_sse_slot().expect("slot should be available"));
    }
    assert!(health::acquire_sse_slot().is_none(), "9th SSE slot must be rejected");
    drop(guards);
    assert_eq!(health::active_sse_clients(), 0);

    let stop = std::sync::atomic::AtomicBool::new(false);
    let mut out: Vec<u8> = Vec::new();
    app.log.note("setting", "before sse");
    let app_bg = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(25));
        app_bg.log.note("setting", "during sse");
    });
    health::stream_events(&app, "admin", &mut out, &stop, 15, Some(5)).unwrap();
    let txt = String::from_utf8(out).unwrap();
    assert!(txt.contains("retry: 3000

"));
    assert!(txt.contains("event: status
data: "));
    assert!(txt.contains("event: log
data: "));

    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let mut out2: Vec<u8> = Vec::new();
    health::stream_events(&app, "admin", &mut out2, &stop, 1000, None).unwrap();
    assert!(String::from_utf8(out2).unwrap().contains("event: status"));

    let _ = std::fs::remove_dir_all(&app.dir);
}

#[test]
fn updater_recent_notes_always_has_three_builds_offline() {
    let notes = crate::updater::ensure_three_notes(Vec::new());
    assert_eq!(notes.len(), 3);
    assert_eq!(notes[0].version, "3.0.2");
    assert_eq!(notes[1].version, "3.0.1");
    assert_eq!(notes[2].version, "3.0.0");
    assert_eq!(notes[0].notes, "Change: Updated documentation");

    let one = crate::updater::ensure_three_notes(vec![crate::updater::ReleaseNote {
        version: "3.0.2".into(),
        published_at: "2026-12-26T00:00:00Z".into(),
        notes: "v3.0.2 patch".into(),
    }]);
    assert_eq!(one.len(), 3);
    assert_eq!(one[0].version, "3.0.2");
    assert_eq!(one[1].version, "3.0.1");
    assert_eq!(one[2].version, "3.0.0");
}

#[test]
fn health_heal_and_snapshots_rotate_and_restore() {
    let app = make_test_app();
    let tok = app.auth.login("admin", "very-strong-password-123", "10.10.10.42").unwrap();
    let cookie = format!("fg_session={tok}");

    let heal = route::route(
        &app,
        &make_req("POST", "/api/health-report/heal", &[("cookie", &cookie), ("x-fg", "1")], &[], "{}"),
    );
    assert_eq!(heal.status, 200);
    let hv: Value = serde_json::from_slice(&heal.body).unwrap();
    assert_eq!(hv["ok"], json!(true));
    assert!(hv["actions"].as_array().is_some_and(|a| a.len() >= 5));
    assert!(hv["health"]["multiwan"].is_object());
    assert!(hv["health"]["safe_apply"]["active"].is_boolean());

    let backup = app.backup_json();
    for i in 0..13 {
        crate::snapshots::save(&app.dir, &format!("test snap {i}"), &backup).unwrap();
    }
    let list = crate::snapshots::list(&app.dir);
    assert_eq!(list.len(), crate::snapshots::MAX_SNAPSHOTS);
    assert!(crate::snapshots::load(&app.dir, "../escape").is_err());

    let api_list = route::route(&app, &make_req("GET", "/api/snapshots", &[("cookie", &cookie)], &[], ""));
    assert_eq!(api_list.status, 200);
    let lv: Value = serde_json::from_slice(&api_list.body).unwrap();
    assert_eq!(lv["snapshots"].as_array().unwrap().len(), crate::snapshots::MAX_SNAPSHOTS);

    let first_id = list[0].id.clone();
    let bad_restore = route::route(
        &app,
        &make_req("POST", "/api/snapshots/restore", &[("cookie", &cookie), ("x-fg", "1")], &[], &json!({"id": "../bad"}).to_string()),
    );
    assert_eq!(bad_restore.status, 400);

    let saved_cfg = crate::locks::write_lock(&app.cfg).take();
    let snap_backup = json!({"policy": read_lock(&app.policy).clone()}).to_string();
    let meta = crate::snapshots::save(&app.dir, "policy-only snap", &snap_backup).unwrap();
    let good_restore = storage::snapshots_restore_post(&app, json!({"id": meta.id}), "admin");
    assert_eq!(good_restore.status, 200);
    assert!(crate::snapshots::list(&app.dir).iter().any(|m| m.reason.contains("pre-restore")));
    *crate::locks::write_lock(&app.cfg) = saved_cfg;

    let boot = route::route(&app, &make_req("GET", "/api/bootstrap", &[("cookie", &cookie)], &[], ""));
    let bv: Value = serde_json::from_slice(&boot.body).unwrap();
    assert!(bv["safe_apply"]["active"].is_boolean());
    assert!(bv["safe_apply"]["seconds_left"].is_number());
    assert!(bv["multiwan"]["enabled"].is_boolean());

    assert!(crate::net::iface_stats_bytes("lo").is_some());

    let _ = std::fs::remove_dir_all(&app.dir);
}
