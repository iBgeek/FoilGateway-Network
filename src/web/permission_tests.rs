use super::*;

fn app() -> Arc<App> {
    static SETUP: Mutex<()> = Mutex::new(());
    let _g = mutex(&SETUP);
    let dir = std::env::temp_dir().join(format!("foilgw-perm-test-{}", crate::auth::token()));
    std::fs::create_dir_all(&dir).unwrap();
    let conf = dir.join("gateway.conf");
    std::fs::write(&conf, "lan=eth1\nwan=eth0\nsafety_hosts=192.168.1.2\nadmin_port=18843\n").unwrap();
    std::fs::write(dir.join("policy.json"), "{\"mode\":\"normal\"}").unwrap();
    let mut a = App::open_in(conf.to_str().unwrap(), &dir.display().to_string());
    a.auth.add("boss", "boss-password-123").unwrap();
    a.speed_test = Arc::new(crate::speedtest::SpeedTest::local_fixture("http://127.0.0.1:9".into()));
    Arc::new(a)
}

fn rq(method: &str, path: &str, body: Value) -> Req {
    Req { method: method.into(), path: path.into(), query: Default::default(), headers: HashMap::new(), body: body.to_string().into_bytes(), ip: "10.0.0.9".into(), local: "127.0.0.1".into(), local_port: 18843 }
}
fn with_key(mut r: Req, key: &str) -> Req {
    r.headers.insert("authorization".into(), format!("Bearer {key}"));
    r
}
fn with_cookie(mut r: Req, t: &str) -> Req {
    r.headers.insert("cookie".into(), format!("fg_session={t}"));
    r.headers.insert("x-fg".into(), "1".into());
    r
}
fn custom(a: &App, name: &str, perms: &[&str], web: bool, api: bool) {
    let e = crate::auth::Edit { old_name: String::new(), name: name.into(), role: "custom".into(), perms: perms.iter().map(|p| p.to_string()).collect(), web, api, password: if web { "custom-password-1".into() } else { String::new() } };
    a.auth.edit(&e).unwrap();
}
fn body_for(m: &str, p: &str) -> Value {
    match (m, p) {
        ("POST", "/api/audit") => json!({"action": "keep"}),
        ("POST", "/api/ports") => json!({"action": "seen"}),
        ("POST", "/api/list") => json!({"list": "black"}),
        ("POST", "/api/device") => json!({"mac": "aa", "policy": "normal"}),
        _ => json!({}),
    }
}

#[test]
fn reference_list_matches_the_permission_check() {
    for (m, p, n, _) in ROUTES {
        let got = need(&rq(m, p, body_for(m, p)));
        let want = if *n == "any" { Need::Anyone } else { Need::All(vec![n]) };
        assert_eq!(got, want, "{m} {p}");
        assert!(*n == "any" || crate::auth::PERMS.iter().any(|(id, ..)| id == n), "{n}");
    }
    for (id, ..) in crate::auth::PERMS {
        assert!(ROUTES.iter().any(|r| r.2 == *id), "{id} unused");
    }
}

#[test]
fn body_decides_what_mixed_routes_need() {
    let n = |p: &str, b: Value| need(&rq("POST", p, b));
    assert_eq!(n("/api/device", json!({"forget": true})), Need::Admin);
    assert_eq!(n("/api/device", json!({"name": "x"})), Need::All(vec!["device_actions"]));
    assert_eq!(n("/api/device", json!({"telemetry": true})), Need::All(vec!["device_actions"]));
    assert_eq!(n("/api/device", json!({"allow": []})), Need::All(vec!["allow_list"]));
    assert_eq!(n("/api/device", json!({"deny": []})), Need::All(vec!["block_list"]));
    assert_eq!(n("/api/device", json!({"policy": "blocked", "deny": []})), Need::All(vec!["device_actions", "block_list"]));
    assert_eq!(n("/api/list", json!({"list": "white"})), Need::All(vec!["allow_list"]));
    assert_eq!(n("/api/list", json!({"list": "other"})), Need::Admin);
    assert_eq!(n("/api/audit", json!({"action": "on"})), Need::Admin);
    assert_eq!(n("/api/ports", json!({"action": "add"})), Need::Admin);
    for p in ["/api/settings", "/api/users", "/api/notify", "/api/restart", "/api/firewall", "/api/profile", "/api/coach", "/api/restore", "/api/updates/install", "/api/updates/rollback", "/api/rollback-version", "/api/hold", "/api/made-up"] {
        assert_eq!(n(p, json!({})), Need::Admin, "{p}");
    }
    for p in ["/api/settings", "/api/users", "/api/notify", "/api/certs", "/api/backup", "/api/coach", "/api/made-up"] {
        assert_eq!(need(&rq("GET", p, json!({}))), Need::Admin, "{p}");
    }
}

#[test]
fn every_key_gets_the_same_fixed_access() {
    let a = app();
    custom(&a, "onlystatus", &["status"], false, true);
    custom(&a, "boss2", &[], false, true);
    a.auth.edit(&crate::auth::Edit { old_name: "boss2".into(), name: "boss2".into(), role: "admin".into(), perms: vec![], web: false, api: true, password: String::new() }).unwrap();
    for name in ["onlystatus", "boss2"] {
        let key = a.auth.new_key(name).unwrap();
        for (m, p, ..) in ROUTES {
            if *m == "GET" {
                let r = route(&a, &with_key(rq(m, p, body_for(m, p)), &key));
                assert!(r.status != 403 && r.status != 401, "{name} refused {m} {p}");
            }
        }
        for p in ["/api/settings", "/api/coach", "/api/certs"] {
            assert_ne!(route(&a, &with_key(rq("GET", p, json!({})), &key)).status, 403, "{name} GET {p}");
        }
        for p in ["/api/firewall", "/api/coach", "/api/list", "/api/allow", "/api/audit", "/api/ports", "/api/device", "/api/profile"] {
            assert!(key_may(&rq("POST", p, json!({}))), "{p}");
        }
        for p in ["/api/users", "/api/notify", "/api/backup"] {
            assert_eq!(route(&a, &with_key(rq("GET", p, json!({})), &key)).status, 403, "{name} GET {p}");
        }
        for p in ["/api/users", "/api/notify", "/api/settings", "/api/certs", "/api/restore", "/api/restart", "/api/updates/install", "/api/updates/rollback", "/api/rollback-version", "/api/hold", "/api/setup", "/api/made-up"] {
            assert_eq!(route(&a, &with_key(rq("POST", p, json!({"action": "save"})), &key)).status, 403, "{name} POST {p}");
        }
        assert_eq!(route(&a, &with_key(rq("POST", "/api/me/password", json!({})), &key)).status, 403);
    }
    assert!(a.log.rows("alert", "was refused", 0, 5).iter().any(|r| r.text.contains("with an API key")));
    std::fs::remove_dir_all(&a.dir).unwrap();
}

#[test]
fn allowed_actions_run_and_clear_alerts() {
    let a = app();
    custom(&a, "helper", &["handle_alerts"], false, true);
    let key = a.auth.new_key("helper").unwrap();
    a.log.add("alert", "cam", "one", 1, 0);
    a.log.add("alert", "cam", "two", 2, 0);
    let ids: Vec<i64> = a.log.rows("alert", "", 0, 10).iter().map(|r| r.id).collect();
    let r = route(&a, &with_key(rq("POST", "/api/alerts/clear", json!({"ids": ids})), &key));
    assert_eq!(r.status, 200);
    assert!(a.log.rows("alert", "", 0, 10).iter().all(|r| r.handled), "cleared alerts stay in the log, marked handled");
    assert_eq!(route(&a, &with_key(rq("POST", "/api/alerts/clear", json!({"ids": []})), &key)).status, 400);
    a.log.note("setting", "boss changed something");
    a.log.add("alert", "cam", "three", 3, 0);
    let set = a.log.rows("setting", "", 0, 10)[0].id;
    let three = a.log.rows("alert", "three", 0, 10)[0].id;
    assert_eq!(route(&a, &with_key(rq("POST", "/api/alerts/clear", json!({"ids": [set]})), &key)).status, 400);
    assert_eq!(route(&a, &with_key(rq("POST", "/api/alerts/clear", json!({"ids": [three, set]})), &key)).status, 400);
    assert_eq!(route(&a, &with_key(rq("POST", "/api/alert", json!({"id": set})), &key)).status, 400);
    assert!(!a.log.rows("setting", "", 0, 10)[0].handled && !a.log.rows("alert", "three", 0, 10)[0].handled, "nothing cleared");
    assert_eq!(route(&a, &with_key(rq("POST", "/api/alerts/clear", json!({"ids": [three]})), &key)).status, 200);
    std::fs::remove_dir_all(&a.dir).unwrap();
}

#[test]
fn web_only_api_only_and_both() {
    let a = app();
    custom(&a, "webonly", &["status"], true, false);
    custom(&a, "apionly", &["status"], false, true);
    custom(&a, "both", &["status"], true, true);
    let t = a.auth.login("webonly", "custom-password-1", "10.0.0.1").unwrap();
    assert_eq!(route(&a, &with_cookie(rq("GET", "/api/dashboard", json!({})), &t)).status, 200);
    let k = a.auth.new_key("webonly").unwrap();
    assert_eq!(route(&a, &with_key(rq("GET", "/api/dashboard", json!({})), &k)).status, 401);
    assert!(a.auth.login("apionly", "custom-password-1", "10.0.0.2").is_err());
    let k = a.auth.new_key("apionly").unwrap();
    assert_eq!(route(&a, &with_key(rq("GET", "/api/dashboard", json!({})), &k)).status, 200);
    let t = a.auth.login("both", "custom-password-1", "10.0.0.3").unwrap();
    assert_eq!(route(&a, &with_cookie(rq("GET", "/api/dashboard", json!({})), &t)).status, 200);
    let k = a.auth.new_key("both").unwrap();
    assert_eq!(route(&a, &with_key(rq("GET", "/api/dashboard", json!({})), &k)).status, 200);
    assert_eq!(route(&a, &with_cookie(rq("GET", "/api/users", json!({})), &t)).status, 403);
    assert_eq!(route(&a, &with_cookie(rq("POST", "/api/restart", json!({})), &t)).status, 403);
    let e = crate::auth::Edit { old_name: "both".into(), name: "both".into(), role: "custom".into(), perms: vec!["status".into()], web: false, api: true, password: String::new() };
    a.auth.edit(&e).unwrap();
    assert_eq!(route(&a, &with_cookie(rq("GET", "/api/dashboard", json!({})), &t)).status, 401);
    let e = crate::auth::Edit { perms: vec![], ..e };
    a.auth.edit(&e).unwrap();
    assert_eq!(route(&a, &with_key(rq("GET", "/api/dashboard", json!({})), &k)).status, 200);
    std::fs::remove_dir_all(&a.dir).unwrap();
}

#[test]
fn revoked_wrong_and_removed_keys_fail_and_lock_out() {
    let a = app();
    custom(&a, "bot", &["status"], false, true);
    let k = a.auth.new_key("bot").unwrap();
    assert!(k.starts_with("fgk_") && k.len() == 68);
    assert!(!std::fs::read_to_string(a.dir.clone() + "/users.json").unwrap().contains(&k[4..]), "the key itself is never stored");
    let k2 = a.auth.new_key("bot").unwrap();
    assert_eq!(route(&a, &with_key(rq("GET", "/api/me", json!({})), &k)).status, 401);
    assert_eq!(route(&a, &with_key(rq("GET", "/api/me", json!({})), &k2)).status, 200);
    a.auth.revoke_key("bot").unwrap();
    assert_eq!(route(&a, &with_key(rq("GET", "/api/me", json!({})), &k2)).status, 401);
    let k3 = a.auth.new_key("bot").unwrap();
    a.auth.remove("bot").unwrap();
    assert_eq!(route(&a, &with_key(rq("GET", "/api/me", json!({})), &k3)).status, 401);
    assert_eq!(route(&a, &with_key(rq("GET", "/", json!({})), &k3)).status, 404);
    let r = || {
        let mut r = rq("GET", "/api/me", json!({}));
        r.ip = "10.9.9.9".into();
        with_key(r, "fgk_wrong")
    };
    for _ in 0..5 {
        assert_eq!(route(&a, &r()).status, 401);
    }
    assert_eq!(route(&a, &r()).status, 429);
    assert!(a.auth.login("boss", "boss-password-123", "10.9.9.9").is_err(), "the same address can't sign in either");
    std::fs::remove_dir_all(&a.dir).unwrap();
}

#[test]
fn a_key_can_keep_its_own_change() {
    let a = app();
    custom(&a, "jarvis", &["block_list"], false, true);
    let key = a.auth.new_key("jarvis").unwrap();
    let r = route(&a, &with_key(rq("POST", "/api/confirm", json!({})), &key));
    assert_eq!(r.status, 200);
    assert_eq!(serde_json::from_slice::<Value>(&r.body).unwrap()["kept"], false, "nothing was waiting");
    std::fs::remove_dir_all(&a.dir).unwrap();
}

mod pages;
mod accounts;
