use super::*;

#[test]
fn a_new_change_cant_keep_someone_elses_waiting_change() {
    let a = app();
    custom(&a, "jarvis", &["block_list"], true, true);
    custom(&a, "kid", &["block_list"], true, true);
    let kid = a.auth.login("kid", "custom-password-1", "10.0.0.2").unwrap();
    let jarvis = a.auth.login("jarvis", "custom-password-1", "10.0.0.3").unwrap();
    a.test_pending("jarvis");
    let r = route(&a, &with_cookie(rq("POST", "/api/list", json!({"list": "black", "add": "203.0.113.9"})), &kid));
    assert_ne!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert!(String::from_utf8_lossy(&r.body).contains("waiting to be confirmed"));
    assert!(mutex(&a.pending).is_some(), "still waiting");
    assert!(!read_lock(&a.policy).black.contains(&"203.0.113.9".to_string()));
    route(&a, &with_cookie(rq("POST", "/api/list", json!({"list": "black", "add": "203.0.113.9"})), &jarvis));
    assert!(mutex(&a.pending).is_none());
    assert_eq!(a.log.rows("", "Kept by starting a new change", 0, 10).len(), 1);
    std::fs::remove_dir_all(&a.dir).unwrap();
}

#[test]
fn refused_calls_make_one_summary_alert_per_user_per_window() {
    let a = app();
    custom(&a, "refusenik", &["status"], false, true);
    let key = a.auth.new_key("refusenik").unwrap();
    for p in ["/api/backup", "/api/users", "/api/notify"] {
        assert_eq!(route(&a, &with_key(rq("GET", p, json!({})), &key)).status, 403);
    }
    assert_eq!(a.log.rows("", "refusenik was refused", 0, 10).len(), 3);
    assert_eq!(a.log.rows("alert", "refusenik was refused", 0, 10).len(), 3);
    let dash: Vec<String> = true_alerts(a.log.rows("alert", "", 0, 100), &Default::default()).iter().map(|v| v["text"].as_str().unwrap_or("").to_string()).collect();
    assert_eq!(dash, vec!["3 refused calls from refusenik. Each one is in the Capture Log.".to_string()]);
    assert_eq!(a.log.rows("look", "refused", 0, 10).len(), 1);
    let id = a.log.rows("look", "refused", 0, 10)[0].id;
    a.log.handle_ids(&[id]);
    refused_alert(&a, "refusenik", now());
    assert_eq!(a.log.rows("look", "refused", 0, 10).len(), 0);
    refused_alert(&a, "refusenik", now() + REFUSAL_WINDOW);
    assert_eq!(a.log.rows("look", "refused", 0, 10)[0].text, "1 refused call from refusenik. Each one is in the Capture Log.");
    std::fs::remove_dir_all(&a.dir).unwrap();
}

#[test]
fn only_admins_reach_setup_when_it_runs_again() {
    let a = app();
    custom(&a, "kid", &["status"], true, false);
    let boss = a.auth.login("boss", "boss-password-123", "10.0.0.1").unwrap();
    let kid = a.auth.login("kid", "custom-password-1", "10.0.0.2").unwrap();
    assert_eq!(route(&a, &with_cookie(rq("POST", "/api/settings", json!({"action": "rerun_setup", "confirm": "YES"})), &boss)).status, 200);
    assert!(a.setup_mode());
    for (m, p) in [("GET", "/api/setup/info"), ("POST", "/api/setup/state"), ("POST", "/api/setup"), ("GET", "/setup")] {
        assert_eq!(route(&a, &with_cookie(rq(m, p, json!({"admin_port": 9443})), &kid)).status, 403, "{m} {p}");
    }
    assert_eq!(route(&a, &with_cookie(rq("GET", "/api/setup/info", json!({})), &boss)).status, 200);
    std::fs::remove_dir_all(&a.dir).unwrap();
}

#[test]
fn the_last_admin_is_kept_and_self_removal_refused() {
    let a = app();
    assert!(a.auth.remove("boss").is_err());
    let e = crate::auth::Edit { old_name: "boss".into(), name: "boss".into(), role: "custom".into(), perms: vec![], web: true, api: false, password: String::new() };
    assert!(a.auth.edit(&e).is_err());
    let e = crate::auth::Edit { role: "admin".into(), web: false, ..e };
    assert!(a.auth.edit(&e).is_err(), "an admin who can't sign in doesn't count");
    let t = a.auth.login("boss", "boss-password-123", "10.0.0.1").unwrap();
    let r = route(&a, &with_cookie(rq("POST", "/api/users", json!({"action": "remove", "name": "boss"})), &t));
    assert_eq!(r.status, 400);
    let v = route(&a, &with_cookie(rq("GET", "/api/users", json!({})), &t));
    let text = String::from_utf8_lossy(&v.body).to_string();
    assert!(v.status == 200 && !text.contains("argon2") && !text.contains("key_hash"));
    std::fs::remove_dir_all(&a.dir).unwrap();
}

#[test]
fn upgrade_from_1_1_2_keeps_admins_and_rollback_keeps_custom_users_out() {
    let dir = std::env::temp_dir().join(format!("foilgw-upg-{}", crate::auth::token()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("users.json");
    let h = crate::auth::hash("old-admin-password").unwrap();
    std::fs::write(&path, serde_json::to_string(&json!([{"name": "tony", "hash": h, "role": "admin"}])).unwrap()).unwrap();
    let a = crate::auth::Auth::load(path.to_str().unwrap());
    assert!(a.login("tony", "old-admin-password", "1.1.1.1").is_ok(), "1.1.2 admins still sign in");
    let w = a.who("tony").unwrap();
    assert!(w.admin && w.can("updates_check"));
    let e = crate::auth::Edit { old_name: String::new(), name: "kid".into(), role: "custom".into(), perms: vec!["status".into()], web: true, api: false, password: "kid-password-1".into() };
    a.edit(&e).unwrap();
    let disk: Vec<Value> = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let kid = disk.iter().find(|u| u["name"] == "kid").unwrap();
    assert_eq!(kid["hash"], "");
    assert!(kid["pw"].as_str().unwrap().starts_with("$argon2"));
    let tony = disk.iter().find(|u| u["name"] == "tony").unwrap();
    assert!(tony["hash"].as_str().unwrap().starts_with("$argon2"));
    let b = crate::auth::Auth::load(path.to_str().unwrap());
    assert!(b.login("kid", "kid-password-1", "1.1.1.2").is_ok());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
