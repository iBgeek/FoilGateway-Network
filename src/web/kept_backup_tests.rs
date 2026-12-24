use super::*;

fn app() -> Arc<App> {
    let dir = std::env::temp_dir().join(format!("foilgw-kept-test-{}", crate::auth::token()));
    std::fs::create_dir_all(&dir).unwrap();
    let conf = dir.join("gateway.conf");
    std::fs::write(&conf, "lan=eth1\nwan=eth0\nsafety_hosts=192.168.1.2\nadmin_port=18843\n").unwrap();
    std::fs::write(dir.join("policy.json"), "{\"mode\":\"normal\"}").unwrap();
    let a = App::open_in(conf.to_str().unwrap(), &dir.display().to_string());
    a.auth.add("boss", "boss-password-123").unwrap();
    a.auth.edit(&crate::auth::Edit { old_name: String::new(), name: "viewer".into(), role: "custom".into(), perms: vec!["status".into()], web: true, api: false, password: "viewer-password-1".into() }).unwrap();
    Arc::new(a)
}

fn seed(a: &App, items: &[(i64, bool)]) {
    let dir = crate::storage::backup_dir(false, &a.dir);
    std::fs::create_dir_all(&dir).unwrap();
    for (at, sched) in items {
        std::fs::write(dir.join(crate::storage::backup_name(*at, *sched)), format!("{{\"foilgateway_backup\":1,\"at\":{at}}}")).unwrap();
    }
}

fn kept(a: &App) -> Vec<(i64, bool)> {
    crate::storage::list(&crate::storage::backup_dir(false, &a.dir)).iter().map(|k| (k.at, k.scheduled)).collect()
}

fn rq(method: &str, path: &str, query: &[(&str, &str)], body: Value, token: &str) -> Req {
    Req {
        method: method.into(),
        path: path.into(),
        query: query.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
        headers: HashMap::from([("x-fg".into(), "1".into()), ("cookie".into(), format!("fg_session={token}"))]),
        body: body.to_string().into_bytes(),
        ip: "10.0.0.9".into(),
        local: "127.0.0.1".into(),
        local_port: 18843,
    }
}

#[test]
fn lowering_backups_to_keep_prunes_scheduled_and_manual_right_away() {
    let a = app();
    let boss = a.auth.login("boss", "boss-password-123", "10.0.0.1").unwrap();
    seed(&a, &[(1000, true), (1100, false), (1200, true), (1300, false), (1400, true), (1500, false)]);
    let r = route(&a, &rq("POST", "/api/storage", &[], json!({"action": "schedule", "keep": 6}), &boss));
    assert_eq!(r.status, 200);
    assert_eq!(kept(&a).len(), 6, "nothing removed while under the limit");
    let r = route(&a, &rq("POST", "/api/storage", &[], json!({"action": "schedule", "keep": 3}), &boss));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(kept(&a), vec![(1500, false), (1400, true), (1300, false)], "saving a lower number trims to the newest 3 of both kinds at once");
    assert_eq!(storage_view(&a)["schedule"]["keep"], 3);
    let r = route(&a, &rq("POST", "/api/storage", &[], json!({"action": "schedule", "keep": 1}), &boss));
    assert_eq!(r.status, 200);
    assert_eq!(kept(&a), vec![(1500, false)]);
    let r = route(&a, &rq("POST", "/api/storage", &[], json!({"action": "schedule", "keep": 0}), &boss));
    assert_eq!(r.status, 400, "0 is refused");
    assert_eq!(kept(&a), vec![(1500, false)]);
    std::fs::remove_dir_all(&a.dir).unwrap();
}

#[test]
fn a_kept_backup_can_be_removed_but_only_by_its_exact_name() {
    let a = app();
    let boss = a.auth.login("boss", "boss-password-123", "10.0.0.1").unwrap();
    seed(&a, &[(1000, true), (1100, false), (1200, true)]);
    let outside = std::path::Path::new(&a.dir).join("users.json");
    assert!(outside.exists());
    for bad_id in ["../users.json", "../../etc/passwd", "foilgw-1100-manual.json/../users.json", "..", "foilgw-1100-manual.json.bak", "notes.txt", ""] {
        let r = route(&a, &rq("POST", "/api/storage", &[], json!({"action": "delete", "id": bad_id}), &boss));
        assert_eq!(r.status, 400, "{bad_id}");
    }
    let r = route(&a, &rq("POST", "/api/storage", &[], json!({"action": "delete"}), &boss));
    assert_eq!(r.status, 400, "missing id");
    assert!(outside.exists(), "nothing outside the backup folder is touched");
    assert_eq!(kept(&a).len(), 3);
    let r = route(&a, &rq("POST", "/api/storage", &[], json!({"action": "delete", "id": "foilgw-1100-manual.json"}), &boss));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(kept(&a), vec![(1200, true), (1000, true)]);
    let r = route(&a, &rq("POST", "/api/storage", &[], json!({"action": "delete", "id": "foilgw-1100-manual.json"}), &boss));
    assert_eq!(r.status, 400, "already gone");
    assert!(a.log.rows("change", "foilgw-1100-manual.json removed by boss", 0, 5).len() == 1, "the removal is logged");
    std::fs::remove_dir_all(&a.dir).unwrap();
}

#[test]
fn a_kept_backup_downloads_as_an_attachment_with_its_exact_contents() {
    let a = app();
    let boss = a.auth.login("boss", "boss-password-123", "10.0.0.1").unwrap();
    seed(&a, &[(1000, true), (1100, false)]);
    let r = route(&a, &rq("GET", "/api/storage/backup", &[("id", "foilgw-1100-manual.json")], json!({}), &boss));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.kind, "application/json");
    assert_eq!(r.body, b"{\"foilgateway_backup\":1,\"at\":1100}");
    assert!(r.extra.iter().any(|h| h == "Content-Disposition: attachment; filename=\"foilgw-1100-manual.json\""), "{:?}", r.extra);
    for bad_id in ["../users.json", "..%2Fusers.json", "foilgw-1100-manual.json/x", "..", "storage.json", ""] {
        let r = route(&a, &rq("GET", "/api/storage/backup", &[("id", bad_id)], json!({}), &boss));
        assert_eq!(r.status, 400, "{bad_id}");
    }
    let r = route(&a, &rq("GET", "/api/storage/backup", &[], json!({}), &boss));
    assert_eq!(r.status, 400, "missing id");
    let r = route(&a, &rq("GET", "/api/storage/backup", &[("id", "foilgw-9999-auto.json")], json!({}), &boss));
    assert_eq!(r.status, 400, "not there");
    std::fs::remove_dir_all(&a.dir).unwrap();
}

#[test]
fn kept_backup_download_remove_and_schedule_are_admin_only() {
    let a = app();
    let viewer = a.auth.login("viewer", "viewer-password-1", "10.0.0.2").unwrap();
    seed(&a, &[(1000, true), (1100, false), (1200, true)]);
    assert_eq!(route(&a, &rq("GET", "/api/storage/backup", &[("id", "foilgw-1100-manual.json")], json!({}), &viewer)).status, 403);
    assert_eq!(route(&a, &rq("POST", "/api/storage", &[], json!({"action": "delete", "id": "foilgw-1100-manual.json"}), &viewer)).status, 403);
    assert_eq!(route(&a, &rq("POST", "/api/storage", &[], json!({"action": "schedule", "keep": 1}), &viewer)).status, 403);
    assert_eq!(route(&a, &rq("GET", "/api/storage/backup", &[("id", "foilgw-1100-manual.json")], json!({}), "")).status, 401, "signed out");
    assert_eq!(need(&rq("GET", "/api/storage/backup", &[], json!({}), "")), Need::Admin);
    assert_eq!(kept(&a).len(), 3, "nothing removed by refused calls");
    std::fs::remove_dir_all(&a.dir).unwrap();
}
