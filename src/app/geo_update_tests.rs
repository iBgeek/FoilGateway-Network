use super::*;

#[test]
fn rules_refresh_only_when_the_location_database_changed() {
    assert!(geo_refresh_due(GeoUpdate::Unchanged, None, 1, true));
    assert!(!geo_refresh_due(GeoUpdate::Unchanged, Some(1), 1, true));
    assert!(!geo_refresh_due(GeoUpdate::Failed, Some(1), 1, true));
    assert!(geo_refresh_due(GeoUpdate::Unchanged, Some(1), 2, true));
    assert!(geo_refresh_due(GeoUpdate::Changed, Some(2), 2, true));
    assert!(!geo_refresh_due(GeoUpdate::Changed, None, 2, false));
}

#[test]
fn current_location_files_report_unchanged_every_minute() {
    let dir = std::env::temp_dir().join(format!("fg-geoup-{}", crate::auth::token()));
    let geo_dir = dir.join("geo");
    std::fs::create_dir_all(&geo_dir).unwrap();
    std::fs::write(dir.join("gateway.conf"), "mode=bridge\nlan=eth1\nwan=eth0\nsafety_hosts=10.10.10.42\nadmin_port=8443\n").unwrap();
    std::fs::write(geo_dir.join("geo4.bin"), [0u8; 38]).unwrap();
    std::fs::write(geo_dir.join("geo6.bin"), []).unwrap();
    let (month, _) = month_of(now());
    std::fs::write(geo_dir.join("geo.json"), serde_json::json!({"month": month, "fetched_at": 0, "url": "", "bytes": 0, "error": ""}).to_string()).unwrap();
    let conf = dir.join("gateway.conf").display().to_string();
    let a = App::open_in(&conf, &dir.display().to_string());
    a.geo_wait();
    assert_eq!(a.update_geo(), GeoUpdate::Unchanged);
    let mut p = read_lock(&a.policy).clone();
    p.geo = true;
    *write_lock(&a.policy) = p;
    geo::NEXT_TRY.store(0, Ordering::Relaxed);
    let gen = a.geo_gen.load(Ordering::Relaxed);
    let mut done = Some(gen);
    let mut refreshes = 0;
    for _ in 0..5 {
        let up = a.update_geo();
        assert_eq!(up, GeoUpdate::Unchanged);
        if let Some(g) = a.geo_rules_due(up, done) {
            refreshes += 1;
            done = Some(g);
        }
    }
    assert_eq!(refreshes, 0);
    a.geo_reloaded();
    assert!(a.geo_rules_due(GeoUpdate::Unchanged, done).is_some() || !read_lock(&a.geo).loaded());
    let _ = std::fs::remove_dir_all(dir);
}
