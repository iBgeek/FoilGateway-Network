use super::*;

#[test]
fn detection_runs_while_the_rules_are_being_built() {
    let dir = std::env::temp_dir().join(format!("fg-detlock-{}", crate::auth::token()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("gateway.conf"), "mode=bridge\nlan=eth1\nwan=eth0\nsafety_hosts=10.10.10.42\nadmin_port=8443\n").unwrap();
    let conf = dir.join("gateway.conf").display().to_string();
    let a = Arc::new(App::open_in(&conf, &dir.display().to_string()));
    let held = mutex(&a.applying);
    let (tx, rx) = std::sync::mpsc::channel();
    let w = a.clone();
    std::thread::spawn(move || {
        w.poll_detection();
        let _ = tx.send(());
    });
    let done = rx.recv_timeout(Duration::from_secs(5)).is_ok();
    drop(held);
    let _ = rx.recv_timeout(Duration::from_secs(5));
    let _ = std::fs::remove_dir_all(dir);
    assert!(done, "poll_detection waited for the rules lock");
}
