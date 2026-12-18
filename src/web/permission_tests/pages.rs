use super::*;

static LOOPBACK_SLOTS: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn one_list_permission_cant_change_the_other_list() {
    let a = app();
    write_lock(&a.policy).white.push("203.0.113.9".into());
    custom(&a, "blocker", &["block_list"], true, false);
    custom(&a, "allower", &["allow_list"], true, false);
    custom(&a, "both", &["block_list", "allow_list"], true, false);
    let b = a.auth.login("blocker", "custom-password-1", "10.0.0.2").unwrap();
    let w = a.auth.login("allower", "custom-password-1", "10.0.0.3").unwrap();
    let both = a.auth.login("both", "custom-password-1", "10.0.0.4").unwrap();
    let r = route(&a, &with_cookie(rq("POST", "/api/list", json!({"list": "black", "add": "203.0.113.9"})), &b));
    assert_eq!(r.status, 403);
    assert!(read_lock(&a.policy).white.contains(&"203.0.113.9".to_string()), "White list untouched");
    assert!(!read_lock(&a.policy).black.contains(&"203.0.113.9".to_string()));
    assert_ne!(route(&a, &with_cookie(rq("POST", "/api/list", json!({"list": "black", "add": "198.51.100.7"})), &b)).status, 403);
    assert_ne!(route(&a, &with_cookie(rq("POST", "/api/list", json!({"list": "black", "add": "203.0.113.9"})), &both)).status, 403);
    let dd = json!({"mac": "aa:bb:cc:dd:ee:ff", "reason": "devdeny", "remote": "192.0.2.1"});
    assert_eq!(route(&a, &with_cookie(rq("POST", "/api/allow", dd.clone()), &w)).status, 403);
    assert_ne!(route(&a, &with_cookie(rq("POST", "/api/allow", dd), &both)).status, 403);
    assert_ne!(route(&a, &with_cookie(rq("POST", "/api/allow", json!({"mac": "aa:bb:cc:dd:ee:ff", "reason": "black", "remote": "192.0.2.1"})), &w)).status, 403);
    std::fs::remove_dir_all(&a.dir).unwrap();
}

#[test]
fn anyone_changes_their_own_password_with_the_current_one_and_other_sign_ins_end() {
    let a = app();
    custom(&a, "watcher", &["status"], true, true);
    let mine = a.auth.login("watcher", "custom-password-1", "10.0.0.9").unwrap();
    let other = a.auth.login("watcher", "custom-password-1", "10.0.0.8").unwrap();
    let ask = |body: Value| route(&a, &with_cookie(rq("POST", "/api/me/password", body), &mine)).status;
    assert_eq!(ask(json!({"current": "custom-password-1", "password": "Brand-new-pass-1", "again": "Brand-new-pass-2"})), 400, "repeat must match");
    assert_eq!(ask(json!({"current": "wrong-one", "password": "Brand-new-pass-1", "again": "Brand-new-pass-1"})), 400, "current must be right");
    assert_eq!(ask(json!({"password": "Brand-new-pass-1", "again": "Brand-new-pass-1"})), 400, "current is required");
    assert!(a.auth.user_for(&other).is_some(), "nothing changed yet");
    assert_eq!(ask(json!({"current": "custom-password-1", "password": "Brand-new-pass-1", "again": "Brand-new-pass-1"})), 200);
    assert!(a.auth.user_for(&mine).is_some(), "the session that changed it stays");
    assert!(a.auth.user_for(&other).is_none(), "other sign-ins end");
    assert!(a.auth.login("watcher", "Brand-new-pass-1", "10.0.0.7").is_ok());
    let key = a.auth.new_key("watcher").unwrap();
    assert_eq!(route(&a, &with_key(rq("POST", "/api/me/password", json!({"current": "Brand-new-pass-1", "password": "Another-pass-12", "again": "Another-pass-12"})), &key)).status, 403);
    let boss = a.auth.login("boss", "boss-password-123", "10.0.0.6").unwrap();
    let w = a.auth.login("watcher", "Brand-new-pass-1", "10.0.0.5").unwrap();
    let edit = json!({"action": "save", "old_name": "watcher", "name": "watcher", "role": "custom", "perms": ["status"], "web": true, "api": true, "password": "Admin-set-pass-1"});
    assert_eq!(route(&a, &with_cookie(rq("POST", "/api/users", edit), &boss)).status, 200);
    assert!(a.auth.user_for(&w).is_none());
    assert!(a.auth.user_for(&boss).is_some());
    std::fs::remove_dir_all(&a.dir).unwrap();
}

#[test]
fn reading_pages_doesnt_keep_an_update_and_setup_confirm_is_post_only() {
    let a = app();
    let boss = a.auth.login("boss", "boss-password-123", "10.0.0.6").unwrap();
    crate::updater::write_pending(&a.dir, "1.0.0", "1.0.1", 600, true).unwrap();
    assert_eq!(route(&a, &with_cookie(rq("GET", "/api/dashboard", json!({})), &boss)).status, 200);
    assert_eq!(route(&a, &with_cookie(rq("GET", "/api/updates", json!({})), &boss)).status, 200);
    assert!(crate::updater::read_pending(&a.dir).is_some(), "a GET must not keep the update");
    assert_eq!(route(&a, &with_cookie(rq("POST", "/api/updates/ack", json!({})), &boss)).status, 200);
    assert!(crate::updater::read_pending(&a.dir).is_none());
    assert_ne!(route(&a, &rq("GET", "/api/setup/confirm", json!({}))).status, 200);
    std::fs::remove_dir_all(&a.dir).unwrap();
}

#[test]
fn status_without_the_status_permission_has_no_dashboard_data() {
    let a = app();
    custom(&a, "nobody", &[], true, true);
    let key = a.auth.new_key("nobody").unwrap();
    let r = route(&a, &with_key(rq("GET", "/api/status", json!({})), &key));
    assert_eq!(r.status, 200);
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    for k in ["auditing", "blocked_today", "mem_used", "disk_used", "host", "new_devices"] {
        assert!(v.get(k).is_none(), "{k} leaked");
    }
    assert!(v.get("mode").is_some() && v.get("version").is_some());
    let boss = a.auth.login("boss", "boss-password-123", "10.0.0.6").unwrap();
    let v: Value = serde_json::from_slice(&route(&a, &with_cookie(rq("GET", "/api/status", json!({})), &boss)).body).unwrap();
    assert!(v.get("auditing").is_some() && v.get("blocked_today").is_some());
    std::fs::remove_dir_all(&a.dir).unwrap();
}

#[test]
fn port_change_is_kept_only_from_the_new_port() {
    let a = app();
    let t = a.auth.login("boss", "boss-password-123", "10.0.0.9").unwrap();
    a.wait_for_port_for_test(19443);
    let out = route(&a, &with_cookie(rq("POST", "/api/confirm", json!({})), &t));
    assert_eq!(out.status, 200);
    let v: Value = serde_json::from_slice(&out.body).unwrap();
    assert_eq!((v["kept"].as_bool(), v["port"].as_u64()), (Some(false), Some(19443)));
    assert_eq!(a.pending_port(), Some(19443), "old port's Keep it must not keep the change");
    let pol = read_lock(&a.policy).clone();
    assert!(a.change(None, pol, "another change").is_err(), "a new change must not keep the port change either");
    assert_eq!(a.pending_port(), Some(19443));
    let mut r = with_cookie(rq("POST", "/api/confirm", json!({})), &t);
    r.local_port = 19443;
    let v: Value = serde_json::from_slice(&route(&a, &r).body).unwrap();
    assert_eq!(v["kept"], true);
    a.restart.store(false, std::sync::atomic::Ordering::Relaxed);
    std::fs::remove_dir_all(&a.dir).unwrap();
}

#[test]
fn a_crashed_page_gives_its_slot_back_and_one_address_gets_eight() {
    let ip = "203.0.113.77";
    let held: Vec<_> = (0..MAX_PER_IP).map(|_| Slot::take(ip, false).expect("room for eight")).collect();
    assert!(Slot::take(ip, false).is_none(), "a ninth from one address is refused");
    assert!(Slot::take("203.0.113.78", false).map(drop).is_some(), "another address still gets in");
    drop(held);
    let r = std::panic::catch_unwind(|| {
        let _s = Slot::take(ip, false).unwrap();
        panic!("page crashed")
    });
    assert!(r.is_err());
    let again: Vec<_> = (0..MAX_PER_IP).map(|_| Slot::take(ip, false).expect("the crash gave its slot back")).collect();
    drop(again);
    assert!(mutex(&PER_IP).as_ref().map_or(true, |m| !m.contains_key(ip)));
}

#[test]
fn slow_clients_are_cut_off_and_cant_hold_every_slot() {
    let _one = LOOPBACK_SLOTS.lock().unwrap_or_else(|e| e.into_inner());
    use std::io::Read as _;
    let a = app();
    let tls = cert(&a.dir).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let _ = listen_on(a, tls, l.incoming().flatten(), port);
    });
    let open = || {
        let c = TcpStream::connect(("127.0.0.1", port)).unwrap();
        c.set_read_timeout(Some(Duration::from_millis(700))).unwrap();
        c
    };
    let closed = |c: &mut TcpStream| matches!(c.read(&mut [0u8; 64]), Ok(0)) || matches!(c.read(&mut [0u8; 64]), Err(ref e) if e.kind() == std::io::ErrorKind::ConnectionReset);
    let mut slow: Vec<TcpStream> = (0..MAX_PER_IP).map(|_| open()).collect();
    std::thread::sleep(Duration::from_millis(200));
    for c in &mut slow {
        std::io::Write::write_all(c, b"\x16").unwrap();
    }
    let mut ninth = open();
    assert!(closed(&mut ninth), "a ninth connection from one address is dropped");
    let t = Instant::now();
    for c in &mut slow {
        c.set_read_timeout(Some(Duration::from_secs(HEAD_SECS + 5))).unwrap();
        let _ = c.read(&mut [0u8; 64]);
    }
    let took = t.elapsed();
    assert!(took < Duration::from_secs(HEAD_SECS + 4), "slow clients were cut off at the deadline, took {took:?}");
    std::thread::sleep(Duration::from_millis(200));
    let mut fresh = open();
    assert!(!closed(&mut fresh), "after the slow ones are cut off a new connection is served");
}

#[test]
fn unusable_settings_ports_are_refused() {
    assert!(port_problem(22, 8443).is_some());
    assert!(port_problem(53, 8443).is_some());
    assert!(port_problem(0, 8443).is_some());
    assert!(port_problem(70000, 8443).is_some());
    let busy = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let p = busy.local_addr().unwrap().port();
    assert!(port_problem(p as u64, 8443).unwrap().contains("in use"));
    assert!(port_problem(p as u64, p).is_none(), "the current port is fine");
    drop(busy);
    assert!(port_problem(p as u64, 8443).is_none());
}

#[test]
fn a_freed_port_reads_free_while_helper_programs_start_500_times() {
    let _one = LOOPBACK_SLOTS.lock().unwrap_or_else(|e| e.into_inner());
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hs: Vec<_> = (0..8)
        .map(|_| {
            let stop = stop.clone();
            std::thread::spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let _ = std::process::Command::new("true").status();
                }
            })
        })
        .collect();
    let mut wrong = vec![];
    for round in 0..500 {
        let busy = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let p = busy.local_addr().unwrap().port();
        let held = port_problem(p as u64, 8443).is_some();
        drop(busy);
        let freed = port_problem(p as u64, 8443).is_none();
        if !held || !freed {
            wrong.push((round, p, held, freed));
        }
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    for h in hs {
        h.join().unwrap();
    }
    assert!(wrong.is_empty(), "{} of 500 rounds misread (round, port, held read as in use, freed read as free): {:?}", wrong.len(), &wrong[..wrong.len().min(5)]);
}

#[test]
fn allow_list_alone_cant_open_ports_or_empty_a_deny_list() {
    let a = app();
    let mac = "aa:bb:cc:dd:ee:ff";
    write_lock(&a.policy).devices.insert(mac.into(), crate::policy::Device { deny: vec!["203.0.113.0/24".into(), "tcp/5900".into()], ..Default::default() });
    custom(&a, "allower", &["allow_list"], true, false);
    let key = a.auth.login("allower", "custom-password-1", "10.0.0.9").unwrap();
    let r = route(&a, &with_cookie(rq("POST", "/api/allow", json!({"mac": mac, "reason": "wan", "proto": "tcp", "port": 5900})), &key));
    assert_eq!(r.status, 403);
    let r = route(&a, &with_cookie(rq("POST", "/api/allow", json!({"mac": mac, "reason": "black", "remote": "203.0.113.7"})), &key));
    assert_eq!(r.status, 403);
    let r = route(&a, &with_cookie(rq("POST", "/api/allow", json!({"mac": mac, "reason": "lanport", "proto": "tcp", "port": 5900})), &key));
    assert_eq!(r.status, 403);
    let p = read_lock(&a.policy);
    assert_eq!(p.devices[mac].deny, vec!["203.0.113.0/24".to_string(), "tcp/5900".to_string()], "deny list untouched");
    assert!(!p.inbound.iter().any(|i| i.port == 5900), "no port opened");
    drop(p);
    std::fs::remove_dir_all(&a.dir).unwrap();
}

#[test]
fn only_the_owner_or_an_admin_keeps_a_change() {
    let a = app();
    custom(&a, "jarvis", &["block_list"], true, true);
    custom(&a, "kid", &["status"], true, true);
    let kid = a.auth.login("kid", "custom-password-1", "10.0.0.2").unwrap();
    let kid_key = a.auth.new_key("kid").unwrap();
    a.test_pending("jarvis");
    for r in [route(&a, &with_cookie(rq("POST", "/api/confirm", json!({})), &kid)), route(&a, &with_key(rq("POST", "/api/confirm", json!({})), &kid_key))] {
        assert_eq!(r.status, 200);
        assert_eq!(serde_json::from_slice::<Value>(&r.body).unwrap()["kept"], false, "someone else's change");
    }
    assert!(mutex(&a.pending).is_some(), "still waiting");
    let p = mutex(&a.pending).take().unwrap();
    assert!(p.may_keep("jarvis", false) && p.may_keep("boss", true) && !p.may_keep("kid", false));
    a.test_pending("");
    let p = mutex(&a.pending).take().unwrap();
    assert!(!p.may_keep("", false) && p.may_keep("boss", true));
    std::fs::remove_dir_all(&a.dir).unwrap();
}

use std::io::{Read as _, Write as _};

#[test]
fn held_open_connections_make_room_for_new_ones() {
    let _one = LOOPBACK_SLOTS.lock().unwrap_or_else(|e| e.into_inner());
    let a = app();
    let tls = cert(&a.dir).unwrap();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let _ = listen_on(a, tls, l.incoming().flatten(), port);
    });
    let mut cfg = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(rustls::crypto::ring::default_provider())).with_safe_default_protocol_versions().unwrap().dangerous().with_custom_certificate_verifier(std::sync::Arc::new(AnyCert)).with_no_client_auth();
    cfg.alpn_protocols.clear();
    let cfg = std::sync::Arc::new(cfg);
    let get = |path: &str| {
        let tcp = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let c = rustls::ClientConnection::new(cfg.clone(), "localhost".try_into().unwrap()).unwrap();
        let mut s = rustls::StreamOwned::new(c, tcp);
        s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes()).unwrap();
        let mut b = [0u8; 4096];
        let n = s.read(&mut b).unwrap_or(0);
        (s, String::from_utf8_lossy(&b[..n]).to_string())
    };
    let mut held = vec![];
    for _ in 0..MAX_PER_IP {
        let (s, head) = get("/login");
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        held.push((s, head.contains("Connection: keep-alive")));
    }
    assert!(held.iter().filter(|h| h.1).count() <= MAX_PER_IP - 2, "never more held open than leaves room for two more");
    let t = Instant::now();
    let mut ok = 0;
    for _ in 0..4 {
        let (_s, head) = get("/login");
        ok += head.starts_with("HTTP/1.1 200") as usize;
    }
    assert_eq!(ok, 4, "new connections from the same address are served while others are held open");
    assert!(t.elapsed() < Duration::from_secs(4), "and without waiting for the idle timeout: {:?}", t.elapsed());
}

#[derive(Debug)]
struct AnyCert;
impl rustls::client::danger::ServerCertVerifier for AnyCert {
    fn verify_server_cert(&self, _: &rustls::pki_types::CertificateDer<'_>, _: &[rustls::pki_types::CertificateDer<'_>], _: &rustls::pki_types::ServerName<'_>, _: &[u8], _: rustls::pki_types::UnixTime) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _: &[u8], _: &rustls::pki_types::CertificateDer<'_>, _: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(&self, _: &[u8], _: &rustls::pki_types::CertificateDer<'_>, _: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider().signature_verification_algorithms.supported_schemes()
    }
}

#[test]
fn confirm_waits_until_a_running_apply_has_built_the_bridge() {
    let a = app();
    let step = mutex(&a.setup_step);
    let (tx, rx) = std::sync::mpsc::channel();
    let b = a.clone();
    let t = std::thread::spawn(move || {
        let r = crate::web::setup::setup_confirm(&b, &rq("POST", "/api/setup/confirm", json!({})));
        tx.send(r.status).unwrap();
    });
    assert!(rx.recv_timeout(std::time::Duration::from_millis(300)).is_err(), "confirm answered while setup apply was still running");
    drop(step);
    assert_eq!(rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap(), 200);
    t.join().unwrap();
    std::fs::remove_dir_all(&a.dir).unwrap();
}

#[test]
fn a_setup_info_read_after_the_confirm_does_not_start_setup_again() {
    let a = app();
    *mutex(&a.wizard) = crate::wizard::Wizard { step: "Done".into(), ..Default::default() };
    assert!(!a.setup_mode());
    let r = crate::web::setup::setup_info(&a, &rq("GET", "/api/setup/info", json!({})));
    assert_eq!(r.status, 200);
    assert!(!mutex(&a.wizard).active, "a late setup info read turned the finished wizard back on");
    assert!(!a.needs_setup());
    assert!(!a.setup_mode());
    std::fs::remove_dir_all(&a.dir).unwrap();
}
