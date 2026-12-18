use super::*;

#[test]
#[ignore = "Local headless API harness, run only with an explicit loopback measurement fixture"]
fn browser_api_server() {
    let target=std::env::var("FOILGW_TEST_MEASUREMENT").expect("local fixture required");assert!(target.starts_with("http://127.0.0.1:"));
    let a=app();let mac="02:00:00:00:00:02";
    write_lock(&a.policy).devices.insert(mac.into(),crate::policy::Device{name:"Local fixture client".into(),ip:"192.168.1.10".into(),..Default::default()});
    for audit in [false,true] {mutex(&a.recent).add(crate::recent::Key{mac:mac.into(),reason:"country".into(),remote:"8.8.8.8".into(),proto:"tcp".into(),port:443,outbound:true,audit},now());}
    if std::env::var("FOILGW_ISOLATED_API").as_deref()==Ok("1") {
        assert!(std::fs::read_to_string("/proc/self/uid_map").unwrap().split_whitespace().collect::<Vec<_>>().last()==Some(&"1"));
        assert!(!std::path::Path::new("/run/systemd/private").exists());
        let worker=a.clone();std::thread::spawn(move||loop {worker.poll_detection();std::thread::sleep(Duration::from_secs(2));});
    }
    if let (Ok(url),Ok(ca))=(std::env::var("FOILGW_TEST_UPDATE_API"),std::env::var("FOILGW_TEST_UPDATE_CA_DER")) {
        assert!(url.starts_with("https://localhost:"));
        crate::updater::set_test_api(url,std::fs::read(ca).unwrap());crate::updater::load_state(&a.dir);
        crate::updater::start_checker(a.dir.clone(),crate::updater::Timing{first:Duration::from_secs(1),every:Duration::from_secs(3),retry:Duration::from_secs(1)});
    }
    let tls=cert(&a.dir).unwrap();let listener=TcpListener::bind("127.0.0.1:18843").unwrap();println!("LOCAL_API_READY {}",a.dir);
    for tcp in listener.incoming().flatten(){let(a,tls)=(a.clone(),tls.clone());std::thread::spawn(move||{let _=handle(&a,tls,tcp);});}
}

#[test]
fn list_add_url_rules_after_h2_piece_2() {
    let a = app();
    let token = a.auth.login("tester", "local-fixture-password", "127.0.0.1").unwrap();
    let ask = |url: &str| {
        let mut r = req("POST", &token, "");
        r.path = "/api/dns/lists".into();
        r.body = json!({"action": "list_add", "url": url, "name": "t"}).to_string().into_bytes();
        let g = route(&a, &r);
        (g.status, String::from_utf8_lossy(&g.body).to_string())
    };
    let urls = read_lock(&a.policy).dns.lists.iter().map(|l| l.url.clone()).collect::<Vec<_>>();
    let (st, body) = ask("ftp://example.com/list.txt");
    assert_eq!(st, 400, "{body}");
    assert!(body.contains("starting with https://"), "{body}");
    let (st, body) = ask("https:// example.com/list.txt");
    assert_eq!(st, 400, "{body}");
    let (st, body) = ask(&("https://example.com/".to_string() + &"a".repeat(2000)));
    assert_eq!(st, 400, "{body}");
    assert!(body.contains("too long"), "{body}");
    let local = "That address is on this gateway or only works on one cable (link-local).";
    for u in [
        "http://example.com/list.txt",
        "http://127.0.0.1:1/block.txt",
        "https://127.0.0.1:1/block2.txt",
        "https://localhost/list.txt",
        "https://[::1]/list.txt",
        "https://0.0.0.0/list.txt",
        "https://169.254.1.1/list.txt",
        "https://[fe80::1]/list.txt",
    ] {
        let (st, body) = ask(u);
        assert_eq!(st, 400, "{u} {body}");
        if u.starts_with("http://") {
            assert!(body.contains("starting with https://"), "{u} {body}");
        } else {
            assert!(body.contains(local), "{u} {body}");
        }
        assert!(!body.contains("couldn't snapshot existing rules"), "{u} {body}");
    }
    let now = read_lock(&a.policy).dns.lists.iter().map(|l| l.url.clone()).collect::<Vec<_>>();
    assert_eq!(now, urls, "rejected addresses must not be saved");
    let ok_url = "https://1.1.1.1/block.txt";
    let (st, body) = ask(ok_url);
    assert!(!body.contains("starting with https://"), "{st} {body}");
    assert!(!body.contains(local), "{st} {body}");
    let now = read_lock(&a.policy).dns.lists.iter().map(|l| l.url.clone()).collect::<Vec<_>>();
    if st == 200 {
        assert!(now.contains(&ok_url.into()), "{now:?}");
    } else {
        assert!(body.contains("couldn't snapshot existing rules"), "https:// to a public address was not rejected by the address check: {st} {body}");
        assert_eq!(now, urls, "no list was saved when rules could not be snapshotted");
    }
    std::fs::remove_dir_all(&a.dir).unwrap();
}
