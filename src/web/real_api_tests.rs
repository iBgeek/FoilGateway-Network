use super::*;
fn app() -> Arc<App> {
    static SETUP:Mutex<()>=Mutex::new(());let _guard=mutex(&SETUP);
    let existing=std::env::var("FOILGW_TEST_EXISTING_STATE").ok();
    let dir=existing.as_ref().map(std::path::PathBuf::from).unwrap_or_else(||std::env::temp_dir().join(format!("foilgw-api-test-{}",crate::auth::token())));assert!(dir.starts_with(std::env::temp_dir()));std::fs::create_dir_all(&dir).unwrap();
    let conf=dir.join("gateway.conf");if existing.is_none(){std::fs::write(&conf,"lan=eth1\nwan=eth0\nsafety_hosts=192.168.1.2\nadmin_port=18843\n").unwrap();
    std::fs::write(dir.join("policy.json"),"{\"mode\":\"normal\"}").unwrap();}
    let mut a = App::open_in(conf.to_str().unwrap(), &dir.display().to_string());
    if !a.auth.has_users(){a.auth.add("tester","local-fixture-password").unwrap();}
    a.speed_test=Arc::new(crate::speedtest::SpeedTest::local_fixture(std::env::var("FOILGW_TEST_MEASUREMENT").unwrap_or_else(|_|"http://127.0.0.1:9".into())));
    Arc::new(a)
}
#[test]
fn fewer_log_days_asks_before_deleting_history() {
    let a=app();
    let token=a.auth.login("tester","local-fixture-password","127.0.0.1").unwrap();
    write_lock(&a.policy).log_days=90;
    a.log.add("setting","","old line",crate::caplog::now()-30*86400,0);
    let ask=|body:Value|{let mut r=req("POST",&token,"");r.path="/api/settings".into();r.body=body.to_string().into_bytes();let g=route(&a,&r);(g.status,String::from_utf8_lossy(&g.body).to_string())};
    let (st,body)=ask(json!({"action":"log_days","days":9}));
    assert_eq!(st,200);assert!(body.contains("\"confirm_delete\":1"),"{body}");
    assert_eq!(read_lock(&a.policy).log_days,90,"nothing changed yet");
    assert_eq!(a.log.count_older(9),1,"nothing deleted yet");
    let (st,body)=ask(json!({"action":"log_days","days":9,"confirm":true}));
    assert_eq!(st,200,"{body}");assert!(!body.contains("confirm_delete"),"{body}");
    assert_eq!(read_lock(&a.policy).log_days,9);
    assert_eq!(a.log.count_older(9),0);
    let (_,body)=ask(json!({"action":"log_days","days":5}));
    assert!(!body.contains("confirm_delete"),"{body}");assert_eq!(read_lock(&a.policy).log_days,5);
    std::fs::remove_dir_all(&a.dir).unwrap();
}
#[test]
fn detection_repair_does_not_classify_outcome_from_english_suffix() {
    let log=crate::caplog::Log::open(":memory:").unwrap();
    log.add("alert","cam","Unresolved warning. Blocked.",1,0);
    assert_eq!(true_alerts(log.rows("alert","",0,10),&Default::default()).len(),1);
}
#[test]
fn detection_repair_on_has_canonical_unresolved_postfilter_observation() {
    let a=app();let mut p=read_lock(&a.policy).clone();p.deep_detect=true;
    let text=crate::rules::policy_ruleset(read_lock(&a.cfg).as_ref().unwrap(),&a.plan(&p));
    assert!(text.contains("chain dd_unhandled"),"On must generate real observation, not only retain a flag");
    assert!(text.contains("dd_syn4")&&text.contains("dd_syn6"));
    p.deep_detect=false;let text=crate::rules::policy_ruleset(read_lock(&a.cfg).as_ref().unwrap(),&a.plan(&p));
    assert!(!text.contains("chain dd_unhandled"));
}
#[test]
fn router_side_port_scan_stays_bounded() {
    let a=app();
    let mac="aa:bb:cc:00:11:22";
    let before=read_lock(&a.policy).inbound.len();
    for port in 1..=10_000u16 { a.saw_inbound("tcp",port,mac,"203.0.113.9"); }
    let p=read_lock(&a.policy).clone();
    let follows=p.inbound.iter().filter(|i|i.mac==mac&&i.follow).count();
    let seen=p.inbound.iter().filter(|i|i.mac==mac&&i.new).count();
    assert_eq!(seen,crate::app::SEEN_PORTS_MAX,"seen-only ports are capped");
    assert!(p.inbound.iter().filter(|i|i.mac==mac&&i.new).all(|i|i.port>10_000-crate::app::SEEN_PORTS_MAX as u16-follows as u16),"the oldest go first");
    assert!(p.inbound.len()<=before+crate::app::SEEN_PORTS_MAX+follows);
    let seen=seen+follows;
    let text=crate::rules::policy_ruleset(read_lock(&a.cfg).as_ref().unwrap(),&a.plan(&p));
    assert!(!text.contains(&format!("ether daddr {mac}")),"seen-only ports add no rules");
    let disk=crate::policy::Policy::load(&a.policy_path());
    assert!(disk.inbound.iter().filter(|i|i.mac==mac).count()<seen);
    let mut q=p.clone();
    if let Some(i)=q.inbound.iter_mut().find(|i|i.mac==mac&&i.new){i.on=true;i.own=true;i.new=false;}
    let text=crate::rules::policy_ruleset(read_lock(&a.cfg).as_ref().unwrap(),&a.plan(&q));
    assert!(text.contains(&format!("ether daddr {mac}")));
}
#[test]
#[ignore = "needs root and nft, run in a throwaway network namespace"]
fn a_failed_save_after_the_rules_load_is_undone_at_once() {
    let a=app();
    let list=||crate::nft(&["list","ruleset"],None).unwrap();
    let mut first=read_lock(&a.policy).clone();first.block_dot=true;
    a.change(None,first,"first").unwrap();assert!(a.confirm_pending("test"));
    let before=list();let conf=std::fs::read_to_string(&a.conf_path).unwrap();
    let pol_before=read_lock(&a.policy).clone();
    let pp=a.policy_path();std::fs::remove_file(&pp).unwrap();std::fs::create_dir_all(format!("{pp}/x")).unwrap();
    let mut p=pol_before.clone();p.block_vpn=!p.block_vpn;
    let err=a.change(None,p,"second").unwrap_err();
    assert!(err.contains("undone"),"{err}");
    assert_eq!(list(),before,"the old rules are back at once");
    assert_eq!(std::fs::read_to_string(&a.conf_path).unwrap(),conf);
    assert_eq!(read_lock(&a.policy).block_vpn,pol_before.block_vpn);
    assert!(mutex(&a.pending).is_none(),"nothing left waiting");
    assert!(!std::path::Path::new(&format!("{}/pending-undo.json",a.dir)).exists(),"no stale undo record");
}
#[test]
fn a_refresh_never_loads_a_change_still_waiting_for_keep() {
    let a=app();
    a.test_pending("admin");
    assert_eq!(a.load_rules_for_test(),Err(crate::app::WAITING_FOR_TEST.to_string()));
    a.refresh_rules();
    assert!(mutex(&a.pending).is_some(),"the waiting change is still waiting");
    a.undo_now();
    assert!(mutex(&a.pending).is_none());
}
#[test]
fn preview_lists_settings_page_going_lan_only_unless_keep_both() {
    let a=app();
    let preview=|body:serde_json::Value|{
        let r=Req{method:"POST".into(),path:"/api/firewall".into(),query:Default::default(),headers:HashMap::new(),body:body.to_string().into_bytes(),ip:"127.0.0.1".into(),local:"127.0.0.1".into(),local_port:18843};
        let out=firewall_change(&a,&r);assert_eq!(out.status,200);
        let v:serde_json::Value=serde_json::from_slice(&out.body).unwrap();
        v["diff"].as_array().unwrap().iter().any(|l|l["label"]=="Settings Reachable From"&&l["to"]=="Local Network Only")
    };
    let normal=crate::presets::Preset::Normal.bundle().prefer_admin_lan;
    write_lock(&a.cfg).as_mut().unwrap().admin_from_wan=true;
    assert_eq!(preview(json!({"preview":true,"leave_audit":true})),normal);
    assert_eq!(preview(json!({"preview":true,"mode":"normal"})),normal);
    for p in crate::presets::Preset::ALL{assert_eq!(preview(json!({"preview":true,"preset":p})),p.bundle().prefer_admin_lan,"{p:?}");}
    assert!(!preview(json!({"preview":true,"mode":"block_all"})));
    assert!(!preview(json!({"preview":true,"leave_audit":true,"admin_keep_both":true})));
    write_lock(&a.policy).admin_keep_both=true;
    assert!(!preview(json!({"preview":true,"leave_audit":true})));
    write_lock(&a.policy).admin_keep_both=false;
    write_lock(&a.cfg).as_mut().unwrap().admin_from_wan=false;
    assert!(!preview(json!({"preview":true,"leave_audit":true})));
    let _=std::fs::remove_dir_all(&a.dir);
}
#[test]
fn best_practices_skip_saves_without_a_firewall_change() {
    let a=app();
    let r=Req{method:"POST".into(),path:"/api/coach".into(),query:Default::default(),headers:HashMap::new(),body:json!({"dismiss":"block_vpn","answers":{}}).to_string().into_bytes(),ip:"127.0.0.1".into(),local:"127.0.0.1".into(),local_port:18843};
    let out=coach_post(&a,&r);assert_eq!(out.status,200);
    assert!(mutex(&a.pending).is_none(),"no undo timer for a Skip");
    assert_eq!(read_lock(&a.policy).coach_dismissed,vec!["block_vpn".to_string()]);
    let saved=std::fs::read_to_string(a.policy_path()).unwrap();assert!(saved.contains("block_vpn"));
    assert_eq!(coach_post(&a,&r).status,200);assert_eq!(read_lock(&a.policy).coach_dismissed.len(),1);
    let _=std::fs::remove_dir_all(&a.dir);
}
#[test]
fn log_download_uses_the_search_and_today_filters() {
    let a=app();
    a.log.add("alert","aa:aa:aa:aa:aa:01","Camera tried something odd",now(),0);
    a.log.add("alert","aa:aa:aa:aa:aa:02","Printer tried something else",now(),0);
    a.log.add("alert","aa:aa:aa:aa:aa:03","Old kettle line",1,0);
    let token=a.auth.login("tester","local-fixture-password","127.0.0.1").unwrap();
    let get=|query:&[(&str,&str)]|{
        let r=Req{method:"GET".into(),path:"/api/log.txt".into(),query:query.iter().map(|(k,v)|(k.to_string(),v.to_string())).collect(),headers:HashMap::from([("cookie".into(),format!("fg_session={token}"))]),body:vec![],ip:"127.0.0.1".into(),local:"127.0.0.1".into(),local_port:18843};
        let out=route(&a,&r);assert_eq!(out.status,200);String::from_utf8(out.body).unwrap()
    };
    let all=get(&[]);assert!(all.contains("Camera")&&all.contains("Printer"));
    let cam=get(&[("q","Camera")]);assert!(cam.contains("Camera")&&!cam.contains("Printer"),"{cam}");
    let today=get(&[("today","1")]);assert!(today.contains("Camera")&&!today.contains("kettle"),"{today}");assert!(all.contains("kettle"));
    let _=std::fs::remove_dir_all(&a.dir);
}
#[test]
fn only_address_allows_offer_expiry() {
    let pol=crate::policy::Policy::default();
    for r in ["devblock","devlan","telemetry","black","threat","country"]{assert_eq!(allow_action(&pol,r,"",0)["expires"],true,"{r}");}
    assert!(allow_action(&pol,"devdeny","tcp",22)["expires"].is_null());
    assert!(allow_action(&pol,"wan","tcp",8080)["expires"].is_null());
    assert!(allow_action(&pol,"lanport","udp",5000)["expires"].is_null());
}
#[test]
fn apply_paths_honour_keep_both() {
    let mut c=Config::parse("lan=eth1\nwan=eth0\nsafety_hosts=192.168.1.2\n").unwrap();c.admin_from_wan=true;
    assert!(admin_goes_lan(Some(&c),false,true));
    assert!(!admin_goes_lan(Some(&c),true,true));
    assert!(!admin_goes_lan(Some(&c),false,false));
    assert!(!admin_goes_lan(None,false,true));
}
fn req(method:&str,token:&str,action:&str)->Req {
    Req{method:method.into(),path:"/api/speed-test".into(),query:Default::default(),headers:HashMap::from([("x-fg".into(),"1".into()),("cookie".into(),format!("fg_session={token}"))]),body:json!({"action":action}).to_string().into_bytes(),ip:"127.0.0.1".into(),local:"127.0.0.1".into(),local_port:18843}
}
#[test]
fn speed_routes_require_session_csrf_admin_and_valid_action() {
    let a=app();assert_eq!(route(&a,&req("GET","","" )).status,401);
    assert_eq!(route(&a,&req("POST","","run")).status,401);
    let token=a.auth.login("tester","local-fixture-password","127.0.0.1").unwrap();
    let mut r=req("POST",&token,"run");r.headers.remove("x-fg");assert_eq!(route(&a,&r).status,403);
    assert_eq!(speed_test_change(&a,&req("POST",&token,"run"),"not-an-admin").status,403);
    assert_eq!(route(&a,&req("POST",&token,"unknown")).status,400);
    assert_eq!(route(&a,&req("GET",&token,"")).status,200);
    assert_eq!(route(&a,&req("POST",&token,"run")).status,200);
    a.speed_test.cancel();let end=std::time::Instant::now()+Duration::from_secs(5);while a.speed_test.snapshot().running{assert!(std::time::Instant::now()<end);std::thread::sleep(Duration::from_millis(10));}
    std::fs::remove_dir_all(&a.dir).unwrap();
}
#[test]
fn stopping_one_port_does_not_resolve_a_different_allowed_flow() {
    let a=app();let mut b=crate::app::Block{reason:"threat".into(),inif:"eth1".into(),physin:"eth1".into(),smac:String::new(),dmac:String::new(),src:"192.168.1.10".into(),dst:"8.8.8.8".into(),proto:"tcp".into(),dport:443,audit:true};
    a.record_block(&b);b.reason="dot".into();b.audit=false;b.dport=853;a.record_block(&b);assert_eq!(a.log.rows("alert","",0,100).len(),1);
    b.reason="country".into();a.record_block(&b);assert_eq!(a.log.rows("alert","",0,100).len(),1);b.dport=443;a.record_block(&b);assert!(a.log.rows("alert","",0,100).is_empty());std::fs::remove_dir_all(&a.dir).unwrap();
}
#[test]
fn stopped_traffic_generates_evidence_without_alerts() {
    let a=app();
    let mut b=crate::app::Block{reason:"threat".into(),inif:"eth1".into(),physin:"eth1".into(),smac:"02:00:00:00:00:01".into(),dmac:String::new(),src:"192.168.1.10".into(),dst:"8.8.8.8".into(),proto:"tcp".into(),dport:443,audit:false};
    for reason in ["threat","country","mode","telemetry","devblock"]{b.reason=reason.into();a.record_block(&b);}
    assert!(a.log.rows("alert","",0,100).is_empty());assert_eq!(a.log.rows("block","",0,100).len(),5);
    b.reason="threat".into();b.audit=true;a.record_block(&b);assert_eq!(a.log.rows("alert","",0,100).len(),1);assert_eq!(a.log.rows("audit","",0,100).len(),1);
    std::fs::remove_dir_all(&a.dir).unwrap();
}
#[test]
fn map_modes_separate_forwarded_bytes_from_actual_recent_drop_counts() {
    let a=app();let at=std::time::Instant::now();let k=crate::maptraffic::Key{mac:"a".into(),remote:"8.8.8.8".into(),inbound:false};
    {let mut m=mutex(&a.map_traffic);m.sample(HashMap::new(),at);m.sample(HashMap::from([(k,64)]),at);}
    let drop=crate::recent::Key{mac:"a".into(),reason:"country".into(),remote:"1.1.1.1".into(),proto:"tcp".into(),port:443,outbound:true,audit:false};
    {let mut r=mutex(&a.recent);r.add(drop.clone(),now());r.add(drop.clone(),now());r.add(crate::recent::Key{audit:true,..drop.clone()},now());r.add(crate::recent::Key{remote:"9.9.9.9".into(),..drop},now()-120);}
    let traffic=observed_map(&a,false);assert_eq!(traffic["total"],1);assert_eq!(traffic["unplaced_bytes"],64);
    let blocked=observed_map(&a,true);assert_eq!(blocked["total"],2);assert_eq!(blocked["unplaced"],2);assert_eq!(blocked["unplaced_bytes"],0);assert_eq!(blocked["blocked"],true);
    std::fs::remove_dir_all(&a.dir).unwrap();
}
#[test]
fn audit_allowed_new_port_is_not_mistaken_for_a_handled_drop() {
    let a=app();write_lock(&a.policy).devices.insert("02:00:00:00:00:01".into(),crate::policy::Device{ip:"192.168.1.10".into(),..Default::default()});
    let mut b=crate::app::Block{reason:"wan".into(),inif:"eth0".into(),physin:"eth0".into(),dmac:"02:00:00:00:00:01".into(),smac:String::new(),dst:"192.168.1.10".into(),src:"8.8.8.8".into(),proto:"tcp".into(),dport:8080,audit:true};
    a.record_block(&b);assert_eq!(a.log.rows("alert","",0,100).len(),1);
    b.audit=false;a.record_block(&b);assert!(a.log.rows("alert","",0,100).is_empty());assert!(a.log.rows("","",0,100).iter().any(|r|r.kind=="alert"&&r.handled));
    b.audit=true;a.record_block(&b);assert_eq!(a.log.rows("alert","",0,100).len(),1);
    std::fs::remove_dir_all(&a.dir).unwrap();
}

#[test]
fn dns_rebinding_switch_and_allow_list_round_trip_through_the_settings_api() {
    let a=app();
    let token=a.auth.login("tester","local-fixture-password","127.0.0.1").unwrap();
    let call=|method:&str,body:Option<Value>|{let mut r=req(method,&token,"");r.path="/api/dns/settings".into();if let Some(b)=body{r.body=b.to_string().into_bytes();}let g=route(&a,&r);(g.status,serde_json::from_slice::<Value>(&g.body).unwrap_or(Value::Null),String::from_utf8_lossy(&g.body).to_string())};
    let set=|b:Value|->Result<Vec<String>,String>{let mut p=read_lock(&a.policy).clone();let w=crate::web::dnsapi::set_fields(&b,&mut p,crate::web::routerapi::on(&a))?;let text=serde_json::to_string(&p).unwrap();*write_lock(&a.policy)=serde_json::from_str(&text).unwrap();Ok(w)};
    let (st,d,body)=call("GET",None);
    assert_eq!(st,200,"{body}");
    assert_eq!(d["rebind_protect"],json!(true),"on by default: {body}");
    assert_eq!(d["rebind_ok"],json!([]),"{body}");
    assert_eq!(d["rebind_max"],json!(crate::web::dnsapi::REBIND_OK_MAX));
    let w=set(json!({"action":"set","rebind_ok":[" NAS.Example.COM. ","*.corp.example","nas.example.com","xn--bcher-kva.example","a-b.c0.example"]})).unwrap();
    assert!(w.iter().any(|x|x.contains("allow-list")&&x.contains("nas.example.com")),"{w:?}");
    assert_eq!(read_lock(&a.policy).dns.rebind_ok,vec!["nas.example.com","corp.example","xn--bcher-kva.example","a-b.c0.example"],"trimmed, lowercased, trailing dot and wildcard prefix gone, duplicates dropped, survives a save and reload");
    assert!(read_lock(&a.policy).dns.rebind_protect,"setting the list leaves the switch alone");
    let (_,d,_)=call("GET",None);
    assert_eq!(d["rebind_ok"],json!(["nas.example.com","corp.example","xn--bcher-kva.example","a-b.c0.example"]));
    assert_eq!(d["rebind_protect"],json!(true));
    assert!(crate::dnsmod::server::rebind_allowed(&read_lock(&a.policy).dns,"files.nas.example.com",false));
    assert!(!crate::dnsmod::server::rebind_allowed(&read_lock(&a.policy).dns,"evilnas.example.com",false));
    let long_label="a".repeat(64);let long_name=format!("{}.example",["abcdefghij";25].join("."));
    assert!(long_name.len()>253);assert!(crate::web::dnsapi::rebind_name(&format!("{}.example",["abcdefghi";24].join("."))).is_ok(),"a long name under the limit is fine");
    assert!(crate::web::dnsapi::rebind_name(&format!("{}.example","a".repeat(63))).is_ok(),"a 63-character label is fine");
    let hostile:Vec<Value>=vec![json!(""),json!("   "),json!("."),json!(".."),json!("*"),json!("*."),json!("**.example.com"),json!("*.*.example.com"),json!("a.*.example.com"),json!("example.com/path"),json!("http://example.com"),json!("exa mple.com"),json!("example.com\nevil.example"),json!("\texample.com\tx"),json!("a\u{0}b.example"),json!("a..b.example"),json!(".example.com"),json!("-bad.example"),json!("bad-.example"),json!("bad_.example"),json!("com"),json!("localhost"),json!("10.0.0.1"),json!("192.168.1.1."),json!("::1"),json!("[::1]"),json!("bücher.example"),json!("<script>alert(1)</script>"),json!("<b>x</b>.example"),json!("x.example\";"),json!(format!("{long_label}.example")),json!(long_name),json!(5),json!(null),json!(true),json!(["a.example"]),json!({"n":"a.example"})];
    for h in hostile {
        let (st,d,body)=call("POST",Some(json!({"action":"set","rebind_ok":["keep.example",h.clone()]})));
        assert_eq!(st,400,"{h} must be refused: {body}");
        assert!(d["error"].as_str().is_some_and(|e|!e.is_empty()&&!e.contains("snapshot")&&!e.contains("rules")),"refused by validation with a clear error for {h}: {body}");
        assert!(!body.contains('<')&&!body.contains('>'),"raw markup is never echoed back: {body}");
        assert!(set(json!({"action":"set","rebind_ok":["keep.example",h.clone()]})).is_err(),"{h}");
        assert_eq!(read_lock(&a.policy).dns.rebind_ok.len(),4,"nothing changes on a refused list ({h})");
    }
    for bad_shape in [json!("nas.example.com"),json!(1),json!(true),json!({"a":1})] {
        let (st,_,body)=call("POST",Some(json!({"action":"set","rebind_ok":bad_shape})));
        assert_eq!(st,400,"{body}");assert!(body.contains("list"),"{body}");
    }
    for bad_switch in [json!("off"),json!(0),json!([]),json!({})] {
        let (st,_,body)=call("POST",Some(json!({"action":"set","rebind_protect":bad_switch})));
        assert_eq!(st,400,"a non-boolean switch is refused: {body}");assert!(body.contains("on or off"),"{body}");
        assert!(read_lock(&a.policy).dns.rebind_protect);
    }
    let (st,_,body)=call("POST",Some(json!({"action":"set","rebind_protect":false,"rebind_ok":["fine.example","bad name"]})));
    assert_eq!(st,400,"{body}");assert!(body.contains("bad name"),"{body}");
    assert!(read_lock(&a.policy).dns.rebind_protect,"a refused request changes nothing, not even the valid half");
    let max=crate::web::dnsapi::REBIND_OK_MAX;
    assert!((64..=128).contains(&max));
    let full:Vec<String>=(0..max).map(|i|format!("h{i}.example")).collect();
    set(json!({"action":"set","rebind_ok":full})).expect("exactly the cap is fine");
    assert_eq!(read_lock(&a.policy).dns.rebind_ok.len(),max);
    let over:Vec<String>=(0..=max).map(|i|format!("h{i}.example")).collect();
    let (st,d,body)=call("POST",Some(json!({"action":"set","rebind_ok":over})));
    assert_eq!(st,400,"one over the cap is refused: {body}");
    assert!(d["error"].as_str().unwrap().contains(&max.to_string()),"{body}");
    assert_eq!(read_lock(&a.policy).dns.rebind_ok.len(),max);
    let dup_heavy:Vec<String>=(0..max*2).map(|i|format!("H{}.Example.",i%max)).collect();
    set(json!({"action":"set","rebind_ok":dup_heavy})).expect("duplicates collapse before the cap");
    assert_eq!(read_lock(&a.policy).dns.rebind_ok.len(),max);
    let flood:Vec<String>=(0..max*4+1).map(|_|"h1.example".to_string()).collect();
    let (st,_,body)=call("POST",Some(json!({"action":"set","rebind_ok":flood})));
    assert_eq!(st,400,"an oversized request is refused before any work: {body}");assert!(body.contains("at most"),"{body}");
    let w=set(json!({"action":"set","rebind_protect":false,"rebind_ok":[]})).unwrap();
    assert!(w.iter().any(|x|x=="turned DNS rebinding protection off"),"{w:?}");
    assert!(w.iter().any(|x|x=="cleared the DNS rebinding allow-list"),"{w:?}");
    let (_,d,_)=call("GET",None);
    assert_eq!(d["rebind_protect"],json!(false));assert_eq!(d["rebind_ok"],json!([]));
    set(json!({"action":"set","rebind_protect":true})).unwrap();
    let (_,d,_)=call("GET",None);
    assert_eq!(d["rebind_protect"],json!(true));
    assert!(set(json!({"action":"set"})).is_err(),"nothing to change");
    let (st,_,body)=call("POST",Some(json!({"action":"set","rebind_ok":["ok.example"]})));
    assert!(st==200||body.contains("snapshot")||body.contains("rules"),"a valid list passes validation and reaches the rules step: {st} {body}");
    std::fs::remove_dir_all(&a.dir).unwrap();
}

mod browser;
#[test]
fn telemetry_panel_lists_blocks_and_allow_exceptions_can_be_added_and_removed() {
    let a=app();
    let token=a.auth.login("tester","local-fixture-password","127.0.0.1").unwrap();
    let mac="aa:bb:cc:dd:ee:01";
    {let mut p=read_lock(&a.policy).clone();p.devices.insert(mac.into(),crate::policy::Device{name:"Work laptop".into(),telemetry:true,..Default::default()});*write_lock(&a.policy)=p;}
    write_lock(&a.feeds).telemetry_hosts=vec!["vortex.data.microsoft.com".to_string()];
    let m=crate::caplog::Meta{reason:"telemetry".into(),remote:"20.42.65.92".into(),proto:"tcp".into(),port:443,dir:"out".into(),domain:"vortex.data.microsoft.com".into(),outcome:"dropped".into()};
    a.log.add_block("block",mac,"Work laptop to 20.42.65.92: telemetry",crate::caplog::now()-60,0,&m);
    let call=|method:&str,path:&str,body:Value|{let mut r=req(method,&token,"");r.path=path.split('?').next().unwrap().into();if let Some((_,q))=path.split_once('?'){for kv in q.split('&'){if let Some((k,v))=kv.split_once('='){r.query.insert(k.into(),v.into());}}}r.body=body.to_string().into_bytes();let g=route(&a,&r);(g.status,serde_json::from_slice::<Value>(&g.body).unwrap_or(Value::Null))};
    let (st,v)=call("GET","/api/firewall/telemetry?range=1h",json!({}));
    assert_eq!(st,200,"{v}");
    assert_eq!((v["range"].as_str(),v["attempts"].as_i64(),v["devices"].as_u64(),v["names"].as_u64()),(Some("1h"),Some(1),Some(1),Some(1)),"{v}");
    let row=&v["rows"][0];
    assert_eq!((row["device"].as_str(),row["host"].as_str(),row["ip"].as_str(),row["ports"].as_str()),(Some("Work laptop"),Some("vortex.data.microsoft.com"),Some("20.42.65.92"),Some("tcp 443")),"{v}");
    assert!(row["why"].as_str().unwrap().contains("Always block"),"{v}");
    assert_eq!(v["exceptions"].as_array().unwrap().len(),0);
    let (_,v)=call("POST","/api/allow",json!({"mac":mac,"reason":"telemetry","remote":"20.42.65.92","permanent":true}));
    assert!(v["error"].as_str().unwrap_or("").contains("snapshot"),"the allow passed its checks and only the rules load is refused in a unit test: {v}");
    {let mut p=read_lock(&a.policy).clone();p.white.push("vortex.data.microsoft.com".into());p.devices.get_mut(mac).unwrap().allow.push("20.42.65.92".into());*write_lock(&a.policy)=p;}
    let (_,v)=call("GET","/api/firewall/telemetry?range=7d",json!({}));
    let ex=v["exceptions"].as_array().unwrap().clone();
    assert!(ex.iter().any(|e|e["scope"]=="all"&&e["entry"]=="vortex.data.microsoft.com"&&e["device"]=="All devices"),"{v}");
    assert!(ex.iter().any(|e|e["scope"]=="device"&&e["entry"]=="20.42.65.92"&&e["device"]=="Work laptop"),"{v}");
    {let mut p=read_lock(&a.policy).clone();p.white.retain(|w|w!="vortex.data.microsoft.com");p.devices.get_mut(mac).unwrap().allow.clear();*write_lock(&a.policy)=p;}
    let (_,v)=call("GET","/api/firewall/telemetry?range=24h",json!({}));
    assert_eq!(v["exceptions"].as_array().unwrap().len(),0,"{v}");
    assert_eq!(v["range"],"24h");
    std::fs::remove_dir_all(&a.dir).unwrap();
}

#[test]
fn telemetry_breakdown_groups_categories_uses_pdns_and_dedups_dns() {
    let a = app();
    let token = a.auth.login("tester", "local-fixture-password", "127.0.0.1").unwrap();
    let tv_mac = "aa:bb:cc:dd:ee:11";
    let cam_mac = "aa:bb:cc:dd:ee:22";
    let pc_mac = "aa:bb:cc:dd:ee:33";
    {
        let mut p = read_lock(&a.policy).clone();
        p.telemetry_all = true;
        p.devices.insert(tv_mac.into(), crate::policy::Device { name: "Living Room TV".into(), ..Default::default() });
        p.devices.insert(cam_mac.into(), crate::policy::Device { name: "Driveway Camera".into(), ip: "10.10.10.55".into(), ..Default::default() });
        p.devices.insert(pc_mac.into(), crate::policy::Device { name: "CaptainsChair".into(), ..Default::default() });
        *write_lock(&a.policy) = p;
    }
    let now = crate::caplog::now();
    let call = |path: &str| {
        let mut r = req("GET", &token, "");
        r.path = path.split('?').next().unwrap().into();
        if let Some((_, q)) = path.split_once('?') {
            for kv in q.split('&') {
                if let Some((k, v)) = kv.split_once('=') {
                    r.query.insert(k.into(), v.into());
                }
            }
        }
        let g = route(&a, &r);
        (g.status, serde_json::from_slice::<Value>(&g.body).unwrap_or(Value::Null))
    };
    let (st0, v0) = call("/api/firewall/telemetry?range=24h");
    assert_eq!(st0, 200);
    assert_eq!(v0["categories"].as_array().unwrap().len(), 0);
    let m_tv = crate::caplog::Meta { reason: "telemetry".into(), remote: "203.0.113.10".into(), proto: "tcp".into(), port: 443, dir: "out".into(), domain: "metrics.smarttv-vendor.net".into(), outcome: "dropped".into() };
    for _ in 0..3 {
        a.log.add_block("block", tv_mac, "tv telemetry", now - 30, 0, &m_tv);
    }
    mutex(&a.pdns).record(
        crate::pdns::parse_mac(pc_mac).unwrap(),
        &crate::pdns::Answer { name: "v10.events.data.vendor.com".into(), ips: vec![("20.42.65.92".parse().unwrap(), 300)] },
        now,
    );
    let m_pc = crate::caplog::Meta { reason: "telemetry".into(), remote: "20.42.65.92".into(), proto: "tcp".into(), port: 443, dir: "out".into(), domain: String::new(), outcome: "dropped".into() };
    a.log.add_block("block", pc_mac, "pc telemetry", now - 20, 0, &m_pc);
    a.dns.qlog.add(&crate::dnsmod::qlog::Row { t: now - 15, ip: "10.10.10.55".into(), mac: cam_mac.into(), domain: "telemetry.cam-cloud.io".into(), qtype: "A".into(), result: "blocked".into(), why: "Telemetry list".into(), ms: 1 });
    a.dns.qlog.add(&crate::dnsmod::qlog::Row { t: now - 10, ip: "10.10.10.11".into(), mac: tv_mac.into(), domain: "metrics.smarttv-vendor.net".into(), qtype: "A".into(), result: "blocked".into(), why: "Telemetry list".into(), ms: 1 });
    let (st, v) = call("/api/firewall/telemetry?range=24h");
    assert_eq!(st, 200, "{v}");
    let cats = v["categories"].as_array().unwrap();
    assert_eq!(cats.len(), 3, "{v}");
    assert_eq!(cats[0]["title"], "Smart TV Analytics");
    assert_eq!(cats[0]["blocked"], 3);
    assert_eq!(cats[0]["entries"][0]["device"], "Living Room TV");
    assert_eq!(cats[0]["entries"][0]["target"], "metrics.smarttv-vendor.net:443");
    assert!(cats.iter().any(|c| c["title"] == "OS Diagnostics" && c["entries"][0]["target"] == "v10.events.data.vendor.com:443" && c["entries"][0]["device"] == "CaptainsChair"), "{v}");
    assert!(cats.iter().any(|c| c["title"] == "Camera & IoT Telemetry" && c["entries"][0]["target"] == "telemetry.cam-cloud.io" && c["entries"][0]["device"] == "Driveway Camera"), "{v}");
    std::fs::remove_dir_all(&a.dir).unwrap();
}
#[test]
fn a_timed_rules_build_right_after_another_is_skipped_but_changes_still_build_at_once() {
    let a=app();
    let win=std::time::Duration::from_secs(240);
    a.refresh_rules();
    let first=a.last_rules_build_for_test().unwrap();
    assert!(!a.refresh_rules_unless_recent(win),"a timed build inside the window is skipped");
    assert_eq!(a.last_rules_build_for_test().unwrap(),first,"nothing was rebuilt");
    a.refresh_rules();
    assert!(a.last_rules_build_for_test().unwrap()>first,"a change still rebuilds at once");
    a.set_last_rules_build_for_test(std::time::Instant::now()-std::time::Duration::from_secs(300));
    assert!(a.refresh_rules_unless_recent(win),"an old build runs again");
    assert!(!a.refresh_rules_unless_recent(win),"and then waits for the window");
}
