#[test]
fn name_retries_back_off() {
    assert_eq!([0, 1, 2, 3, 4, 5, 9].map(super::retry_after), [120, 240, 480, 960, 1920, 3600, 3600]);
}

use super::*;

#[test]
fn a_job_that_panics_still_lets_the_next_one_run() {
    static FLAG: AtomicBool = AtomicBool::new(false);
    let r = std::panic::catch_unwind(|| {
        let _busy = Busy::take(&FLAG).unwrap();
        assert!(Busy::take(&FLAG).is_none(), "one at a time");
        panic!("job failed");
    });
    assert!(r.is_err());
    assert!(Busy::take(&FLAG).is_some());
}

#[test]
fn a_mac_flood_cant_grow_the_device_list_or_reload_without_end() {
    let mut l = Learning::default();
    let t = 1_800_000_000 / 60 * 60;
    let ok = (0..100).filter(|_| l.admit(t, 10)).count();
    assert_eq!(ok, NEW_DEVICES_PER_MIN, "per minute");
    assert!(l.admit(t + 60, 10), "the next minute learns again");
    assert!(!l.admit(t + 120, DEVICES_MAX), "a full list learns no more");
    let start = Instant::now();
    assert!(l.reload_now(true, start), "the first new device reloads at once");
    assert!(!l.reload_now(true, start + Duration::from_secs(2)));
    assert!(!l.reload_now(false, start + Duration::from_secs(10)));
    assert!(l.reload_now(false, start + Duration::from_secs(31)), "a held reload still happens");
    assert!(!l.reload_now(false, start + Duration::from_secs(90)), "and only once");
}

#[test]
fn old_untouched_devices_are_forgotten_but_named_or_set_ones_stay() {
    let t = 1_800_000_000;
    let old = t - DEVICE_FORGET_SECS - 1;
    let mut p = Policy::default();
    let dev = |f: &dyn Fn(&mut Device)| {
        let mut d = Device { last_seen: old, ..Default::default() };
        f(&mut d);
        d
    };
    p.devices.insert("02:00:00:00:00:01".into(), dev(&|_| {}));
    p.devices.insert("02:00:00:00:00:02".into(), dev(&|d| d.name = "TV".into()));
    p.devices.insert("02:00:00:00:00:03".into(), dev(&|d| d.policy = DevicePolicy::Block));
    p.devices.insert("02:00:00:00:00:04".into(), dev(&|d| d.last_seen = t - 86400));
    p.devices.insert("02:00:00:00:00:05".into(), dev(&|d| d.allow = vec!["1.2.3.4".into()]));
    assert_eq!(forget_old_devices(&mut p, t), 1);
    assert!(!p.devices.contains_key("02:00:00:00:00:01"));
    assert_eq!(p.devices.len(), 4);
}

#[test]
fn bridge_messages_arent_blocks() {
    assert!(parse_block("6,1,2,-;br-fgw: port 2(eth1) entered disabled state").is_none());
}

#[test]
fn kernel_log_line() {
    let l = "4,812,99812345,-;fgw:black IN=eth3 OUT=eth2 MAC=aa SRC=10.10.10.50 DST=93.184.216.34 LEN=60 TOS=0x00 TTL=63 ID=1 DF PROTO=TCP SPT=40000 DPT=443 WINDOW=64240 SYN";
    let b = parse_block(l).unwrap();
    assert_eq!(b, Block { reason: "black".into(), inif: "eth3".into(), physin: "".into(), smac: "".into(), dmac: "".into(), src: "10.10.10.50".into(), dst: "93.184.216.34".into(), proto: "tcp".into(), dport: 443, audit: false });
    assert!(parse_block("6,1,1,-;eth0: link up").is_none());
    let a = parse_block("6,813,99812346,-;fgw:audit:country IN=eth3 OUT=eth2 MAC=aa SRC=10.10.10.50 DST=1.2.3.4 LEN=60 PROTO=UDP SPT=1 DPT=53").unwrap();
    assert!(a.audit && a.reason == "country" && a.proto == "udp" && a.dport == 53);
    let br = "4,9,9,-;fgw:wan IN=br-fgw OUT=br-fgw PHYSIN=eth2 PHYSOUT=eth3 MAC=02:00:00:00:00:0a:02:00:00:00:00:0b:08:00 SRC=10.9.0.42 DST=10.9.0.50 LEN=60 PROTO=TCP SPT=5000 DPT=3389 SYN";
    let b = parse_block(br).unwrap();
    assert_eq!((b.physin.as_str(), b.dmac.as_str(), b.smac.as_str(), b.dport), ("eth2", "02:00:00:00:00:0a", "02:00:00:00:00:0b", 3389));
}

#[test]
fn months() {
    assert_eq!(month_of(1_793_577_600), ("2026-11".to_string(), "2026-10".to_string()));
    assert_eq!(month_of(1_767_225_600), ("2026-01".to_string(), "2025-12".to_string()));
}
