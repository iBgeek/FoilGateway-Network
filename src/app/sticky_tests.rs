use super::*;
use crate::policy::Device;

#[test]
fn missing_port_knows_router_mode_takes_wan_off() {
    let v = |x: &[&str]| x.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let lan = v(&["eth2"]);
    assert_eq!(missing_port(true, "eth3", &lan, &v(&["eth2"])), None, "router mode: LAN only is right");
    assert_eq!(missing_port(false, "eth3", &lan, &v(&["eth2", "eth3"])), None, "bridge mode: both");
    assert!(missing_port(false, "eth3", &lan, &v(&["eth2"])).unwrap().contains("needs eth3"));
    assert!(missing_port(true, "eth3", &lan, &v(&["eth3"])).unwrap().contains("needs eth2"));
    assert!(missing_port(true, "eth3", &lan, &v(&["eth2", "eth3"])).unwrap().contains("still on the bridge"));
    assert!(missing_port(true, "eth3", &lan, &[]).unwrap().contains("has none"));
}

#[test]
fn sticky_name_hint_copies_quiet_same_ip() {
    let mut devices = std::collections::BTreeMap::new();
    devices.insert(
        "aa:bb:cc:00:00:01".into(),
        Device {
            name: "Phone".into(),
            ip: "10.0.0.5".into(),
            last_seen: 1000,
            ..Default::default()
        },
    );
    let hit = sticky_name_hint(&devices, "da:00:00:00:00:02", "10.0.0.5", "", 2000, false);
    assert_eq!(hit.as_ref().map(|(n, _)| n.as_str()), Some("Phone"));
    assert!(sticky_name_hint(&devices, "b8:27:eb:00:00:03", "10.0.0.5", "", 2000, false).is_none());
    assert!(sticky_name_hint(&devices, "da:00:00:00:00:02", "10.0.0.5", "", 2000, true).is_some());
}
