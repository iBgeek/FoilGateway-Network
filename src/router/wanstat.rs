use super::cfg::{RouterCfg, WanMode};
use serde_json::{json, Value};
use std::net::Ipv4Addr;

#[derive(Debug, PartialEq)]
pub enum Nat {
    Public,
    Cgnat,
    Private,
}

pub fn classify(ip: Ipv4Addr) -> Nat {
    let o = ip.octets();
    if o[0] == 100 && (o[1] & 0xc0) == 64 {
        Nat::Cgnat
    } else if ip.is_private() || ip.is_link_local() {
        Nat::Private
    } else {
        Nat::Public
    }
}

fn ip_json(args: &[&str]) -> Value {
    std::process::Command::new("ip").args(args).output().ok().and_then(|o| serde_json::from_slice(&o.stdout).ok()).unwrap_or(Value::Null)
}

pub fn first_addr(v: &Value, family: &str, scope: &str) -> Option<(String, u64)> {
    v.as_array()?.iter().flat_map(|i| i["addr_info"].as_array().cloned().unwrap_or_default()).find_map(|a| {
        (a["family"] == family && a["scope"] == scope).then(|| Some((a["local"].as_str()?.to_string(), a["prefixlen"].as_u64()?))).flatten()
    })
}

pub fn wan_v4(v: &Value) -> Option<(String, u64)> {
    first_addr(v, "inet", "global").or_else(|| first_addr(v, "inet", "link").filter(|(ip, _)| ip.starts_with("169.254.")))
}

pub fn default_gw(v: &Value) -> Option<String> {
    v.as_array()?.iter().find(|r| r["dst"] == "default").and_then(|r| r["gateway"].as_str().map(String::from))
}

pub fn view(dir: &str, port: &str, r: &RouterCfg) -> Value {
    let mut w = view_now(dir, port, r);
    add_times(&mut w, seen(dir), crate::dnsmod::server::now());
    w
}

fn view_now(dir: &str, port: &str, r: &RouterCfg) -> Value {
    let up = super::net::uplink(port, r);
    let mut w = json!({ "port": port, "active_port": port });
    if !has_link(port) {
        w["state"] = json!("down");
        w["why"] = json!(format!("{port} has no link. Check the cable to the modem or upstream router, and that it is powered on."));
        return w;
    }
    let a4 = wan_v4(&ip_json(&["-j", "-4", "addr", "show", "dev", &up]));
    match a4 {
        Some((ip, _)) => {
            w["state"] = json!("up");
            w["ip"] = json!(ip);
            if let Ok(a) = ip.parse::<Ipv4Addr>() {
                let n = classify(a);
                w["cgnat"] = json!(n == Nat::Cgnat);
                w["double_nat"] = json!(n == Nat::Private);
            }
            if let Some(g) = default_gw(&ip_json(&["-j", "-4", "route", "show", "default", "dev", &up])) {
                w["gateway"] = json!(g);
            }
            if let Some((v6, _)) = first_addr(&ip_json(&["-j", "-6", "addr", "show", "dev", &up]), "inet6", "global") {
                w["ipv6"] = json!(v6);
            }
        }
        None if r.wan.mode == WanMode::Pppoe && super::pppoe::dialing() => w["state"] = json!("connecting"),
        None => {
            w["state"] = json!("down");
            if r.wan.mode == WanMode::Pppoe {
                if let Some(p) = super::pppoe::problem(dir, r) {
                    w["why"] = json!(p);
                }
            }
        }
    }
    w
}

fn has_link(port: &str) -> bool {
    let rd = |f: &str| std::fs::read_to_string(format!("/sys/class/net/{port}/{f}")).map(|t| t.trim().to_string());
    match (rd("operstate"), rd("carrier")) {
        (Ok(o), _) if o == "down" || o == "lowerlayerdown" => false,
        (_, Ok(c)) => c != "0",
        (_, Err(_)) => !matches!(rd("flags").ok().and_then(|f| i64::from_str_radix(f.trim_start_matches("0x"), 16).ok()), Some(f) if f & 1 == 0),
    }
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq)]
pub struct Seen {
    pub up: bool,
    pub since: i64,
    pub sure: bool,
    pub checked: i64,
}

const GAP: i64 = 120;

pub fn next(prev: Option<&Seen>, up: bool, now: i64) -> Seen {
    match prev {
        Some(p) if now - p.checked <= GAP && now >= p.checked => {
            if p.up == up { Seen { checked: now, ..p.clone() } } else { Seen { up, since: now, sure: true, checked: now } }
        }
        _ => Seen { up, since: now, sure: false, checked: now },
    }
}

fn seen_path(dir: &str) -> String {
    format!("{dir}/wan-state.json")
}

pub fn seen(dir: &str) -> Option<Seen> {
    std::fs::read_to_string(seen_path(dir)).ok().and_then(|t| serde_json::from_str(&t).ok())
}

fn up_now(port: &str, r: &RouterCfg) -> bool {
    has_link(port) && super::run::v4_addrs(&super::net::uplink(port, r)).iter().any(|a| !a.is_loopback())
}

pub fn watch(dir: &str, port: &str, r: &RouterCfg) {
    let up = up_now(port, r);
    let prev = seen(dir);
    let now = crate::dnsmod::server::now();
    let n = next(prev.as_ref(), up, now);
    let changed = prev.as_ref().is_none_or(|p| p.up != n.up || p.since != n.since || p.sure != n.sure || now - p.checked >= 60);
    if changed {
        let _ = crate::safefile::write(&seen_path(dir), serde_json::to_string(&n).unwrap_or_default().as_bytes(), false, false);
    }
}

fn add_times(w: &mut Value, s: Option<Seen>, now: i64) {
    let Some(s) = s.filter(|s| s.sure) else { return };
    match w["state"].as_str() {
        Some("up") if s.up => w["up_secs"] = json!((now - s.since).max(0)),
        Some("down") if !s.up => w["error_since"] = json!(s.since),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn up_and_down_times_are_shown_only_when_really_seen() {
        let first = next(None, true, 100);
        assert!(!first.sure, "no record: when it came up isn't known");
        let same = next(Some(&first), true, 160);
        assert_eq!((same.since, same.sure, same.checked), (100, false, 160), "no change, no new time");
        let down = next(Some(&same), false, 200);
        assert_eq!(down, Seen { up: false, since: 200, sure: true, checked: 200 });
        let still = next(Some(&down), false, 260);
        assert_eq!((still.since, still.sure), (200, true));
        let after_gap = next(Some(&still), false, 260 + GAP + 1);
        assert!(!after_gap.sure, "nobody watched in between");
        let clock_back = next(Some(&still), false, 100);
        assert!(!clock_back.sure, "clock went back");
        let mut w = json!({ "state": "down" });
        add_times(&mut w, Some(still.clone()), 300);
        assert_eq!(w["error_since"], 200);
        let mut w = json!({ "state": "up" });
        add_times(&mut w, Some(still), 300);
        assert!(w.get("up_secs").is_none(), "record says down, kernel says up: show nothing");
        let mut w = json!({ "state": "up" });
        add_times(&mut w, Some(Seen { up: true, since: 300, sure: true, checked: 350 }), 360);
        assert_eq!(w["up_secs"], 60);
        let mut w = json!({ "state": "up" });
        add_times(&mut w, Some(first), 160);
        assert!(w.get("up_secs").is_none());
        let mut w = json!({ "state": "connecting" });
        add_times(&mut w, Some(Seen { up: false, since: 300, sure: true, checked: 350 }), 360);
        assert!(w.get("error_since").is_none(), "only shown while down");
    }

    #[test]
    fn self_assigned_address_is_shown_only_without_a_real_one() {
        let link = json!([{ "addr_info": [{ "family": "inet", "scope": "link", "local": "169.254.7.9", "prefixlen": 16 }] }]);
        assert_eq!(wan_v4(&link), Some(("169.254.7.9".into(), 16)));
        let both = json!([{ "addr_info": [
            { "family": "inet", "scope": "link", "local": "169.254.7.9", "prefixlen": 16 },
            { "family": "inet", "scope": "global", "local": "10.10.10.23", "prefixlen": 24 }] }]);
        assert_eq!(wan_v4(&both), Some(("10.10.10.23".into(), 24)));
        let other_link = json!([{ "addr_info": [{ "family": "inet", "scope": "link", "local": "10.9.9.9", "prefixlen": 24 }] }]);
        assert_eq!(wan_v4(&other_link), None);
        assert_eq!(wan_v4(&json!([])), None);
    }

    #[test]
    fn classifies_who_else_does_nat() {
        for (ip, want) in [
            ("10.10.10.23", Nat::Private), ("192.168.1.5", Nat::Private), ("172.16.0.9", Nat::Private), ("169.254.3.3", Nat::Private),
            ("100.64.0.1", Nat::Cgnat), ("100.127.255.254", Nat::Cgnat),
            ("100.128.0.1", Nat::Public), ("100.63.255.255", Nat::Public), ("203.0.113.9", Nat::Public), ("8.8.8.8", Nat::Public),
        ] {
            assert_eq!(classify(ip.parse().unwrap()), want, "{ip}");
        }
    }

    #[test]
    fn reads_addresses_and_default_route_from_ip_json() {
        let a: Value = serde_json::from_str(r#"[{"ifname":"eth0","addr_info":[
            {"family":"inet6","local":"fe80::1","prefixlen":64,"scope":"link"},
            {"family":"inet","local":"10.10.10.23","prefixlen":24,"scope":"global"},
            {"family":"inet6","local":"2001:db8::5","prefixlen":64,"scope":"global"}]}]"#).unwrap();
        assert_eq!(first_addr(&a, "inet", "global"), Some(("10.10.10.23".into(), 24)));
        assert_eq!(first_addr(&a, "inet6", "global").unwrap().0, "2001:db8::5");
        assert_eq!(first_addr(&Value::Null, "inet", "global"), None);
        let r: Value = serde_json::from_str(r#"[{"dst":"default","gateway":"10.10.10.1","dev":"eth0"}]"#).unwrap();
        assert_eq!(default_gw(&r).as_deref(), Some("10.10.10.1"));
        assert_eq!(default_gw(&serde_json::from_str(r#"[{"dst":"default","dev":"ppp-fgw"}]"#).unwrap()), None, "PPP has no next hop to show");
    }
}
