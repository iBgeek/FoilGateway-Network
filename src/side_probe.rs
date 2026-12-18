use crate::config::{Config, NetMode};
use crate::router::cfg::RouterCfg;
use crate::side::{admin_ok, classify, dns_ok, wan_side, Ports, Seen, Side};
use serde_json::Value;
use std::collections::HashMap;
use std::net::IpAddr;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const TTL: Duration = Duration::from_secs(10);
const MAX: usize = 4096;
const MEET_WAIT: Duration = Duration::from_millis(1000);
const MEET_POLL: Duration = Duration::from_millis(20);

static CACHE: Mutex<Option<HashMap<IpAddr, (Instant, Seen)>>> = Mutex::new(None);

pub fn side_of(ip: IpAddr, cfg: &Config) -> Side {
    let ports = Ports { lan: &cfg.lan, routed: cfg.mode == NetMode::Router };
    classify(ip, &cfg.safety_hosts, &ports, &seen(ip, ports.routed))
}

pub fn admin_allowed(ip: IpAddr, cfg: &Config, dir: &str) -> bool {
    if cfg.admin_from_wan {
        return true;
    }
    let side = side_of(ip, cfg);
    let r = if matches!(side, Side::Vlan(_)) { crate::router::cfg::load(dir) } else { RouterCfg::default() };
    admin_ok(side, &r)
}

pub fn dns_allowed(ip: IpAddr, cfg: &Config) -> bool {
    dns_ok(side_of(ip, cfg))
}

pub fn wan_side_now(ip: &str, cfg: &Config) -> bool {
    let Ok(ip) = ip.parse::<IpAddr>() else { return true };
    let routed = cfg.mode == NetMode::Router;
    wan_side(ip, &Ports { lan: &cfg.lan, routed }, &look(ip, routed))
}

fn seen(ip: IpAddr, routed: bool) -> Seen {
    let now = Instant::now();
    let mut g = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let m = g.get_or_insert_with(HashMap::new);
    if let Some((t, s)) = m.get(&ip) {
        if now.duration_since(*t) < TTL {
            return s.clone();
        }
    }
    drop(g);
    let s = look(ip, routed);
    let mut g = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let m = g.get_or_insert_with(HashMap::new);
    if m.len() >= MAX {
        m.retain(|_, (t, _)| now.duration_since(*t) < TTL);
        if m.len() >= MAX {
            m.clear();
        }
    }
    m.insert(ip, (now, s.clone()));
    s
}

fn look(ip: IpAddr, routed: bool) -> Seen {
    let route = crate::net::ip_json(&["-j", "route", "get", &ip.to_string()]).into_iter().next().unwrap_or_default();
    let route_dev = route["dev"].as_str().map(String::from);
    let hop = next_hop(&route);
    let port = port_of(ip).or_else(|| hop.and_then(port_of)).or_else(|| match route_dev.as_deref() {
        Some(dev) if !routed && dev == crate::bridge::NAME => meet(hop.unwrap_or(ip), dev),
        _ => None,
    });
    Seen { route_dev, port }
}

fn meet(ip: IpAddr, dev: &str) -> Option<String> {
    let asked = Command::new("ip").args(["neigh", "replace", &ip.to_string(), "dev", dev, "use"]).stdout(Stdio::null()).stderr(Stdio::null()).status();
    if !asked.is_ok_and(|s| s.success()) {
        return None;
    }
    let until = Instant::now() + MEET_WAIT;
    loop {
        std::thread::sleep(MEET_POLL);
        if let Some(p) = port_of(ip) {
            return Some(p);
        }
        if Instant::now() >= until {
            return None;
        }
    }
}

fn port_of(ip: IpAddr) -> Option<String> {
    let fam = if ip.is_ipv4() { "-4" } else { "-6" };
    crate::net::ip_json(&["-j", fam, "neigh", "show", "to", &ip.to_string()]).iter().find_map(neighbour_port)
}

fn next_hop(route: &Value) -> Option<IpAddr> {
    route["gateway"].as_str()?.parse().ok()
}

fn neighbour_port(n: &Value) -> Option<String> {
    let bad = n["state"].as_array().is_some_and(|s| s.iter().any(|x| x == "FAILED" || x == "INCOMPLETE"));
    let dev = n["dev"].as_str().filter(|_| !bad)?;
    match n["lladdr"].as_str() {
        Some(mac) if dev == crate::bridge::NAME => crate::bridge::port_of_mac(mac),
        _ => Some(dev.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_failed_or_incomplete_neighbour_places_nothing() {
        assert_eq!(neighbour_port(&json!({"dst":"10.0.0.5","dev":"eth2","state":["FAILED"]})), None);
        assert_eq!(neighbour_port(&json!({"dst":"10.0.0.5","dev":"eth2","state":["INCOMPLETE"]})), None);
    }

    #[test]
    fn a_neighbour_off_the_bridge_is_on_its_own_interface() {
        assert_eq!(neighbour_port(&json!({"dst":"10.0.0.5","dev":"eth2","lladdr":"aa:bb:cc:dd:ee:ff","state":["REACHABLE"]})), Some("eth2".into()));
        assert_eq!(neighbour_port(&json!({"dst":"fe80::5","dev":"eth2","lladdr":"aa:bb:cc:dd:ee:ff","state":["STALE"]})), Some("eth2".into()));
    }

    #[test]
    fn a_routed_client_is_placed_by_its_next_hop() {
        let via = json!({"dst":"172.20.0.5","gateway":"10.10.10.77","dev":"br-fgw"});
        assert_eq!(next_hop(&via), Some("10.10.10.77".parse().unwrap()));
        assert_eq!(next_hop(&json!({"dst":"10.10.10.9","dev":"br-fgw"})), None, "on-link");
        assert_eq!(next_hop(&json!({"dst":"2001:db8::5","gateway":"fe80::1","dev":"br-fgw"})), Some("fe80::1".parse().unwrap()));
        assert_eq!(next_hop(&Value::Null), None, "no route");
    }

    #[test]
    fn an_address_that_does_not_parse_is_the_internet_side() {
        assert!(wan_side_now("not-an-ip", &Config::parse("lan=eth2\nwan=eth3\nsafety_hosts=10.10.10.42\nsafety_ports=8443").unwrap()));
    }

    #[test]
    fn the_cache_stays_bounded() {
        let mut g = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        let m = g.get_or_insert_with(HashMap::new);
        let old = Instant::now() - TTL - Duration::from_secs(1);
        for i in 0..MAX as u32 {
            m.insert(IpAddr::from(i.to_be_bytes()), (old, Seen::default()));
        }
        drop(g);
        let _ = seen("127.0.0.1".parse().unwrap(), false);
        assert!(CACHE.lock().unwrap().as_ref().unwrap().len() <= 1);
    }
}
