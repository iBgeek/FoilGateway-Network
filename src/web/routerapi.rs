pub(crate) fn ipv4_mask(prefix_len: u32) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        u32::MAX.checked_shl(32 - prefix_len).unwrap_or(0)
    }
}

use super::{bad, body, ok, s, Req, Resp};
use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use crate::app::App;
use crate::config::NetMode;
use crate::locks::{mutex, read_lock};
use crate::net::ip_json;
use crate::router::{cfg, switch};
use serde_json::{json, Value};
use std::net::Ipv4Addr;
use std::sync::Arc;

pub fn on(app: &App) -> bool {
    read_lock(&app.cfg).as_ref().is_some_and(|c| c.mode == NetMode::Router)
}

fn rolled_path(app: &App) -> String {
    format!("{}/router-rolled-back.json", app.dir)
}

pub fn live_router(app: &App) -> Option<bool> {
    let c = read_lock(&app.cfg).clone()?;
    if !crate::bridge::exists() {
        return None;
    }
    let m = crate::bridge::members();
    if !c.lan.iter().any(|l| m.contains(l)) {
        return None;
    }
    Some(!m.contains(&c.wan))
}

pub fn status_view(app: &App) -> Option<Value> {
    let c = read_lock(&app.cfg).clone()?;
    let w = crate::router::wanstat::view(&app.dir, &c.wan, &cfg::load(&app.dir));
    let lan: Vec<Value> = c.lan.iter().map(|n| json!({ "name": n, "link": crate::net::port_cached(n).is_some_and(|p| p.link) })).collect();
    Some(json!({ "wan": { "port": w["port"], "active_port": w["active_port"], "state": w["state"] }, "lan": lan }))
}

pub fn module(app: &App) -> Value {
    let saved = on(app);
    let live = live_router(app);
    let switching = switch::pending(&app.dir) && live != Some(!switch::pending_to_router(&app.dir));
    let live = if switching { None } else { live };
    let on = live.unwrap_or(saved);
    let state = if switching { "switching" } else if live.is_some_and(|l| l != saved) { "mismatch" } else if on { "on" } else { "off" };
    let mut v = json!({ "on": on, "saved": saved, "live": live, "state": state });
    if let Some(r) = std::fs::read_to_string(rolled_path(app)).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok()) {
        v["rolled_back"] = r;
    }
    v
}

fn off() -> Resp {
    let mut r = bad("The router is off. Turn it on in Settings, Modules.");
    r.status = 409;
    r
}

fn field_err(field: &str, msg: impl std::fmt::Display) -> Resp {
    super::resp(400, "application/json", json!({ "error": msg.to_string(), "field": field }).to_string())
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn reachable() -> Vec<(u32, u8, String)> {
    let mut out = vec![];
    for r in ip_json(&["-j", "-4", "route", "show", "table", "all"]) {
        let Some(dst) = r["dst"].as_str() else { continue };
        if dst == "default" {
            continue;
        }
        let (a, len) = dst.split_once('/').map(|(a, l)| (a, l.parse().unwrap_or(32))).unwrap_or((dst, 32));
        let Ok(a) = a.parse::<Ipv4Addr>() else { continue };
        if a.is_loopback() || a.is_multicast() || len == 0 {
            continue;
        }
        out.push((u32::from(a), len, format!("{dst} on {}", r["dev"].as_str().unwrap_or("?"))));
    }
    out
}

fn mask(len: u8) -> u32 {
    if len == 0 { 0 } else { u32::MAX << (32 - len as u32) }
}

fn clash(l: &cfg::Lan, nets: &[(u32, u8, String)]) -> Option<String> {
    let ours = u32::from(l.lan_ip) & mask(l.prefix_len);
    nets.iter().find(|(n, len, _)| {
        let m = mask((*len).min(l.prefix_len));
        n & m == ours & m
    }).map(|(_, _, w)| w.clone())
}

fn switch_clash(l: &cfg::Lan, nets: &[(u32, u8, String)], upstream: &dyn Fn(Ipv4Addr) -> bool) -> Option<String> {
    let own = format!(" on {}", crate::bridge::NAME);
    let mut probed: HashMap<u32, bool> = HashMap::new();
    for (n, len, w) in nets {
        if clash(l, &[(*n, *len, w.clone())]).is_none() {
            continue;
        }
        if !w.ends_with(&own) {
            return Some(w.clone());
        }
        let key = n & mask(24);
        if *probed.entry(key).or_insert_with(|| upstream(Ipv4Addr::from(key))) {
            return Some(format!("{w}, by a device on the internet port"));
        }
    }
    None
}

fn switch_clash_live(l: &cfg::Lan, nets: &[(u32, u8, String)], wan: &str) -> Option<String> {
    switch_clash(l, nets, &|a| crate::anyport::port_hears_subnet(wan, a))
}

fn plan(app: &App, nets: &[(u32, u8, String)], wan: &str) -> cfg::Lan {
    let saved = cfg::load(&app.dir).lan;
    if switch_clash_live(&saved, nets, wan).is_none() {
        return saved;
    }
    for (a, b) in [(192, 168, 50), (192, 168, 60), (192, 168, 70), (192, 168, 88), (10, 50, 0), (10, 77, 0), (172, 20, 0)].map(|(a, b, c)| ((a, b, c), (a, b, c))) {
        let _ = b;
        let l = cfg::Lan { lan_ip: Ipv4Addr::new(a.0, a.1, a.2, 1), prefix_len: 24, start: Ipv4Addr::new(a.0, a.1, a.2, 100), end: Ipv4Addr::new(a.0, a.1, a.2, 249), reservations: Default::default(), dns_ip: None, ..saved.clone() };
        if switch_clash_live(&l, nets, wan).is_none() {
            return l;
        }
    }
    saved
}

fn port_of(req: &Req) -> u16 {
    req.local_port
}

fn check(app: &App, req: &Req) -> Resp {
    let Some(c) = read_lock(&app.cfg).clone() else { return bad("Finish setup first.") };
    let nets = reachable();
    let l = plan(app, &nets, &c.wan);
    let gw = ip_json(&["-j", "-4", "route", "show", "default"]).iter().find_map(|r| r["gateway"].as_str().map(String::from));
    let carrier = std::fs::read_to_string(format!("/sys/class/net/{}/carrier", c.wan)).map(|t| t.trim() == "1").unwrap_or(false);
    let cl = switch_clash_live(&l, &nets, &c.wan);
    let mut warn = vec![];
    if !switch::networkd_ready() {
        warn.push("systemd-networkd doesn't build the bridge on this gateway, so Router mode can't be turned on here.");
    }
    ok(json!({
        "wan_port": c.wan, "wan_link": carrier, "lan_ports": c.lan,
        "current_router": { "found": gw.is_some(), "addr": gw.unwrap_or_default() },
        "clash": { "found": cl.is_some(), "where": cl.unwrap_or_default() },
        "safety_count": if c.safety { c.safety_hosts.len() } else { 0 },
        "reserved": reserved_list(app, &l),
        "plan": { "lan_ip": l.lan_ip, "prefix_len": l.prefix_len, "start": l.start, "end": l.end, "lease_secs": l.lease_secs, "dns_ip": dns_ip_text(&l),
                  "addr_after": format!("https://{}:{}", l.lan_ip, port_of(req)) },
        "pppd_installed": crate::router::pppoe::pppd_path().is_some(),
        "ready": switch::networkd_ready(), "warnings": warn,
    }))
}

fn reserved_list(app: &App, l: &cfg::Lan) -> Vec<Value> {
    let pol = read_lock(&app.policy);
    l.reservations.iter().map(|(mac, ip)| json!({ "ip": ip, "name": pol.devices.get(mac).map(|d| App::device_label(d, mac)).unwrap_or_else(|| mac.clone()) })).collect()
}

fn fwd_get(app: &App, st: Value) -> Resp {
    let r = cfg::load(&app.dir);
    let addrs = crate::router::forwards::addrs(&app.dir, &r);
    let failed = crate::router::forwards::failed();
    let t = now() as i64;
    let pol = read_lock(&app.policy);
    let list: Vec<Value> = r.forwards.iter().map(|f| {
        let d = pol.devices.get(&f.device);
        let (state, error): (&str, Option<String>) = match (d, addrs.get(&f.device)) {
            _ if failed.is_some() => ("error", failed.clone()),
            (Some(d), _) if matches!(d.policy, crate::policy::DevicePolicy::Block | crate::policy::DevicePolicy::LanOnly) => ("error", Some("The device is blocked from the internet on Devices, so this forward is blocked too.".into())),
            (Some(d), Some(_)) if t - d.last_seen < 120 => ("working", None),
            _ => ("offline", None),
        };
        let mut v = json!({ "id": f.id, "name": f.name, "proto": f.proto, "ext_from": f.ext_from, "ext_to": f.ext_to, "device_id": f.device,
            "device_name": d.map(|d| App::device_label(d, &f.device)), "int_port": f.int_port, "state": state });
        if let Some(e) = error {
            v["error"] = json!(e);
        }
        v
    }).collect();
    let mut devices: Vec<(String, String)> = pol.devices.iter().map(|(m, d)| (m.clone(), App::device_label(d, m))).collect();
    drop(pol);
    devices.sort_by_key(|(_, n)| n.to_lowercase());
    let mut v = json!({ "status": st, "forwards": list, "devices": devices.iter().map(|(id, name)| json!({ "id": id, "name": name })).collect::<Vec<_>>(),
        "upnp": { "on": r.upnp, "mappings": upnp_list(app) }, "loopback": r.loopback });
    if let Some(c) = read_lock(&app.cfg).as_ref() {
        let w = crate::router::wanstat::view(&app.dir, &c.wan, &r);
        let mut o = json!({});
        for k in ["ip", "gateway", "double_nat", "cgnat"] {
            if !w[k].is_null() {
                o[k] = w[k].clone();
            }
        }
        v["wan"] = o;
    }
    ok(v)
}

pub fn fwd_post(app: &App, req: &Req) -> Resp {
    if !on(app) {
        return off();
    }
    let Some(c) = read_lock(&app.cfg).clone() else { return bad("The gateway isn't set up yet.") };
    let b = body(req);
    let old = cfg::load(&app.dir);
    let mut r = old.clone();
    let id = id32(&b);
    let mut upnp_changed = false;
    let what = match s(&b, "action").as_str() {
        "add" | "edit" => {
            if s(&b, "action") == "edit" && !id.is_some_and(|i| r.forwards.iter().any(|f| f.id == i)) {
                return bad("That forward is gone. Reload the page.");
            }
            let edit = if s(&b, "action") == "edit" { id } else { None };
            let pol = read_lock(&app.policy);
            let f = match crate::router::forwards::parse(&b, edit, &r.forwards, &|d| pol.devices.contains_key(d)) {
                Ok(f) => f,
                Err((fld, m)) => return field_err(fld, m),
            };
            drop(pol);
            let udp = !matches!(f.proto, crate::router::forwards::Proto::Tcp);
            if r.vpn.on && udp && (f.ext_from..=f.ext_to).contains(&r.vpn.port) {
                return field_err("ports", format!("UDP {} is the VPN's port. Pick another, or change the VPN's port.", r.vpn.port));
            }
            let line = format!("Port forward \"{}\" {}.", f.name, if edit.is_some() { "changed" } else { "added" });
            match r.forwards.iter_mut().find(|x| Some(x.id) == edit) {
                Some(x) => *x = f,
                None => r.forwards.push(f),
            }
            line
        }
        "remove" => {
            let Some(i) = r.forwards.iter().position(|f| Some(f.id) == id) else { return bad("That forward is gone. Reload the page.") };
            format!("Port forward \"{}\" removed.", r.forwards.remove(i).name)
        }
        "loopback" => {
            r.loopback = b["on"].as_bool().unwrap_or(false);
            format!("NAT loopback turned {}.", if r.loopback { "on" } else { "off" })
        }
        "upnp" => {
            r.upnp = b["on"].as_bool().unwrap_or(false);
            upnp_changed = true;
            format!("UPnP turned {}.", if r.upnp { "on" } else { "off" })
        }
        "upnp_close" => {
            let Some(id) = id else { return bad("That mapping is gone. Reload the page.") };
            if !crate::router::upnpd::close(id) {
                return bad("That mapping is gone. Reload the page.");
            }
            if let Err(e) = crate::router::run::sync_forwards(&app.dir, &c.wan, &r) {
                return bad(format!("Couldn't close the mapping: {e}"));
            }
            app.log.note("setting", "UPnP mapping closed.");
            return ok(json!({ "saved": true }));
        }
        a => return bad(format!("Unknown action {a}.")),
    };
    if let Err(e) = cfg::save(&app.dir, &r) {
        return bad(format!("Couldn't save the port forwards: {e}"));
    }
    if let Err(e) = crate::router::run::sync_forwards(&app.dir, &c.wan, &r) {
        let _ = cfg::save(&app.dir, &old);
        let _ = crate::router::run::sync_forwards(&app.dir, &c.wan, &old);
        app.log.note("alert", &format!("The port forward change didn't go in, so the old forwards were put back: {e}"));
        return bad(format!("The change didn't go in, so the old forwards were put back: {e}"));
    }
    app.log.note("setting", &what);
    if upnp_changed {
        app.refresh_rules();
        app.upnp_tick(&c.wan);
        let _ = crate::router::run::sync_forwards(&app.dir, &c.wan, &r);
    }
    ok(json!({ "saved": true }))
}

fn vlan_devices(app: &App, r: &cfg::RouterCfg) -> BTreeMap<u32, usize> {
    use crate::router::vlans;
    let t = now();
    let mut on: BTreeMap<u32, std::collections::BTreeSet<String>> = BTreeMap::new();
    for id in vlans::ids(r) {
        let pool = crate::router::dhcpd::Pool::load_from(&app.dir, &crate::router::run::leases_file(id));
        on.entry(id).or_default().extend(pool.leases.iter().filter(|(_, l)| !l.offered && l.until > t).map(|(m, _)| m.clone()));
    }
    for (m, id) in &r.vlan_of {
        if r.vlans.iter().any(|v| v.id == *id) {
            for (k, set) in on.iter_mut() {
                if k != id {
                    set.remove(m);
                }
            }
            on.entry(*id).or_default().insert(m.clone());
        }
    }
    on.into_iter().map(|(k, v)| (k, v.len())).collect()
}

fn vlan_get(app: &App, st: Value) -> Resp {
    use crate::router::vlans;
    let r = cfg::load(&app.dir);
    let caps = vlans::mac_vlan_caps();
    let mut v = json!({ "status": st, "vlans": [], "rules": {}, "mac_vlan_supported": caps.supported, "mac_vlan_missing": caps.missing });
    if r.vlans.is_empty() {
        return ok(v);
    }
    let n = vlan_devices(app, &r);
    let row = |id: u32, name: &str, tag: u16, l: &cfg::Lan| json!({ "id": id, "name": name, "tag": tag, "untagged": id == cfg::MAIN_VLAN,
        "subnet": vlans::subnet_text(l), "dhcp_start": l.start.to_string(), "dhcp_end": l.end.to_string(), "devices": n.get(&id).copied().unwrap_or(0) });
    let mut list = vec![row(cfg::MAIN_VLAN, &r.main_name, 1, &r.lan)];
    list.extend(r.vlans.iter().map(|x| row(x.id, &x.name, x.tag, &x.lan)));
    v["vlans"] = json!(list);
    v["rules"] = json!(vlans::matrix(&r));
    let p = read_lock(&app.policy);
    if p.dns_on {
        let name = |id: &str| p.dns.lists.iter().find(|l| l.id == id).map(|l| l.name.clone());
        v["dns_on_lists"] = json!(p.dns.lists.iter().filter(|l| l.on).map(|l| l.name.clone()).collect::<Vec<_>>());
        let known = vlans::ids(&r);
        let choice: BTreeMap<String, Value> = p.dns.vlan_lists.iter()
            .filter(|(id, _)| id.parse::<u32>().is_ok_and(|i| known.contains(&i)))
            .map(|(id, l)| (id.clone(), json!({ "mode": "only", "lists": l.iter().filter_map(|x| name(x)).collect::<Vec<_>>() })))
            .collect();
        v["dns_choice"] = json!(choice);
    }
    ok(v)
}

fn vlan_dns_lists(app: &App, r: &cfg::RouterCfg, id: Option<u32>, b: &Value) -> Resp {
    use crate::router::vlans;
    let Some(id) = id.filter(|i| vlans::ids(r).contains(i)) else { return bad("That VLAN is gone. Reload the page.") };
    if !read_lock(&app.policy).dns_on {
        return bad("Turn the DNS module on first.");
    }
    let vname = vlans::name_of(r, id);
    let mode = s(b, "mode");
    let picked: Vec<String> = b["lists"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
    let what = match mode.as_str() {
        "all" => format!("VLAN {vname} uses every DNS blocklist that's on"),
        "only" => format!("VLAN {vname} uses {} picked DNS blocklists", picked.len()),
        _ => return bad("Pick Every list that's on, or Only these lists."),
    };
    let r = super::dnsapi::change(app, &what, |p| {
        if mode == "all" {
            p.dns.vlan_lists.remove(&id.to_string());
            return Ok(());
        }
        let mut ids = vec![];
        for n in &picked {
            let Some(l) = p.dns.lists.iter().find(|l| &l.name == n) else { return Err(format!("There's no blocklist called {n}. Reload the page.")) };
            if !l.on {
                return Err(format!("{n} is off on DNS, Blocklists. Turn it on there first, or untick it."));
            }
            ids.push(l.id.clone());
        }
        ids.sort();
        ids.dedup();
        p.dns.vlan_lists.insert(id.to_string(), ids);
        Ok(())
    });
    match r {
        Ok(secs) => ok(json!({ "pending": secs > 0, "secs": secs, "saved": true })),
        Err(e) => bad(e),
    }
}

fn id32(b: &Value) -> Option<u32> {
    b["id"].as_u64().or_else(|| s(b, "id").parse().ok()).and_then(|n| u32::try_from(n).ok())
}

pub fn vlan_post(app: &App, req: &Req) -> Resp {
    use crate::router::vlans;
    if !on(app) {
        return off();
    }
    let Some(c) = read_lock(&app.cfg).clone() else { return bad("The gateway isn't set up yet.") };
    let b = body(req);
    let old = cfg::load(&app.dir);
    let mut r = old.clone();
    let id = id32(&b);
    if s(&b, "action") == "dns_lists" {
        return vlan_dns_lists(app, &r, id, &b);
    }
    let mut net_changed = true;
    let what = match s(&b, "action").as_str() {
        a @ ("add" | "edit") => {
            let edit = a == "edit";
            if edit && !id.is_some_and(|i| vlans::ids(&r).contains(&i)) {
                return bad("That VLAN is gone. Reload the page.");
            }
            if !edit && r.vlans.len() >= vlans::MAX {
                return bad(format!("The gateway takes up to {} VLANs.", vlans::MAX));
            }
            let tag = b["tag"].as_u64().or_else(|| s(&b, "tag").trim().parse().ok());
            let Some(tag) = tag.and_then(|t| u16::try_from(t).ok()) else { return field_err("tag", "Use a tag from 2 to 4094.") };
            let e = vlans::Edit { id: if edit { id } else { None }, name: s(&b, "name"), tag, subnet: s(&b, "subnet"), dhcp_start: s(&b, "dhcp_start"), dhcp_end: s(&b, "dhcp_end") };
            let got = match vlans::apply_edit(&mut r, &e, None) {
                Ok(i) => i,
                Err((f, m)) => return field_err(f, m),
            };
            if let Some(l) = vlans::lan_of(&r, got).filter(|_| got != cfg::MAIN_VLAN) {
                let others: Vec<_> = reachable().into_iter().filter(|(_, _, w)| !w.ends_with(&format!(" on {}", crate::bridge::NAME)) && !w.contains(" on fgw-v")).collect();
                if let Some(w) = clash(l, &others) {
                    return field_err("subnet", format!("That subnet overlaps {w}. Pick another."));
                }
            }
            net_changed = got != cfg::MAIN_VLAN && !(edit && vlans::only_name_changed(&old, &r, got));
            let name = vlans::name_of(&r, got);
            if edit { format!("VLAN \"{name}\" changed.") } else { format!("VLAN \"{name}\" added.") }
        }
        "remove" => {
            let Some(i) = id.filter(|i| *i != cfg::MAIN_VLAN) else { return bad("The main LAN can't be removed.") };
            let name = vlans::name_of(&r, i);
            if !vlans::remove(&mut r, i) {
                return bad("That VLAN is gone. Reload the page.");
            }
            let _ = std::fs::remove_file(format!("{}/{}", app.dir, crate::router::run::leases_file(i)));
            format!("VLAN \"{name}\" removed. Its devices are back on {}.", r.main_name)
        }
        "rules" => {
            let rules: BTreeMap<String, BTreeMap<String, cfg::Reach>> = match serde_json::from_value(b["rules"].clone()) {
                Ok(x) => x,
                Err(_) => return bad("Each rule must be Allowed or Blocked."),
            };
            if let Err(e) = vlans::set_rules(&mut r, &rules) {
                return bad(e);
            }
            net_changed = false;
            "Inter-VLAN rules changed.".to_string()
        }
        a => return bad(format!("Unknown action {a}.")),
    };
    let mut pol = read_lock(&app.policy).clone();
    let joint = vlans::keep_dns_choices(&mut pol.dns.vlan_lists, &old, &r);
    let mut secs = 0;
    if joint {
        secs = match app.change_with_router(None, pol, &what, Some(&r)) {
            Ok(s) => s,
            Err(e) => return bad(e),
        };
    } else if let Err(e) = cfg::save(&app.dir, &r) {
        return bad(format!("Couldn't save the VLANs: {e}"));
    }
    let put_back = || {
        if joint {
            app.undo_now();
        }
        let _ = cfg::save(&app.dir, &old);
    };
    if net_changed && c.mode == crate::config::NetMode::Router {
        if let Err(e) = switch::apply(&app.dir, &c.wan, &c.lan, &r) {
            put_back();
            let _ = switch::apply(&app.dir, &c.wan, &c.lan, &old);
            app.log.note("alert", &format!("The VLAN change didn't go in, so the old VLANs were put back: {e}"));
            return bad(format!("The change didn't go in, so the old VLANs were put back: {e}"));
        }
    }
    app.vlan_tick(&c.wan);
    if let Some(e) = vlans::failed() {
        put_back();
        let _ = switch::apply(&app.dir, &c.wan, &c.lan, &old);
        app.vlan_tick(&c.wan);
        app.log.note("alert", &format!("The VLAN change didn't go in, so the old VLANs were put back: {e}"));
        return bad(format!("The change didn't go in, so the old VLANs were put back: {e}"));
    }
    if joint {
        return ok(json!({ "pending": secs > 0, "secs": secs, "saved": true }));
    }
    app.log.note("setting", &what);
    ok(json!({ "saved": true }))
}

fn upnp_list(app: &App) -> Vec<Value> {
    let pol = read_lock(&app.policy);
    crate::router::upnpd::mappings().iter().map(|m| {
        let name = pol.devices.get(&m.mac).map(|d| App::device_label(d, &m.mac)).unwrap_or_else(|| m.ip.to_string());
        let port = if m.int == m.ext { m.ext.to_string() } else { format!("{} to {}", m.ext, m.int) };
        json!({ "id": m.id, "device": name, "proto": m.proto.name(), "port": port, "since": m.since, "desc": m.desc })
    }).collect()
}

pub fn get(app: &App, req: &Req, user: &str) -> Resp {
    let st = || super::status(app, user);
    if req.path == "/api/router/check" {
        return check(app, req);
    }
    if req.path == "/api/router/multiwan" {
        return multiwan_get(app, st());
    }
    if !on(app) {
        return off();
    }
    if req.path == "/api/router/wan" {
        return wan_get(app, st());
    }
    if req.path == "/api/router/forwards" {
        return fwd_get(app, st());
    }
    if req.path == "/api/router/vlans" {
        return vlan_get(app, st());
    }
    if req.path == "/api/router/vpn" {
        return vpn_get(app, st());
    }
    if req.path == "/api/router/dhcp" {
        return dhcp_get(app, st());
    }
    if req.path == "/api/router/qos" {
        return qos_get(app, st());
    }
    let mut v = json!({ "status": st() });
    if let Some(c) = read_lock(&app.cfg).as_ref() {
        let r = cfg::load(&app.dir);
        v["wan"] = crate::router::wanstat::view(&app.dir, &c.wan, &r);
        overview(app, c, &r, &mut v);
    }
    if switch::pending(&app.dir) {
        let left = mutex(&app.pending).as_ref().map(|p| p.deadline.saturating_duration_since(std::time::Instant::now()).as_secs()).unwrap_or(0);
        let leases = crate::router::dhcpd::Pool::load(&app.dir).leases.values().filter(|l| !l.offered && l.until > now()).count();
        v["changeover"] = json!({ "state": "pending", "deadline": now() + left, "new_leases": leases });
    }
    ok(v)
}

fn ip4(v: &Value, k: &str) -> Result<Option<Ipv4Addr>, String> {
    match v[k].as_str().map(str::trim).filter(|t| !t.is_empty()) {
        None => Ok(None),
        Some(t) => t.parse().map(Some).map_err(|_| format!("{t} isn't an IPv4 address.")),
    }
}

fn dns_ip_text(l: &cfg::Lan) -> String {
    l.dns_ip.map(|d| d.to_string()).unwrap_or_default()
}

fn dns_ip(v: &Value, lan_ip: Ipv4Addr, cur: Option<Ipv4Addr>) -> Result<Option<Ipv4Addr>, (&'static str, String)> {
    if v.get("dns_ip").is_none() {
        return Ok(cur);
    }
    Ok(ip4(v, "dns_ip").map_err(|e| ("dns_ip", e))?.filter(|d| *d != lan_ip))
}

fn parse_plan(p: &Value, old: &cfg::RouterCfg) -> Result<cfg::RouterCfg, (&'static str, String)> {
    let mut r = old.clone();
    let w = &p["wan"];
    r.wan.mode = match w["mode"].as_str().unwrap_or("dhcp") {
        "dhcp" => cfg::WanMode::Dhcp,
        "fixed" => cfg::WanMode::Fixed,
        "pppoe" => cfg::WanMode::Pppoe,
        m => return Err(("mode", format!("Unknown WAN type {m}."))),
    };
    if r.wan.mode == cfg::WanMode::Fixed {
        r.wan.ip = Some(ip4(w, "ip").map_err(|e| ("z-ip", e))?.ok_or(("z-ip", "Enter the address your provider gave you.".to_string()))?);
        let m = ip4(w, "mask").map_err(|e| ("z-mask", e))?.ok_or(("z-mask", "Enter the subnet mask.".to_string()))?;
        let bits = u32::from(m);
        if bits.leading_ones() + bits.trailing_zeros() != 32 || bits.leading_ones() == 0 || bits.leading_ones() > 30 {
            return Err(("z-mask", format!("{m} isn't a usable subnet mask.")));
        }
        r.wan.prefix_len = bits.leading_ones() as u8;
        r.wan.gateway = Some(ip4(w, "gateway").map_err(|e| ("z-gw", e))?.ok_or(("z-gw", "Enter the gateway your provider gave you.".to_string()))?);
    }
    if r.wan.mode == cfg::WanMode::Pppoe {
        let u = s(w, "user");
        if u.is_empty() {
            return Err(("z-user", "Enter the username your provider gave you.".into()));
        }
        if u.chars().any(|c| c.is_control() || c.is_whitespace()) || u.len() > 255 {
            return Err(("z-user", "The username can't have spaces or control characters.".into()));
        }
        r.wan.pppoe_user = u;
    }
    r.ipv6.mode = match w["ipv6"].as_str().unwrap_or("pd") {
        "pd" => cfg::V6Mode::Pd,
        "static" => cfg::V6Mode::Static,
        "off" => cfg::V6Mode::Off,
        m => return Err(("v6", format!("Unknown IPv6 setting {m}."))),
    };
    if r.ipv6.mode == cfg::V6Mode::Static {
        let a = s(w, "v6_addr");
        let (ip, len) = a.split_once('/').unwrap_or((&a, "64"));
        if ip.parse::<std::net::Ipv6Addr>().is_err() || !len.parse::<u8>().is_ok_and(|l| (1..=128).contains(&l)) {
            return Err(("z-v6a", "Enter the IPv6 address with its prefix, like 2001:db8::2/64.".into()));
        }
        r.ipv6.addr = format!("{ip}/{len}");
        let g = s(w, "v6_gateway");
        if g.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(("z-v6g", "Enter the IPv6 gateway address.".into()));
        }
        r.ipv6.gateway = g;
    }
    let l = &p["lan"];
    let a = |k: &'static str| -> Result<Ipv4Addr, (&'static str, String)> {
        ip4(l, k).map_err(|e| (k, e))?.ok_or((k, "This can't be empty.".to_string()))
    };
    r.lan.lan_ip = a("lan_ip")?;
    r.lan.prefix_len = match &l["prefix_len"] {
        Value::Null => 24,
        v => match v.as_u64() {
            Some(n) if n <= 32 => n as u8,
            _ => return Err(("prefix_len", "Pick a subnet size.".into())),
        },
    };
    r.lan.start = a("start")?;
    r.lan.end = a("end")?;
    r.lan.lease_secs = match &l["lease_secs"] {
        Value::Null => 86400,
        v => match v.as_u64() {
            Some(n) if n <= 31_536_000 => n as u32,
            _ => return Err(("lease_secs", "Pick how long a lease lasts.".into())),
        },
    };
    r.lan.dns_ip = dns_ip(l, r.lan.lan_ip, None)?;
    cfg::check_lan(&r.lan).map_err(|(f, m)| (f, m))?;
    Ok(r)
}

fn wan_get(app: &App, st: Value) -> Resp {
    let Some(c) = read_lock(&app.cfg).clone() else { return bad("The gateway isn't set up yet.") };
    let r = cfg::load(&app.dir);
    let mode = match r.wan.mode { cfg::WanMode::Dhcp => "dhcp", cfg::WanMode::Fixed => "fixed", cfg::WanMode::Pppoe => "pppoe" };
    let mut v = json!({ "status": st, "port": c.wan, "mode": mode, "mac_clone": r.wan.mac_clone, "pppd_installed": crate::router::pppoe::pppd_path().is_some() });
    if r.wan.mtu > 0 {
        v["mtu"] = json!(r.wan.mtu);
    }
    if r.wan.mode == cfg::WanMode::Fixed {
        let mask = r.wan.ip.map(|_| Ipv4Addr::from(u32::MAX.checked_shl(32 - r.wan.prefix_len as u32).unwrap_or(0)).to_string());
        v["fixed"] = json!({ "ip": r.wan.ip.map(|a| a.to_string()), "mask": mask, "gateway": r.wan.gateway.map(|a| a.to_string()) });
    }
    v["pppoe"] = json!({ "user": r.wan.pppoe_user, "has_password": crate::router::pppoe::has_secret(&app.dir) });
    let v6mode = match r.ipv6.mode { cfg::V6Mode::Pd => "pd", cfg::V6Mode::Static => "static", cfg::V6Mode::Off => "off" };
    let mut v6 = json!({ "mode": v6mode, "pd_len": r.ipv6.pd_len });
    if r.ipv6.mode == cfg::V6Mode::Static {
        v6["static_addr"] = json!(r.ipv6.addr);
        v6["static_gw"] = json!(r.ipv6.gateway);
    }
    let up = crate::router::net::uplink(&c.wan, &r);
    if let Some((a, _)) = crate::router::wanstat::first_addr(&Value::Array(ip_json(&["-j", "-6", "addr", "show", "dev", &up])), "inet6", "global") {
        v6["addr"] = json!(a);
    }
    v["ipv6"] = v6;
    v["multi"] = json!({ "on": false, "targets": [] });
    let ports: Vec<Value> = std::fs::read_dir("/sys/class/net").map(|d| d.flatten().filter_map(|e| {
        let n = e.file_name().to_string_lossy().into_owned();
        let p = format!("/sys/class/net/{n}");
        crate::net::is_physical(&n).then(|| json!({ "name": n, "link": std::fs::read_to_string(format!("{p}/carrier")).is_ok_and(|t| t.trim() == "1") }))
    }).collect()).unwrap_or_default();
    v["ports"] = json!(ports);
    ok(v)
}

pub fn parse_wan(b: &Value, old: &cfg::RouterCfg, has_pass: bool) -> Result<cfg::RouterCfg, (&'static str, String)> {
    let mut r = old.clone();
    match s(b, "section").as_str() {
        "wan" => {
            r.wan.mode = match s(b, "mode").as_str() {
                "dhcp" => cfg::WanMode::Dhcp,
                "fixed" => cfg::WanMode::Fixed,
                "pppoe" => cfg::WanMode::Pppoe,
                m => return Err(("mode", format!("Unknown WAN type {m}."))),
            };
            let mtu = s(b, "mtu");
            r.wan.mtu = if mtu.is_empty() { 0 } else {
                match mtu.parse::<u16>() {
                    Ok(n) if (576..=9000).contains(&n) => n,
                    _ => return Err(("mtu", "The MTU must be a number from 576 to 9000, or empty for the usual size.".into())),
                }
            };
            match r.wan.mode {
                cfg::WanMode::Dhcp => {
                    let m = s(b, "mac_clone").to_ascii_lowercase();
                    let hex = m.split(':').filter(|x| x.len() == 2 && x.chars().all(|c| c.is_ascii_hexdigit())).count();
                    if !m.is_empty() && (m.len() != 17 || hex != 6) {
                        return Err(("mac", "Enter the MAC address like 00:11:22:33:44:55, or leave it empty.".into()));
                    }
                    if !m.is_empty() && u8::from_str_radix(&m[..2], 16).is_ok_and(|x| x & 1 == 1) {
                        return Err(("mac", "That's a group address, which a port can't use. Check the first pair of digits.".into()));
                    }
                    r.wan.mac_clone = m;
                }
                cfg::WanMode::Fixed => {
                    let plan = json!({ "wan": { "mode": "fixed", "ip": b["ip"], "mask": b["mask"], "gateway": b["gateway"], "ipv6": "off" },
                        "lan": { "lan_ip": old.lan.lan_ip.to_string(), "prefix_len": old.lan.prefix_len, "start": old.lan.start.to_string(), "end": old.lan.end.to_string(), "lease_secs": old.lan.lease_secs, "dns_ip": old.lan.dns_ip } });
                    let f = parse_plan(&plan, old).map_err(|(f, m)| (match f { "z-ip" => "ip", "z-mask" => "mask", "z-gw" => "gw", x => x }, m))?;
                    r.wan.ip = f.wan.ip;
                    r.wan.prefix_len = f.wan.prefix_len;
                    r.wan.gateway = f.wan.gateway;
                    let (Some(wan_ip), Some(wan_gw)) = (r.wan.ip, r.wan.gateway) else {
                        return Err(("ip", "Enter both the WAN address and the gateway.".into()));
                    };
                    let (ip, gw, len) = (u32::from(wan_ip), u32::from(wan_gw), r.wan.prefix_len as u32);
                    let m = ipv4_mask(len);
                    if ip & m != gw & m || ip == gw {
                        return Err(("gw", "The gateway has to be another address in the same network as the WAN address.".into()));
                    }
                    let lan = u32::from(old.lan.lan_ip) & ipv4_mask(old.lan.prefix_len as u32);
                    let short = len.min(old.lan.prefix_len as u32);
                    let sm = ipv4_mask(short);
                    if ip & sm == lan & sm {
                        return Err(("ip", "That address overlaps the LAN network. Use the address your provider gave you.".into()));
                    }
                }
                cfg::WanMode::Pppoe => {
                    let plan = json!({ "wan": { "mode": "pppoe", "user": b["user"], "ipv6": "off" },
                        "lan": { "lan_ip": old.lan.lan_ip.to_string(), "prefix_len": old.lan.prefix_len, "start": old.lan.start.to_string(), "end": old.lan.end.to_string(), "lease_secs": old.lan.lease_secs, "dns_ip": old.lan.dns_ip } });
                    let f = parse_plan(&plan, old).map_err(|(f, m)| (if f == "z-user" { "user" } else { f }, m))?;
                    r.wan.pppoe_user = f.wan.pppoe_user;
                    let pw = s(b, "password");
                    if pw.chars().any(|c| c.is_control()) || pw.len() > 255 {
                        return Err(("pass", "The password can't have control characters.".into()));
                    }
                    if pw.is_empty() && !has_pass {
                        return Err(("pass", "Enter the password your provider gave you.".into()));
                    }
                }
            }
        }
        "ipv6" => {
            r.ipv6.mode = match s(b, "mode").as_str() {
                "pd" => cfg::V6Mode::Pd,
                "static" => cfg::V6Mode::Static,
                "off" => cfg::V6Mode::Off,
                m => return Err(("mode", format!("Unknown IPv6 setting {m}."))),
            };
            match r.ipv6.mode {
                cfg::V6Mode::Pd => {
                    r.ipv6.pd_len = match b["pd_len"].as_u64() {
                        Some(n) if (48..=64).contains(&n) => n as u8,
                        _ => return Err(("pd", "Pick a prefix size from /48 to /64.".into())),
                    };
                }
                cfg::V6Mode::Static => {
                    let plan = json!({ "wan": { "mode": "dhcp", "ipv6": "static", "v6_addr": b["addr"], "v6_gateway": b["gateway"] },
                        "lan": { "lan_ip": old.lan.lan_ip.to_string(), "prefix_len": old.lan.prefix_len, "start": old.lan.start.to_string(), "end": old.lan.end.to_string(), "lease_secs": old.lan.lease_secs, "dns_ip": old.lan.dns_ip } });
                    let f = parse_plan(&plan, old).map_err(|(f, m)| (match f { "z-v6a" => "v6a", "z-v6g" => "v6g", x => x }, m))?;
                    r.ipv6.addr = f.ipv6.addr;
                    r.ipv6.gateway = f.ipv6.gateway;
                }
                cfg::V6Mode::Off => {}
            }
        }
        "multi" => return Err(("multi", "Multi-WAN isn't built yet. It comes in a later stage of the router work, so nothing was changed.".into())),
        x => return Err(("section", format!("Unknown WAN settings section {x}."))),
    }
    Ok(r)
}

fn wan_retry(app: &App, wan: &str, r: &cfg::RouterCfg) -> Resp {
    app.wait_settled();
    if switch::pending(&app.dir) {
        return bad("A switch between bridge and router is waiting to be kept or undone. Keep or undo it first.");
    }
    let res = match r.wan.mode {
        cfg::WanMode::Pppoe => {
            if let Some(p) = crate::router::pppoe::problem(&app.dir, r) {
                return bad(p);
            }
            crate::router::pppoe::redial();
            let (dns_on, block_v6) = { let p = read_lock(&app.policy); (p.dns_on, p.block_ipv6) };
            crate::router::run::tick(&app.dir, wan, dns_on, block_v6);
            Ok(())
        }
        cfg::WanMode::Dhcp => networkctl(&["renew", wan]).or_else(|_| networkctl(&["reconfigure", wan])),
        cfg::WanMode::Fixed => networkctl(&["reconfigure", wan]),
    };
    match res {
        Ok(()) => {
            app.log.note("setting", "Asked the WAN to connect again (Retry Now).");
            ok(json!({ "retried": true }))
        }
        Err(e) => bad(format!("Couldn't retry the WAN: {e}")),
    }
}

fn networkctl(args: &[&str]) -> Result<(), String> {
    crate::bridge::networkctl_try(args)
}

pub fn wan_post(app: &App, req: &Req) -> Resp {
    if !on(app) {
        return off();
    }
    let Some(c) = read_lock(&app.cfg).clone() else { return bad("The gateway isn't set up yet.") };
    let b = body(req);
    let old = cfg::load(&app.dir);
    if s(&b, "action") == "retry" {
        return wan_retry(app, &c.wan, &old);
    }
    let r = match parse_wan(&b, &old, crate::router::pppoe::has_secret(&app.dir)) {
        Ok(r) => r,
        Err((f, m)) => return field_err(f, m),
    };
    if r.wan.mode == cfg::WanMode::Pppoe && crate::router::pppoe::pppd_path().is_none() {
        return field_err("mode", "PPPoE needs pppd (package ppp), which isn't installed on this gateway, so nothing was changed.");
    }
    app.wait_settled();
    if switch::pending(&app.dir) {
        return bad("A switch between bridge and router is waiting to be kept or undone. Keep or undo it first.");
    }
    if crate::side_probe::wan_side_now(&req.ip, &c) {
        return bad("This browser reaches the gateway through the WAN port, so changing the WAN could cut it off. Make this change from a device on the LAN.");
    }
    let pw = s(&b, "password");
    let prev_secret = crate::router::pppoe::secret(&app.dir);
    let new_secret = s(&b, "section") == "wan" && r.wan.mode == cfg::WanMode::Pppoe && !pw.is_empty();
    if new_secret {
        if let Err(e) = crate::router::pppoe::save_secret(&app.dir, &pw) {
            return bad(format!("Couldn't store the password, so nothing was changed: {e}"));
        }
    }
    if let Err(e) = cfg::save(&app.dir, &r) {
        if new_secret {
            crate::router::pppoe::restore_secret(&app.dir, prev_secret);
        }
        return bad(format!("Couldn't save the WAN settings: {e}"));
    }
    if let Err(e) = switch::apply(&app.dir, &c.wan, &c.lan, &r) {
        let _ = cfg::save(&app.dir, &old);
        let _ = switch::apply(&app.dir, &c.wan, &c.lan, &old);
        app.log.note("alert", &format!("The new WAN settings didn't go in, so the old ones were put back: {e}"));
        return bad(format!("The new WAN settings didn't go in, so the old ones were put back: {e}"));
    }
    app.log.note("setting", &format!("WAN settings changed ({}).", s(&b, "section")));
    ok(json!({ "saved": true }))
}

static HANDOFFS: Mutex<Option<HashMap<String, (String, Instant)>>> = Mutex::new(None);
const HANDOFF_LIFE: Duration = Duration::from_secs(600);
const HANDOFF_PAGES: [&str; 2] = ["/router", "/settings"];

fn with_handoff(user: &str, url: String) -> String {
    if user.is_empty() {
        return url;
    }
    let Some(rest) = url.strip_prefix("https://") else { return url };
    let Some((host, page)) = rest.split_once('/') else { return url };
    let page = format!("/{page}");
    if !HANDOFF_PAGES.contains(&page.as_str()) {
        return url;
    }
    let t = crate::auth::token();
    let mut g = mutex(&HANDOFFS);
    let m = g.get_or_insert_with(HashMap::new);
    m.retain(|_, (_, at)| at.elapsed() < HANDOFF_LIFE);
    m.insert(t.clone(), (user.to_string(), Instant::now()));
    format!("https://{host}/handoff?t={t}&to={page}")
}

fn redeem(t: &str) -> Option<String> {
    let mut g = mutex(&HANDOFFS);
    let (u, at) = g.as_mut()?.remove(t)?;
    (at.elapsed() < HANDOFF_LIFE).then_some(u)
}

pub fn handoff(app: &App, req: &Req) -> Resp {
    let to = req.query.get("to").map(String::as_str).filter(|p| HANDOFF_PAGES.contains(p)).unwrap_or("/settings");
    let user = req.query.get("t").and_then(|t| redeem(t)).filter(|u| app.auth.who(u).is_some());
    let Some(user) = user else { return super::redirect("/login") };
    let token = app.auth.start(&user, &req.ip);
    app.log.note("setting", &format!("{user} was kept signed in at the gateway's new address ({}).", req.ip));
    let html = format!("<!doctype html><meta charset=utf-8><meta http-equiv=refresh content=\"0;url={to}\"><title>Foil Gateway</title><a href=\"{to}\">Continue</a>");
    let mut r = super::resp(200, "text/html; charset=utf-8", html);
    r.extra.push(super::session_cookie(&token));
    r
}

fn redirect(req: &Req, wan_side: bool, wan: &str, lan_ip: Option<Ipv4Addr>, page: &str) -> String {
    let port = port_of(req);
    if let (false, Some(l)) = (wan_side, lan_ip) {
        return format!("https://{l}:{port}{page}");
    }
    for _ in 0..40 {
        let dev = if lan_ip.is_some() { wan } else { crate::bridge::NAME };
        if let Some(a) = ip_json(&["-j", "-4", "addr", "show", "dev", dev]).iter().flat_map(|i| i["addr_info"].as_array().cloned().unwrap_or_default()).find_map(|i| i["local"].as_str().map(String::from)) {
            return format!("https://{a}:{port}{page}");
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    let host = req.local.rsplit_once(':').map(|(h, _)| h.trim_matches(['[', ']'])).unwrap_or(&req.local).to_string();
    format!("https://{host}:{port}{page}")
}

pub fn module_post(app: &Arc<App>, req: &Req) -> Resp {
    let b = body(req);
    let (user, admin) = crate::app::actor_raw();
    match s(&b, "action").as_str() {
        "keep" => {
            app.wait_settled();
            if !switch::pending(&app.dir) {
                return bad("No switch-over is waiting to be kept.");
            }
            return if app.confirm_pending_as(&req.ip, &user, admin) {
                let _ = std::fs::remove_file(rolled_path(app));
                ok(json!({ "kept": true, "pending": false }))
            } else {
                bad("Only the person who started the switch-over, or an admin, can keep it.")
            };
        }
        "undo" => {
            app.wait_settled();
            if !switch::pending(&app.dir) {
                return bad("No switch-over is waiting.");
            }
            if !mutex(&app.pending).as_ref().is_some_and(|p| p.may_keep(&user, admin)) {
                return bad("Only the person who started the switch-over, or an admin, can undo it.");
            }
            let now = read_lock(&app.cfg).clone();
            let wan = now.as_ref().map(|c| c.wan.clone()).unwrap_or_default();
            let to_router = switch::pending_to_router(&app.dir);
            let wan_side = now.as_ref().is_none_or(|c| crate::side_probe::wan_side_now(&req.ip, c));
            app.undo_now();
            let _ = std::fs::remove_file(rolled_path(app));
            let lan_ip = (!to_router).then(|| cfg::load(&app.dir).lan.lan_ip);
            return ok(json!({ "undone": true, "redirect": with_handoff(&user, redirect(req, wan_side, &wan, lan_ip, "/settings")) }));
        }
        "" => {}
        a => return bad(format!("Unknown action {a}.")),
    }
    let Some(want) = b["on"].as_bool() else { return bad("Say on or off.") };
    let Some(mut c) = read_lock(&app.cfg).clone() else { return bad("Finish setup first.") };
    if want == (c.mode == NetMode::Router) {
        if live_router(app).is_some_and(|l| l != want) {
            return bad(format!("The saved mode is already {}, but the ports are still set up for {}. Restart FoilGateway (Settings, Setup, Restart) to set the ports up from the saved mode.", if want { "Router" } else { "bridge" }, if want { "bridge" } else { "Router" }));
        }
        return ok(json!({ "pending": false, "secs": 0 }));
    }
    let old = cfg::load(&app.dir);
    let prev_secret = crate::router::pppoe::secret(&app.dir);
    let r = if want {
        let r = match parse_plan(&b["plan"], &old) {
            Ok(r) => r,
            Err((f, m)) => return field_err(f, m),
        };
        if let Some(w) = switch_clash_live(&r.lan, &reachable(), &c.wan) {
            return field_err("z-lan_ip", format!("The LAN subnet {}/{} is already in use ({w}). Pick another.", r.lan.lan_ip, r.lan.prefix_len));
        }
        if r.wan.mode == cfg::WanMode::Pppoe {
            let pw = b["plan"]["wan"]["password"].as_str().unwrap_or("");
            if pw.chars().any(|c| c.is_control()) || pw.len() > 255 {
                return field_err("z-pass", "The password can't have control characters.");
            }
            if pw.is_empty() && !crate::router::pppoe::has_secret(&app.dir) {
                return field_err("z-pass", "Enter the password your provider gave you.");
            }
            if crate::router::pppoe::pppd_path().is_none() {
                return field_err("mode", "PPPoE needs pppd (package ppp), which isn't installed on this gateway, so nothing was changed.");
            }
            if !pw.is_empty() {
                if let Err(e) = crate::router::pppoe::save_secret(&app.dir, pw) {
                    return bad(e);
                }
            }
        }
        if let Err(e) = cfg::save(&app.dir, &r) {
            if r.wan.mode == cfg::WanMode::Pppoe && !b["plan"]["wan"]["password"].as_str().unwrap_or("").is_empty() {
                crate::router::pppoe::restore_secret(&app.dir, prev_secret);
            }
            return bad(e);
        }
        r
    } else {
        old
    };
    if !switch::networkd_ready() {
        return bad("Router mode needs systemd-networkd to look after the ports, and on this gateway it doesn't build the bridge, so nothing was changed.");
    }
    app.wait_settled();
    if switch::pending(&app.dir) {
        return bad("A switch between bridge and router is already waiting to be kept or undone.");
    }
    let wan_side = crate::side_probe::wan_side_now(&req.ip, &c);
    c.mode = if want { NetMode::Router } else { NetMode::Bridge };
    let pol = read_lock(&app.policy).clone();
    let what = if want { "turned the router on" } else { "turned the router off" };
    let _ = std::fs::remove_file(rolled_path(app));
    if !wan_side {
        let to = if want {
            format!("https://{}:{}/router", r.lan.lan_ip, port_of(req))
        } else {
            let a = ip_json(&["-j", "-4", "addr", "show", "dev", &c.wan]).iter().flat_map(|i| i["addr_info"].as_array().cloned().unwrap_or_default()).find_map(|i| i["local"].as_str().map(String::from));
            match a {
                Some(a) => format!("https://{a}:{}/settings", port_of(req)),
                None => format!("https://{}/settings", req.local),
            }
        };
        let to = with_handoff(&user, to);
        let secs = c.rollback_secs;
        let app = app.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(600));
            crate::app::set_actor(&user, admin);
            if let Err(e) = app.change(Some(c), pol, what) {
                eprintln!("foilgw: router switch-over failed, nothing changed: {e}");
            }
        });
        return ok(json!({ "pending": true, "secs": secs, "redirect": to }));
    }
    match app.change(Some(c.clone()), pol, what) {
        Ok(secs) => {
            let lan_ip = want.then_some(r.lan.lan_ip);
            ok(json!({ "pending": true, "secs": secs, "redirect": with_handoff(&user, redirect(req, wan_side, &c.wan, lan_ip, if want { "/router" } else { "/settings" })) }))
        }
        Err(e) => bad(e),
    }
}

fn private_mac(mac: &str) -> bool {
    u8::from_str_radix(mac.get(..2).unwrap_or("00"), 16).map(|b| b & 2 != 0).unwrap_or(false)
}

fn dhcp_get(app: &App, st: Value) -> Resp {
    let Some(c) = read_lock(&app.cfg).clone() else { return bad("The gateway isn't set up yet.") };
    let r = cfg::load(&app.dir);
    let l = &r.lan;
    let t = now();
    let pool = crate::router::dhcpd::Pool::load(&app.dir);
    let nb = crate::net::neighbours();
    let dns = dns_view(app, &r, &c.wan);
    let pol = read_lock(&app.policy);
    let name = |mac: &str, host: &str| pol.devices.get(mac).map(|d| App::device_label(d, mac)).unwrap_or_else(|| if host.is_empty() { mac.to_string() } else { host.to_string() });
    let v6 = |mac: &str| nb.iter().find(|n| n.mac == mac && n.ip.contains(':') && !n.ip.starts_with("fe80")).map(|n| n.ip.clone());
    let mut leases = vec![];
    let mut seen = std::collections::BTreeSet::new();
    for (mac, le) in pool.leases.iter().filter(|(_, le)| !le.offered && le.until > t) {
        seen.insert(mac.clone());
        let reserved = l.reservations.get(mac) == Some(&le.ip);
        leases.push(json!({ "name": name(mac, &le.host), "mac": mac, "private_mac": private_mac(mac), "ip": le.ip, "reserved": reserved,
            "ipv6": v6(mac), "expires": le.until }));
    }
    for (mac, a) in l.reservations.iter().filter(|(m, _)| !seen.contains(*m)) {
        leases.push(json!({ "name": name(mac, ""), "mac": mac, "private_mac": private_mac(mac), "ip": a, "reserved": true, "ipv6": v6(mac), "expires": Value::Null }));
    }
    leases.sort_by_key(|v| v["ip"].as_str().and_then(|a| a.parse::<Ipv4Addr>().ok()).map(u32::from).unwrap_or(u32::MAX));
    let (used, size) = range_use(l, leases.iter().filter_map(|v| v["ip"].as_str()?.parse().ok()));
    ok(json!({
        "status": st, "lan_ports": c.lan,
        "lan_ip": l.lan_ip, "prefix_len": l.prefix_len, "start": l.start, "end": l.end, "lease_secs": l.lease_secs, "dns_ip": dns_ip_text(l),
        "dns": dns,
        "leases": leases, "used": used, "size": size,
    }))
}

fn dns_view(app: &App, r: &cfg::RouterCfg, wan: &str) -> Value {
    let source = if read_lock(&app.policy).dns_on { "module" } else if r.dns_source == "custom" { "custom" } else { "isp" };
    json!({ "source": source, "servers": r.dns_servers, "isp_servers": crate::router::run::isp_dns(r, wan) })
}

fn range_use(l: &cfg::Lan, ips: impl Iterator<Item = Ipv4Addr>) -> (usize, u32) {
    let range = u32::from(l.start)..=u32::from(l.end);
    (ips.filter(|a| range.contains(&u32::from(*a))).count(), u32::from(l.end).saturating_sub(u32::from(l.start)) + 1)
}

fn overview(app: &App, c: &crate::config::Config, r: &cfg::RouterCfg, v: &mut Value) {
    let t = now();
    let pool = crate::router::dhcpd::Pool::load(&app.dir);
    let live: BTreeMap<&String, Ipv4Addr> = pool.leases.iter().filter(|(_, le)| !le.offered && le.until > t).map(|(m, le)| (m, le.ip)).collect();
    let reserved = r.lan.reservations.iter().filter(|(m, _)| !live.contains_key(m)).map(|(_, a)| *a);
    let (used, size) = range_use(&r.lan, live.values().copied().chain(reserved));
    v["leases"] = json!({ "used": used, "size": size });
    if let Some(n) = std::fs::read_to_string("/proc/sys/net/netfilter/nf_conntrack_count").ok().and_then(|x| x.trim().parse::<u64>().ok()) {
        v["conns"] = json!(n);
    }
    let bps = mutex(&app.live).port_bps.clone();
    if let Some((rx, tx)) = bps.get(&c.wan) {
        v["rate"] = json!({ "down_bps": rx, "up_bps": tx });
    }
    v["sqm"] = json!({ "on": r.qos.on, "down_mbps": r.qos.down_mbps, "up_mbps": r.qos.up_mbps });
    v["dns"] = dns_view(app, r, &c.wan);
    let mut names: Vec<String> = std::fs::read_dir("/sys/class/net").map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| crate::net::is_physical(n)).collect()).unwrap_or_default();
    names.sort();
    v["ports"] = json!(names.iter().map(|n| {
        let rd = |f: &str| std::fs::read_to_string(format!("/sys/class/net/{n}/{f}")).map(|x| x.trim().to_string()).unwrap_or_default();
        let link = rd("carrier") == "1";
        let role = if *n == c.wan { "WAN" } else if c.lan.contains(n) { "LAN" } else { "Unused" };
        let mut p = json!({ "name": n, "role": role, "link": link });
        if link {
            if let Ok(s) = rd("speed").parse::<u64>() {
                p["speed_mbps"] = json!(s);
            }
            if let Some((rx, tx)) = bps.get(n) {
                p["rx_bps"] = json!(rx);
                p["tx_bps"] = json!(tx);
            }
        }
        p
    }).collect::<Vec<_>>());
}

fn parse_dhcp(b: &Value, old: &cfg::RouterCfg, dns_on: bool) -> Result<cfg::RouterCfg, (&'static str, String)> {
    let mut r = old.clone();
    let a = |k: &'static str, what: &str| -> Result<Ipv4Addr, (&'static str, String)> {
        let t = b[k].as_str().map(str::trim).unwrap_or("");
        t.parse().map_err(|_| (k, format!("Enter the {what} as four numbers with dots, like 192.168.50.1.")))
    };
    r.lan.lan_ip = a("lan_ip", "router's address")?;
    r.lan.prefix_len = match b["prefix_len"].as_u64() {
        Some(n) if n <= 32 => n as u8,
        _ => return Err(("prefix_len", "Pick a subnet size.".into())),
    };
    r.lan.start = a("start", "first address of the range")?;
    r.lan.end = a("end", "last address of the range")?;
    r.lan.lease_secs = match b["lease_secs"].as_u64() {
        Some(n) if n <= 31_536_000 => n as u32,
        _ => return Err(("lease_secs", "Pick how long a lease lasts.".into())),
    };
    if dns_on {
        r.lan.dns_ip = dns_ip(b, r.lan.lan_ip, r.lan.dns_ip)?;
    }
    if let Err((f, m)) = cfg::check_lan(&r.lan) {
        return Err((if f == "reserve" { "lan_ip" } else { f }, if f == "reserve" { format!("A reserved address no longer fits: {m} Remove that reservation on the device's card first, or keep the subnet.") } else { m }));
    }
    if !dns_on {
        match b["dns_source"].as_str() {
            None => {}
            Some("isp") => r.dns_source = "isp".into(),
            Some("custom") => {
                let list: Vec<&str> = b["dns_servers"].as_array().map(|a| a.iter().filter_map(Value::as_str).map(str::trim).filter(|t| !t.is_empty()).collect()).unwrap_or_default();
                if list.is_empty() {
                    return Err(("dns", "Enter at least one DNS server, like 1.1.1.1.".into()));
                }
                if list.len() > 4 {
                    return Err(("dns", "Enter at most 4 DNS servers.".into()));
                }
                let mut got = vec![];
                for t in list {
                    match t.parse::<Ipv4Addr>() {
                        Ok(x) if !x.is_unspecified() && !x.is_broadcast() && !x.is_multicast() && !x.is_loopback() => got.push(x),
                        _ => return Err(("dns", format!("{t} isn't a DNS server address. Use four numbers with dots, like 1.1.1.1."))),
                    }
                }
                r.dns_source = "custom".into();
                r.dns_servers = got;
            }
            Some(o) => return Err(("dns", format!("Unknown DNS choice {o}."))),
        }
    }
    Ok(r)
}

pub fn dhcp_post(app: &App, req: &Req) -> Resp {
    if !on(app) {
        return off();
    }
    let Some(c) = read_lock(&app.cfg).clone() else { return bad("The gateway isn't set up yet.") };
    let b = body(req);
    let old = cfg::load(&app.dir);
    let dns_on = read_lock(&app.policy).dns_on;
    let mut r = match parse_dhcp(&b, &old, dns_on) {
        Ok(r) => r,
        Err((f, m)) => return field_err(f, m),
    };
    let moved = (r.lan.lan_ip, r.lan.prefix_len) != (old.lan.lan_ip, old.lan.prefix_len);
    if moved {
        let nets: Vec<_> = reachable().into_iter().filter(|(_, _, w)| !w.ends_with(&format!(" on {}", crate::bridge::NAME))).collect();
        if let Some(w) = clash(&r.lan, &nets) {
            return field_err("lan_ip", format!("{}/{} overlaps a network the gateway already uses ({w}). Pick another subnet.", r.lan.lan_ip, r.lan.prefix_len));
        }
        let ours = u32::from(r.lan.lan_ip) & mask(r.lan.prefix_len);
        if let Some(v) = r.vlans.iter().find(|v| { let m = mask(v.lan.prefix_len.min(r.lan.prefix_len)); u32::from(v.lan.lan_ip) & m == ours & m }) {
            return field_err("lan_ip", format!("{}/{} overlaps the VLAN \"{}\" ({}/{}). Pick another subnet.", r.lan.lan_ip, r.lan.prefix_len, v.name, v.lan.lan_ip, v.lan.prefix_len));
        }
        if r.vpn.on {
            let m = mask(r.vpn.prefix_len.min(r.lan.prefix_len));
            if u32::from(r.vpn.subnet) & m == ours & m {
                return field_err("lan_ip", format!("{}/{} overlaps the VPN's subnet {}/{}. Pick another subnet.", r.lan.lan_ip, r.lan.prefix_len, r.vpn.subnet, r.vpn.prefix_len));
            }
        }
        let t = now();
        r.old_lans.retain(|o| o.until > t && o.lan_ip != r.lan.lan_ip);
        r.old_lans.push(cfg::OldLan { lan_ip: old.lan.lan_ip, prefix_len: old.lan.prefix_len, until: t + old.lan.lease_secs as u64 });
    }
    if r == old {
        return ok(json!({ "saved": true }));
    }
    app.wait_settled();
    if switch::pending(&app.dir) {
        return bad("A switch between bridge and router is waiting to be kept or undone. Keep or undo it first.");
    }
    if let Err(e) = cfg::save(&app.dir, &r) {
        return bad(format!("Couldn't save the DHCP settings: {e}"));
    }
    if moved {
        if let Err(e) = switch::apply(&app.dir, &c.wan, &c.lan, &r) {
            let _ = cfg::save(&app.dir, &old);
            let _ = switch::apply(&app.dir, &c.wan, &c.lan, &old);
            app.log.note("alert", &format!("The new LAN address didn't go in, so the old one was put back: {e}"));
            return bad(format!("The new LAN address didn't go in, so the old one was put back: {e}"));
        }
        app.vlan_tick(&c.wan);
        app.log.note("setting", &format!("The LAN moved to {}/{}. The old address {} stays until its leases run out, and devices move over when they renew.", r.lan.lan_ip, r.lan.prefix_len, old.lan.lan_ip));
    } else {
        app.log.note("setting", "DHCP settings changed.");
    }
    crate::router::run::tick(&app.dir, &c.wan, dns_on, read_lock(&app.policy).block_ipv6);
    ok(json!({ "saved": true }))
}

pub fn old_lan_tick(app: &App) {
    let r = cfg::load(&app.dir);
    let t = now();
    if r.old_lans.iter().all(|o| o.until > t) || !on(app) {
        return;
    }
    let Some(c) = read_lock(&app.cfg).clone() else { return };
    if switch::pending(&app.dir) {
        return;
    }
    let mut n = r.clone();
    n.old_lans.retain(|o| o.until > t);
    if cfg::save(&app.dir, &n).is_ok() && switch::apply(&app.dir, &c.wan, &c.lan, &n).is_ok() {
        for o in r.old_lans.iter().filter(|o| o.until <= t && o.lan_ip != n.lan.lan_ip) {
            let _ = std::process::Command::new("ip").args(["addr", "del", &format!("{}/{}", o.lan_ip, o.prefix_len), "dev", crate::bridge::NAME]).output();
        }
        app.log.note("setting", "The LAN's old address was taken off now that its leases have run out.");
    }
}

fn dev_ip(app: &App, r: &cfg::RouterCfg, mac: &str, seen: &str) -> (u32, Option<Ipv4Addr>) {
    let id = crate::router::vlans::assigned(r, mac);
    let Some(l) = crate::router::vlans::lan_of(r, id) else { return (id, None) };
    let pool = crate::router::dhcpd::Pool::load_from(&app.dir, &crate::router::run::leases_file(id));
    let t = now();
    let inside = |a: Ipv4Addr| u32::from(a) & mask(l.prefix_len) == u32::from(l.lan_ip) & mask(l.prefix_len);
    let ip = pool.leases.get(mac).filter(|le| !le.offered && le.until > t && inside(le.ip)).map(|le| le.ip)
        .or_else(|| l.reservations.get(mac).copied())
        .or_else(|| seen.parse::<Ipv4Addr>().ok().filter(|a| inside(*a)));
    (id, ip)
}

pub const QOS_LEVELS: [&str; 4] = ["highest", "high", "normal", "low"];

pub fn device_view(app: &App, mac: &str, seen_ip: &str) -> Option<Value> {
    if !on(app) {
        return None;
    }
    let r = cfg::load(&app.dir);
    let (id, ip) = dev_ip(app, &r, mac, seen_ip);
    let l = crate::router::vlans::lan_of(&r, id)?;
    let reserved = ip.is_some() && l.reservations.get(mac).copied() == ip;
    let ipv6 = crate::net::neighbours().into_iter().find(|n| n.mac == mac && n.ip.contains(':') && !n.ip.starts_with("fe80")).map(|n| n.ip);
    let vlans: Vec<Value> = crate::router::vlans::ids(&r).into_iter().map(|v| json!({ "id": v, "name": crate::router::vlans::name_of(&r, v) })).collect();
    let mcaps = crate::router::vlans::mac_vlan_caps();
    Some(json!({ "ip": ip, "ipv6": ipv6, "reserved": reserved, "vlan_id": id, "vlans": vlans,
        "mac_vlan_supported": mcaps.supported, "mac_vlan_missing": mcaps.missing,
        "qos": r.qos_of.get(mac).map(String::as_str).unwrap_or("normal") }))
}

pub fn device_set(app: &App, mac: &str, label: &str, seen_ip: &str, b: &Value) -> Resp {
    if !on(app) {
        return off();
    }
    let mut r = cfg::load(&app.dir);
    let what;
    if let Some(want) = b["reserve"].as_bool() {
        let (id, ip) = dev_ip(app, &r, mac, seen_ip);
        let lan = match id {
            cfg::MAIN_VLAN => &mut r.lan,
            _ => match r.vlans.iter_mut().find(|v| v.id == id) { Some(v) => &mut v.lan, None => return bad("That VLAN is gone. Reload the page.") },
        };
        if want {
            let Some(a) = ip else { return bad(format!("{label} has no address on this network yet, so there is nothing to reserve. Try again once it is connected.")) };
            if let Some((m, _)) = lan.reservations.iter().find(|(m, x)| **x == a && *m != mac) {
                return bad(format!("{a} is already reserved for {m}."));
            }
            lan.reservations.insert(mac.to_string(), a);
            if let Err((_, e)) = cfg::check_lan(lan) {
                return bad(e);
            }
            what = format!("{a} reserved for {label}.");
        } else {
            if lan.reservations.remove(mac).is_none() {
                return ok(json!({ "saved": true }));
            }
            what = format!("{label}'s address reservation removed.");
        }
    } else {
        let q = s(b, "qos");
        if !QOS_LEVELS.contains(&q.as_str()) {
            return bad("Pick Highest, High, Normal or Low.");
        }
        if q == "normal" { r.qos_of.remove(mac); } else { r.qos_of.insert(mac.to_string(), q.clone()); }
        what = format!("{label}'s QoS priority set to {}.", q[..1].to_uppercase() + &q[1..]);
    }
    if let Err(e) = cfg::save(&app.dir, &r) {
        return bad(format!("Couldn't save it: {e}"));
    }
    app.log.note("setting", &what);
    if let Some(c) = read_lock(&app.cfg).clone() {
        let (dns_on, block_v6) = { let p = read_lock(&app.policy); (p.dns_on, p.block_ipv6) };
        crate::router::run::tick(&app.dir, &c.wan, dns_on, block_v6);
    }
    qos_sync(app);
    ok(json!({ "saved": true }))
}

fn qos_get(app: &App, st: Value) -> Resp {
    use crate::router::qos;
    let r = cfg::load(&app.dir);
    let q = &r.qos;
    let l = qos::live();
    let caps = qos::capabilities();
    let state = if !caps.supported && !matches!(l.state, Some("preparing") | Some("measuring")) {
        "unsupported"
    } else {
        l.state.unwrap_or(if q.down_mbps > 0 && q.up_mbps > 0 { "ready" } else { "setup" })
    };
    let mut v = json!({ "status": st, "state": state, "on": q.on, "down_mbps": q.down_mbps, "up_mbps": q.up_mbps,
                        "auto_tune": q.auto_tune, "latency": q.latency, "capabilities": caps });
    if state == "preparing" {
        v["prep"] = json!({ "step": l.prep.0, "steps": qos::PREP_STEPS, "label": l.prep.1, "pct": l.prep.2 });
    }
    if let Some((step, what, details)) = l.fail.as_ref().filter(|_| state == "failed") {
        v["fail"] = json!({ "step": step, "steps": qos::PREP_STEPS, "what": what, "details": details });
    }
    if state == "measuring" {
        v["measure"] = json!({ "phase": l.phase, "down_mbps": l.down_mbps, "pct": l.pct });
    }
    if let Some(e) = mutex(&QOS_ERR).clone() {
        v["error"] = json!(e);
    }
    ok(v)
}

static QOS_ERR: Mutex<Option<String>> = Mutex::new(None);

fn qos_uplink(app: &App, r: &cfg::RouterCfg) -> Option<String> {
    let c = read_lock(&app.cfg).clone()?;
    Some(crate::router::net::uplink(&c.wan, r))
}

fn qos_save(dir: &str, f: impl FnOnce(&mut crate::router::qos::QosCfg)) -> Result<(), String> {
    let mut r = cfg::load(dir);
    f(&mut r.qos);
    cfg::save(dir, &r)
}

fn qos_job(app: &Arc<App>, setup: bool, tune: bool) {
    use crate::router::qos;
    let a = app.clone();
    std::thread::spawn(move || {
        let r = cfg::load(&a.dir);
        let Some(up) = qos_uplink(&a, &r) else { return };
        if setup {
            if let Err((step, what, details)) = qos::prepare() {
                qos::set_failed(step, what, details);
                a.log.note("setting", "QoS: traffic shaping couldn't be prepared.");
                return;
            }
        }
        let limits = if setup || tune { None } else { Some((r.qos.down_mbps, r.qos.up_mbps)).filter(|(d, u)| *d > 0 && *u > 0) };
        let m = qos::measure(&up, limits, now());
        let m = match m {
            Ok(m) if setup || tune => {
                let (d, u) = (qos::limit_of(m.down_mbps), qos::limit_of(m.up_mbps));
                let on = qos::shape(&up, d, u).and_then(|_| qos::measure(&up, Some((d, u)), now()).map(|mut n| { n.down_mbps = m.down_mbps; n.up_mbps = m.up_mbps; n.latency.idle_ms = m.latency.idle_ms.or(n.latency.idle_ms); n.latency.loaded_off_ms = m.latency.loaded_off_ms; n }));
                on.map(|n| (n, Some((d, u))))
            }
            Ok(m) => Ok((m, None)),
            Err(e) => Err(e),
        };
        qos::clear();
        match m {
            Ok((m, limits)) => {
                let day = (now() as i64 + a.tz_offset()).div_euclid(86400);
                let _ = qos_save(&a.dir, |q| {
                    if let Some((d, u)) = limits {
                        if setup || qos::retune(q.down_mbps, d) || qos::retune(q.up_mbps, u) {
                            q.down_mbps = d;
                            q.up_mbps = u;
                        }
                    }
                    if setup {
                        q.on = true;
                        q.auto_tune = true;
                    }
                    if tune {
                        q.tuned_day = day;
                    }
                    q.latency = Some(m.latency.clone());
                });
                a.log.note("setting", &format!("QoS: measured {} Mb/s down and {} Mb/s up.", m.down_mbps, m.up_mbps));
            }
            Err(e) => {
                if setup {
                    qos::set_failed(qos::PREP_STEPS, "measure your connection".into(), e.clone());
                } else {
                    *mutex(&QOS_ERR) = Some(e.clone());
                }
                if tune {
                    let day = (now() as i64 + a.tz_offset()).div_euclid(86400);
                    let _ = qos_save(&a.dir, |q| q.tuned_day = day);
                }
                a.log.note("setting", &format!("QoS: the speed test failed. {e}"));
            }
        }
        crate::router::qos::reset_applied();
        qos_sync(&a);
    });
}

fn qos_sync(app: &App) {
    let r = cfg::load(&app.dir);
    let up = qos_uplink(app, &r).unwrap_or_default();
    let res = crate::router::qos::sync(&up, &r, on(app) && !switch::pending(&app.dir));
    *mutex(&QOS_ERR) = res.err().map(|e| format!("SQM couldn't be turned on: {e}"));
}

pub fn qos_post(app: &Arc<App>, req: &Req) -> Resp {
    use crate::router::qos;
    if !on(app) {
        return off();
    }
    let b = body(req);
    let action = s(&b, "action");
    if matches!(action.as_str(), "setup" | "retry" | "test") {
        if qos::busy() {
            return bad("A setup or speed test is already running.");
        }
        let caps = qos::capabilities();
        if !caps.supported {
            return bad(caps.note.unwrap_or_else(|| "Traffic shaping isn't supported by this kernel.".into()));
        }
        let r = cfg::load(&app.dir);
        if action == "test" && (r.qos.down_mbps == 0 || r.qos.up_mbps == 0) {
            return bad("Set up SQM first.");
        }
        *mutex(&QOS_ERR) = None;
        qos::clear();
        qos_job(app, action != "test", false);
        app.log.note("setting", if action == "test" { "QoS: speed test started." } else { "QoS: setup started." });
        return ok(json!({ "saved": true }));
    }
    if action != "save" {
        return bad("Unknown action.");
    }
    if qos::busy() {
        return bad("Wait for the setup or speed test to finish.");
    }
    let r = cfg::load(&app.dir);
    let num = |k: &str| b[k].as_f64().or_else(|| s(&b, k).trim().parse().ok());
    let lim = |k: &str| num(k).filter(|n| n.fract() == 0.0 && *n >= 1.0 && *n <= 100000.0).map(|n| n as u32);
    let Some(d) = lim("down_mbps") else { return field_err("down_mbps", "Use a whole number from 1 to 100000.") };
    let Some(u) = lim("up_mbps") else { return field_err("up_mbps", "Use a whole number from 1 to 100000.") };
    let on_ = b["on"].as_bool().unwrap_or(r.qos.on);
    let tune = b["auto_tune"].as_bool().unwrap_or(r.qos.auto_tune);
    if on_ {
        let caps = qos::capabilities();
        if !caps.supported {
            return bad(caps.note.unwrap_or_else(|| "Traffic shaping isn't supported by this kernel.".into()));
        }
    }
    if let Err(e) = qos_save(&app.dir, |q| { q.on = on_; q.down_mbps = d; q.up_mbps = u; q.auto_tune = tune; }) {
        return bad(format!("Couldn't save: {e}"));
    }
    qos_sync(app);
    if let Some(e) = mutex(&QOS_ERR).clone() {
        let _ = qos_save(&app.dir, |q| q.on = false);
        qos_sync(app);
        return bad(e);
    }
    app.log.note("setting", &format!("QoS settings changed: SQM {}, {d} Mb/s down, {u} Mb/s up, auto-tune {}.", if on_ { "on" } else { "off" }, if tune { "on" } else { "off" }));
    ok(json!({ "saved": true }))
}

pub fn qos_tick(app: &Arc<App>) {
    use crate::router::qos;
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    {
        let mut g = mutex(&LAST);
        if g.is_some_and(|t| t.elapsed() < Duration::from_secs(10)) {
            return;
        }
        *g = Some(Instant::now());
    }
    qos_sync(app);
    let r = cfg::load(&app.dir);
    let local = now() as i64 + app.tz_offset();
    let (day, hour) = (local.div_euclid(86400), local.rem_euclid(86400) / 3600);
    if on(app) && r.qos.on && r.qos.auto_tune && r.qos.down_mbps > 0 && hour == 3 && r.qos.tuned_day != day && !qos::busy() && !switch::pending(&app.dir) {
        app.log.note("setting", "QoS: nightly auto-tune started.");
        qos_job(app, false, true);
    }
}


pub fn multiwan_get(app: &App, st: Value) -> Resp {
    let mw = read_lock(&app.cfg)
        .as_ref()
        .map(|c| c.multiwan.clone())
        .unwrap_or_default();
    let state = crate::router::multiwan::status_json(&mw);
    ok(json!({
        "status": st,
        "config": mw,
        "state": state
    }))
}

pub fn multiwan_post(app: &Arc<App>, req: &Req, user: &str) -> Resp {
    let b = body(req);
    let Some(mut cfg) = read_lock(&app.cfg).clone() else {
        return bad("Finish setup first.");
    };
    let mut mw = cfg.multiwan.clone();
    if let Some(v) = b["enabled"].as_bool() {
        mw.enabled = v;
    }
    if let Some(v) = b["backup_iface"].as_str() {
        mw.backup_iface = v.trim().to_string();
    }
    if let Some(v) = b["backup_mode"].as_str() {
        mw.backup_mode = v.trim().to_lowercase();
    }
    if let Some(v) = b["backup_ip"].as_str() {
        mw.backup_ip = v.trim().to_string();
    }
    if let Some(v) = b["backup_prefix"].as_u64() {
        mw.backup_prefix = v.clamp(1, 32) as u8;
    }
    if let Some(v) = b["backup_gateway"].as_str() {
        mw.backup_gateway = v.trim().to_string();
    }
    if let Some(arr) = b["probe_targets"].as_array() {
        let targets: Vec<String> = arr
            .iter()
            .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty())
            .collect();
        if !targets.is_empty() {
            mw.probe_targets = targets;
        }
    }
    if let Some(v) = b["probe_interval_secs"].as_u64() {
        mw.probe_interval_secs = v;
    }
    if let Some(v) = b["fail_threshold"].as_u64() {
        mw.fail_threshold = v as u32;
    }
    if let Some(v) = b["recover_threshold"].as_u64() {
        mw.recover_threshold = v as u32;
    }
    if let Some(v) = b["auto_failback"].as_bool() {
        mw.auto_failback = v;
    }
    let mw = mw.normalized();
    if let Err(e) = mw.validate(&cfg.wan, &cfg.lan) {
        return bad(e);
    }
    let _ = crate::snapshots::save(&app.dir, "before dual-wan update", &app.backup_json());
    cfg.multiwan = mw.clone();
    if let Err(e) = cfg.save(&app.conf_path) {
        return bad(format!("Could not save Dual-WAN settings: {e}"));
    }
    *crate::locks::write_lock(&app.cfg) = Some(cfg);
    app.log.note("setting", &format!("{user} updated Dual-WAN settings (enabled={}, backup={}).", mw.enabled, if mw.backup_iface.is_empty() { "none" } else { &mw.backup_iface }));
    ok(json!({
        "ok": true,
        "config": mw,
        "state": crate::router::multiwan::status_json(&mw)
    }))
}

pub fn multiwan_switch_post(app: &Arc<App>, req: &Req, user: &str) -> Resp {
    let b = body(req);
    let target_str = s(&b, "target").to_lowercase();
    let override_val = match target_str.as_str() {
        "primary" => Some(crate::router::multiwan::ActiveWan::Primary),
        "backup" => Some(crate::router::multiwan::ActiveWan::Backup),
        "auto" => None,
        _ => return bad("Target must be primary, backup, or auto."),
    };
    let Some(cfg) = read_lock(&app.cfg).clone() else {
        return bad("Finish setup first.");
    };
    if override_val == Some(crate::router::multiwan::ActiveWan::Backup) && cfg.multiwan.backup_iface.is_empty() {
        return bad("Configure a backup WAN interface before switching to backup.");
    }
    let (_st, switched) = crate::router::multiwan::set_manual_override(override_val, &cfg.multiwan);
    if let Some(active) = switched {
        if let Err(e) = crate::router::multiwan::apply_active_wan(&cfg, active) {
            return bad(e);
        }
    }
    app.log.note("setting", &format!("{user} set Dual-WAN target to {target_str}."));
    ok(json!({
        "ok": true,
        "state": crate::router::multiwan::status_json(&cfg.multiwan)
    }))
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_id_past_u32_is_refused_not_wrapped_onto_another_vlan() {
        use super::id32;
        use serde_json::json;
        assert_eq!(id32(&json!({ "id": 2 })), Some(2));
        assert_eq!(id32(&json!({ "id": "3" })), Some(3));
        assert_eq!(id32(&json!({ "id": 4294967298u64 })), None);
        assert_eq!(id32(&json!({ "id": "4294967298" })), None);
        assert_eq!(id32(&json!({ "id": "x" })), None);
        assert_eq!(id32(&json!({})), None);
    }

    #[test]
    fn dhcp_page_never_stalls_while_policy_changes() {
        use super::*;

pub(crate) fn ipv4_mask(prefix_len: u32) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        u32::MAX.checked_shl(32 - prefix_len).unwrap_or(0)
    }
}
        use crate::locks::write_lock;
        use std::sync::{atomic::Ordering, Arc};
        let dir = std::env::temp_dir().join(format!("fg-dhcp-lock-{}", crate::auth::token()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("gateway.conf"), "mode=router\nlan=eth1\nwan=eth0\nsafety_hosts=10.10.10.42\nadmin_port=8443\n").unwrap();
        let conf = dir.join("gateway.conf").display().to_string();
        let a = Arc::new(App::open_in(&conf, &dir.display().to_string()));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (w, ws) = (a.clone(), stop.clone());
        let writer = std::thread::spawn(move || while !ws.load(Ordering::Relaxed) {
            write_lock(&w.policy).dns_on ^= false;
            std::thread::yield_now();
        });
        let (tx, rx) = std::sync::mpsc::channel();
        let r = a.clone();
        std::thread::spawn(move || {
            for _ in 0..200 {
                let _ = dhcp_get(&r, json!({}));
            }
            let _ = tx.send(());
        });
        let done = rx.recv_timeout(Duration::from_secs(60)).is_ok();
        stop.store(true, Ordering::Relaxed);
        assert!(done, "the DHCP page stalled: a policy writer got stuck behind it");
        writer.join().unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn dhcp_range_use_counts_only_addresses_inside_the_range() {
        let mut l = cfg::RouterCfg::default().lan;
        l.start = "10.10.10.100".parse().unwrap();
        l.end = "10.10.10.199".parse().unwrap();
        let ips = ["10.10.10.100", "10.10.10.150", "10.10.10.199", "10.10.10.5", "10.10.10.200"].map(|a| a.parse().unwrap());
        assert_eq!(range_use(&l, ips.into_iter()), (3, 100));
        assert_eq!(range_use(&l, std::iter::empty()), (0, 100));
    }

    #[test]
    fn dhcp_page_values_are_checked_by_field() {
        use super::*;
        let old = cfg::RouterCfg::default();
        let b = |x: Value| parse_dhcp(&x, &old, false).map_err(|(f, _)| f);
        let good = json!({ "lan_ip": "192.168.50.1", "prefix_len": 24, "start": "192.168.50.100", "end": "192.168.50.200", "lease_secs": 3600 });
        assert_eq!(b(good.clone()).unwrap().lan.lease_secs, 3600);
        let mut x = good.clone(); x["lan_ip"] = json!("192.168.50");
        assert_eq!(b(x).unwrap_err(), "lan_ip");
        let mut x = good.clone(); x["end"] = json!("192.168.51.9");
        assert_eq!(b(x).unwrap_err(), "end");
        let mut x = good.clone(); x["lease_secs"] = json!(60);
        assert_eq!(b(x).unwrap_err(), "lease_secs");
        let mut x = good.clone(); x["dns_source"] = json!("custom"); x["dns_servers"] = json!(["1.1.1.1", "8.8.8"]);
        assert_eq!(b(x).unwrap_err(), "dns");
        let mut x = good.clone(); x["dns_source"] = json!("custom"); x["dns_servers"] = json!([" 1.1.1.1 ", "9.9.9.9"]);
        assert_eq!(b(x).unwrap().dns_servers, vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(9, 9, 9, 9)]);
        let mut x = good.clone(); x["dns_source"] = json!("custom"); x["dns_servers"] = json!([]);
        assert!(parse_dhcp(&x, &old, true).is_ok());
        let mut o = old.clone();
        o.lan.reservations.insert("aa:bb:cc:dd:ee:ff".into(), Ipv4Addr::new(192, 168, 50, 20));
        let x = json!({ "lan_ip": "192.168.60.1", "prefix_len": 24, "start": "192.168.60.100", "end": "192.168.60.200", "lease_secs": 3600 });
        assert_eq!(parse_dhcp(&x, &o, false).unwrap_err().0, "lan_ip");
        assert!(private_mac("02:00:00:00:00:01") && private_mac("da:00:00:00:00:01") && !private_mac("c0:74:2b:fa:42:57"));
    }

    #[test]
    fn handoff_ticket_works_once_for_its_page() {
        let u = with_handoff("tony", "https://192.168.50.1:8443/router".into());
        assert!(u.starts_with("https://192.168.50.1:8443/handoff?t="), "{u}");
        assert!(u.ends_with("&to=/router"), "{u}");
        let t = u.split("t=").nth(1).unwrap().split('&').next().unwrap().to_string();
        assert_eq!(t.len(), 64);
        assert_eq!(redeem(&t).as_deref(), Some("tony"));
        assert_eq!(redeem(&t), None, "a ticket works only once");
        assert_eq!(redeem("made-up"), None);
        assert_eq!(with_handoff("", "https://10.0.0.1:8443/router".into()), "https://10.0.0.1:8443/router", "no user, no ticket");
        assert_eq!(with_handoff("tony", "https://10.0.0.1:8443/devices".into()), "https://10.0.0.1:8443/devices", "only known pages");
    }

    use super::*;

    #[test]
    fn clash_finds_overlapping_subnets() {
        let l = cfg::Lan::default();
        let nets = vec![(u32::from(Ipv4Addr::new(192, 168, 50, 0)), 24, "x".to_string())];
        assert!(clash(&l, &nets).is_some());
        let nets = vec![(u32::from(Ipv4Addr::new(10, 10, 10, 0)), 24, "x".to_string())];
        assert!(clash(&l, &nets).is_none());
        let nets = vec![(u32::from(Ipv4Addr::new(192, 168, 0, 0)), 16, "x".to_string())];
        assert!(clash(&l, &nets).is_some());
    }

    #[test]
    fn own_bridge_network_only_clashes_when_upstream_uses_it() {
        let l = cfg::Lan { lan_ip: Ipv4Addr::new(10, 10, 10, 1), prefix_len: 24, ..cfg::Lan::default() };
        let br = format!("10.10.10.0/24 on {}", crate::bridge::NAME);
        let nets = vec![(u32::from(Ipv4Addr::new(10, 10, 10, 0)), 24, br.clone()), (u32::from(Ipv4Addr::new(10, 10, 10, 3)), 32, format!("10.10.10.3 on {}", crate::bridge::NAME))];
        assert_eq!(switch_clash(&l, &nets, &|_| false), None);
        let asked = std::cell::Cell::new(0);
        let got = switch_clash(&l, &nets, &|a| { asked.set(asked.get() + 1); a == Ipv4Addr::new(10, 10, 10, 0) });
        assert!(got.is_some_and(|w| w.starts_with(&br)));
        assert_eq!(asked.get(), 1, "one probe per /24");
        let wg = vec![(u32::from(Ipv4Addr::new(10, 10, 10, 0)), 24, "10.10.10.0/24 on wg0".to_string())];
        assert!(switch_clash(&l, &wg, &|_| panic!("no probe")).is_some());
        let other = vec![(u32::from(Ipv4Addr::new(192, 168, 1, 0)), 24, br)];
        assert_eq!(switch_clash(&l, &other, &|_| panic!("no probe")), None);
    }

    #[test]
    fn wan_page_settings_are_checked_before_saving() {
        let old = cfg::RouterCfg::default();
        let e = |b: Value, pass: bool| parse_wan(&b, &old, pass).unwrap_err().0;
        let r = parse_wan(&json!({ "section": "wan", "mode": "dhcp", "mtu": "", "mac_clone": "02:11:22:33:44:55" }), &old, false).unwrap();
        assert_eq!((r.wan.mtu, r.wan.mac_clone.as_str()), (0, "02:11:22:33:44:55"));
        assert_eq!(parse_wan(&json!({ "section": "wan", "mode": "dhcp", "mtu": "1492" }), &old, false).unwrap().wan.mtu, 1492);
        assert_eq!(e(json!({ "section": "wan", "mode": "dhcp", "mtu": "40" }), false), "mtu");
        assert_eq!(e(json!({ "section": "wan", "mode": "dhcp", "mtu": "abc" }), false), "mtu");
        assert_eq!(e(json!({ "section": "wan", "mode": "dhcp", "mac_clone": "00:11:22" }), false), "mac");
        assert_eq!(e(json!({ "section": "wan", "mode": "dhcp", "mac_clone": "01:00:5e:00:00:01" }), false), "mac", "group address");
        assert_eq!(e(json!({ "section": "wan", "mode": "cable" }), false), "mode");
        let fixed = |ip: &str, mask: &str, gw: &str| json!({ "section": "wan", "mode": "fixed", "ip": ip, "mask": mask, "gateway": gw });
        let r = parse_wan(&fixed("10.10.10.20", "255.255.255.0", "10.10.10.1"), &old, false).unwrap();
        assert_eq!((r.wan.ip, r.wan.prefix_len, r.wan.gateway), (Some(Ipv4Addr::new(10, 10, 10, 20)), 24, Some(Ipv4Addr::new(10, 10, 10, 1))));
        assert_eq!(e(fixed("10.10.10.20", "255.255.255.0", "10.10.11.1"), false), "gw", "gateway off the network");
        assert_eq!(e(fixed("10.10.10.20", "255.255.255.0", "10.10.10.20"), false), "gw", "gateway is the address");
        assert_eq!(e(fixed("192.168.50.9", "255.255.255.0", "192.168.50.1"), false), "ip", "overlaps the LAN");
        assert_eq!(e(fixed("", "255.255.255.0", "10.10.10.1"), false), "ip");
        assert_eq!(e(fixed("10.10.10.20", "255.0.255.0", "10.10.10.1"), false), "mask");
        let ppp = |u: &str, p: &str| json!({ "section": "wan", "mode": "pppoe", "user": u, "password": p });
        assert_eq!(e(ppp("tony@isp", ""), false), "pass", "no password stored yet");
        assert_eq!(parse_wan(&ppp("tony@isp", ""), &old, true).unwrap().wan.pppoe_user, "tony@isp", "keeps the stored password");
        assert_eq!(e(ppp("bad user", "x"), false), "user");
        assert_eq!(e(ppp("tony@isp", "a\nb"), false), "pass");
        let r = parse_wan(&json!({ "section": "ipv6", "mode": "pd", "pd_len": 60 }), &old, false).unwrap();
        assert_eq!((r.ipv6.mode, r.ipv6.pd_len), (cfg::V6Mode::Pd, 60));
        assert_eq!(e(json!({ "section": "ipv6", "mode": "pd", "pd_len": 40 }), false), "pd");
        assert_eq!(e(json!({ "section": "ipv6", "mode": "static", "addr": "nope", "gateway": "2001:db8::1" }), false), "v6a");
        assert_eq!(parse_wan(&json!({ "section": "ipv6", "mode": "off" }), &old, false).unwrap().ipv6.mode, cfg::V6Mode::Off);
        assert_eq!(e(json!({ "section": "multi", "on": true }), false), "multi", "not built yet, says so");
    }

    #[test]
    fn plan_parsing_checks_each_field() {
        let old = cfg::RouterCfg::default();
        let good = json!({ "wan": { "mode": "dhcp", "ipv6": "pd" }, "lan": { "lan_ip": "192.168.60.1", "prefix_len": 24, "start": "192.168.60.100", "end": "192.168.60.200", "lease_secs": 3600 } });
        let r = parse_plan(&good, &old).unwrap();
        assert_eq!(r.lan.lan_ip, Ipv4Addr::new(192, 168, 60, 1));
        let mut bad = good.clone();
        bad["wan"]["mode"] = json!("fixed");
        bad["wan"]["ip"] = json!("203.0.113.9");
        bad["wan"]["mask"] = json!("255.0.255.0");
        bad["wan"]["gateway"] = json!("203.0.113.1");
        assert_eq!(parse_plan(&bad, &old).unwrap_err().0, "z-mask");
        bad["wan"]["mask"] = json!("255.255.255.248");
        assert_eq!(parse_plan(&bad, &old).unwrap().wan.prefix_len, 29);
        let mut bad = good.clone();
        bad["lan"]["start"] = json!("10.0.0.5");
        assert_eq!(parse_plan(&bad, &old).unwrap_err().0, "start");
        let mut bad = good.clone();
        bad["wan"]["mode"] = json!("pppoe");
        assert_eq!(parse_plan(&bad, &old).unwrap_err().0, "z-user");
        bad["wan"]["user"] = json!("bad user");
        assert_eq!(parse_plan(&bad, &old).unwrap_err().0, "z-user");
        bad["wan"]["user"] = json!("tony@isp");
        assert_eq!(parse_plan(&bad, &old).unwrap().wan.pppoe_user, "tony@isp");
    }

    #[test]
    fn a_plan_with_an_out_of_range_subnet_or_lease_is_refused_not_wrapped() {
        let old = cfg::RouterCfg::default();
        let good = json!({ "wan": { "mode": "dhcp", "ipv6": "pd" }, "lan": { "lan_ip": "192.168.60.1", "prefix_len": 24, "start": "192.168.60.100", "end": "192.168.60.200", "lease_secs": 3600 } });
        let mut bad = good.clone();
        bad["lan"]["prefix_len"] = json!(280);
        assert_eq!(parse_plan(&bad, &old).unwrap_err().0, "prefix_len", "280 must not wrap to /24");
        bad["lan"]["prefix_len"] = json!("24");
        assert_eq!(parse_plan(&bad, &old).unwrap_err().0, "prefix_len");
        let mut bad = good.clone();
        bad["lan"]["lease_secs"] = json!(4_294_967_416u64);
        assert_eq!(parse_plan(&bad, &old).unwrap_err().0, "lease_secs", "must not wrap to 120 s");
        bad["lan"]["lease_secs"] = json!(31_536_001);
        assert_eq!(parse_plan(&bad, &old).unwrap_err().0, "lease_secs");
        let mut none = good.clone();
        none["lan"].as_object_mut().unwrap().remove("prefix_len");
        none["lan"].as_object_mut().unwrap().remove("lease_secs");
        let r = parse_plan(&none, &old).unwrap();
        assert_eq!((r.lan.prefix_len, r.lan.lease_secs), (24, 86400));
    }

    #[test]
    fn check_wan_vlan_qos_and_device_view_expose_capabilities() {
        let dir = std::env::temp_dir().join(format!("fgw-ra-caps-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let conf = dir.join("gateway.conf");
        std::fs::write(&conf, "mode=router\nlan=eth1\nwan=eth0\nsafety_hosts=192.168.1.2\nadmin_port=8443\n").unwrap();
        let app = Arc::new(App::open_in(conf.to_str().unwrap(), &dir.display().to_string()));
        let req = Req {
            method: "GET".into(), path: "/api/router/check".into(), query: std::collections::HashMap::new(),
            headers: std::collections::HashMap::new(), body: vec![], ip: "127.0.0.1".into(), local: "127.0.0.1".into(), local_port: 8443,
        };
        let chk: Value = serde_json::from_slice(&check(&app, &req).body).unwrap();
        assert_eq!(chk["pppd_installed"], crate::router::pppoe::pppd_path().is_some());

        let wan: Value = serde_json::from_slice(&wan_get(&app, json!({})).body).unwrap();
        assert_eq!(wan["pppd_installed"], crate::router::pppoe::pppd_path().is_some());

        let vl: Value = serde_json::from_slice(&vlan_get(&app, json!({})).body).unwrap();
        assert!(vl["mac_vlan_supported"].is_boolean());
        assert!(vl["mac_vlan_missing"].is_array());

        let dv = device_view(&app, "aa:bb:cc:dd:ee:01", "192.168.1.50").unwrap();
        assert!(dv["mac_vlan_supported"].is_boolean());
        assert!(dv["mac_vlan_missing"].is_array());

        let q: Value = serde_json::from_slice(&qos_get(&app, json!({})).body).unwrap();
        assert!(q["capabilities"]["supported"].is_boolean());
        assert!(q["capabilities"]["tier"].is_string());
        assert!(q["capabilities"]["missing"].is_array());

        let _ = std::fs::remove_dir_all(&dir);
    }
}

fn vpn_subnet(t: &str) -> Result<(Ipv4Addr, u8), String> {
    let (a, l) = t.trim().split_once('/').ok_or("Write the subnet like 10.99.0.0/24.")?;
    let a: Ipv4Addr = a.trim().parse().map_err(|_| "Write the subnet like 10.99.0.0/24.")?;
    let l: u8 = l.trim().parse().map_err(|_| "Write the subnet like 10.99.0.0/24.")?;
    if !(16..=29).contains(&l) {
        return Err("Use a /16 to /29 subnet.".into());
    }
    if !a.is_private() {
        return Err("Use a private subnet (10.x, 172.16-31.x or 192.168.x).".into());
    }
    Ok((Ipv4Addr::from(u32::from(a) & mask(l)), l))
}

fn overlaps(a: (Ipv4Addr, u8), b: (Ipv4Addr, u8)) -> bool {
    let m = mask(a.1.min(b.1));
    u32::from(a.0) & m == u32::from(b.0) & m
}

fn vpn_clash(r: &cfg::RouterCfg, net: (Ipv4Addr, u8)) -> Option<String> {
    let mut lans = vec![(r.main_name.clone(), &r.lan)];
    lans.extend(r.vlans.iter().map(|v| (v.name.clone(), &v.lan)));
    for (n, l) in lans {
        if overlaps(net, (l.lan_ip, l.prefix_len)) {
            return Some(n);
        }
    }
    let ours = |w: &str| w.ends_with(&format!(" on {}", crate::bridge::NAME)) || w.contains(" on fgw-v") || w.ends_with(&format!(" on {}", crate::router::vpn::IFACE));
    reachable().into_iter().find(|(n, len, w)| !ours(w) && overlaps(net, (Ipv4Addr::from(*n), *len))).map(|(_, _, w)| w)
}

fn vpn_endpoint(app: &App, wan: &str, r: &cfg::RouterCfg) -> Result<String, String> {
    let w = crate::router::wanstat::view(&app.dir, wan, r);
    let ip = w["ip"].as_str().and_then(|i| i.parse::<Ipv4Addr>().ok()).ok_or("The WAN has no address yet, so a peer wouldn't know where to connect. Try again once the internet side is up.")?;
    Ok(format!("{ip}:{}", r.vpn.port))
}

fn vpn_conf(app: &App, c: &crate::config::Config, r: &cfg::RouterCfg, p: &crate::router::vpn::Peer) -> Result<String, String> {
    use crate::router::vpn;
    let dns_module = read_lock(&app.policy).dns_on;
    let lan_dns = crate::router::run::dns_for(r, &c.wan, dns_module);
    let main = (r.lan.lan_ip, r.lan.prefix_len);
    vpn::peer_conf(&app.dir, &r.vpn, p, &vpn_endpoint(app, &c.wan, r)?, main, &vpn::peer_dns(&r.vpn, p, &lan_dns, dns_module, main))
}

fn vpn_qr(app: &App, c: &crate::config::Config, r: &cfg::RouterCfg, p: &crate::router::vpn::Peer) -> Result<String, String> {
    crate::router::vpn::qr_png(&vpn_conf(app, c, r, p)?)
}

fn vpn_get(app: &App, st: Value) -> Resp {
    use crate::router::vpn;
    let r = cfg::load(&app.dir);
    let live = if r.vpn.on { vpn::stats() } else { BTreeMap::new() };
    let t = now() as i64;
    let peers: Vec<Value> = r.vpn.peers.iter().map(|p| {
        let s = live.get(&p.public);
        let hs = s.map(|s| s.last_handshake).filter(|h| *h > 0);
        json!({ "id": p.id, "name": p.name, "ip": p.ip.to_string(), "allowed": p.allowed,
                "connected": hs.is_some_and(|h| vpn::connected(h, t)),
                "bytes": s.filter(|_| hs.is_some()).map(|s| s.rx + s.tx),
                "last_handshake": hs })
    }).collect();
    let mut v = json!({ "status": st, "on": r.vpn.on, "port": r.vpn.port, "subnet": r.vpn.subnet_text(), "peers": peers });
    if let Some(e) = vpn::failed().filter(|_| r.vpn.on) {
        v["error"] = json!(format!("The VPN isn't running: {e}"));
    }
    ok(v)
}

pub fn vpn_post(app: &App, req: &Req) -> Resp {
    use crate::router::vpn;
    if !on(app) {
        return off();
    }
    let Some(c) = read_lock(&app.cfg).clone() else { return bad("The gateway isn't set up yet.") };
    let b = body(req);
    let old = cfg::load(&app.dir);
    let mut r = old.clone();
    let id = id32(&b);
    let mut reply = json!({ "saved": true });
    let mut new_id = None;
    let what = match s(&b, "action").as_str() {
        "settings" => {
            let on = b["on"].as_bool().unwrap_or(r.vpn.on);
            let port = b["port"].as_u64().or_else(|| s(&b, "port").trim().parse().ok());
            let Some(port) = port.and_then(|p| u16::try_from(p).ok()).filter(|p| *p >= 1024) else { return field_err("port", "Use a port from 1024 to 65535.") };
            if crate::router::upnpd::taken_ports(&cfg::RouterCfg { vpn: Default::default(), ..r.clone() }, c.admin_port).contains(&(17, port)) {
                return field_err("port", "That port is already in use here. Pick another.");
            }
            let sub = s(&b, "subnet");
            let (net, len) = if sub.trim().is_empty() { (r.vpn.subnet, r.vpn.prefix_len) } else { match vpn_subnet(&sub) { Ok(x) => x, Err(e) => return field_err("subnet", e) } };
            if let Some(w) = vpn_clash(&r, (net, len)) {
                return field_err("subnet", format!("That subnet overlaps {w}. Pick another."));
            }
            let moved = (net, len) != (r.vpn.subnet, r.vpn.prefix_len);
            if moved && !r.vpn.peers.is_empty() {
                let mut nv = r.vpn.clone();
                nv.subnet = net;
                nv.prefix_len = len;
                let host = !mask(len);
                for p in nv.peers.iter_mut() {
                    let h = u32::from(p.ip) & !mask(r.vpn.prefix_len);
                    if h > host.saturating_sub(1) || h < 2 {
                        return field_err("subnet", "Some peers wouldn't fit in that subnet. Use a bigger one, or remove peers first.");
                    }
                    p.ip = Ipv4Addr::from(u32::from(net) | h);
                }
                r.vpn.peers = nv.peers;
            }
            r.vpn.on = on;
            r.vpn.port = port;
            r.vpn.subnet = net;
            r.vpn.prefix_len = len;
            if moved && !r.vpn.peers.is_empty() {
                format!("VPN settings changed (UDP {port}, {}). Peers must scan their QR codes again.", r.vpn.subnet_text())
            } else if on != old.vpn.on {
                if on { format!("VPN turned on (UDP {port} open on the WAN).") } else { "VPN turned off.".into() }
            } else {
                format!("VPN settings changed (UDP {port}, {}).", r.vpn.subnet_text())
            }
        }
        "add" => {
            if !r.vpn.on {
                return bad("Turn WireGuard on first.");
            }
            let name = s(&b, "name").trim().to_string();
            if name.is_empty() || name.chars().count() > 40 || name.chars().any(|ch| ch.is_control()) {
                return field_err("name", "Give the peer a name of up to 40 characters.");
            }
            if r.vpn.peers.iter().any(|p| p.name.eq_ignore_ascii_case(&name)) {
                return field_err("name", "A peer already has that name.");
            }
            let allowed = match s(&b, "allowed").as_str() {
                "all" | "" => vpn::Allowed::All,
                "trusted" => vpn::Allowed::Trusted,
                _ => return bad("Allowed must be Everything or Trusted only."),
            };
            if r.vpn.peers.len() >= vpn::MAX_PEERS {
                return bad(format!("The gateway takes up to {} peers.", vpn::MAX_PEERS));
            }
            let Some(ip) = r.vpn.free_ip() else { return bad("The tunnel subnet is full. Use a bigger one, or remove a peer.") };
            if let Err(e) = vpn_endpoint(app, &c.wan, &r) {
                return bad(e);
            }
            let pid = r.vpn.peers.iter().map(|p| p.id).max().unwrap_or(0) + 1;
            let public = match vpn::new_peer_keys(&app.dir, pid) {
                Ok(k) => k,
                Err(e) => return bad(e),
            };
            r.vpn.peers.push(vpn::Peer { id: pid, name: name.clone(), ip, allowed, public });
            new_id = Some(pid);
            format!("VPN peer \"{name}\" added ({ip}).")
        }
        "qr" => {
            let Some(p) = id.and_then(|i| r.vpn.peers.iter().find(|p| p.id == i)) else { return bad("That peer is gone. Reload the page.") };
            return match vpn_qr(app, &c, &r, p) {
                Ok(q) => ok(json!({ "qr_png": q })),
                Err(e) => bad(e),
            };
        }
        "config" => {
            let Some(p) = id.and_then(|i| r.vpn.peers.iter().find(|p| p.id == i)) else { return bad("That peer is gone. Reload the page.") };
            return match vpn_conf(app, &c, &r, p) {
                Ok(conf) => ok(json!({ "conf": conf, "name": p.name })),
                Err(e) => bad(e),
            };
        }
        "remove" => {
            let Some(i) = id.filter(|i| r.vpn.peers.iter().any(|p| p.id == *i)) else { return bad("That peer is gone. Reload the page.") };
            let name = r.vpn.peers.iter().find(|p| p.id == i).map(|p| p.name.clone()).unwrap_or_default();
            r.vpn.peers.retain(|p| p.id != i);
            format!("VPN peer \"{name}\" removed. It can't connect any more.")
        }
        a => return bad(format!("Unknown action {a}.")),
    };
    if let Err(e) = cfg::save(&app.dir, &r) {
        if let Some(i) = new_id {
            let _ = vpn::forget_peer_keys(&app.dir, i);
        }
        return bad(format!("Couldn't save the VPN settings: {e}"));
    }
    vpn::changed();
    app.vpn_tick();
    if let Some(e) = vpn::failed().filter(|_| r.vpn.on) {
        let _ = cfg::save(&app.dir, &old);
        if let Some(i) = new_id {
            let _ = vpn::forget_peer_keys(&app.dir, i);
        }
        vpn::changed();
        app.vpn_tick();
        app.refresh_rules();
        app.log.note("alert", &format!("The VPN change didn't go in, so the old VPN settings were put back: {e}"));
        return bad(format!("The change didn't go in, so the old VPN settings were put back: {e}"));
    }
    if s(&b, "action") == "remove" {
        if let Some(i) = id {
            let _ = vpn::forget_peer_keys(&app.dir, i);
        }
    }
    if old.vpn.on != r.vpn.on || old.vpn.port != r.vpn.port {
        app.refresh_rules();
    }
    app.log.note("setting", &what);
    if let Some(i) = new_id {
        if let Some(p) = r.vpn.peers.iter().find(|p| p.id == i) {
            match vpn_qr(app, &c, &r, p) {
                Ok(q) => reply["peer"] = json!({ "id": p.id, "name": p.name, "qr_png": q }),
                Err(e) => reply["peer"] = json!({ "id": p.id, "name": p.name, "error": e }),
            }
        }
    }
    ok(reply)
}
