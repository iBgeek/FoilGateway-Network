use super::*;

pub(super) fn audit_page(app: &App, user: &str) -> Value {
    let (rows, total) = app.log.audit_list(now() - 7 * 86400, 500);
    let pol = read_lock(&app.policy).clone();
    let ix = app.list_index();
    let list: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            let label = pol.devices.get(&r.device).map(|d| App::device_label(d, &r.device)).unwrap_or_else(|| if r.device.is_empty() { "Unknown device".into() } else { r.device.clone() });
            let known = !r.device.is_empty() && pol.devices.contains_key(&r.device);
            let action = if !known { json!({ "why": "Not a known device." }) } else { allow_action(&pol, &r.meta.reason, &r.meta.proto, r.meta.port) };
            let ports = crate::caplog::port_list(&r.ports);
            let info = block_info(app, &ix, &BlockFacts { mac: &r.device, label: &label, reason: &r.meta.reason, remote: &r.meta.remote, dir: &r.meta.dir, ports: &ports, domain: &r.meta.domain });
            json!({
                "key": format!("{}|{}|{}", r.device, r.meta.reason, r.meta.remote),
                "mac": r.device, "device": label, "reason": r.meta.reason, "why": reason_label(&r.meta.reason),
                "remote": r.meta.remote, "proto": r.meta.proto, "port": r.meta.port, "dir": r.meta.dir,
                "count": r.count, "first": r.first, "last": r.last, "action": action, "info": info,
                "actions": if known { port_actions(&pol, &r.meta.reason, &ports) } else { vec![] },
            })
        })
        .collect();
    let t = now();
    let mut by_mac: std::collections::HashMap<String, (u64, String, String, u16, String, String)> = std::collections::HashMap::new();
    for r in &list {
        let mac = r["mac"].as_str().unwrap_or("").to_string();
        if mac.is_empty() { continue; }
        let count = r["count"].as_u64().unwrap_or(0);
        let remote = r["remote"].as_str().unwrap_or("").to_string();
        let proto = r["proto"].as_str().unwrap_or("").to_string();
        let port = r["port"].as_u64().unwrap_or(0) as u16;
        let reason = r["reason"].as_str().unwrap_or("").to_string();
        let dir = r["dir"].as_str().unwrap_or("").to_string();
        let e = by_mac.entry(mac).or_insert((0, String::new(), String::new(), 0, String::new(), String::new()));
        if count > e.0 {
            *e = (count, remote, proto, port, reason, dir);
        }
    }
    let auditing: Vec<Value> = pol.devices.iter().filter(|(_, d)| d.auditing(t)).map(|(m, d)| {
        let culprit = by_mac.get(m).map(|(n, remote, proto, port, reason, dir)| {
            let what = if *port > 0 {
                format!("{remote} {proto}/{port}")
            } else if !remote.is_empty() {
                remote.clone()
            } else {
                "unknown destination".into()
            };
            json!({ "what": what, "count": n, "remote": remote, "proto": proto, "port": port, "reason": reason, "dir": dir })
        });
        json!({ "mac": m, "label": App::device_label(d, m), "until": d.audit_until, "culprit": culprit })
    }).collect();
    json!({ "status": status(app, user), "rows": list, "total": total, "mode": pol.mode, "auditing": auditing, "offset": app.tz_offset() })
}

pub(super) fn audit_change(app: &Arc<App>, req: &Req, user: &str) -> Resp {
    let b = body(req);
    if s(&b, "action") == "keep" {
        let Some(mac) = normal_mac(&s(&b, "mac")) else { return bad("Unknown device.") };
        let reason = s(&b, "reason");
        let port = b["port"].as_u64().unwrap_or(0).min(65535) as u16;
        let n = app.log.handle_audit(&mac, &s(&b, "remote"), &s(&b, "proto"), port, &[reason.as_str()]);
        return ok(json!({ "ok": true, "handled": n }));
    }
    let Some(mac) = normal_mac(&s(&b, "mac")) else { return bad("Unknown device.") };
    let mut pol = read_lock(&app.policy).clone();
    let Some(d) = pol.devices.get_mut(&mac) else { return bad("Unknown device.") };
    let label = App::device_label(d, &mac);
    let what = match b["minutes"].as_i64() {
        Some(0) => {
            d.audit_until = 0;
            format!("audit off for {label} by {user}")
        }
        Some(-1) => {
            d.audit_until = i64::MAX;
            format!("audit on for {label} until turned off, by {user}")
        }
        Some(m) if (1..=7 * 24 * 60).contains(&m) => {
            d.audit_until = now() + m * 60;
            format!("audit on for {label} for {} by {user}", if m % 60 == 0 { plural_h(m / 60) } else { format!("{m} minutes") })
        }
        _ => return bad("Pick how long."),
    };
    done(app.change(None, pol, &what))
}

pub(super) fn plural_h(h: i64) -> String {
    if h == 1 { "1 hour".into() } else { format!("{h} hours") }
}

pub(super) fn profiles_json(pol: &crate::policy::Policy, mac: &str, d: &crate::policy::Device) -> Vec<Value> {
    crate::profiles::for_device(&d.vendor, &d.hostname)
        .into_iter()
        .map(|p| {
            let open = |proto: &str, port: u16, who: &str| pol.inbound.iter().any(|i| i.same(proto, port, who) && i.on);
            let global_set = |proto: &str, port: u16| pol.inbound.iter().find(|i| i.same(proto, port, ""));
            let done = p.ports.iter().all(|(pr, n)| match global_set(pr, *n) {
                Some(g) => g.on,
                None => open(pr, *n, mac),
            }) && p.discovery.iter().all(|(pr, n)| open(pr, *n, ""));
            let risky: Vec<String> = p.ports.iter().chain(p.discovery).filter(|(pr, n)| port_risk(pr, *n).is_some()).map(|(pr, n)| port_label(pr, *n)).collect();
            json!({
                "id": p.id, "name": p.name, "what": p.what, "source": p.source, "note": p.note,
                "ports": p.ports.iter().map(|(pr, n)| port_label(pr, *n)).collect::<Vec<_>>(),
                "discovery": p.discovery.iter().map(|(pr, n)| port_label(pr, *n)).collect::<Vec<_>>(),
                "risky": risky, "applied": done,
            })
        })
        .collect()
}

pub(super) fn profile_change(app: &Arc<App>, req: &Req, user: &str) -> Resp {
    let b = body(req);
    let Some(mac) = normal_mac(&s(&b, "mac")) else { return bad("Unknown device.") };
    let Some(p) = crate::profiles::get(&s(&b, "id")) else { return bad("Unknown profile.") };
    let mut pol = read_lock(&app.policy).clone();
    let Some(d) = pol.devices.get(&mac) else { return bad("Unknown device.") };
    let label = App::device_label(d, &mac);
    let mut skipped = Vec::new();
    for (proto, port) in p.ports {
        if pol.inbound.iter().any(|i| i.same(proto, *port, "")) {
            skipped.push(port_label(proto, *port));
            continue;
        }
        match pol.inbound.iter_mut().find(|i| i.same(proto, *port, &mac)) {
            Some(e) => {
                (e.on, e.own, e.follow, e.custom, e.new) = (true, true, false, true, false);
            }
            None => pol.inbound.push(crate::policy::InPort { proto: proto.to_string(), port: *port, mac: mac.clone(), on: true, own: true, custom: true, ..Default::default() }),
        }
    }
    for (proto, port) in p.discovery {
        match pol.inbound.iter_mut().find(|i| i.same(proto, *port, "")) {
            Some(e) => {
                if !e.on {
                    e.group = true;
                }
                (e.on, e.new) = (true, false);
            }
            None => pol.inbound.push(crate::policy::InPort { proto: proto.to_string(), port: *port, on: true, custom: true, group: true, ..Default::default() }),
        }
        for i in pol.inbound.iter_mut().filter(|i| !i.mac.is_empty() && i.proto == *proto && i.port == *port && !i.is_own()) {
            (i.on, i.follow) = (true, true);
        }
    }
    let mut what = format!("{} settings applied to {label} by {user}", p.name);
    if !skipped.is_empty() {
        what += &format!(" ({} left as set for every device)", skipped.join(", "));
    }
    done(app.change(None, pol, &what))
}
