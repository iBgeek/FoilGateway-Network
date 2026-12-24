use super::*;

pub(super) fn reason_label(r: &str) -> &'static str {
    crate::rules::REASONS.iter().find(|x| x.0 == r).map(|x| x.1).unwrap_or("blocked")
}

pub struct BlockFacts<'a> {
    pub mac: &'a str,
    pub label: &'a str,
    pub reason: &'a str,
    pub remote: &'a str,
    pub dir: &'a str,
    pub ports: &'a [(String, u16)],
    pub domain: &'a str,
}

pub(super) fn block_info(app: &App, ix: &crate::about::Index, f: &BlockFacts) -> Value {
    let which = app.which_list(ix, f.reason, f.mac, f.remote);
    let mut domain = if f.domain.is_empty() { app.domain_of(f.mac, f.remote) } else { f.domain.to_string() };
    if domain.is_empty() {
        domain = which.host.clone();
    }
    let owner = app.owner_of(f.remote);
    let country = f.remote.parse().ok().and_then(|ip| read_lock(&app.geo).locate(ip)).map(|p| geo::countries().get(p.country.as_str()).copied().unwrap_or(p.country.as_str()).to_string()).unwrap_or_default();
    let dir = map_dir(0, 0, f.dir == "in");
    let desc = crate::about::describe(&crate::about::Line { device: f.label, dir, remote: f.remote, domain: &domain, owner: &owner, country: &country, ports: f.ports });
    json!({
        "desc": desc, "domain": domain, "owner": owner, "list": which,
        "ports": f.ports.iter().map(|(p, n)| {
            let u = crate::ports::lookup(p, *n);
            json!({ "proto": p, "port": n, "what": crate::ports::purpose(p, *n), "source": u.map(|u| u.source), "iana": u.map(|u| u.iana) })
        }).collect::<Vec<_>>(),
    })
}

pub(super) fn log_rows(app: &App, rows: Vec<crate::caplog::Row>) -> Vec<Value> {
    let labels: HashMap<String, (String, Value)> = read_lock(&app.policy).devices.iter().map(|(m, d)| (m.clone(), (App::device_label(d, m), json!(d.policy)))).collect();
    let need = rows.iter().any(|r| !r.remote.is_empty());
    let ix = if need { Some(app.list_index()) } else { None };
    rows.into_iter()
        .map(|r| {
            let mut v = json!(r);
            let action = if !r.outcome.is_empty() {
                r.outcome.as_str()
            } else {
                match r.kind.as_str() {
                    "blocked" | "block" => "blocked",
                    "audit" => "audit",
                    "alert" => "alert",
                    "setting" => "setting",
                    "device" => "device",
                    _ => "allowed",
                }
            };
            v["ip"] = json!(r.remote);
            v["action"] = json!(action);
            if let Some((label, policy)) = labels.get(r.device.as_str()) {
                v["label"] = json!(label);
                v["policy"] = policy.clone();
            } else if !r.device.is_empty() {
                v["label"] = json!(r.device);
            }
            if let (Some(ix), false) = (&ix, r.remote.is_empty()) {
                let label = v["label"].as_str().unwrap_or("A device").to_string();
                let ports = crate::caplog::port_list(&r.ports);
                let info = block_info(app, ix, &BlockFacts { mac: &r.device, label: &label, reason: &r.reason, remote: &r.remote, dir: &r.dir, ports: &ports, domain: &r.domain });
                v["info"] = info;
            }
            if app.log.row_is_quiet(&r) {
                v["quiet"] = json!(true);
            }
            v
        })
        .collect()
}

pub(super) fn allow_action(_pol: &crate::policy::Policy, reason: &str, proto: &str, port: u16) -> Value {
    match reason {
        "devblock" | "devlan" | "telemetry" | "black" | "threat" | "country" | "strict" => json!({ "allow": "Allow This Address", "expires": true }),
        "devdeny" => json!({ "allow": "Take It Off the Deny List" }),
        "wan" | "lanport" if port > 0 && (proto == "tcp" || proto == "udp") => {
            json!({ "allow": if reason == "wan" { "Open This Port for This Device" } else { "Let the LAN Side Use This Port" } })
        }
        "mode" | "lanonly" => json!({ "href": "/firewall", "why": "The whole network is set to block this. Change the mode on the Firewall page." }),
        "ipv6" => json!({ "href": "/firewall", "why": "Block IPv6 is on, so all IPv6 through the gateway is stopped. Turn it off under Firewall, Hardening." }),
        _ => json!({ "why": "Nothing to allow here." }),
    }
}

pub(super) fn port_actions(pol: &crate::policy::Policy, reason: &str, ports: &[(String, u16)]) -> Vec<Value> {
    if reason != "wan" && reason != "lanport" {
        return vec![];
    }
    ports.iter().map(|(p, n)| json!({ "proto": p, "port": n, "action": allow_action(pol, reason, p, *n) })).collect()
}

pub(super) fn troubleshoot(app: &App, user: &str, req: &Req) -> Value {
    let t = now();
    let mac = qs(req, "mac");
    let pol = read_lock(&app.policy).clone();
    let mut devs: Vec<(String, String)> = pol.devices.iter().map(|(m, d)| (App::device_label(d, m), m.clone())).collect();
    devs.sort_by_cached_key(|(l, m)| (l.to_lowercase(), m.clone()));
    let outcome=match qs(req,"outcome").as_str(){"stopped"=>"stopped","audit"=>"audit",_=>"all"};
    let lines = if mac.is_empty() { vec![] } else { mutex(&app.recent).for_device(&mac, t - 3600).into_iter().filter(|l|outcome=="all"||(outcome=="audit")==l.key.audit).collect() };
    let ix = app.list_index();
    let dev_label = pol.devices.get(&mac).map(|d| App::device_label(d, &mac)).unwrap_or_default();
    let mut groups: Vec<Value> = Vec::new();
    for (reason, label) in crate::rules::REASONS {
        let entries: Vec<Value> = crate::recent::Recent::by_address(&lines, reason)
            .into_iter()
            .map(|m| {
                let dir = if m.outbound { "out" } else { "in" };
                let info = block_info(app, &ix, &BlockFacts { mac: &mac, label: &dev_label, reason, remote: &m.remote, dir, ports: &m.ports, domain: "" });
                json!({
                    "remote": m.remote, "dir": dir, "count": m.count, "last": m.last, "audit": m.audit, "info": info,
                    "action": allow_action(&pol, reason, m.ports.first().map(|p| p.0.as_str()).unwrap_or(""), m.ports.first().map(|p| p.1).unwrap_or(0)),
                    "actions": port_actions(&pol, reason, &m.ports),
                })
            })
            .collect();
        if !entries.is_empty() {
            let n: u64 = entries.iter().map(|e| e["count"].as_u64().unwrap_or(0)).sum();
            groups.push(json!({ "reason": reason, "label": label, "count": n, "entries": entries }));
        }
    }
    let d = pol.devices.get(&mac);
    let settled=pol.devices.iter().filter(|(_,d)|matches!(d.policy,DevicePolicy::Trusted|DevicePolicy::LanOnly|DevicePolicy::Block)).map(|(mac,_)|mac.clone()).collect();
    let alerts = true_alerts(app.log.rows("alert", "", t - 7 * 86400, 200).into_iter().filter(|r|r.device==mac && !mac.is_empty()).collect(), &settled);
    let culprit = if !mac.is_empty() && d.is_some_and(|x| x.auditing(t)) {
        let (rows, _) = app.log.audit_list(t - 7 * 86400, 500);
        rows.into_iter().filter(|r| r.device == mac).max_by_key(|r| r.count).map(|r| {
            let what = if r.meta.port > 0 {
                format!("{} {}/{}", r.meta.remote, r.meta.proto, r.meta.port)
            } else if !r.meta.remote.is_empty() {
                r.meta.remote.clone()
            } else {
                "unknown destination".into()
            };
            json!({ "what": what, "count": r.count, "remote": r.meta.remote, "proto": r.meta.proto, "port": r.meta.port, "reason": r.meta.reason, "dir": r.meta.dir })
        })
    } else {
        None
    };
    json!({
        "status": status(app, user),
        "devices": devs.into_iter().map(|(l, m)| json!({ "mac": m, "label": l })).collect::<Vec<_>>(),
        "mac": mac,
        "device": d.map(|d| device_json(app, &mac, d)),
        "groups": groups,
        "alerts": alerts,
        "culprit": culprit,
        "names_seen": mutex(&app.pdns).len().1,
        "mode": pol.mode,
        "now": t,
    })
}
