use super::*;

pub(super) fn l2_types(app: &App, pol: &crate::policy::Policy) -> Vec<Value> {
    let mut by: BTreeMap<u16, Vec<(String, crate::l2::Seen)>> = BTreeMap::new();
    for (k, s) in mutex(&app.l2).seen.iter() {
        if let Some((mac, ty)) = crate::l2::split(k) {
            if crate::l2::blockable(ty) {
                by.entry(ty).or_default().push((mac.to_string(), s.clone()));
            }
        }
    }
    for t in &pol.l2_block {
        by.entry(*t).or_default();
    }
    let all = pol.mode == crate::rules::Mode::BlockAll;
    by.into_iter().map(|(ty, mut devs)| {
        devs.sort_by(|a, b| b.1.last.cmp(&a.1.last));
        let devices: Vec<Value> = devs.iter().map(|(mac, s)| json!({
            "mac": mac,
            "label": pol.devices.get(mac).map(|d| App::device_label(d, mac)).unwrap_or_else(|| mac.clone()),
            "packets": s.packets, "bytes": s.bytes, "first": s.first, "last": s.last,
        })).collect();
        json!({
            "type": ty, "label": crate::l2::label(ty),
            "blocked": all || pol.l2_block.contains(&ty), "by_mode": all,
            "packets": devs.iter().map(|d| d.1.packets).sum::<u64>(),
            "bytes": devs.iter().map(|d| d.1.bytes).sum::<u64>(),
            "last": devs.iter().map(|d| d.1.last).max().unwrap_or(0),
            "devices": devices,
        })
    }).collect()
}

pub(super) fn firewall(app: &App, user: &str, with_rules: bool) -> Value {
    let pol = read_lock(&app.policy).clone();
    let feeds = read_lock(&app.feeds);
    let seen = mutex(&app.seen);
    let listed: Vec<String> = pol.white.iter().chain(&pol.black).filter_map(|e| match parse_entry(e) {
        Ok(Entry::Site(s)) => Some(s),
        _ => None,
    }).collect();
    let overridden = |e: &str, white_list: bool| -> Vec<Value> {
        let mut v = Vec::new();
        if !white_list && pol.white.iter().any(|w| w == e) {
            v.push(json!({ "by": "white" }));
        }
        for (mac, d) in &pol.devices {
            let own = if white_list { &d.deny } else { &d.allow };
            if own.iter().any(|x| x == e) {
                v.push(json!({ "by": if white_list { "deny" } else { "allow" }, "mac": mac, "label": App::device_label(d, mac), "list": own }));
            }
        }
        v
    };
    let addr_count = |l: &Vec<String>, white_list: bool| -> Vec<Value> {
        l.iter()
            .map(|e| {
                let (n, shared) = match parse_entry(e) {
                    Ok(Entry::Site(s)) => (seen.of(&s).len(), seen.shared_with(&s, &listed)),
                    _ => (1, vec![]),
                };
                json!({ "entry": e, "addresses": n, "site": matches!(parse_entry(e), Ok(Entry::Site(_))), "shared_with": shared, "overridden_by": overridden(e, white_list) })
            })
            .collect()
    };
    let white = addr_count(&pol.white, true);
    let black = addr_count(&pol.black, false);
    drop(seen);
    let summary = app.summary();
    let cfg = read_lock(&app.cfg).clone();
    let preset_chip = crate::presets::chip(&pol);
    let presets = crate::presets::Preset::ALL.iter().map(|p| json!({
        "id": p,
        "label": p.label(),
        "one_line": p.one_line(),
        "diff": p.diff(&pol),
        "current": matches!(pol.preset, Some(cur) if cur == *p) && preset_chip != "Custom",
    })).collect::<Vec<_>>();
    json!({
        "status": status(app, user),
        "mode": pol.mode, "telemetry_all": pol.telemetry_all, "threats": pol.threats,
        "strict_outbound": pol.strict_outbound,
        "strict_ports": pol.strict_ports.as_ref().map(|s| s.len()).unwrap_or_else(|| pol.out_seen.keys().filter(|k| crate::policy::port_key(k).is_some()).count()),
        "dns_known": !app.local_nets().2.is_empty(),
        "block_ipv6": pol.block_ipv6,
        "block_vpn": pol.block_vpn,
        "block_dot": pol.block_dot,
        "white_expiry": pol.white_expiry,
        "dns_proxy": pol.dns_proxy,
        "sticky_identity": pol.sticky_identity,
        "deep_detect": pol.deep_detect,
        "detection":mutex(&app.detection).health(pol.deep_detect),
        "peer_filter": pol.peer_filter,
        "peer_filter_available": false,
        "l2": l2_types(app, &pol),
        "l2_block": pol.l2_block,
        "preset": pol.preset,
        "preset_chip": preset_chip,
        "presets": presets,
        "doh_warning": pol.threats || pol.block_dot,
        "rdp_external": pol.inbound.iter().any(|i| i.mac.is_empty() && i.proto == "tcp" && i.port == 3389 && i.on),
        "rdp_lan_blocked": pol.inbound.iter().any(|i| i.mac.is_empty() && i.proto == "tcp" && i.port == 3389 && i.lan_off),
        "gateway_wan_ports": cfg.as_ref().map(|c| crate::rules::wan_open(c, &app.wan_plan(c))).unwrap_or_default().iter()
            .map(|w| json!({ "proto": w.proto, "port": w.port, "what": w.what, "link": w.link })).collect::<Vec<_>>(),
        "white": white, "black": black,
        "countries": pol.countries, "all_countries": geo::countries(),
        "new_devices": pol.new_devices,
        "feeds": feeds.status.values().map(|f| {
            let threat = crate::lists::THREATS.iter().any(|t| t.id == f.id);
            let used = if threat { pol.threats } else { pol.telemetry_all || pol.devices.values().any(|d| d.telemetry) };
            let mut v = json!(f);
            v["used"] = json!(used);
            v
        }).collect::<Vec<_>>(),
        "telemetry_hosts": feeds.telemetry_hosts.len(),
        "geo": geo_state(app),
        "summary": summary,
        "geo_job": mutex(&app.geo_job).clone(),
        "placement": cfg.as_ref().map(|c| c.placement.conf_value()).unwrap_or("router_switch"),
        "admin_from": cfg.as_ref().map(|c| if c.admin_from_wan { "both" } else { "lan" }).unwrap_or("both"),
        "ssh_from": cfg.as_ref().map(|c| if c.ssh_wan() { "both" } else { "lan" }).unwrap_or("lan"),
        "rules": if with_rules { cfg.as_ref().map(|c| app.ruleset_view(c)).unwrap_or_default() } else { String::new() },
    })
}

pub(super) fn admin_goes_lan(cfg: Option<&Config>, keep_both: bool, prefers_lan: bool) -> bool {
    prefers_lan && !keep_both && cfg.is_some_and(|c| c.admin_from_wan)
}

pub(super) fn admin_lan_line() -> crate::presets::DiffLine {
    crate::presets::DiffLine {
        label: "Settings Reachable From".into(),
        from: "Home Network Or Router Side".into(),
        to: "Local Network Only".into(),
        why: "Devices on the router side can no longer open these pages. If you are using one now, you will lose this page and the change will undo itself. To keep both sides, press Keep Both on the notice at the top of the page first.".into(),
    }
}

pub(super) fn telemetry_view(app: &App, range: Option<&str>) -> Value {
    let (range, span) = match range {
        Some("24h") => ("24h", 86400),
        Some("7d") => ("7d", 7 * 86400),
        _ => ("1h", 3600),
    };
    let rows = app.log.telemetry_since(crate::caplog::now() - span, 500);
    let feeds = read_lock(&app.feeds);
    let pol = read_lock(&app.policy);
    let list_of = |name: &str| {
        let mut n = name.trim_end_matches('.');
        loop {
            if let Some(id) = feeds.host_feed.get(n) {
                return feeds.status.get(*id).map(|f| f.name.clone()).unwrap_or_else(|| id.to_string());
            }
            match n.split_once('.') {
                Some((_, rest)) if rest.contains('.') => n = rest,
                _ => return String::new(),
            }
        }
    };
    let mut devices = std::collections::BTreeSet::new();
    let mut names = std::collections::BTreeSet::new();
    let mut attempts = 0i64;
    let out: Vec<Value> = rows
        .iter()
        .map(|r| {
            let dev = pol.devices.get(&r.device);
            let label = dev.map(|d| App::device_label(d, &r.device)).unwrap_or_else(|| if r.device.is_empty() { "Unknown device".into() } else { r.device.clone() });
            let why = match dev {
                Some(d) if d.telemetry => "Always block is set for this device",
                _ if pol.telemetry_all => "Telemetry blocking is on for all devices (this device follows the firewall setting)",
                _ => "On a telemetry list",
            };
            attempts += r.count;
            devices.insert(r.device.clone());
            if !r.domain.is_empty() {
                names.insert(r.domain.clone());
            }
            json!({ "last": r.last, "first": r.first, "count": r.count, "mac": r.device, "device": label, "host": r.domain, "ip": r.remote, "ports": r.ports, "list": list_of(&r.domain), "why": why })
        })
        .collect();
    let ips: Vec<String> = rows.iter().map(|r| r.remote.clone()).collect::<std::collections::BTreeSet<_>>().into_iter().collect();
    let week: std::collections::HashSet<String> = app.log.telemetry_since(crate::caplog::now() - 7 * 86400, 2000).into_iter().map(|r| r.remote).collect();
    let exceptions: Vec<Value> = app
        .telemetry_exceptions(&week)
        .into_iter()
        .map(|(mac, entry)| {
            let label = if mac.is_empty() { "All devices".to_string() } else { pol.devices.get(&mac).map(|d| App::device_label(d, &mac)).unwrap_or_else(|| mac.clone()) };
            let rest: Vec<String> = pol.devices.get(&mac).map(|d| d.allow.iter().filter(|e| **e != entry).cloned().collect()).unwrap_or_default();
            json!({ "mac": mac, "device": label, "entry": entry, "scope": if mac.is_empty() { "all" } else { "device" }, "allow_rest": rest })
        })
        .collect();
    json!({ "range": range, "attempts": attempts, "devices": devices.len(), "names": names.len(), "shared_blocked": app.telemetry_shared_count(&ips), "rows": out, "exceptions": exceptions })
}
