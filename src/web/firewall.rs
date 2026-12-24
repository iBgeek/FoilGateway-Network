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

pub(super) fn telemetry_view(app: &App, req: &Req) -> Value {
    let (range, span) = match req.query.get("range").map(|s| s.as_str()) {
        Some("24h") => ("24h", 86400),
        Some("7d") => ("7d", 7 * 86400),
        _ => ("1h", 3600),
    };
    let dev_filter = qs(req, "device").to_lowercase();
    let q = qs(req, "q").to_lowercase();
    let offset = qn(req, "offset", 0, i64::MAX) as usize;
    let limit = qn(req, "limit", 200, 1000) as usize;
    let now_ts = crate::caplog::now();
    let since = now_ts - span;
    let rows = app.log.telemetry_since(since, 2000);
    let dns_rows = app.dns.qlog.blocked_telemetry_since(since, 500);
    let feeds = read_lock(&app.feeds);
    let pol = read_lock(&app.policy);
    let mut pdns = mutex(&app.pdns);
    let feed_of = |name: &str| -> (String, String) {
        let mut n = name.trim_end_matches('.');
        loop {
            if let Some(id) = feeds.host_feed.get(n) {
                let title = feeds.status.get(*id).map(|f| f.name.clone()).unwrap_or_else(|| id.to_string());
                return ((*id).to_string(), title);
            }
            match n.split_once('.') {
                Some((_, rest)) if rest.contains('.') => n = rest,
                _ => return (String::new(), String::new()),
            }
        }
    };
    let mut devices = std::collections::BTreeSet::new();
    let mut names = std::collections::BTreeSet::new();
    let mut attempts = 0i64;
    let mut svc_map: std::collections::BTreeMap<String, (i64, std::collections::BTreeSet<String>, std::collections::BTreeSet<String>)> = std::collections::BTreeMap::new();
    let mut dev_map: std::collections::BTreeMap<String, (String, i64, &'static str)> = std::collections::BTreeMap::new();
    let mut filtered: Vec<Value> = Vec::new();
    let mut cat_events: Vec<crate::telemetry_view::EventInput> = Vec::new();
    for r in &rows {
        let dev = pol.devices.get(&r.device);
        let label = dev.map(|d| App::device_label(d, &r.device)).unwrap_or_else(|| if r.device.is_empty() { "Unknown device".into() } else { r.device.clone() });
        let host = if !r.domain.is_empty() {
            r.domain.clone()
        } else if let Ok(ip) = r.remote.parse::<std::net::IpAddr>() {
            pdns.name_for(crate::pdns::parse_mac(&r.device), ip, now_ts).unwrap_or_default()
        } else {
            String::new()
        };
        let (feed_id, list) = feed_of(&host);
        let cat = crate::telemetry_view::classify(&host, &feed_id);
        let target = crate::telemetry_view::format_target(&host, &r.remote, &r.ports);
        let why = match dev {
            Some(d) if d.telemetry && !d.telemetry_off => "Always block is set for this device",
            _ if pol.telemetry_all => "Telemetry blocking is on for all devices (this device follows the firewall setting)",
            _ => "On a telemetry list",
        };
        if !dev_filter.is_empty() && !r.device.to_lowercase().contains(&dev_filter) && !label.to_lowercase().contains(&dev_filter) {
            continue;
        }
        if !q.is_empty() {
            let hay = format!("{} {} {} {} {} {} {} {}", r.device, label, host, r.remote, list, why, cat.title, cat.why).to_lowercase();
            if !hay.contains(&q) {
                continue;
            }
        }
        attempts += r.count;
        devices.insert(r.device.clone());
        if !host.is_empty() {
            names.insert(host.clone());
        }
        let svc_key = if !list.is_empty() { list.clone() } else if !host.is_empty() { host.clone() } else { "Direct IP telemetry".into() };
        let se = svc_map.entry(svc_key).or_insert_with(|| (0, std::collections::BTreeSet::new(), std::collections::BTreeSet::new()));
        se.0 += r.count;
        se.1.insert(r.device.clone());
        if !host.is_empty() {
            se.2.insert(host.clone());
        }
        let mode = match dev {
            Some(d) if d.telemetry_off => "off",
            Some(d) if d.telemetry => "on",
            _ => "follow",
        };
        let de = dev_map.entry(r.device.clone()).or_insert_with(|| (label.clone(), 0, mode));
        de.1 += r.count;
        cat_events.push(crate::telemetry_view::EventInput {
            device: label.clone(),
            mac: r.device.clone(),
            host: host.clone(),
            ip: r.remote.clone(),
            ports: r.ports.clone(),
            count: r.count,
            last: r.last,
            feed_id,
            list: list.clone(),
            source: "firewall",
        });
        filtered.push(json!({ "last": r.last, "first": r.first, "count": r.count, "mac": r.device, "device": label, "host": host, "ip": r.remote, "ports": r.ports, "target": target, "list": list, "why": why, "category": cat.title, "category_id": cat.id, "category_why": cat.why, "mode": mode, "source": "firewall" }));
    }
    drop(pdns);
    let fw_seen = crate::telemetry_view::seen_firewall_keys(&cat_events);
    for dr in &dns_rows {
        let (feed_id, list) = feed_of(&dr.domain);
        let is_tel = !feed_id.is_empty() || dr.why.to_ascii_lowercase().contains("telemetry") || crate::telemetry_view::is_known_telemetry_domain(&dr.domain);
        if !is_tel {
            continue;
        }
        let mac = if !dr.mac.is_empty() {
            dr.mac.clone()
        } else {
            pol.devices.iter().find(|(_, d)| d.ip == dr.ip).map(|(m, _)| m.clone()).unwrap_or_default()
        };
        let dev = if !mac.is_empty() { pol.devices.get(&mac) } else { None };
        let label = dev.map(|d| App::device_label(d, &mac)).unwrap_or_else(|| if !mac.is_empty() { mac.clone() } else if !dr.ip.is_empty() { dr.ip.clone() } else { "Unknown device".into() });
        let dk = if !mac.is_empty() { &mac } else { &label };
        if fw_seen.contains(&crate::telemetry_view::dedup_key(dk, &dr.domain)) {
            continue;
        }
        let cat = crate::telemetry_view::classify(&dr.domain, &feed_id);
        let target = crate::telemetry_view::format_target(&dr.domain, &dr.ip, "");
        let why = if !dr.why.is_empty() { dr.why.clone() } else { "Blocked by DNS telemetry filter".into() };
        if !dev_filter.is_empty() && !mac.to_lowercase().contains(&dev_filter) && !label.to_lowercase().contains(&dev_filter) {
            continue;
        }
        if !q.is_empty() {
            let hay = format!("{} {} {} {} {} {} {} {}", mac, label, dr.domain, dr.ip, list, why, cat.title, cat.why).to_lowercase();
            if !hay.contains(&q) {
                continue;
            }
        }
        attempts += dr.count;
        devices.insert(dk.clone());
        names.insert(dr.domain.clone());
        let svc_key = if !list.is_empty() { list.clone() } else { cat.title.to_string() };
        let se = svc_map.entry(svc_key).or_insert_with(|| (0, std::collections::BTreeSet::new(), std::collections::BTreeSet::new()));
        se.0 += dr.count;
        se.1.insert(dk.clone());
        se.2.insert(dr.domain.clone());
        let mode = match dev {
            Some(d) if d.telemetry_off => "off",
            Some(d) if d.telemetry => "on",
            _ => "follow",
        };
        let de = dev_map.entry(dk.clone()).or_insert_with(|| (label.clone(), 0, mode));
        de.1 += dr.count;
        cat_events.push(crate::telemetry_view::EventInput {
            device: label.clone(),
            mac: mac.clone(),
            host: dr.domain.clone(),
            ip: dr.ip.clone(),
            ports: String::new(),
            count: dr.count,
            last: dr.last,
            feed_id,
            list: list.clone(),
            source: "dns",
        });
        filtered.push(json!({ "last": dr.last, "first": dr.first, "count": dr.count, "mac": mac, "device": label, "host": dr.domain, "ip": dr.ip, "ports": "", "target": target, "list": list, "why": why, "category": cat.title, "category_id": cat.id, "category_why": cat.why, "mode": mode, "source": "dns" }));
    }
    filtered.sort_by(|a, b| b["last"].as_i64().cmp(&a["last"].as_i64()));
    let categories = crate::telemetry_view::build_categories(&cat_events, 8);
    let total = filtered.len();
    let out: Vec<Value> = filtered.into_iter().skip(offset).take(limit).collect();
    let mut by_service: Vec<Value> = svc_map
        .into_iter()
        .map(|(service, (cnt, devs, hosts))| json!({ "service": service, "attempts": cnt, "devices": devs.len(), "hosts": hosts.into_iter().take(5).collect::<Vec<_>>() }))
        .collect();
    by_service.sort_by(|a, b| b["attempts"].as_i64().cmp(&a["attempts"].as_i64()));
    let mut by_device: Vec<Value> = dev_map
        .into_iter()
        .map(|(mac, (device, cnt, mode))| json!({ "mac": mac, "device": device, "attempts": cnt, "mode": mode }))
        .collect();
    by_device.sort_by(|a, b| b["attempts"].as_i64().cmp(&a["attempts"].as_i64()));
    let ips: Vec<String> = rows.iter().map(|r| r.remote.clone()).collect::<std::collections::BTreeSet<_>>().into_iter().collect();
    let week: std::collections::HashSet<String> = app.log.telemetry_since(now_ts - 7 * 86400, 2000).into_iter().map(|r| r.remote).collect();
    let exceptions: Vec<Value> = app
        .telemetry_exceptions(&week)
        .into_iter()
        .map(|(mac, entry)| {
            let label = if mac.is_empty() { "All devices".to_string() } else { pol.devices.get(&mac).map(|d| App::device_label(d, &mac)).unwrap_or_else(|| mac.clone()) };
            let rest: Vec<String> = pol.devices.get(&mac).map(|d| d.allow.iter().filter(|e| **e != entry).cloned().collect()).unwrap_or_default();
            json!({ "mac": mac, "device": label, "entry": entry, "scope": if mac.is_empty() { "all" } else { "device" }, "allow_rest": rest })
        })
        .collect();
    json!({ "range": range, "attempts": attempts, "devices": devices.len(), "names": names.len(), "shared_blocked": app.telemetry_shared_count(&ips), "total": total, "offset": offset, "limit": limit, "rows": out, "categories": categories, "by_service": by_service, "by_device": by_device, "exceptions": exceptions })
}
