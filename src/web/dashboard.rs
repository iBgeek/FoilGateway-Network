use super::*;

#[cfg(test)]
pub(super) fn dashboard(app: &App, user: &str) -> Value { dashboard_view(app,user,false) }

pub(super) fn dashboard_view(app: &App, user: &str, blocked: bool) -> Value {
    let (settled, online, total) = {
        let pol = read_lock(&app.policy);
        let t = now();
        let settled: std::collections::HashSet<String> = pol.devices.iter().filter(|(_, d)| matches!(d.policy, DevicePolicy::Trusted | DevicePolicy::Block | DevicePolicy::LanOnly)).map(|(m, _)| m.clone()).collect();
        (settled, pol.devices.values().filter(|d| t - d.last_seen < 600).count(), pol.devices.len())
    };
    let mut all = true_alerts(app.log.rows("device", "", now() - 7 * 86400, 200).into_iter().chain(app.log.rows("alert", "", now() - 7 * 86400, 200)).collect(), &settled);
    {
        let pol = read_lock(&app.policy);
        for a in &mut all {
            let mac = a["device"].as_str().unwrap_or("").to_string();
            if mac.is_empty() { continue; }
            if let Some(d) = pol.devices.get(&mac) {
                if !d.vendor.is_empty() && !d.vendor.starts_with("Private") {
                    a["guess"] = json!(format!("Likely a {} device", d.vendor));
                    a["label"] = json!(App::device_label(d, &mac));
                }
            }
        }
    }
    let (conn_list, conn_map) = conns(app, None);
    let tel_rows = app.log.telemetry_since(now() - 86400, 500);
    let tel_attempts: i64 = tel_rows.iter().map(|r| r.count).sum();
    let tel_devs: std::collections::HashSet<&str> = tel_rows.iter().map(|r| r.device.as_str()).collect();
    let tel_all = read_lock(&app.policy).telemetry_all;
    json!({
        "status": status(app, user),
        "online": online,
        "device_count": total,
        "conns": conn_list,
        "countries_now": conn_map["countries"],
        "map": if blocked {observed_map(app,true)}else{conn_map},
        "home": mutex(&app.home).0.clone(),
        "alerts": all,
        "summary": app.summary(),
        "geo": geo_state(app),
        "telemetry": { "enabled_all": tel_all, "attempts_24h": tel_attempts, "devices_24h": tel_devs.len() },
        "multiwan": health::multiwan_summary(app),
    })
}

pub(super) fn device_words(mac: &str, d: &crate::policy::Device) -> String {
    format!("{} {} {} {} {} {}", App::device_label(d, mac), d.name, d.hostname, d.ip, d.vendor, mac).to_lowercase()
}

pub(super) fn ip_key(ip: &str) -> u32 {
    ip.parse::<std::net::Ipv4Addr>().map(u32::from).unwrap_or(u32::MAX)
}

pub(super) fn devices(app: &App, user: &str, req: &Req) -> Value {
    let q = qs(req, "q").to_lowercase();
    let filter = qs(req, "filter");
    let sort = qs(req, "sort");
    let (offset, limit) = (qn(req, "offset", 0, i64::MAX) as usize, qn(req, "limit", 100, 500) as usize);
    let totals = mutex(&app.live).totals.clone();
    let t = now();
    let (page, total, all, new_devices, picked) = {
        let pol = read_lock(&app.policy);
        let mut list: Vec<(&String, &crate::policy::Device)> = pol
            .devices
            .iter()
            .filter(|(m, d)| q.is_empty() || device_words(m, d).contains(&q))
            .filter(|(_, d)| match filter.as_str() {
                "online" => t - d.last_seen < 120,
                "new" => d.new,
                "blocked" => matches!(d.policy, DevicePolicy::Block | DevicePolicy::LanOnly),
                "trusted" => d.policy == DevicePolicy::Trusted,
                _ => true,
            })
            .collect();
        match sort.as_str() {
            "ip" => list.sort_by_cached_key(|(_, d)| ip_key(&d.ip)),
            "seen" => list.sort_by_key(|(_, d)| std::cmp::Reverse(d.last_seen)),
            "traffic" => list.sort_by_cached_key(|(m, _)| std::cmp::Reverse(totals.get(*m).map(|x| x.0 + x.1).unwrap_or(0))),
            _ => list.sort_by_cached_key(|(m, d)| App::device_label(d, m).to_lowercase()),
        }
        let total = list.len();
        let page: Vec<(String, crate::policy::Device)> = list.into_iter().skip(offset).take(limit).map(|(m, d)| (m.clone(), d.clone())).collect();
        let picked = req.query.get("mac").and_then(|m| pol.devices.get(m).map(|d| (m.clone(), d.clone(), profiles_json(&pol, m, d))));
        (page, total, pol.devices.len(), pol.new_devices, picked)
    };
    let rows: Vec<Value> = page.iter().map(|(m, d)| device_json(app, m, d)).collect();
    let detail = picked.map(|(m, d, profiles)| {
        let culprit = if d.auditing(t) {
            let (rows, _) = app.log.audit_list(now() - 7 * 86400, 500);
            rows.into_iter().filter(|r| r.device == m).max_by_key(|r| r.count).map(|r| {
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
            "profiles": profiles,
            "device": (device_with_dns(app, &m, &d)),
            "conns": if d.ip.is_empty() { vec![] } else { conns(app, Some(&d.ip)).0 },
            "blocked": log_rows(app, app.log.page("block", &m, app.midnight(), i64::MAX, "new", 0, 200).0.into_iter().filter(|r| r.device == m).collect()),
            "culprit": culprit,
        })
    });
    json!({ "status": status(app, user), "devices": rows, "total": total, "all": all, "offset": offset, "new_devices": new_devices, "detail": detail })
}
