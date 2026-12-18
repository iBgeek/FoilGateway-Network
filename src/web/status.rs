use super::*;

pub(super) fn status(app: &App, user: &str) -> Value {
    let mut v = status_base(app, user);
    v["modules"] = dnsapi::modules(app);
    v["modules"]["router"] = routerapi::module(app);
    if v["modules"]["router"]["on"] == true {
        if let Some(r) = routerapi::status_view(app) {
            v["router"] = r;
        }
    }
    v
}

pub(super) fn status_base(app: &App, user: &str) -> Value {
    let cfg = read_lock(&app.cfg).clone();
    let (in_path, why) = app.path_state();
    let port = |n: Option<String>| n.and_then(|n| net::port_cached(&n)).map(|p| json!(p)).unwrap_or(Value::Null);
    let cards = read_lock(&app.policy).dash_cards.clone();
    let on = |id: &str| cards.get(id).copied().unwrap_or(true);
    let (used, total) = if on("memory") { net::memory() } else { (0, 0) };
    let disk = if on("disk") { net::disk(&app.dir) } else { (0, 0) };
    let pend = mutex(&app.pending).as_ref().map(|p| json!({"what": p.what, "left": p.deadline.saturating_duration_since(std::time::Instant::now()).as_secs()}));
    let t = now();
    let (mode, telemetry_all, new_devices, timezone, hour12, date_fmt, auditing, admin_keep_both, white_expiry) = {
        let pol = read_lock(&app.policy);
        let auditing: Vec<Value> = pol.devices.iter().filter(|(_, d)| d.auditing(t)).map(|(m, d)| json!({ "mac": m, "label": App::device_label(d, m), "until": d.audit_until })).collect();
        (pol.mode, pol.telemetry_all, pol.devices.values().filter(|d| d.new).count(), pol.timezone.clone(), pol.hour12, pol.date_fmt.clone(), auditing, pol.admin_keep_both, pol.white_expiry)
    };
    let admin_from_wan = cfg.as_ref().map(|c| c.admin_from_wan).unwrap_or(true);
    let admin_nudge = admin_from_wan && !admin_keep_both && cfg.is_some();
    let (wan_bps, lan_bps) = {
        let l = mutex(&app.live);
        (l.wan_bps, l.lan_bps)
    };
    let who = app.auth.who(user);
    let sums = if on("blocked") {
        let mid = app.midnight();
        let (today, usual, alarm_today, alarm_usual) = app.log.blocked_sums(mid);
        (app.blocked_today(today), usual, alarm_today, alarm_usual)
    } else {
        (0, 0, 0, 0)
    };
    let ca_notice = who.as_ref().is_some_and(|w| w.admin) && {
        let c = crate::certs::state(&app.dir);
        c.ca_replaced > 0 && !c.ca_notice_seen
    };
    let sees_status = who.as_ref().is_some_and(|w| w.can("status"));
    let sees_devices = sees_status || who.as_ref().is_some_and(|w| w.can("devices") || w.can("alerts"));
    let hold = {
        let why = mutex(&app.held_why).clone();
        if why.is_empty() { serde_json::Value::Null } else { json!({ "why": why, "held": app.held.load(std::sync::atomic::Ordering::Relaxed), "open_anyway": app.open_anyway.load(std::sync::atomic::Ordering::Relaxed) }) }
    };
    let mut out = json!({
        "user": user,
        "admin": who.as_ref().is_some_and(|w| w.admin),
        "perms": who.map(|w| w.perms).unwrap_or_default(),
        "version": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "board": board_model(),
        "host": std::fs::read_to_string("/etc/hostname").unwrap_or_default().trim(),
        "in_path": in_path,
        "path_note": why,
        "mode": mode,
        "auditing": auditing,
        "wan_bps": [wan_bps.0, wan_bps.1],
        "lan_bps": [lan_bps.0, lan_bps.1],
        "telemetry_all": telemetry_all,
        "wan": port(cfg.as_ref().map(|c| c.wan.clone())),
        "lan": port(cfg.as_ref().and_then(|c| c.lan.iter().find(|l| net::port_cached(l).is_some_and(|p| p.link)).or(c.lan.first()).cloned())),
        "wan_name": cfg.as_ref().map(|c| c.wan.clone()),
        "lan_name": cfg.as_ref().map(|c| c.lan.join(", ")),
        "lans": cfg.as_ref().map(|c| c.lan.clone()).unwrap_or_default(),
        "filtering": net::bridge_filtering(),
        "bridge": crate::bridge::exists(),
        "uptime": net::uptime_secs(),
        "daemon_uptime": app.started.elapsed().as_secs(),
        "cpu": mutex(&app.live).cpu,
        "temp": net::temperature(),
        "mem_used": used,
        "mem_total": total,
        "disk_used": disk.0,
        "disk_total": disk.1,
        "blocked_today": sums.0,
        "blocked_usual": sums.1,
        "blocked_alarm_today": sums.2,
        "blocked_alarm_usual": sums.3,
        "alarm_quiet": read_lock(&app.policy).alarm_quiet(now()),
        "cards": cards,
        "new_devices": new_devices,
        "pending": pend,
        "safety": cfg.as_ref().map(|c| c.safety),
        "now": now(),
        "offset": app.tz_offset(),
        "timezone": timezone,
        "hour12": hour12,
        "date_fmt": date_fmt,
        "rollback_secs": cfg.as_ref().map(|c| c.rollback_secs).unwrap_or(180),
        "admin_from": if admin_from_wan { "both" } else { "lan" },
        "admin_nudge": admin_nudge,
        "ca_notice": ca_notice,
        "hold": hold,
        "white_expiry": white_expiry,
        "update_available": crate::updater::available(),
    });
    if let Some(o) = out.as_object_mut() {
        if !sees_status {
            for k in ["host", "board", "wan_bps", "lan_bps", "telemetry_all", "cpu", "mem_used", "mem_total", "disk_used", "disk_total", "blocked_today", "blocked_usual", "blocked_alarm_today", "blocked_alarm_usual", "alarm_quiet", "cards"] {
                o.remove(k);
            }
        }
        if !sees_devices {
            o.remove("auditing");
            o.remove("new_devices");
        }
    }
    out
}

pub(super) fn geo_state(app: &App) -> Value {
    let on = read_lock(&app.policy).geo;
    let (phase, done, total) = (geo::PHASE.load(Ordering::Relaxed), geo::DONE.load(Ordering::Relaxed), geo::TOTAL.load(Ordering::Relaxed));
    let m = geo::meta(std::path::Path::new(&format!("{}/geo", app.dir)));
    json!({
        "on": on,
        "loaded": read_lock(&app.geo).loaded(),
        "phase": phase,
        "done": done,
        "total": total,
        "size_note": geo::SIZE_NOTE,
        "source": geo::SOURCE,
        "month": m.month,
        "fetched_at": m.fetched_at,
        "error": m.error,
        "next_try": geo::NEXT_TRY.load(Ordering::Relaxed),
    })
}
