use super::*;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime};

static SSE_CLIENTS: AtomicUsize = AtomicUsize::new(0);
pub(crate) const MAX_SSE_CLIENTS: usize = 8;

pub(crate) struct SseGuard;
impl Drop for SseGuard {
    fn drop(&mut self) {
        SSE_CLIENTS.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(crate) fn acquire_sse_slot() -> Option<SseGuard> {
    let prev = SSE_CLIENTS.fetch_add(1, Ordering::AcqRel);
    if prev >= MAX_SSE_CLIENTS {
        SSE_CLIENTS.fetch_sub(1, Ordering::AcqRel);
        return None;
    }
    Some(SseGuard)
}

#[cfg(test)]
pub(crate) fn active_sse_clients() -> usize {
    SSE_CLIENTS.load(Ordering::Acquire)
}

fn process_rss_bytes() -> u64 {
    let Ok(text) = std::fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb: u64 = rest.split_whitespace().next().and_then(|v| v.parse().ok()).unwrap_or(0);
            return kb.saturating_mul(1024);
        }
    }
    0
}

fn qos_tier_label(p: &crate::router::kcap::Probe) -> &'static str {
    if p.has_tc && p.sch_cake {
        "cake"
    } else if p.has_tc && p.sch_htb && p.sch_fq_codel {
        "htb_fq_codel"
    } else if p.has_tc && p.sch_tbf && p.sch_fq_codel {
        "tbf_fq_codel"
    } else if p.has_tc && p.sch_fq_codel {
        "fq_codel"
    } else if p.has_tc && p.sch_tbf {
        "tbf"
    } else {
        "none"
    }
}

pub(super) fn safe_apply_json(app: &App) -> Value {
    let g = mutex(&app.pending);
    if let Some(p) = g.as_ref() {
        let secs = p.deadline.saturating_duration_since(Instant::now()).as_secs();
        json!({
            "active": secs > 0,
            "pending": secs > 0,
            "seconds_left": secs,
            "secs_left": secs,
            "kind": p.what
        })
    } else {
        json!({
            "active": false,
            "pending": false,
            "seconds_left": 0,
            "secs_left": 0,
            "kind": ""
        })
    }
}

pub(super) fn multiwan_summary(app: &App) -> Value {
    let mw = read_lock(&app.cfg)
        .as_ref()
        .map(|c| c.multiwan.clone())
        .unwrap_or_default();
    crate::router::multiwan::status_json(&mw)
}

pub(super) fn health_report(app: &Arc<App>) -> Value {
    let cap = crate::router::kcap::probe();
    let tier = qos_tier_label(&cap);
    let rss = process_rss_bytes();
    let disk = crate::storage::space(&app.dir);
    let (disk_used, disk_total, disk_free) = match disk {
        Some((u, t)) => (u, t, t.saturating_sub(u)),
        None => (0, 0, 0),
    };
    let disk_ok = disk_total == 0 || disk_free > 64 * 1024 * 1024;
    let held = app.held.load(Ordering::Relaxed);
    let held_why = mutex(&app.held_why).clone();
    let safe_apply = safe_apply_json(app);
    let pending_secs = safe_apply["seconds_left"].as_u64().unwrap_or(0);
    let (dns_on, upstreams) = {
        let p = read_lock(&app.policy);
        (p.dns_on, p.dns.upstreams.len())
    };
    let queries_today = app.dns.qlog.totals(app.midnight()).queries;
    let dns_ok = !dns_on || upstreams > 0;
    let (path_ok, path_note) = app.path_state();
    let multiwan = multiwan_summary(app);

    let mut checks: Vec<Value> = vec![
        json!({
            "id": "firewall_rules",
            "label": "Firewall rules",
            "ok": !held,
            "detail": if held { held_why.clone() } else { "Rules loaded cleanly.".into() },
            "action": if held { "retry_hold" } else { "" }
        }),
        json!({
            "id": "network_path",
            "label": "Network ports",
            "ok": path_ok,
            "detail": path_note,
            "action": if path_ok { "" } else { "check_ports" }
        }),
        json!({
            "id": "disk_space",
            "label": "Storage space",
            "ok": disk_ok,
            "detail": if disk_total > 0 { format!("{} MB free of {} MB", disk_free / (1024 * 1024), disk_total / (1024 * 1024)) } else { "Storage stats unavailable.".into() },
            "action": if disk_ok { "" } else { "free_space" }
        }),
        json!({
            "id": "dns_resolver",
            "label": "DNS resolver",
            "ok": dns_ok,
            "detail": if dns_on { format!("Active with {upstreams} upstream(s), {queries_today} queries today.") } else { "DNS module is off.".into() },
            "action": if dns_ok { "" } else { "configure_dns" }
        }),
        json!({
            "id": "qos_kernel",
            "label": "QoS kernel support",
            "ok": tier != "none",
            "detail": format!("Active QoS tier: {tier}"),
            "action": ""
        }),
    ];

    if pending_secs > 0 {
        checks.push(json!({
            "id": "safe_apply",
            "label": "Pending network confirmation",
            "ok": true,
            "detail": format!("Waiting for confirmation ({pending_secs}s left before automatic revert)."),
            "action": "confirm_pending"
        }));
    }

    let passed = checks.iter().filter(|c| c["ok"].as_bool() == Some(true)).count();
    let score = if checks.is_empty() { 100 } else { ((passed * 100) / checks.len()) as u8 };
    let healthy = !held && disk_ok && dns_ok;

    json!({
        "healthy": healthy,
        "score": score,
        "version": env!("CARGO_PKG_VERSION"),
        "uptime_secs": crate::sdnotify::uptime_secs(),
        "watchdog": {
            "active": crate::sdnotify::watchdog_active(),
            "heartbeats": crate::sdnotify::heartbeats()
        },
        "memory": {
            "rss_bytes": rss
        },
        "disk": {
            "used_bytes": disk_used,
            "total_bytes": disk_total,
            "free_bytes": disk_free
        },
        "dns": {
            "enabled": dns_on,
            "upstreams": upstreams,
            "queries_today": queries_today
        },
        "safe_apply": safe_apply,
        "multiwan": multiwan,
        "kernel": {
            "qos_tier": tier,
            "has_tc": cap.has_tc,
            "has_nft": cap.has_nft,
            "sch_cake": cap.sch_cake,
            "sch_htb": cap.sch_htb,
            "sch_tbf": cap.sch_tbf,
            "sch_fq_codel": cap.sch_fq_codel,
            "ifb": cap.ifb
        },
        "checks": checks
    })
}

fn clean_stale_temps(dir: &std::path::Path, max_age: Duration) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0usize;
    let now = SystemTime::now();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !(name.ends_with(".tmp") || name.contains(".new.")) {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let stale = meta
            .modified()
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .is_some_and(|age| age >= max_age);
        if stale && std::fs::remove_file(entry.path()).is_ok() {
            removed += 1;
        }
    }
    removed
}

pub(super) fn heal_post(app: &Arc<App>, user: &str) -> Resp {
    let mut actions: Vec<Value> = Vec::new();
    let mut healed = false;

    app.log.checkpoint();
    match app.log.quick_check() {
        Ok(res) if res.eq_ignore_ascii_case("ok") => {
            actions.push(json!({ "name": "capture_db", "status": "ok", "detail": "WAL checkpointed and quick_check passed." }));
        }
        Ok(res) => {
            actions.push(json!({ "name": "capture_db", "status": "warning", "detail": format!("quick_check reported: {res}") }));
        }
        Err(e) => {
            actions.push(json!({ "name": "capture_db", "status": "error", "detail": e }));
        }
    }

    app.dns.qlog.checkpoint();
    match app.dns.qlog.quick_check() {
        Ok(res) if res.eq_ignore_ascii_case("ok") => {
            actions.push(json!({ "name": "queries_db", "status": "ok", "detail": "WAL checkpointed and quick_check passed." }));
        }
        Ok(res) => {
            actions.push(json!({ "name": "queries_db", "status": "warning", "detail": format!("quick_check reported: {res}") }));
        }
        Err(e) => {
            actions.push(json!({ "name": "queries_db", "status": "error", "detail": e }));
        }
    }

    let state_path = std::path::Path::new(&app.dir);
    let mut removed = clean_stale_temps(state_path, Duration::from_secs(300));
    removed += clean_stale_temps(&state_path.join("snapshots"), Duration::from_secs(300));
    if removed > 0 {
        healed = true;
    }
    actions.push(json!({
        "name": "temp_files",
        "status": "ok",
        "detail": if removed > 0 { format!("Removed {removed} stale temporary file(s).") } else { "No stale temporary files found.".into() }
    }));

    let (dns_on, upstreams) = {
        let p = read_lock(&app.policy);
        (p.dns_on, p.dns.upstreams.len())
    };
    actions.push(json!({
        "name": "dns_readiness",
        "status": if !dns_on || upstreams > 0 { "ok" } else { "warning" },
        "detail": if !dns_on { "DNS module is off.".into() } else if upstreams > 0 { format!("DNS resolver ready with {upstreams} upstream(s).") } else { "DNS is on without upstream servers configured.".into() }
    }));

    if app.held.load(Ordering::Relaxed) && !app.needs_setup() && read_lock(&app.cfg).is_some() {
        app.refresh_rules();
        healed = true;
        let still_held = app.held.load(Ordering::Relaxed);
        actions.push(json!({
            "name": "firewall_resync",
            "status": if still_held { "warning" } else { "healed" },
            "detail": if still_held { "Rule refresh ran, but firewall hold remains active." } else { "Firewall rules re-synced cleanly." }
        }));
    } else {
        actions.push(json!({
            "name": "firewall_resync",
            "status": "ok",
            "detail": "Firewall rules are already in sync."
        }));
    }

    crate::sdnotify::watchdog();
    actions.push(json!({
        "name": "watchdog_ping",
        "status": "ok",
        "detail": "Sent systemd watchdog heartbeat."
    }));

    app.log.note("setting", &format!("{user} ran one-click health self-heal."));

    ok(json!({
        "ok": true,
        "healed": healed,
        "actions": actions,
        "health": health_report(app)
    }))
}

pub(super) fn bootstrap_view(app: &Arc<App>, who: &crate::auth::Who) -> Value {
    let (router_on, dns_on) = {
        let c = read_lock(&app.cfg);
        let p = read_lock(&app.policy);
        (c.as_ref().is_some_and(|x| x.mode == crate::config::NetMode::Router), p.dns_on)
    };
    let held = app.held.load(Ordering::Relaxed);
    let held_why = mutex(&app.held_why).clone();
    let safe_apply = safe_apply_json(app);
    let pending_secs = safe_apply["seconds_left"].as_u64().unwrap_or(0);
    let update_available = crate::updater::available();
    let update_pending = crate::updater::read_pending(&app.dir);
    json!({
        "user": {
            "name": who.name,
            "admin": who.admin,
            "perms": who.perms
        },
        "modules": {
            "router": router_on,
            "dns": dns_on
        },
        "version": env!("CARGO_PKG_VERSION"),
        "safe_apply": safe_apply,
        "multiwan": multiwan_summary(app),
        "banners": {
            "held": held,
            "held_why": held_why,
            "pending": pending_secs > 0,
            "pending_secs": pending_secs,
            "update_available": update_available,
            "update_pending": update_pending
        },
        "status": status(app, &who.name)
    })
}

fn write_sse_event<W: Write>(out: &mut W, event: &str, data: &Value) -> Result<(), String> {
    let line = format!("event: {event}
data: {data}

");
    out.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
    out.flush().map_err(|e| e.to_string())
}

fn status_payload(app: &Arc<App>, user: &str) -> Value {
    json!({
        "status": status(app, user),
        "summary": app.summary(),
        "uptime_secs": crate::sdnotify::uptime_secs(),
        "held": app.held.load(Ordering::Relaxed),
        "safe_apply": safe_apply_json(app),
        "multiwan": multiwan_summary(app),
        "update_available": crate::updater::available()
    })
}

pub(crate) fn stream_events<W: Write>(
    app: &Arc<App>,
    user: &str,
    out: &mut W,
    stop: &AtomicBool,
    tick_ms: u64,
    max_ticks: Option<usize>,
) -> Result<(), String> {
    out.write_all(b"retry: 3000

").map_err(|e| e.to_string())?;
    out.flush().map_err(|e| e.to_string())?;

    let mut last_log_id = app.log.latest_id();
    let mut last_dns_id = app.dns.qlog.latest_rowid();
    let mut last_dev_count = read_lock(&app.policy).devices.len();
    let mut last_emit = Instant::now();
    let mut last_status_emit = Instant::now();

    let first = status_payload(app, user);
    let mut last_status_sig = first.to_string();
    write_sse_event(out, "status", &first)?;

    let mut ticks = 0usize;
    let sleep_dur = Duration::from_millis(tick_ms.clamp(10, 2000));

    loop {
        if stop.load(Ordering::Relaxed)
            || app.restart.load(Ordering::Relaxed)
            || super::server::shutdown_requested()
        {
            break;
        }
        if let Some(limit) = max_ticks {
            if ticks >= limit {
                break;
            }
        }
        std::thread::sleep(sleep_dur);
        ticks += 1;

        if stop.load(Ordering::Relaxed)
            || app.restart.load(Ordering::Relaxed)
            || super::server::shutdown_requested()
        {
            break;
        }

        let mut emitted = false;

        let log_id = app.log.latest_id();
        if log_id != last_log_id {
            last_log_id = log_id;
            write_sse_event(out, "log", &json!({ "latest_id": log_id }))?;
            emitted = true;
        }

        let dns_id = app.dns.qlog.latest_rowid();
        if dns_id != last_dns_id {
            last_dns_id = dns_id;
            write_sse_event(out, "dns", &json!({ "latest_id": dns_id }))?;
            emitted = true;
        }

        let dev_count = read_lock(&app.policy).devices.len();
        if dev_count != last_dev_count {
            last_dev_count = dev_count;
            write_sse_event(out, "devices", &json!({ "count": dev_count }))?;
            emitted = true;
        }

        let sa = safe_apply_json(app);
        if sa["active"].as_bool() == Some(true) {
            write_sse_event(out, "safe_apply", &sa)?;
            emitted = true;
        }

        let payload = status_payload(app, user);
        let sig = payload.to_string();
        if sig != last_status_sig || last_status_emit.elapsed() >= Duration::from_secs(5) {
            last_status_sig = sig;
            last_status_emit = Instant::now();
            write_sse_event(out, "status", &payload)?;
            emitted = true;
        }

        if emitted {
            last_emit = Instant::now();
        } else if last_emit.elapsed() >= Duration::from_secs(15) {
            out.write_all(b": keepalive

").map_err(|e| e.to_string())?;
            out.flush().map_err(|e| e.to_string())?;
            last_emit = Instant::now();
        }
    }
    Ok(())
}

pub(super) fn stream_events_http<W: Write>(app: &Arc<App>, user: &str, out: &mut W) -> Result<(), String> {
    let head = "HTTP/1.1 200 OK
Content-Type: text/event-stream; charset=utf-8
Cache-Control: no-cache
Connection: keep-alive
X-Accel-Buffering: no
X-Frame-Options: DENY
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Strict-Transport-Security: max-age=86400

";
    out.write_all(head.as_bytes()).map_err(|e| e.to_string())?;
    out.flush().map_err(|e| e.to_string())?;
    let stop = AtomicBool::new(false);
    stream_events(app, user, out, &stop, 1000, None)
}

pub(super) fn events_stream(app: &Arc<App>, user: &str) -> Resp {
    let Some(_guard) = acquire_sse_slot() else {
        return resp(429, "application/json", json!({"error": "Too many live event streams are open."}).to_string());
    };
    let payload = status_payload(app, user);
    let body = format!("retry: 3000

event: status
data: {payload}

");
    let mut r = resp(200, "text/event-stream; charset=utf-8", body);
    r.extra.push("Cache-Control: no-cache".into());
    r.extra.push("X-Accel-Buffering: no".into());
    r
}
