use super::*;

#[derive(Debug, PartialEq)]
pub(super) enum Need {
    Anyone,
    Admin,
    All(Vec<&'static str>),
}

pub(super) fn need(req: &Req) -> Need {
    use Need::*;
    let one = |p: &'static str| All(vec![p]);
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/status") | ("GET", "/api/me") | ("GET", "/api/bootstrap") | ("GET", "/api/events") | ("GET", "/api/health-report") | ("GET", "/api/reference") | ("POST", "/api/logout") | ("POST", "/api/confirm") | ("POST", "/api/me/password") => Anyone,
        ("GET", "/api/dashboard") => one("status"),
        ("GET", "/api/devices") => one("devices"),
        ("GET", "/api/troubleshoot") | ("GET", "/api/audit") => one("alerts"),
        ("GET", "/api/firewall") | ("GET", "/api/firewall/telemetry") | ("GET", "/api/ports") => one("firewall_view"),
        ("GET", p) if p == "/api/router" || p.starts_with("/api/router/") => one("firewall_view"),
        ("GET", "/api/log") | ("GET", "/api/log.txt") => one("log"),
        ("GET", "/api/speed-test") => one("speed_view"),
        ("GET", "/api/updates") | ("GET", "/api/updates/progress") | ("POST", "/api/updates/ack") => one("updates_view"),
        ("POST", "/api/updates/check") => one("updates_check"),
        ("POST", "/api/speed-test") => one("speed_run"),
        ("POST", "/api/alert") | ("POST", "/api/alerts/clear") => one("handle_alerts"),
        ("POST", "/api/allow") => match s(&body(req), "reason").as_str() {
            "devdeny" => All(vec!["allow_list", "block_list"]),
            "wan" => Admin,
            _ => one("allow_list"),
        },
        ("POST", "/api/audit") => {
            if s(&body(req), "action") == "keep" { one("handle_alerts") } else { Admin }
        }
        ("POST", "/api/ports") => {
            if s(&body(req), "action") == "seen" { one("handle_alerts") } else { Admin }
        }
        ("POST", "/api/list") => match s(&body(req), "list").as_str() {
            "black" => one("block_list"),
            "white" => one("allow_list"),
            _ => Admin,
        },
        ("POST", "/api/device") => {
            let b = body(req);
            if b["forget"].as_bool() == Some(true) || !b["vlan_id"].is_null() || !b["reserve"].is_null() || !b["qos"].is_null() {
                return Admin;
            }
            let mut want = Vec::new();
            if b["name"].is_string() || !b["policy"].is_null() || b["telemetry"].is_boolean() || b["seen"].as_bool() == Some(true) {
                want.push("device_actions");
            }
            if b["allow"].is_array() {
                want.push("allow_list");
            }
            if b["deny"].is_array() {
                want.push("block_list");
            }
            if b["dns_lists"].is_array() {
                want.push("device_actions");
            }
            if want.is_empty() { one("device_actions") } else { All(want) }
        }
        _ => Admin,
    }
}

pub(super) static REFUSALS: Mutex<Option<HashMap<String, (i64, u64, i64)>>> = Mutex::new(None);
pub(super) const REFUSAL_WINDOW: i64 = 600;

pub(super) fn refused_alert(app: &App, user: &str, t: i64) {
    let mut m = REFUSALS.lock().unwrap_or_else(|e| e.into_inner());
    let map = m.get_or_insert_with(HashMap::new);
    if map.len() >= 1024 && !map.contains_key(user) {
        map.retain(|_, v| t - v.0 < REFUSAL_WINDOW);
        if map.len() >= 1024 {
            map.clear();
        }
    }
    let e = map.entry(user.to_string()).or_insert((0, 0, 0));
    if t - e.0 >= REFUSAL_WINDOW {
        *e = (t, 0, 0);
    }
    e.1 += 1;
    let text = format!("{} refused call{} from {user}. Each one is in the Capture Log.", e.1, if e.1 == 1 { "" } else { "s" });
    e.2 = app.log.refused_summary((e.2 > 0).then_some(e.2), &text);
}

pub(super) fn key_may(req: &Req) -> bool {
    matches!(
        (req.method.as_str(), req.path.as_str()),
        ("GET", "/api/settings") | ("GET", "/api/coach") | ("GET", "/api/certs")
            | ("POST", "/api/firewall") | ("POST", "/api/coach") | ("POST", "/api/list") | ("POST", "/api/allow")
            | ("POST", "/api/audit") | ("POST", "/api/ports") | ("POST", "/api/device") | ("POST", "/api/profile")
    )
}

pub(super) fn setup_route(app: &Arc<App>, req: &Req) -> Option<Resp> {
    Some(match (req.method.as_str(), req.path.as_str()) {
        (_, "/setup") => page("setup", "Setup"),
        ("GET", "/api/setup/info") => setup_info(app, req),
        ("POST", "/api/setup/state") => setup_state(app, req),
        ("POST", "/api/setup/blink") => setup_blink(app, req),
        ("POST", "/api/setup") => setup_apply(app, req),
        ("POST", "/api/setup/confirm") => setup_confirm(app, req),
        _ => return None,
    })
}

pub(super) fn qs(req: &Req, k: &str) -> String {
    req.query.get(k).cloned().unwrap_or_default()
}

pub(super) fn qn(req: &Req, k: &str, def: i64, max: i64) -> i64 {
    req.query.get(k).and_then(|v| v.parse::<i64>().ok()).unwrap_or(def).clamp(0, max)
}

pub(super) fn day_start(d: &str, offset: i64) -> Option<i64> {
    let mut it = d.splitn(3, '-').map(|x| x.parse::<i64>().ok());
    let (y, m, day) = (it.next()??, it.next()??, it.next()??);
    if !(1..=12).contains(&m) || !(1..=31).contains(&day) {
        return None;
    }
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some((era * 146097 + doe - 719468) * 86400 - offset)
}

pub(super) fn date_range(req: &Req, offset: i64) -> (i64, i64) {
    let from = day_start(&qs(req, "from"), offset).unwrap_or(0);
    let to = day_start(&qs(req, "to"), offset).map(|t| t + 86399).unwrap_or(i64::MAX);
    (from, to)
}
