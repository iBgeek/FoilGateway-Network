use super::*;

pub(super) fn route(app: &Arc<App>, req: &Req) -> Resp {
    crate::app::set_actor("", false);
    let p = req.path.as_str();
    match p {
        "/s/style.css" => return resp(200, "text/css", asset("style.css", CSS)),
        "/s/app.js" => return resp(200, "application/javascript", asset("app.js", JS)),
        "/s/icon.svg" => return resp(200, "image/svg+xml", asset("icon.svg", ICON)),
        "/s/land.js" => return resp(200, "application/javascript", asset("land.js", LAND)),
        "/s/manual.html" => return resp(200, "text/html; charset=utf-8", asset("manual.html", MANUAL_HTML)),
        "/s/LICENSE" => return resp(200, "text/plain; charset=utf-8", asset("LICENSE", LICENSE_TXT)),
        "/s/help/bundle.json" => {
            let b = web_file("help/bundle.json", HELP_BUNDLE).unwrap_or_else(|| HELP_BUNDLE.as_bytes().to_vec());
            return resp(200, "application/json; charset=utf-8", b);
        }
        p if p.starts_with("/s/help/") => {
            let name = &p["/s/help/".len()..];
            if !(name.ends_with(".md") || name.ends_with(".json") || name.ends_with(".html")) {
                return resp(404, "text/plain", "not found");
            }
            let rel = format!("help/{name}");
            let built_in = if name == "bundle.json" { HELP_BUNDLE } else if name == "manual.html" { MANUAL_HTML } else { "" };
            match web_file(&rel, built_in) {
                Some(b) if !b.is_empty() || !built_in.is_empty() => {
                    let ctype = if name.ends_with(".json") {
                        "application/json; charset=utf-8"
                    } else if name.ends_with(".html") {
                        "text/html; charset=utf-8"
                    } else {
                        "text/markdown; charset=utf-8"
                    };
                    return resp(200, ctype, b);
                }
                _ => return resp(404, "text/plain", "not found"),
            }
        }
        _ => {}
    }
    let bearer = req.headers.get("authorization").map(|v| v.trim().strip_prefix("Bearer ").unwrap_or("").trim().to_string());
    if let Some(key) = bearer {
        if !p.starts_with("/api/") || p == "/api/login" || p == "/api/logout" {
            return resp(404, "text/plain", "Not found");
        }
        if setup_open(app) || app.setup_mode() {
            return resp(503, "application/json", json!({"error": "The gateway is in setup."}).to_string());
        }
        return match app.auth.key_login(&key, &req.ip) {
            Ok(who) => guarded(app, req, who, ""),
            Err(e) if e.starts_with("Too many") => {
                app.log.auth_locked(&req.ip);
                resp(429, "application/json", json!({"error": e}).to_string())
            }
            Err(e) => {
                app.log.auth_alert("", &req.ip, &format!("A wrong API key was used from {}.", req.ip));
                resp(if e.starts_with("Too many") { 429 } else { 401 }, "application/json", json!({"error": e}).to_string())
            }
        };
    }
    if let Some(r) = check_csrf(req) {
        return r;
    }
    let token = cookie(req);
    let user = app.auth.user_for(&token).filter(|n| app.auth.who(n).is_some());

    if p == "/api/ping" {
        return ok(json!({"ok": true}));
    }
    if setup_open(app) && user.is_none() {
        if let Some(r) = setup_route(app, req) {
            return r;
        }
        return if p.starts_with("/api/") { resp(401, "application/json", json!({"error": "setup", "redirect": "/setup"}).to_string()) } else { redirect("/setup") };
    }
    match p {
        "/login" => return page("login", "Sign in"),
        "/handoff" if req.method == "GET" => return routerapi::handoff(app, req),
        "/api/update-pending" if req.method == "GET" => return ok(crate::updater::pending_public(&app.dir)),
        "/api/login" if req.method == "POST" => {
            if req.body.len() > 16 * 1024 {
                return bad("Wrong name or password.");
            }
            let b = body(req);
            return match app.auth.login(&s(&b, "user"), b["password"].as_str().unwrap_or(""), &req.ip) {
                Ok(t) => {
                    app.log.note("setting", &format!("{} signed in from {}.", s(&b, "user"), req.ip));
                    match crate::updater::signed_in_after_update(&app.dir) {
                        Some(true) => app.log.note("setting", "The update was kept (someone signed in after it and the internet works)."),
                        Some(false) => app.log.note("alert", "Signed in after the update, but the gateway can't reach the internet yet; the update is kept once it can, or undone if it can't."),
                        None => {}
                    }
                    let mut r = ok(json!({"ok": true}));
                    r.extra.push(session_cookie(&t));
                    r
                }
                Err(e) => {
                    if e.starts_with("Too many") {
                        app.log.auth_locked(&req.ip);
                    } else {
                        let name = crate::auth::log_name(&s(&b, "user"));
                        let shown = if name.is_empty() { "a name that can't be a user name".to_string() } else { name.clone() };
                        app.log.auth_alert(&name, &req.ip, &format!("Failed sign-in for {shown} from {}.", req.ip));
                    }
                    let mut r = bad(&e);
                    if e.starts_with("Too many") {
                        r.status = 429;
                    }
                    r
                }
            };
        }
        _ => {}
    }
    let Some(user) = user else {
        return if p.starts_with("/api/") { login_unauthorized(req) } else { login_redirect(req) };
    };
    if p == "/api/confirm" {
        if mutex(&app.wizard).applied.is_some() {
            return setup_confirm(app, req);
        }
        if let Some(r) = port_not_kept_here(app, req) {
            return r;
        }
        let admin = app.auth.who(&user).is_some_and(|w| w.admin);
        return ok(json!({ "kept": app.confirm_pending_as(&req.ip, &user, admin) }));
    }
    if app.setup_mode() {
        if !app.auth.who(&user).is_some_and(|w| w.admin) {
            if p == "/setup" {
                return resp(403, "text/plain", "An admin is running setup. Try again when it's done.");
            }
            if p.starts_with("/api/setup") {
                return resp(403, "application/json", json!({"error": "Only an admin can run setup."}).to_string());
            }
        } else if let Some(r) = setup_route(app, req) {
            return r;
        }
        match p {
            "/api/logout" => {}
            p if p.starts_with("/api/") => return resp(401, "application/json", json!({"error": "setup", "redirect": "/setup"}).to_string()),
            _ => return redirect("/setup"),
        }
    }
    if let Some(r) = spa_page(p) {
        return r;
    }
    let Some(who) = app.auth.who(&user) else { return login_unauthorized(req) };
    guarded(app, req, who, &token)
}

pub const ROUTES: &[(&str, &str, &str, &str)] = &[
    ("GET", "/api/me", "any", "Who the key or session belongs to, and what it may do."),
    ("GET", "/api/reference", "any", "This list."),
    ("POST", "/api/confirm", "any", "Keep the change just made. A change waits for this and is undone when the undo time runs out (rollback_secs in /api/status) if nobody confirms it. Only the user who made the change, or an admin, can keep it; for anyone else kept is false. The page confirms for you; an API client sends this after each change."),
    ("GET", "/api/status", "any", "Traffic path, mode, links and safety. With the Status permission also the dashboard numbers (blocked counts, memory, disk, devices in audit)."),
    ("GET", "/api/dashboard", "status", "Everything on the dashboard, including alerts not yet handled."),
    ("GET", "/api/devices", "devices", "Every device, new and waiting devices included."),
    ("GET", "/api/troubleshoot", "alerts", "What stopped a device's connections. Add ?mac=."),
    ("GET", "/api/audit", "alerts", "Connections audit mode would have blocked."),
    ("GET", "/api/firewall", "firewall_view", "Firewall mode, lists and rules."),
    ("GET", "/api/firewall/telemetry", "firewall_view", "Recently blocked telemetry: device, name, address, list and why."),
    ("GET", "/api/ports", "firewall_view", "Open and watched ports."),
    ("GET", "/api/log", "log", "Capture Log lines. Takes kind, q, since, sort, offset and limit."),
    ("GET", "/api/log.txt", "log", "The Capture Log as a text file. Takes the same kind, q, today, from and to filters as /api/log."),
    ("GET", "/api/speed-test", "speed_view", "The last speed test results."),
    ("GET", "/api/updates", "updates_view", "The installed version and whether a newer one is out."),
    ("POST", "/api/device", "device_actions", "Block or allow a device, rename it, or mark it seen. Send mac with policy, name or seen. Sending allow or deny lists also needs the allow list or block list permission."),
    ("POST", "/api/list", "block_list", "Add or remove a Black list entry. Send list \"black\" with add or remove set to the entry. With list \"white\" it needs the allow list permission. Adding an entry that is on the other list moves it, so that needs both permissions."),
    ("POST", "/api/allow", "allow_list", "Allow something the Troubleshooter found. With reason \"devdeny\", or when the device's own deny list would block the allowed address or port, it also needs the block list permission. Opening a port from the router side (reason \"wan\") is for admins only."),
    ("POST", "/api/alert", "handle_alerts", "Mark one alert, device, block or audit line handled. Send id. When the line has a device, address and port (or a sign-in address and user), later matches stay in the log but are not raised again. Send action \"hear\" with id to allow those alerts again."),
    ("POST", "/api/alerts/clear", "handle_alerts", "Mark several alerts handled. Send ids, up to 500. If any id isn't a dashboard alert (alert or device line), nothing is cleared. Lines with a device, address and port also stay quiet later, as with /api/alert."),
    ("POST", "/api/audit", "handle_alerts", "Mark an audit finding handled (it is not allowed, so it is blocked once Audit is off). Send action \"keep\"."),
    ("POST", "/api/ports", "handle_alerts", "Mark a port as seen. Send action \"seen\"."),
    ("POST", "/api/speed-test", "speed_run", "Run or cancel a speed test. Send action \"run\" or \"cancel\"."),
    ("POST", "/api/updates/check", "updates_check", "Ask GitHub for the latest release now."),
];


pub(crate) fn check_csrf(req: &Req) -> Option<Resp> {
    if matches!(req.method.as_str(), "GET" | "HEAD" | "OPTIONS") {
        return None;
    }
    if req.headers.get("x-fg").map(String::as_str) != Some("1") {
        return Some(resp(403, "text/plain", "missing X-FG header"));
    }
    if let Some(sfs) = req.headers.get("sec-fetch-site") {
        let s = sfs.trim().to_ascii_lowercase();
        if !s.is_empty() && s != "same-origin" && s != "none" {
            return Some(resp(403, "text/plain", "cross-site request blocked"));
        }
    }
    if let Some(origin) = req.headers.get("origin") {
        let o = origin.trim();
        if !o.is_empty() && !o.eq_ignore_ascii_case("null") {
            let origin_host = o
                .strip_prefix("https://")
                .or_else(|| o.strip_prefix("http://"))
                .unwrap_or(o)
                .split('/')
                .next()
                .unwrap_or("");
            if let Some(host) = req.headers.get("host") {
                if !origin_host.eq_ignore_ascii_case(host.trim()) {
                    return Some(resp(403, "text/plain", "origin mismatch"));
                }
            }
        }
    }
    None
}


pub(super) fn auth_for_sse(app: &Arc<App>, req: &Req) -> Result<String, Resp> {
    let bearer = req
        .headers
        .get("authorization")
        .map(|v| v.trim().strip_prefix("Bearer ").unwrap_or("").trim().to_string());
    if let Some(key) = bearer {
        if setup_open(app) || app.setup_mode() {
            return Err(resp(503, "application/json", json!({"error": "The gateway is in setup."}).to_string()));
        }
        return match app.auth.key_login(&key, &req.ip) {
            Ok(who) => Ok(who.name),
            Err(e) if e.starts_with("Too many") => {
                app.log.auth_locked(&req.ip);
                Err(resp(429, "application/json", json!({"error": e}).to_string()))
            }
            Err(e) => {
                app.log.auth_alert("", &req.ip, &format!("A wrong API key was used from {}.", req.ip));
                Err(resp(401, "application/json", json!({"error": e}).to_string()))
            }
        };
    }
    let token = cookie(req);
    if let Some(user) = app.auth.user_for(&token).filter(|n| app.auth.who(n).is_some()) {
        return Ok(user);
    }
    Err(resp(401, "application/json", json!({"error": "sign in first"}).to_string()))
}
