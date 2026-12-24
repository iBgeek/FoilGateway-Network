use super::*;

pub(super) fn guarded(app: &Arc<App>, req: &Req, who: crate::auth::Who, token: &str) -> Resp {
    let allowed = match need(req) {
        Need::Anyone => true,
        Need::Admin => who.admin || (who.via_key && key_may(req)),
        Need::All(ps) => ps.iter().all(|p| who.can(p)),
    };
    if !allowed {
        app.log.refused(&format!("{} was refused: {} {} from {}{}.", who.name, req.method, req.path, req.ip, if who.via_key { " with an API key" } else { "" }));
        refused_alert(app, &who.name, now());
        return resp(403, "application/json", json!({"error": "This user isn't allowed to do that."}).to_string());
    }
    let user = who.name.clone();
    crate::app::set_actor(&user, who.admin);
    let p = req.path.as_str();
    match (req.method.as_str(), p) {
        ("GET", "/api/me") => ok(json!({"name": who.name, "admin": who.admin, "perms": who.perms})),
        ("GET", "/api/bootstrap") => ok(health::bootstrap_view(app, &who)),
        ("GET", "/api/health-report") => ok(health::health_report(app)),
        ("POST", "/api/health-report/heal") => health::heal_post(app, &user),
        ("GET", "/api/events") => health::events_stream(app, &user),
        ("POST", "/api/me/password") => {
            if who.via_key {
                return resp(403, "application/json", json!({"error": "An API key can't change a password. Sign in on the web."}).to_string());
            }
            match own_password(app, req, &who.name) {
                Ok(()) => {
                    app.log.note("setting", &format!("{} changed their password. Their other sign-ins were ended.", who.name));
                    ok(json!({"ok": true}))
                }
                Err(e) => bad(e),
            }
        }
        ("POST", "/api/confirm") => port_not_kept_here(app, req).unwrap_or_else(|| ok(json!({ "kept": app.confirm_pending_as(&req.ip, &who.name, who.admin) }))),
        ("GET", "/api/reference") => ok(json!({
            "auth": "Send the key in the Authorization header: Bearer fgk_...",
            "perms": crate::auth::PERMS.iter().map(|(id, group, label)| json!({"id": id, "group": group, "label": label})).collect::<Vec<_>>(),
            "routes": ROUTES.iter().map(|(m, p, n, w)| json!({"method": m, "path": p, "needs": n, "what": w})).collect::<Vec<_>>(),
        })),
        ("GET", "/api/users") => ok(users_view(app, &user)),
        ("GET", "/api/notify") => ok(crate::notify::view()),
        ("POST", "/api/notify") => match crate::notify::change(&body(req)) {
            Ok((v, line)) => {
                app.log.note("setting", &format!("{user} {line}."));
                ok(v)
            }
            Err(e) => bad(e),
        },
        ("POST", "/api/users") => users_change(app, req, &user),
        ("POST", "/api/hold") => match s(&body(req), "action").as_str() {
            "retry" => {
                app.refresh_rules();
                ok(json!({ "held": app.held.load(std::sync::atomic::Ordering::Relaxed), "why": mutex(&app.held_why).clone() }))
            }
            "open" => match app.open_hold(&user) {
                Ok(()) => ok(json!({ "held": false })),
                Err(e) => bad(e),
            },
            _ => bad("Unknown action."),
        },
        ("GET", "/api/certs") => ok(certs(app)),
        ("POST", "/api/certs") => {
            if s(&body(req), "action") == "seen" {
                return match crate::certs::notice_seen(&app.dir) {
                    Ok(()) => ok(certs(app)),
                    Err(e) => bad(e),
                };
            }
            if s(&body(req), "action") != "new" {
                return bad("Unknown action.");
            }
            match crate::certs::issue(&app.dir, crate::certs::wanted_names()) {
                Ok(_) => {
                    app.log.note("setting", &format!("New certificate for the settings page, made by {user}."));
                    ok(certs(app))
                }
                Err(e) => bad(format!("Couldn't make a new certificate: {e}")),
            }
        }
        ("GET", "/api/certs/foilgateway-ca.crt") => download(crate::certs::ca_pem(&app.dir).map(String::into_bytes), "application/x-pem-file", "foilgateway-ca.crt"),
        ("GET", "/api/certs/foilgateway-ca.cer") => download(crate::certs::ca_der(&app.dir), "application/pkix-cert", "foilgateway-ca.cer"),
        (_, "/setup") => redirect("/"),
        ("POST", "/api/restart") => restart(app, &user),
        ("POST", "/api/rollback-version") => rollback_version(app, &user),
        ("GET", "/api/updates") => updates_status(app),
        ("POST", "/api/updates/check") => updates_check(app, &user),
        ("POST", "/api/updates/install") => updates_install(app, &user),
        ("GET", "/api/updates/progress") => ok(crate::updater::progress_json()),
        ("POST", "/api/updates/ack") => updates_ack(app),
        ("POST", "/api/updates/rollback") => rollback_version(app, &user),
        ("POST", "/api/logout") => {
            app.auth.end(&token);
            let mut r = ok(json!({"ok": true}));
            r.extra.push("Set-Cookie: fg_session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict".into());
            r
        }
        ("GET", "/api/speed-test") => ok(json!(app.speed_test.snapshot())),
        ("POST", "/api/speed-test") => speed_test_change(app, req, &user),
        ("GET", "/api/status") => ok(status(app, &user)),
        ("GET", "/api/dashboard") => ok(dashboard_view(app, &user, qs(req, "map_view") == "blocked")),
        ("GET", "/api/devices") => ok(devices(app, &user, req)),
        ("POST", "/api/device") => device_change(app, req),
        ("GET", "/api/troubleshoot") => ok(troubleshoot(app, &user, req)),
        ("POST", "/api/allow") => allow_change(app, req, &who),
        ("GET", "/api/audit") => ok(audit_page(app, &user)),
        ("POST", "/api/audit") => audit_change(app, req, &user),
        ("POST", "/api/profile") => profile_change(app, req, &user),
        ("POST", "/api/alert") => {
            let b = body(req);
            match b["id"].as_i64() {
                Some(id) => {
                    if !app.log.can_handle(&[id]) {
                        return bad("That line can't be marked handled.");
                    }
                    if s(&b, "action") == "hear" {
                        let notes = app.log.quiet_notes(&[id]);
                        if !app.log.hear_again(id) {
                            return bad("Nothing to change.");
                        }
                        let what = if notes.is_empty() { "that line".into() } else { notes.join("; ") };
                        app.log.note("setting", &format!("{user} allowed alerts again for {what}."));
                        return ok(json!({ "ok": true }));
                    }
                    let n = app.log.handle_id(id);
                    let notes = app.log.quiet_notes(&[id]);
                    if notes.is_empty() {
                        if n > 0 {
                            app.log.note("setting", &format!("{user} marked a log line handled."));
                        }
                    } else {
                        app.log.note("setting", &format!("{user} stopped alerts for {}.", notes.join("; ")));
                    }
                    ok(json!({ "ok": true }))
                }
                None => bad("Which alert?"),
            }
        }
        ("POST", "/api/alerts/clear") => {
            let b = body(req);
            let ids: Vec<i64> = b["ids"].as_array().map(|a| a.iter().filter_map(Value::as_i64).collect()).unwrap_or_default();
            if ids.is_empty() || ids.len() > 500 {
                return bad("Which alerts?");
            }
            if !app.log.are_alerts(&ids) {
                return bad("Only alerts can be cleared.");
            }
            let n = app.log.handle_ids(&ids);
            let notes = app.log.quiet_notes(&ids);
            let extra = if notes.is_empty() { String::new() } else { format!(" Stopped later alerts for {}.", notes.join("; ")) };
            app.log.note("setting", &format!("{user} cleared {n} alert{} from the dashboard.{extra}", if n == 1 { "" } else { "s" }));
            ok(json!({ "ok": true, "cleared": n }))
        }
        ("GET", "/api/firewall") => ok(firewall(app, &user, req.query.contains_key("rules"))),
        ("GET", "/api/firewall/telemetry") => ok(telemetry_view(app, req)),
        ("POST", "/api/firewall") => firewall_change(app, req),
        ("GET", "/api/coach") => ok(coach_get(app, &user)),
        ("POST", "/api/coach") => coach_post(app, req),
        ("POST", "/api/list") => list_change(app, req, &who),
        ("GET", "/api/ports") => ok(ports(app, &user, req)),
        ("POST", "/api/ports") => ports_change(app, req, &user),
        ("GET", "/api/log") => {
            let off = app.tz_offset();
            let kind = qs(req, "kind");
            let (mut since, until) = date_range(req, off);
            if req.query.contains_key("today") {
                since = since.max(app.midnight());
            }
            let q = qs(req, "q");
            let focus = qn(req, "focus", 0, i64::MAX);
            let (mut rows, total) = app.log.page(&kind, &q, since, until, &qs(req, "sort"), qn(req, "offset", 0, i64::MAX), qn(req, "limit", 200, 1000));
            if focus > 0 && !rows.iter().any(|r| r.id == focus) {
                if let Some(row) = app.log.get(focus) {
                    rows.insert(0, row);
                }
            }
            let download_bytes = app.log.download_bytes(&kind, &q, since, until);
            ok(json!({ "status": status(app, &user), "rows": log_rows(app, rows), "total": total, "offset": off, "download_bytes": download_bytes }))
        }
        ("GET", "/api/log.txt") => {
            let off = app.tz_offset();
            let (mut since, until) = date_range(req, off);
            if req.query.contains_key("today") {
                since = since.max(app.midnight());
            }
            let mut t = String::from("time\tkind\tcount\thandled\tline\n");
            let (kind, q) = (qs(req, "kind"), qs(req, "q"));
            let mut at = 0;
            loop {
                let rows = app.log.page(&kind, &q, since, until, "old", at, 5000).0;
                for r in &rows {
                    let ports = if r.remote.is_empty() || r.ports.is_empty() { String::new() } else { format!(" [{}]", r.ports.replace(',', ", ")) };
                    let domain = if r.domain.is_empty() { String::new() } else { format!(" ({})", r.domain) };
                    t += &format!("{}\t{}\t{}\t{}\t{}{domain}{ports}\n", stamp(r.last + off), r.kind, r.count, if r.handled { "handled" } else { "" }, r.text);
                }
                if rows.len() < 5000 {
                    break;
                }
                at += 5000;
            }
            let span = match (qs(req, "from"), qs(req, "to")) {
                (f, t) if f.is_empty() && t.is_empty() => String::new(),
                (f, t) => format!(" from {} to {}", if f.is_empty() { "the start".into() } else { f }, if t.is_empty() { "now".into() } else { t }),
            };
            app.log.note("setting", &format!("{user} downloaded the Capture Log{span}."));
            let mut r = resp(200, "text/plain; charset=utf-8", t);
            r.extra.push("Content-Disposition: attachment; filename=\"foilgateway-log.txt\"".into());
            r
        }
        ("POST", "/api/modules") if s(&body(req), "module") == "router" => routerapi::module_post(app, req),
        ("POST", "/api/router/wan") => routerapi::wan_post(app, req),
        ("POST", "/api/router/forwards") => routerapi::fwd_post(app, req),
        ("POST", "/api/router/vlans") => routerapi::vlan_post(app, req),
        ("POST", "/api/router/vpn") => routerapi::vpn_post(app, req),
        ("POST", "/api/router/dhcp") => routerapi::dhcp_post(app, req),
        ("POST", "/api/router/qos") => routerapi::qos_post(app, req),
        ("POST", "/api/router/multiwan") => routerapi::multiwan_post(app, req, &user),
        ("POST", "/api/router/multiwan/switch") => routerapi::multiwan_switch_post(app, req, &user),
        ("POST", "/api/modules") => dnsapi::module_post(app, req),
        ("GET", p) if p == "/api/router" || p.starts_with("/api/router/") => routerapi::get(app, req, &user),
        ("GET", "/api/dns") => dnsapi::overview(app, req, &user),
        ("GET", "/api/dns/log") => dnsapi::log(app, req, &user),
        ("GET", "/api/dns/lists") => dnsapi::lists(app, &user),
        ("POST", "/api/dns/lists") => dnsapi::lists_post(app, req),
        ("GET", "/api/dns/settings") => dnsapi::settings(app, &user),
        ("POST", "/api/dns/settings") => dnsapi::settings_post(app, req),
        ("GET", "/api/dns/records") => dnsapi::records(app, &user),
        ("POST", "/api/dns/records") => dnsapi::records_post(app, req),
        ("POST", "/api/dns/flush") => dnsapi::flush(app),
        ("POST", "/api/dns/pause") => dnsapi::pause(app, req),
        ("GET", "/api/settings") => ok(settings(app, &user)),
        ("POST", "/api/settings") => settings_change(app, req, &user),
        ("GET", "/api/backup") => {
            let mut r = resp(200, "application/json", app.backup_json());
            r.extra.push("Content-Disposition: attachment; filename=\"foilgateway-settings.json\"".into());
            r
        }
        ("POST", "/api/backup") => {
            let b = body(req);
            let pass = b["passphrase"].as_str().unwrap_or("");
            let plain = app.backup_json();
            if pass.is_empty() {
                let mut r = resp(200, "application/json", plain);
                r.extra.push("Content-Disposition: attachment; filename=\"foilgateway-settings.json\"".into());
                r
            } else {
                match encrypt_backup(&plain, pass) {
                    Ok(env) => {
                        let mut r = resp(200, "application/json", env.to_string());
                        r.extra.push("Content-Disposition: attachment; filename=\"foilgateway-settings.enc.json\"".into());
                        r
                    }
                    Err(e) => bad(e),
                }
            }
        }
        ("GET", "/api/storage/backup") => storage_backup_get(app, req),
        ("GET", "/api/storage") => ok(storage_view(app)),
        ("POST", "/api/storage") => storage_action(app, body(req), &user),
        ("POST", "/api/restore") => restore_value(app, body(req), &user),
        ("GET", "/api/snapshots") => ok(json!({ "snapshots": crate::snapshots::list(&app.dir) })),
        ("POST", "/api/snapshots/restore") => snapshots_restore_post(app, body(req), &user),
        _ => resp(404, "text/plain", "Not found"),
    }
}
