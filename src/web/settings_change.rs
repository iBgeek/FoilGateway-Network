use super::*;

pub(super) fn settings_change(app: &Arc<App>, req: &Req, user: &str) -> Resp {
    let b = body(req);
    let action = s(&b, "action");
    let cfg = read_lock(&app.cfg).clone();
    match action.as_str() {
        "ports" | "safety" | "admin_port" | "admin_from" | "ssh_from_wan" | "placement" => {
            if action == "ports" && b["wan"].is_string() && cfg.as_ref().is_some_and(|c| c.wan != s(&b, "wan")) && b["wan_unlocked"].as_bool() != Some(true) {
                return bad("The WAN port is locked. Unlock it and confirm first.");
            }
            if action == "safety" && b["safety"].as_bool() == Some(false) && b["confirm_off"].as_bool() != Some(true) {
                return bad("Turning safety off means a bad rule can lock everyone out. Tick the box to confirm.");
            }
            let c = match build_cfg(&b, cfg.as_ref()) {
                Ok(c) => c,
                Err(e) => return bad(e),
            };
            let cur = cfg.as_ref().map(|o| o.admin_port);
            if let Some(e) = (cur != Some(c.admin_port)).then(|| port_problem(c.admin_port as u64, cur.unwrap_or(0))).flatten() {
                return bad(e);
            }
            let what = match action.as_str() {
                "ports" => format!("ports: LAN {}, WAN {}", c.lan.join(", "), c.wan),
                "safety" => format!("management safety {}, always reachable from {}", if c.safety { "on" } else { "off" }, c.safety_hosts.iter().map(|h| h.to_string()).collect::<Vec<_>>().join(", ")),
                "admin_from" => format!("settings page answers {}", if c.admin_from_wan { "from both sides" } else { "from LAN devices only" }),
                "ssh_from_wan" => format!("SSH from {} {}", if c.internet_facing() { "the internet side" } else { "the home network (router side)" }, if c.ssh_wan() { "On" } else { "Off" }),
                "placement" => format!("placement {}", c.placement.label()),
                _ => format!("settings page moved to port {}", c.admin_port),
            };
            let pol = read_lock(&app.policy).clone();
            let r = app.change(Some(c.clone()), pol, &what);
            if r.is_ok() && action == "admin_port" {
                spawn_listener(app, c.admin_port);
            }
            if r.is_ok() && action == "ports" && crate::bridge::exists() {
                if let Err(e) = crate::bridge::reshape(&app.dir, &c.wan, &c.lan) {
                    app.undo_now();
                    return bad(format!("Couldn't change the bridge ports, so the change is undone: {e}"));
                }
            }
            match r {
                Ok(secs) => ok(json!({ "pending": secs > 0, "secs": secs, "port": c.admin_port })),
                Err(e) => bad(e),
            }
        }
        "address" => {
            let Some(mut c) = cfg else { return bad("Finish setup first.") };
            if routerapi::on(app) {
                return bad("These settings aren't used in Router mode. The gateway's address is the router's LAN IP.");
            }
            c.fixed = match s(&b, "ip_mode").as_str() {
                "dhcp" => None,
                "fixed" => match fixed_from(&b) {
                    Ok(mut f) => {
                        if read_lock(&app.policy).dns_on {
                            f.dns.clear();
                        }
                        Some(f)
                    }
                    Err(e) => return bad(e),
                },
                _ => return bad("Pick DHCP or a fixed address."),
            };
            let what = match &c.fixed {
                Some(f) => format!("gateway address fixed at {}{}", f.cidr(), f.gateway.map(|g| format!(" via {g}")).unwrap_or_default()),
                None => "gateway address from the router by DHCP".into(),
            };
            let pol = read_lock(&app.policy).clone();
            done(app.change(Some(c), pol, &what))
        }
        "card" => {
            let id = s(&b, "id");
            let Some(on) = b["on"].as_bool() else { return bad("Say on or off.") };
            if id.is_empty() || id.len() > 32 || !id.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_') {
                return bad("Unknown card.");
            }
            let r = {
                let mut pol = write_lock(&app.policy);
                if !pol.dash_cards.contains_key(&id) && pol.dash_cards.len() >= 64 {
                    return bad("Too many cards.");
                }
                pol.dash_cards.insert(id, on);
                pol.save(&app.policy_path())
            };
            match r {
                Ok(_) => ok(json!({"pending": false})),
                Err(e) => bad(e),
            }
        }
        "log_days" => {
            let Some(days) = b["days"].as_i64().or_else(|| s(&b, "days").parse().ok()).filter(|d| (1..=3650).contains(d)) else { return bad("Keep between 1 and 3650 days.") };
            let mut pol = read_lock(&app.policy).clone();
            if days < pol.log_days && !b["confirm"].as_bool().unwrap_or(false) {
                let n = app.log.count_older(days);
                if n > 0 {
                    return ok(json!({"pending": false, "confirm_delete": n, "days": days}));
                }
            }
            let base = pol.clone();
            pol.log_days = days;
            if let Err(e) = app.install(&base, pol) {
                return bad(e);
            }
            app.log.prune(days);
            app.log.note("setting", &format!("{user} set the Capture Log to keep {days} days."));
            ok(json!({"pending": false}))
        }
        "feed" => {
            let id = s(&b, "id");
            let Some(feed) = crate::lists::TELEMETRY.iter().chain(crate::lists::THREATS).find(|f| f.id == id) else { return bad("Unknown list.") };
            let on = b["on"].as_bool().unwrap_or(false);
            let mut pol = read_lock(&app.policy).clone();
            let base = pol.clone();
            if on {
                pol.feeds_off.remove(feed.id);
            } else {
                pol.feeds_off.insert(feed.id.to_string());
            }
            let r = app.install(&base, pol);
            app.log.note("setting", &format!("{user} turned the {} list {}.", feed.name, if on { "on" } else { "off" }));
            app.feeds_changed();
            if on {
                let a = app.clone();
                std::thread::spawn(move || a.update_feeds());
            }
            match r {
                Ok(_) => ok(json!({"pending": false})),
                Err(e) => bad(e),
            }
        }
        "feed_update" => {
            let id = s(&b, "id");
            let Some(feed) = crate::lists::TELEMETRY.iter().chain(crate::lists::THREATS).find(|f| f.id == id) else { return bad("Unknown list.") };
            let p = read_lock(&app.policy).clone();
            if p.feeds_off.contains(feed.id) {
                return bad("Turn this list on first.");
            }
            let threat = crate::lists::THREATS.iter().any(|f| f.id == feed.id);
            let used = if threat { p.threats } else { p.telemetry_all || p.devices.values().any(|d| d.telemetry) };
            if !used {
                return bad(if threat { "Turn Threat Lists on first." } else { "Turn on Block All Telemetry, or Block Telemetry for a device, first." });
            }
            if crate::app::FEEDS_BUSY.load(std::sync::atomic::Ordering::Acquire) {
                return bad("Lists are already downloading. Try again in a minute.");
            }
            mutex(&crate::app::FEED_FORCE).insert(feed.id.to_string());
            app.log.note("setting", &format!("{user} asked for a {} update.", feed.name));
            let a = app.clone();
            std::thread::spawn(move || a.update_feeds());
            ok(json!({"pending": false}))
        }
        "geo" => {
            let on = b["on"].as_bool().unwrap_or(false);
            let mut pol = read_lock(&app.policy).clone();
            let base = pol.clone();
            pol.geo = on;
            let r = app.install(&base, pol);
            app.log.note("setting", &format!("{user} turned the location database {}.", if on { "on" } else { "off" }));
            if on {
                app.geo_now();
            } else {
                app.refresh_rules();
            }
            match r {
                Ok(_) => ok(json!({"pending": false})),
                Err(e) => bad(e),
            }
        }
        "geo_update" => {
            if !read_lock(&app.policy).geo {
                return bad("Turn the location database on first.");
            }
            if crate::geo::BUSY.load(std::sync::atomic::Ordering::Acquire) {
                return bad("The location database is already downloading.");
            }
            crate::geo::FORCE.store(true, std::sync::atomic::Ordering::Release);
            app.log.note("setting", &format!("{user} asked for a location database update."));
            app.geo_now();
            ok(json!({"pending": false}))
        }
        "timezone" => {
            let tz = s(&b, "timezone");
            if !timezones().contains(&tz) {
                return bad("Unknown time zone.");
            }
            let mut pol = read_lock(&app.policy).clone();
            let base = pol.clone();
            pol.timezone = tz.clone();
            let r = app.install(&base, pol);
            app.log.note("setting", &format!("{user} set the time zone to {tz}."));
            match r {
                Ok(_) => ok(json!({"pending": false})),
                Err(e) => bad(e),
            }
        }
        "time_prefs" => {
            let mut pol = read_lock(&app.policy).clone();
            let base = pol.clone();
            if let Some(h) = b["hour12"].as_bool() {
                pol.hour12 = h;
            }
            if let Some(f) = b["date_fmt"].as_str() {
                if !matches!(f, "ymd" | "mdy" | "dmy") {
                    return bad("Date format must be ymd, mdy or dmy.");
                }
                pol.date_fmt = f.to_string();
            }
            let r = app.install(&base, pol);
            app.log.note("setting", &format!("{user} changed time display prefs."));
            match r {
                Ok(_) => ok(json!({"pending": false})),
                Err(e) => bad(e),
            }
        }
        "rerun_setup" => {
            if s(&b, "confirm").trim() != "YES" {
                return bad("Type YES to run setup again.");
            }
            let mut w = mutex(&app.wizard);
            *w = crate::wizard::Wizard::default();
            if let Err(e) = crate::wizard::save(&app.dir, &w) { app.log.note("alert", &e); }
            drop(w);
            begin_wizard(app);
            app.log.note("setting", &format!("{user} started setup again."));
            ok(json!({"redirect": "/setup"}))
        }
        _ => bad("Unknown setting."),
    }
}
