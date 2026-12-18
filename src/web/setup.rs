use super::*;

pub(super) fn setup_info(app: &App, req: &Req) -> Resp {
    let here = net::port_of(&req.ip);
    let ports: Vec<Value> = net::ports()
        .into_iter()
        .map(|p| {
            let (blinking, no_blink) = app.anyport.blink_state(&p.name);
            let mut v = json!(p);
            v["here"] = json!(here.as_deref() == Some(p.name.as_str()));
            v["blinking"] = json!(blinking);
            v["no_blink"] = json!(no_blink);
            v
        })
        .collect();
    let wan_guess = ports.iter().find(|p| p["default_route"] == true).or_else(|| ports.iter().find(|p| p["leased"].as_array().is_some_and(|l| !l.is_empty()))).and_then(|p| p["name"].as_str());
    let wizard = wizard_json(app);
    ok(json!({
        "ports": ports,
        "here": here,
        "client_ip": req.ip,
        "local": req.local,
        "wan_guess": wan_guess,
        "fallback_addr": app.anyport.fallback_addr().to_string(),
        "last_try": crate::anyport::SETUP_ADDR.to_string(),
        "name": crate::mdns::NAME,
        "wizard": wizard,
        "hostname": std::fs::read_to_string("/etc/hostname").unwrap_or_default().trim(),
        "port": req.local_port,
    }))
}

pub(super) fn setup_state(app: &App, req: &Req) -> Resp {
    let b = body(req);
    let mut w = mutex(&app.wizard);
    if w.applied.is_some() {
        return bad("The new layout is waiting for its confirm. Wait for it, or for it to be undone.");
    }
    if b["user"].is_string() {
        let u = s(&b, "user");
        if let Err(e) = auth::check_name(&u) {
            return bad(e);
        }
        w.user = u;
    }
    if let Some(pw) = b["password"].as_str().filter(|p| !p.is_empty()) {
        if let Err(e) = auth::check_password(pw) {
            return bad(e);
        }
        match auth::hash(pw) {
            Ok(h) => w.pw_hash = h,
            Err(e) => return bad(e),
        }
    }
    if let Some(l) = lan_list(&b["lan"]) {
        w.lan = l;
    }
    if b["wan"].is_string() {
        w.wan = s(&b, "wan");
    }
    if let Some(p) = b["admin_port"].as_u64().or_else(|| s(&b, "admin_port").parse().ok()) {
        if let Some(e) = port_problem(p, req.local_port) {
            return bad(e);
        }
        w.admin_port = p as u16;
    }
    if let Some(on) = b["safety"].as_bool() {
        w.safety = if on { "on" } else { "off" }.into();
    }
    if b["safety_hosts"].is_string() {
        w.safety_hosts = s(&b, "safety_hosts");
    }
    if b["new_devices"].is_string() {
        w.new_devices = s(&b, "new_devices");
    }
    if b["placement"].is_string() {
        let p = s(&b, "placement");
        if crate::presets::Placement::parse(&p).is_none() {
            return bad("Pick Between Internet And Switch, or Between Router And Switch.");
        }
        w.placement = p;
    }
    let step = s(&b, "step");
    if STEPS.contains(&step.as_str()) {
        w.step = step;
        w.note.clear();
    }
    if let Err(e) = crate::wizard::save(&app.dir, &w) {
        return bad(e);
    }
    drop(w);
    ok(wizard_json(app))
}

pub(super) fn setup_blink(app: &App, req: &Req) -> Resp {
    let name = s(&body(req), "port");
    if net::port(&name).is_none() {
        return bad("No such port.");
    }
    match app.anyport.blink(&name) {
        Ok(_) => ok(json!({"ok": true})),
        Err(e) => bad(e),
    }
}

pub(super) fn setup_apply(app: &Arc<App>, req: &Req) -> Resp {
    let _step = mutex(&app.setup_step);
    let w = mutex(&app.wizard).clone();
    if w.applied.is_some() {
        return bad("Already applied, waiting for the confirm.");
    }
    let first = !app.auth.has_users();
    if first && (w.user.is_empty() || w.pw_hash.is_empty()) {
        return bad("Go back to Admin and set a user name and password.");
    }
    let form = json!({ "lan": w.lan, "wan": w.wan, "safety": w.safety != "off", "safety_hosts": w.safety_hosts, "admin_port": w.admin_port, "placement": if w.placement.is_empty() { "router_switch".into() } else { w.placement.clone() } });
    let old = read_lock(&app.cfg).clone();
    let cfg = match build_cfg(&form, old.as_ref()) {
        Ok(c) => c,
        Err(e) => return bad(e),
    };
    if cfg.lan.iter().chain([&cfg.wan]).any(|p| net::port(p).is_none()) {
        return bad("Pick ports this gateway has.");
    }
    let mut pol = read_lock(&app.policy).clone();
    pol.new_devices = serde_json::from_value(json!(w.new_devices)).unwrap_or(pol.new_devices);
    let old_text = std::fs::read_to_string(&app.conf_path).ok();
    if first {
        mutex(&app.wizard).created_user = w.user.clone();
        if let Err(e) = app.auth.add_hashed(&w.user, &w.pw_hash) {
            mutex(&app.wizard).created_user.clear();
            return bad(e);
        }
        app.log.note("setting", &format!("Admin {} created from {}.", w.user, req.ip));
    }
    match app.change(Some(cfg.clone()), pol, &format!("setup: LAN {}, WAN {}, settings port {}", cfg.lan.join(", "), cfg.wan, cfg.admin_port)) {
        Ok(secs) => {
            let mut w = mutex(&app.wizard);
            w.applied = Some(crate::wizard::Applied { at: now(), secs });
            w.old_cfg = old_text;
            w.step = "Apply".into();
            w.note.clear();
            if first {
                w.created_user = w.user.clone();
            }
            if let Err(e) = crate::wizard::save(&app.dir, &w) { app.log.note("alert", &e); }
            drop(w);
            if !crate::bridge::exists() {
                crate::bridge::mark_pending(&app.dir);
            }
            let members: Vec<String> = std::iter::once(cfg.wan.clone()).chain(cfg.lan.iter().cloned()).collect();
            let had_fallback = app.anyport.serving_fallback(&members);
            if let Err(e) = crate::bridge::up(&app.dir, &cfg.wan, &cfg.lan, &app.anyport.ours()) {
                app.undo_now();
                return bad(format!("Couldn't build the bridge, so setup is being undone: {e}"));
            }
            app.anyport.bridged(&members, had_fallback);
            app.log.note("setting", &format!("Bridge {} built: {} toward the router, {} toward your devices.", crate::bridge::NAME, cfg.wan, cfg.lan.join(", ")));
            if let Some(p) = mutex(&app.pending).as_ref().and_then(|p| p.new_port) {
                spawn_listener(app, p);
            }
            ok(json!({ "pending": true, "secs": secs, "port": cfg.admin_port }))
        }
        Err(e) => {
            if first {
                let _ = app.auth.remove_last(&w.user);
                mutex(&app.wizard).created_user.clear();
            }
            bad(e)
        }
    }
}

pub(super) fn setup_confirm(app: &Arc<App>, req: &Req) -> Resp {
    let _step = mutex(&app.setup_step);
    let w = mutex(&app.wizard).clone();
    if w.applied.is_none() {
        let done = !w.active && !app.needs_setup();
        return ok(json!({ "kept": done, "applied": false, "wizard": if done { Value::Null } else { wizard_json(app) } }));
    }
    let Some(cfg) = read_lock(&app.cfg).clone() else { return bad("No settings to confirm.") };
    let here = net::port_of(&req.ip);
    let left = mutex(&app.pending).as_ref().map(|p| p.deadline.saturating_duration_since(std::time::Instant::now()).as_secs()).unwrap_or(0);
    let through = here.as_deref().is_none_or(|p| p == crate::bridge::NAME || p == cfg.wan || cfg.lan.iter().any(|l| l == p));
    if !crate::bridge::exists() || !through {
        return ok(json!({ "kept": false, "applied": true, "here": here, "lan": cfg.lan, "left": left }));
    }
    let here = here.unwrap_or_else(|| crate::bridge::NAME.to_string());
    if app.pending_port().is_some_and(|np| np != req.local_port) || !app.confirm_pending(&req.ip) {
        return ok(json!({ "kept": false, "applied": true, "here": here, "lan": cfg.lan, "left": 0 }));
    }
    let mut w = mutex(&app.wizard);
    *w = crate::wizard::Wizard { step: "Done".into(), ..Default::default() };
    if let Err(e) = crate::wizard::save(&app.dir, &w) { app.log.note("alert", &e); }
    drop(w);
    let local = req.local.parse().ok();
    let br = crate::bridge::NAME.to_string();
    let leased = app.anyport.owned().leases.contains_key(&br) || net::bridge_port().is_some_and(|p| p.ips.iter().any(|c| !c.starts_with("169.254.") && !crate::anyport::is_fallback_cidr(c) && c.contains('.')));
    if !leased {
        app.log.note("setting", &format!("The bridge has no address from the router yet, so {} stays on it for now.", app.anyport.fallback_addr()));
    }
    let setup_addr = local.is_some_and(|l| l == crate::anyport::SETUP_ADDR || crate::dhcp::is_fallback(l));
    let keep: Vec<String> = if leased && !setup_addr { vec![] } else { vec![br.clone()] };
    app.anyport.finish(&keep, &br, local.map(|l| (br.clone(), l)));
    app.anyport.resume();
    app.log.note("setting", &format!("Setup confirmed from {} on {here}.", req.ip));
    ok(json!({ "kept": true, "here": here, "port": cfg.admin_port, "ip_mode": if cfg.fixed.is_some() { "fixed" } else { "dhcp" }, "kept_setup_addr": app.anyport.owned().setup.contains(&br) || local.is_some_and(crate::dhcp::is_fallback) }))
}
