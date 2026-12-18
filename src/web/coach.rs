use super::*;

pub(super) fn coach_get(app: &App, user: &str) -> Value {
    let pol = read_lock(&app.policy).clone();
    let cfg = read_lock(&app.cfg).clone();
    let admin_from_wan = cfg.as_ref().map(|c| c.admin_from_wan).unwrap_or(true);
    json!({
        "status": status(app, user),
        "questions": crate::presets::coach_questions(&pol, admin_from_wan),
        "suggestions": crate::presets::coach_suggestions(&pol, admin_from_wan, &json!({})).into_iter().filter(|s| !pol.coach_dismissed.iter().any(|d| d == &s.id)).collect::<Vec<_>>(),
        "preset_chip": crate::presets::chip(&pol),
        "mode": pol.mode,
        "dismissed": pol.coach_dismissed.clone(),
        "placement": cfg.as_ref().map(|c| json!({
            "id": c.placement.conf_value(),
            "label": c.placement.label(),
            "plain": c.placement.plain(),
            "can_see": c.placement.can_see(),
            "cannot_see": c.placement.cannot_see(),
        })),
    })
}

pub(super) fn coach_post(app: &Arc<App>, req: &Req) -> Resp {
    let b = body(req);
    let pol = read_lock(&app.policy).clone();
    let cfg = read_lock(&app.cfg).clone();
    let admin_from_wan = cfg.as_ref().map(|c| c.admin_from_wan).unwrap_or(true);
    let answers = b.get("answers").cloned().unwrap_or(json!({}));
    if let Some(id) = b["dismiss"].as_str() {
        let mut live = write_lock(&app.policy);
        if !live.coach_dismissed.iter().any(|d| d == id) {
            live.coach_dismissed.push(id.into());
        }
        return match live.save(&app.policy_path()) {
            Ok(()) => ok(json!({ "ok": true })),
            Err(e) => bad(e),
        };
    }
    if let Some(id) = b["accept"].as_str() {
        let suggestions = crate::presets::coach_suggestions(&pol, admin_from_wan, &answers);
        let Some(s) = suggestions.into_iter().find(|s| s.id == id) else {
            return bad("That suggestion is no longer available.");
        };
        let patch = s.patch;
        let mut pol = pol;
        let what = vec![format!("Best Practices: {}", s.title)];
        let mut cfg_patch = None;
        if let Some(raw) = patch.get("preset").and_then(|v| v.as_str()) {
            if let Some(p) = crate::presets::Preset::parse(raw) {
                p.apply(&mut pol);
                if p.bundle().prefer_admin_lan {
                    if let Some(mut c) = cfg.clone() {
                        if admin_goes_lan(Some(&c), pol.admin_keep_both, true) {
                            c.admin_from_wan = false;
                            cfg_patch = Some(c);
                        }
                    }
                }
            }
        }
        if let Some(t) = patch.get("threats").and_then(|v| v.as_bool()) { pol.threats = t; }
        if let Some(t) = patch.get("telemetry_all").and_then(|v| v.as_bool()) { pol.telemetry_all = t; }
        if let Some(t) = patch.get("block_dot").and_then(|v| v.as_bool()) { pol.block_dot = t; }
        if let Some(t) = patch.get("block_ipv6").and_then(|v| v.as_bool()) { pol.block_ipv6 = t; }
        else if let Some(through) = patch.get("ipv6_enabled").and_then(|v| v.as_bool()) { pol.block_ipv6 = !through; }
        if let Some(t) = patch.get("white_expiry").and_then(|v| v.as_bool()) { pol.white_expiry = t; }
        if let Some(t) = patch.get("block_vpn").and_then(|v| v.as_bool()) { pol.block_vpn = t; }
        if let Some(t) = patch.get("strict_outbound").and_then(|v| v.as_bool()) { pol.strict_outbound = t; pol.sync_strict(); }
        if let Some(t) = patch.get("dns_proxy").and_then(|v| v.as_bool()) { pol.dns_proxy = t; }
        if let Some(t) = patch.get("sticky_identity").and_then(|v| v.as_bool()) { pol.sticky_identity = t; }
        if let Some(t) = patch.get("deep_detect").and_then(|v| v.as_bool()) { pol.deep_detect = t; }
        if patch.get("peer_filter").and_then(|v| v.as_bool()) == Some(true) {
            return bad("Device-To-Device Filter is not available for your placement.");
        }
        pol.coach_dismissed.retain(|d| d != id);
        if patch.get("rdp_off").and_then(|v| v.as_bool()) == Some(true) {
            if let Some(p) = pol.inbound.iter_mut().find(|i| i.mac.is_empty() && i.proto == "tcp" && i.port == 3389) {
                p.on = false;
            }
        }
        if patch.get("admin_from").and_then(|v| v.as_str()) == Some("lan") {
            if let Some(mut c) = cfg.or(cfg_patch.clone()) {
                c.admin_from_wan = false;
                cfg_patch = Some(c);
            }
        }
        let lists_needed = pol.telemetry_all || pol.threats;
        let r = app.change(cfg_patch, pol, &what.join(", "));
        if r.is_ok() && lists_needed {
            let a = app.clone();
            std::thread::spawn(move || { a.update_feeds(); a.refresh_rules(); });
        }
        return done(r);
    }
    ok(json!({
        "suggestions": crate::presets::coach_suggestions(&pol, admin_from_wan, &answers).into_iter().filter(|s| !pol.coach_dismissed.iter().any(|d| d == &s.id)).collect::<Vec<_>>(),
    }))
}

pub(super) fn list_change(app: &App, req: &Req, who: &crate::auth::Who) -> Resp {
    let b = body(req);
    let which = s(&b, "list");
    if which != "white" && which != "black" {
        return bad("Unknown list.");
    }
    let mut pol = read_lock(&app.policy).clone();
    let other_name = if which == "white" { "Black list" } else { "White list" };
    
    let what = if b["add"].is_string() {
        let mut added = Vec::new();
        let mut moved: Vec<String> = Vec::new();
        for raw in s(&b, "add").split(['\n', ',', ' ']).filter(|x| !x.trim().is_empty()) {
            let e = match parse_entry(raw) {
                Ok(Entry::Net(n)) => n,
                Ok(Entry::Site(s)) => s,
                Ok(Entry::Port(..)) => return bad("Ports go on a device's own lists, not here."),
                Err(e) => return bad(e),
            };
            let (list, other) = if which == "white" { (&mut pol.white, &mut pol.black) } else { (&mut pol.black, &mut pol.white) };
            if other.contains(&e) {
                other.retain(|x| x != &e);
                moved.push(e.clone());
            }
            if !list.contains(&e) {
                list.push(e.clone());
                added.push(e);
            }
        }
        if which == "white" {
            for e in &added {
                pol.white_until.remove(e);
            }
        }
        for e in &added {
            app.warm(e);
        }
        if added.is_empty() {
            return bad("Already on the list.");
        }
        let other_perm = if which == "white" { "block_list" } else { "allow_list" };
        if !moved.is_empty() && !who.can(other_perm) {
            return resp(403, "application/json", json!({"error": format!("{} is on the {other_name}, and this user can't change that list.", moved.join(", "))}).to_string());
        }
        let off = if moved.is_empty() { String::new() } else { format!(", took {} off the {other_name}", moved.join(", ")) };
        format!("added {} to the {}{off}", added.join(", "), if which == "white" { "White list" } else { "Black list" })
    } else if b["remove"].is_string() {
        let e = s(&b, "remove");
        let list = if which == "white" { &mut pol.white } else { &mut pol.black };
        list.retain(|x| x != &e);
        if which == "white" {
            pol.white_until.remove(&e);
        }
        format!("removed {e} from the {}", if which == "white" { "White list" } else { "Black list" })
    } else {
        return bad("Nothing to change.");
    };
    let r = app.change(None, pol, &what);
    if r.is_ok() && b["add"].is_string() {
        for raw in s(&b, "add").split(['\n', ',', ' ']).filter(|x| !x.trim().is_empty()) {
            app.log.clear_quiet_remote(raw.trim());
        }
    }
    done(r)
}
