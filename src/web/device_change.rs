use super::*;

pub(super) fn ports_change(app: &Arc<App>, req: &Req, user: &str) -> Resp {
    let b = body(req);
    let proto = s(&b, "proto").to_ascii_lowercase();
    if proto != "tcp" && proto != "udp" {
        return bad("Pick TCP or UDP.");
    }
    let Some(port) = b["port"].as_u64().or_else(|| s(&b, "port").trim().parse().ok()).filter(|p| (1..=65535).contains(p)).map(|p| p as u16) else { return bad("A port is a number from 1 to 65535.") };
    let mac = s(&b, "mac");
    let mut pol = read_lock(&app.policy).clone();
    let base = pol.clone();
    if !mac.is_empty() && !pol.devices.contains_key(&mac) {
        return bad("No such device.");
    }
    let who = if mac.is_empty() { "every device".to_string() } else { pol.devices.get(&mac).map(|d| App::device_label(d, &mac)).unwrap_or_default() };
    let label = port_label(&proto, port);
    let global = pol.inbound.iter().find(|i| i.same(&proto, port, "")).cloned();
    let what = match s(&b, "action").as_str() {
        "add" => {
            if pol.inbound.iter().any(|i| i.same(&proto, port, &mac) && (mac.is_empty() || i.is_own())) {
                return bad("That port is on the list already.");
            }
            pol.inbound.retain(|i| !i.same(&proto, port, &mac));
            let mut e = crate::policy::InPort { proto: proto.clone(), port, mac: mac.clone(), custom: true, own: !mac.is_empty(), ..Default::default() };
            let choice = s(&b, "choice");
            if !e.set_choice(if choice.is_empty() { "allow" } else { &choice }) {
                return bad("Unknown choice.");
            }
            let shown = choice_name(e.choice());
            pol.inbound.push(e);
            format!("{label} added for {who} as {shown} by {user}")
        }
        "remove" => {
            let before = pol.inbound.len();
            pol.inbound.retain(|i| !i.same(&proto, port, &mac));
            if pol.inbound.len() == before {
                return bad("That port isn't on the list.");
            }
            format!("{label} for {who} taken off the list by {user}")
        }
        "seen" => {
            pol.inbound.iter_mut().filter(|i| i.same(&proto, port, &mac)).for_each(|i| i.new = false);
            app.install(&base, pol).ok();
            return ok(json!({"ok": true}));
        }
        "choice" => {
            let choice = s(&b, "choice");
            if mac.is_empty() && choice == "global" {
                return bad("Same as global is for one device.");
            }
            if choice != "global" && !crate::policy::CHOICES.contains(&choice.as_str()) {
                return bad("Unknown choice.");
            }
            if !pol.inbound.iter().any(|i| i.same(&proto, port, &mac)) {
                pol.inbound.push(crate::policy::InPort { proto: proto.clone(), port, mac: mac.clone(), custom: true, ..Default::default() });
            }
            let Some(i) = pol.inbound.iter_mut().find(|i| i.same(&proto, port, &mac)) else { return bad("Port entry missing."); };
            i.new = false;
            if choice == "global" {
                i.own = false;
                i.custom = false;
                i.follow = global.is_some();
                let (on, lan_off) = global.as_ref().map(|g| (g.on, g.lan_off)).unwrap_or((false, false));
                (i.on, i.lan_off) = (on, lan_off);
            } else {
                i.set_choice(&choice);
                if !mac.is_empty() {
                    i.own = true;
                    i.follow = false;
                }
            }
            if mac.is_empty() {
                let (on, lan_off) = (pol.inbound.iter().find(|i| i.same(&proto, port, "")).map(|g| (g.on, g.lan_off))).unwrap_or_default();
                for d in pol.inbound.iter_mut().filter(|i| !i.mac.is_empty() && i.proto == proto && i.port == port && !i.is_own()) {
                    (d.on, d.lan_off, d.follow) = (on, lan_off, true);
                }
            }
            let note = if !mac.is_empty() && choice != "global" && global.is_some() { " (used instead of the setting for all devices)" } else { "" };
            format!("{label} set to {} for {who} by {user}{note}", choice_name(&choice))
        }
        _ => {
            let Some(on) = b["on"].as_bool() else { return bad("Say on or off.") };
            let Some(i) = pol.inbound.iter_mut().find(|i| i.same(&proto, port, &mac)) else { return bad("That port isn't on the list.") };
            i.on = on;
            i.follow = false;
            i.own = !mac.is_empty();
            i.new = false;
            format!("{label} from the router side {} for {who} by {user}", if on { "opened" } else { "shut" })
        }
    };
    done(app.change(None, pol, &what))
}

pub(super) fn check_list(v: &Value) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for e in v.as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>()).unwrap_or_default() {
        let e = e.trim();
        if e.is_empty() {
            continue;
        }
        let shown = match parse_entry(e)? {
            Entry::Net(n) => n,
            Entry::Site(s) => s,
            Entry::Port(p, n) => format!("{p}/{n}"),
        };
        if !out.contains(&shown) {
            out.push(shown);
        }
    }
    Ok(out)
}

pub(super) fn device_change(app: &App, req: &Req) -> Resp {
    let b = body(req);
    let Some(mac) = normal_mac(&s(&b, "mac")) else { return bad("Unknown device.") };
    let mut pol = read_lock(&app.policy).clone();
    let base = pol.clone();
    if b["forget"].as_bool() == Some(true) {
        let gone = pol.devices.remove(&mac);
        let Some(d) = gone else { return bad("Unknown device.") };
        let label = App::device_label(&d, &mac);
        let r = app.change(None, pol, &format!("forgot {label}"));
        if r.is_ok() {
            app.log.clear_quiet_device(&mac);
        }
        return done(r);
    }
    if !b["vlan_id"].is_null() {
        let Some(id) = b["vlan_id"].as_u64().and_then(|n| u32::try_from(n).ok()) else { return bad("Pick a VLAN.") };
        if id != crate::router::cfg::MAIN_VLAN {
            let caps = crate::router::vlans::mac_vlan_caps();
            if !caps.supported {
                return bad(format!("Per-MAC VLAN assignment isn't supported by this kernel (missing: {}). Tagged 802.1Q VLANs via a managed switch or access point still work.", caps.missing.join(", ")));
            }
        }
        let label = pol.devices.get(&mac).map(|d| App::device_label(d, &mac)).unwrap_or_else(|| mac.clone());
        let mut r = crate::router::cfg::load(&app.dir);
        if let Err(e) = crate::router::vlans::assign(&mut r, &mac, id) {
            return bad(e);
        }
        if let Err(e) = crate::router::cfg::save(&app.dir, &r) {
            return bad(format!("Couldn't save the VLAN: {e}"));
        }
        let wan = read_lock(&app.cfg).as_ref().map(|c| c.wan.clone()).unwrap_or_default();
        app.vlan_tick(&wan);
        app.log.note("setting", &format!("{label} moved to {}.", crate::router::vlans::name_of(&r, id)));
        return ok(json!({ "saved": true }));
    }
    if !b["reserve"].is_null() || !b["qos"].is_null() {
        let (label, seen) = pol.devices.get(&mac).map(|d| (App::device_label(d, &mac), d.ip.clone())).unwrap_or_else(|| (mac.clone(), String::new()));
        return routerapi::device_set(app, &mac, &label, &seen, &b);
    }
    let Some(d) = pol.devices.get_mut(&mac) else { return bad("Unknown device.") };
    let before = d.clone();
    let mut what = Vec::new();
    if b["name"].is_string() {
        let n: String = s(&b, "name").chars().filter(|c| !c.is_control()).take(48).collect();
        what.push(format!("named {} \"{n}\"", App::device_label(d, &mac)));
        d.name = n;
    }
    if let Ok(p) = serde_json::from_value::<DevicePolicy>(b["policy"].clone()) {
        what.push(format!("{} set to {}", App::device_label(d, &mac), p.label()));
        d.policy = p;
        d.new = false;
    }
    if let Some(m) = b["telemetry_mode"].as_str() {
        let (on, off, label) = match m {
            "on" => (true, false, "always blocked"),
            "off" => (false, true, "never blocked"),
            "follow" => (false, false, "following the firewall setting"),
            _ => return bad("telemetry_mode must be on, off or follow"),
        };
        what.push(format!("telemetry {label} for {}", App::device_label(d, &mac)));
        d.telemetry = on;
        d.telemetry_off = off;
    } else if let Some(t) = b["telemetry"].as_bool() {
        what.push(format!("telemetry {} for {}", if t { "blocked" } else { "allowed" }, App::device_label(d, &mac)));
        d.telemetry = t;
        d.telemetry_off = false;
    }
    for (k, label) in [("allow", "allow list"), ("deny", "deny list")] {
        if b[k].is_array() {
            match check_list(&b[k]) {
                Ok(l) => {
                    what.push(format!("{} {label} now {} entries", App::device_label(d, &mac), l.len()));
                    if k == "allow" { d.allow = l } else { d.deny = l }
                }
                Err(e) => return bad(e),
            }
        }
    }
    if b["seen"].as_bool() == Some(true) {
        d.new = false;
        what.push(format!("{} marked as looked at", App::device_label(d, &mac)));
    }
    let mut dns_changed = false;
    if b["dns_lists"].is_array() {
        let label = App::device_label(d, &mac);
        let known: Vec<String> = pol.dns.lists.iter().filter(|l| l.on).map(|l| l.id.clone()).collect();
        let mut want: Vec<String> = b["dns_lists"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).filter(|x| known.iter().any(|k| k == x)).map(String::from).collect()).unwrap_or_default();
        want.sort();
        want.dedup();
        what.push(format!("{label} uses {} of {} DNS blocklists", want.len(), known.len()));
        pol.dns.device_lists.insert(mac.clone(), want);
        dns_changed = true;
    }
    let Some(d) = pol.devices.get_mut(&mac) else { return bad("Unknown device.") };
    let policy_changed = d.policy != before.policy;
    let only_cosmetic = !dns_changed && d.policy == before.policy && d.telemetry == before.telemetry && d.telemetry_off == before.telemetry_off && d.allow == before.allow && d.deny == before.deny;
    let entries: Vec<String> = d.allow.iter().chain(&d.deny).cloned().collect();
    let handled = !d.new;
    if only_cosmetic {
        let r = app.install(&base, pol);
        if handled {
            app.log.handle_device(&mac);
        }
        return match r {
            Ok(_) => ok(json!({"pending": false})),
            Err(e) => bad(e),
        };
    }
    for e in &entries {
        app.warm(e);
    }
    let r = app.change(None, pol, &what.join(", "));
    if r.is_ok() && handled {
        app.log.handle_device(&mac);
    }
    if r.is_ok() && policy_changed {
        app.log.clear_quiet_device(&mac);
    }
    done(r)
}
