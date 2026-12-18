use super::*;

pub(super) fn firewall_change(app: &Arc<App>, req: &Req) -> Resp {
    let b = body(req);
    let mut pol = read_lock(&app.policy).clone();
    let keep_both = b["admin_keep_both"].as_bool().unwrap_or(pol.admin_keep_both);
    if b["preview"].as_bool() == Some(true) {
        let normal_lan = crate::presets::Preset::Normal.bundle().prefer_admin_lan;
        let (mut diff, prefers_lan) = if b["leave_audit"].as_bool() == Some(true) {
            (crate::presets::Preset::Normal.diff(&pol), normal_lan)
        } else if let Some(raw) = b["preset"].as_str() {
            match crate::presets::Preset::parse(raw) {
                Some(p) => (p.diff(&pol), p.bundle().prefer_admin_lan),
                None => return bad("Unknown protection preset."),
            }
        } else if let Ok(m) = serde_json::from_value::<Mode>(b["mode"].clone()) {
            (crate::presets::mode_diff(&pol, m), m == Mode::Normal && normal_lan)
        } else {
            (Vec::new(), false)
        };
        if admin_goes_lan(read_lock(&app.cfg).as_ref(), keep_both, prefers_lan) {
            diff.push(admin_lan_line());
        }
        return ok(json!({ "diff": diff }));
    }
    let mut what = Vec::new();
    let mut cfg_patch: Option<Config> = None;
    if let Some(raw) = b["preset"].as_str() {
        let Some(p) = crate::presets::Preset::parse(raw) else {
            return bad("Unknown protection preset.");
        };
        let diff = p.diff(&pol);
        p.apply(&mut pol);
        what.push(format!("protection preset {}", p.label()));
        if !diff.is_empty() {
            what.push(format!("{} changes", diff.len()));
        }
        if p.bundle().prefer_admin_lan {
            if let Some(mut c) = read_lock(&app.cfg).clone() {
                if admin_goes_lan(Some(&c), keep_both, true) {
                    c.admin_from_wan = false;
                    cfg_patch = Some(c);
                    what.push("settings page answers from LAN devices only".into());
                }
            }
        }
    }
    if b["leave_audit"].as_bool() == Some(true) {
        crate::presets::leave_audit(&mut pol);
        what.push("left Audit; applied Normal".into());
        if let Some(mut c) = read_lock(&app.cfg).clone() {
            if admin_goes_lan(Some(&c), keep_both, crate::presets::Preset::Normal.bundle().prefer_admin_lan) {
                c.admin_from_wan = false;
                cfg_patch = Some(c);
                what.push("settings page answers from LAN devices only".into());
            }
        }
    }
    if let Ok(m) = serde_json::from_value::<Mode>(b["mode"].clone()) {
        match m {
            Mode::Normal => {
                let diff = crate::presets::Preset::Normal.diff(&pol);
                crate::presets::Preset::Normal.apply(&mut pol);
                what.push("protection mode Normal".into());
                if !diff.is_empty() {
                    what.push(format!("{} changes", diff.len()));
                }
                if crate::presets::Preset::Normal.bundle().prefer_admin_lan {
                    if let Some(mut c) = read_lock(&app.cfg).clone() {
                        if admin_goes_lan(Some(&c), keep_both, true) {
                            c.admin_from_wan = false;
                            cfg_patch = Some(c);
                            what.push("settings page answers from LAN devices only".into());
                        }
                    }
                }
            }
            other => {
                what.push(format!("protection mode {}", match other {
                    Mode::LanOnly => "Local Network Only",
                    Mode::BlockAll => "Block Everything",
                    Mode::Audit => "Audit",
                    Mode::Normal => "Normal",
                }));
                pol.mode = other;
            }
        }
    }
    if let Some(t) = b["telemetry_all"].as_bool() {
        what.push(format!("Block All Telemetry {}", if t { "On" } else { "Off" }));
        pol.telemetry_all = t;
    }
    if let Some(t) = b["threats"].as_bool() {
        what.push(format!("Threat Lists {}", if t { "On" } else { "Off" }));
        pol.threats = t;
    }
    if let Some(t) = b["strict_outbound"].as_bool() {
        what.push(format!("Strict Outbound {}", if t { "On" } else { "Off" }));
        pol.strict_outbound = t;
        pol.sync_strict();
    }
    if let Some(t) = b["block_ipv6"].as_bool() {
        what.push(format!("Block IPv6 {}", if t { "On" } else { "Off" }));
        pol.block_ipv6 = t;
    } else if let Some(through) = b["ipv6_enabled"].as_bool() {
        let block = !through;
        what.push(format!("Block IPv6 {}", if block { "On" } else { "Off" }));
        pol.block_ipv6 = block;
    }
    if let Some(t) = b["block_vpn"].as_bool() {
        what.push(format!("Block VPN Ports {}", if t { "On" } else { "Off" }));
        pol.block_vpn = t;
    }
    if let Some(t) = b["block_dot"].as_bool() {
        what.push(format!("Block Encrypted DNS (Port 853) {}", if t { "On" } else { "Off" }));
        pol.block_dot = t;
    }
    if let Some(list) = b["l2_block"].as_array() {
        let mut want: Vec<u16> = Vec::new();
        for v in list {
            match v.as_u64() {
                Some(n) if n <= 0xffff && crate::l2::blockable(n as u16) => want.push(n as u16),
                _ => return bad(format!("{v} is not a frame type that can be blocked.")),
            }
        }
        want.sort_unstable();
        want.dedup();
        let mut old = pol.l2_block.clone();
        old.sort_unstable();
        for t in want.iter().filter(|t| !old.contains(t)) {
            what.push(format!("blocked {}", crate::l2::label(*t)));
        }
        for t in old.iter().filter(|t| !want.contains(t)) {
            what.push(format!("allowed {}", crate::l2::label(*t)));
        }
        pol.l2_block = want;
    }
    if let Some(t) = b["white_expiry"].as_bool() {
        what.push(format!("Whitelist Expiry {}", if t { "On" } else { "Off" }));
        pol.white_expiry = t;
    }
    if let Some(t) = b["dns_proxy"].as_bool() {
        what.push(format!("DNS Proxy {}", if t { "On (does nothing until the DNS Proxy addon is installed)" } else { "Off" }));
        pol.dns_proxy = t;
    }
    if let Some(t) = b["sticky_identity"].as_bool() {
        what.push(format!("Stronger Device Identity {}", if t { "On" } else { "Off" }));
        pol.sticky_identity = t;
    }
    if let Some(t) = b["deep_detect"].as_bool() {
        what.push(format!("Deeper Detection {}", if t { "On" } else { "Off" }));
        pol.deep_detect = t;
    }
    if let Some(t) = b["peer_filter"].as_bool() {
        if t {
            return bad("Device-To-Device Filter is not available for your placement.");
        }
        what.push("Device-To-Device Filter Off".into());
        pol.peer_filter = false;
    }
    if let Some(t) = b["admin_keep_both"].as_bool() {
        pol.admin_keep_both = t;
        what.push(if t { "keep settings reachable from both sides".into() } else { "clear keep-both choice".into() });
    }
    if b["rdp_off"].as_bool() == Some(true) {
        if let Some(p) = pol.inbound.iter_mut().find(|i| i.mac.is_empty() && i.proto == "tcp" && i.port == 3389) {
            p.on = false;
            what.push("Remote Desktop Off".into());
        }
    }
    if let Some(from) = b["admin_from"].as_str() {
        if let Some(mut c) = read_lock(&app.cfg).clone().or(cfg_patch.clone()) {
            c.admin_from_wan = from != "lan";
            cfg_patch = Some(c);
            what.push(format!("settings page answers {}", if from == "lan" { "from LAN devices only" } else { "from both sides" }));
        }
    }
    if let Some(from) = b["ssh_from"].as_str() {
        if from != "lan" && from != "both" {
            return bad("SSH from must be both or lan.");
        }
        if let Some(mut c) = cfg_patch.clone().or(read_lock(&app.cfg).clone()) {
            c.ssh_from_wan = Some(from == "both");
            cfg_patch = Some(c);
            what.push(format!("SSH answers {}", if from == "lan" { "from LAN devices only" } else { "from the internet side too" }));
        }
    }
    if let Ok(p) = serde_json::from_value::<DevicePolicy>(b["new_devices"].clone()) {
        what.push(format!("new devices get {}", p.label()));
        pol.new_devices = p;
    }
    if let Some(list) = b["countries"].as_array() {
        let known = geo::countries();
        let mut cs: Vec<String> = list.iter().filter_map(|x| x.as_str()).filter(|c| known.contains_key(c)).map(String::from).collect();
        cs.sort();
        cs.dedup();
        if what.is_empty() {
            if mutex(&app.pending).is_some() {
                return bad("A change is waiting for Keep. Keep it or let it be undone, then choose the countries again.");
            }
            {
                let mut live = write_lock(&app.policy);
                live.countries = cs;
                if let Err(e) = live.save(&app.policy_path()) {
                    return bad(e);
                }
            }
            app.geo_apply();
            return ok(json!({ "pending": false, "secs": 0, "geo": true }));
        }
        what.push(format!("{} countries blocked", cs.len()));
        pol.countries = cs;
    }
    if what.is_empty() {
        return bad("Nothing to change.");
    }
    let lists_needed = pol.telemetry_all || pol.threats;
    let r = app.change(cfg_patch, pol, &what.join(", "));
    if r.is_ok() && lists_needed {
        let a = app.clone();
        std::thread::spawn(move || {
            a.update_feeds();
            a.refresh_rules();
        });
    }
    done(r)
}
