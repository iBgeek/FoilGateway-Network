use super::*;

pub fn stamp(t: i64) -> String {
    let days = t.div_euclid(86400);
    let sec = t.rem_euclid(86400);
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}", sec / 3600, sec / 60 % 60, sec % 60)
}

pub(super) fn parse_hosts(v: &Value) -> Result<Vec<String>, String> {
    let list: Vec<String> = match v {
        Value::Array(a) => a.iter().filter_map(|x| x.as_str()).map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect(),
        Value::String(t) => t.split([',', ' ', '\n']).map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect(),
        _ => vec![],
    };
    for h in &list {
        h.parse::<std::net::IpAddr>().map_err(|_| format!("{h} isn't an address like 10.10.10.42 or 2001:db8::42"))?;
    }
    Ok(list)
}

pub(super) fn lan_list(v: &Value) -> Option<Vec<String>> {
    match v {
        Value::Array(a) => Some(a.iter().filter_map(|x| x.as_str()).map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()),
        Value::String(t) => Some(t.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()),
        _ => None,
    }
}

pub(super) fn build_cfg(b: &Value, old: Option<&Config>) -> Result<Config, String> {
    let lan = lan_list(&b["lan"]).or(old.map(|c| c.lan.clone())).unwrap_or_default();
    let wan = if b["wan"].is_string() { s(b, "wan") } else { old.map(|c| c.wan.clone()).unwrap_or_default() };
    if lan.is_empty() {
        return Err("Pick at least one LAN port.".into());
    }
    if lan.contains(&wan) {
        return Err("A port can't be WAN and LAN at once.".into());
    }
    let safety = b["safety"].as_bool().or(old.map(|c| c.safety)).unwrap_or(true);
    let hosts = if b.get("safety_hosts").is_some() { parse_hosts(&b["safety_hosts"])? } else { old.map(|c| c.safety_hosts.iter().map(|h| h.to_string()).collect()).unwrap_or_default() };
    let port = b["admin_port"].as_u64().or_else(|| s(b, "admin_port").parse().ok()).unwrap_or(old.map(|c| c.admin_port as u64).unwrap_or(8443));
    let extra: Vec<String> = old.map(|c| c.safety_ports.iter().filter(|p| **p != 22 && **p != c.admin_port).map(|p| p.to_string()).collect()).unwrap_or_default();
    let rollback = old.map(|c| c.rollback_secs).or_else(|| std::env::var("FOILGW_ROLLBACK_SECS").ok().and_then(|v| v.parse().ok())).unwrap_or(180);
    let placement = match b["placement"].as_str() {
        Some(v) => crate::presets::Placement::parse(v).ok_or_else(|| format!("placement: expected internet_switch or router_switch, got {v}"))?,
        None => old.map(|c| c.placement).unwrap_or_default(),
    };
    let internet = placement == crate::presets::Placement::InternetSwitch;
    let from = match b["admin_from"].as_str() {
        Some("lan") => "lan",
        Some(_) => "both",
        None if internet && old.map_or(true, |c| c.placement != placement) => "lan",
        None => old.map(|c| if c.admin_from_wan { "both" } else { "lan" }).unwrap_or("both"),
    };
    let text = format!(
        "lan={}\nwan={wan}\nsafety={}\nsafety_hosts={}\nsafety_ports={}\nadmin_port={port}\nadmin_from={from}\nrollback_secs={rollback}\nplacement={}\n",
        lan.join(","),
        if safety { "on" } else { "off" },
        hosts.join(","),
        extra.join(","),
        placement.conf_value(),
    );
    let mut c = Config::parse(&text).map_err(|e| match e.as_str() {
        "safety is on but safety_hosts is empty" => String::from("Add at least one computer that always keeps access, or turn safety off."),
        _ => e,
    })?;
    c.fixed = old.and_then(|o| o.fixed.clone());
    c.kept = old.map(|o| o.kept.clone()).unwrap_or_default();
    if let Some(o) = old {
        c.mode = o.mode;
        c.wan2 = o.wan2.clone();
    }
    if b["wan2"].is_string() {
        c.wan2 = s(b, "wan2");
        if !c.wan2.is_empty() && (c.wan2 == c.wan || c.lan.contains(&c.wan2)) {
            return Err("WAN 2 must be a port that isn't WAN or LAN.".into());
        }
    }
    c.ssh_from_wan = match (b["ssh_from_wan"].as_bool(), b["ssh_from"].as_str()) {
        (Some(on), _) => Some(on),
        (None, Some(v)) => Some(v == "both"),
        (None, None) => old.and_then(|o| o.ssh_from_wan),
    };
    Ok(c)
}

pub(super) fn prefix_of(mask: &str) -> Option<u8> {
    let m = mask.trim().trim_start_matches('/');
    if let Ok(n) = m.parse::<u8>() {
        return (1..=32).contains(&n).then_some(n);
    }
    let bits = u32::from(m.parse::<std::net::Ipv4Addr>().ok()?);
    let n = bits.leading_ones();
    (n >= 1 && bits.checked_shl(n).unwrap_or(0) == 0).then_some(n as u8)
}

pub(super) fn fixed_from(b: &Value) -> Result<crate::config::Fixed, String> {
    let ip: std::net::Ipv4Addr = s(b, "ip").trim().parse().map_err(|_| "The address should look like 10.10.10.5.".to_string())?;
    let prefix = prefix_of(&s(b, "mask")).ok_or("The mask should look like 255.255.255.0.")?;
    let net = |a: std::net::Ipv4Addr| u32::from(a) & (u32::MAX << (32 - prefix as u32));
    let gateway = match s(b, "gateway").trim() {
        "" => return Err("A fixed address needs a gateway (your router's address, like 10.10.10.1).".into()),
        g => {
            let g: std::net::Ipv4Addr = g.parse().map_err(|_| "The gateway should look like 10.10.10.1.".to_string())?;
            if net(g) != net(ip) {
                return Err(format!("The gateway {g} isn't on the same network as {ip}/{prefix}."));
            }
            Some(g)
        }
    };
    if gateway == Some(ip) {
        return Err("The gateway can't be the gateway's own address.".into());
    }
    let mut dns = Vec::new();
    for d in s(b, "dns").split([',', ' ']).map(str::trim).filter(|d| !d.is_empty()) {
        dns.push(d.parse().map_err(|_| format!("{d} isn't a DNS server address."))?);
    }
    Ok(crate::config::Fixed { ip, prefix, gateway, dns })
}

pub(super) const STEPS: [&str; 8] = ["Welcome", "Admin", "Mode", "Ports", "Settings port", "Safety", "Review", "Apply"];

pub(super) fn setup_open(app: &App) -> bool {
    !app.auth.has_users() || {
        let w = mutex(&app.wizard);
        w.active && !w.created_user.is_empty()
    }
}

fn fill_wizard(app: &App, w: &mut crate::wizard::Wizard) {
    let cfg = read_lock(&app.cfg).clone();
    w.active = true;
    w.step = if app.auth.has_users() { "Mode".into() } else { "Welcome".into() };
    w.safety = cfg.as_ref().map(|c| if c.safety { "on" } else { "off" }).unwrap_or("on").into();
    w.admin_port = cfg.as_ref().map(|c| c.admin_port).unwrap_or(8443);
    w.lan = cfg.as_ref().map(|c| c.lan.clone()).unwrap_or_default();
    w.wan = cfg.as_ref().map(|c| c.wan.clone()).unwrap_or_default();
    w.safety_hosts = cfg.as_ref().map(|c| c.safety_hosts.iter().map(|h| h.to_string()).collect::<Vec<_>>().join(", ")).unwrap_or_default();
    w.new_devices = serde_json::to_value(read_lock(&app.policy).new_devices).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default();
    if w.placement.is_empty() {
        w.placement = cfg.as_ref().map(|c| c.placement.conf_value().to_string()).unwrap_or_else(|| "router_switch".into());
    }
    if let Err(e) = crate::wizard::save(&app.dir, w) { app.log.note("alert", &e); }
}

pub(super) fn begin_wizard(app: &App) {
    let mut w = mutex(&app.wizard);
    fill_wizard(app, &mut w);
}

pub(super) fn wizard_json(app: &App) -> Value {
    let mut w = mutex(&app.wizard);
    let unset = !app.auth.has_users() || read_lock(&app.cfg).is_none();
    if (!w.active && unset) || (w.active && w.step.is_empty()) {
        fill_wizard(app, &mut w);
    }
    let left = mutex(&app.pending).as_ref().map(|p| p.deadline.saturating_duration_since(std::time::Instant::now()).as_secs());
    let placement = if w.placement.is_empty() { "router_switch".into() } else { w.placement.clone() };
    json!({
        "step": w.step, "user": w.user, "has_password": !w.pw_hash.is_empty(), "lan": w.lan, "wan": w.wan,
        "admin_port": w.admin_port, "safety": w.safety != "off", "safety_hosts": w.safety_hosts, "new_devices": w.new_devices,
        "placement": placement,
        "applied": w.applied.as_ref().map(|a| json!({"secs": a.secs, "left": left.unwrap_or(0)})), "note": w.note,
        "first": !app.auth.has_users() || !w.created_user.is_empty(),
    })
}
