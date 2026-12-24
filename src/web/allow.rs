use super::*;

pub(super) fn allow_change(app: &Arc<App>, req: &Req, who: &crate::auth::Who) -> Resp {
    let user = who.name.as_str();
    let b = body(req);
    let Some(mac) = normal_mac(&s(&b, "mac")) else { return bad("Unknown device.") };
    let reason = s(&b, "reason");
    let remote = s(&b, "remote");
    let proto = s(&b, "proto").to_ascii_lowercase();
    let port = b["port"].as_u64().unwrap_or(0).min(65535) as u16;
    let mut pol = read_lock(&app.policy).clone();
    let Some(d) = pol.devices.get(&mac) else { return bad("Unknown device.") };
    let label = App::device_label(d, &mac);
    let ip_reasons = ["devblock", "devlan", "telemetry", "black", "threat", "country", "strict"];
    let action = allow_action(&pol, &reason, &proto, port);
    if action["allow"].is_null() {
        return bad(action["why"].as_str().unwrap_or("Nothing to allow here."));
    }
    let permanent = b["permanent"].as_bool().unwrap_or(!pol.white_expiry);
    let what = if ip_reasons.contains(&reason.as_str()) {
        let Some(net) = remote.parse::<std::net::IpAddr>().ok().map(|ip| ip.to_string()) else { return bad("That isn't an address.") };
        let until = if permanent || !pol.white_expiry { 0 } else { now() + crate::policy::WHITE_AUTO_SECS };
        let Some(d) = pol.devices.get_mut(&mac) else { return bad("Device not found.") };
        if !d.allow.contains(&net) {
            d.allow.push(net.clone());
        }
        {
            let ip: Option<std::net::IpAddr> = net.parse().ok();
            let seen = mutex(&app.seen);
            let before = d.deny.len();
            d.deny.retain(|e| match crate::policy::parse_entry(e) {
                Ok(crate::policy::Entry::Net(n)) => !ip.is_some_and(|ip| net_has(&n, ip)),
                Ok(crate::policy::Entry::Site(s)) => !seen.of(&s).contains(&net),
                _ => true,
            });
            if d.deny.len() != before && !who.can("block_list") {
                return deny_list_refused(&label);
            }
        }
        if until > 0 {
            d.allow_until.insert(net.clone(), until);
        } else {
            d.allow_until.remove(&net);
        }
        if until > 0 {
            format!("{net} allowed for {label} for 30 days by {user}")
        } else {
            format!("{net} added to the allow list of {label} by {user}")
        }
    } else if reason == "devdeny" {
        let ip: Option<std::net::IpAddr> = remote.parse().ok();
        let seen = mutex(&app.seen);
        let Some(d) = pol.devices.get_mut(&mac) else { return bad("Device not found.") };
        let before = d.deny.len();
        d.deny.retain(|e| match crate::policy::parse_entry(e) {
            Ok(crate::policy::Entry::Port(p, n)) => !(p == proto && n == port),
            Ok(crate::policy::Entry::Net(n)) => !ip.is_some_and(|ip| crate::policy::parse_net(&n).is_some_and(|_| net_has(&n, ip))),
            Ok(crate::policy::Entry::Site(s)) => !seen.of(&s).contains(&remote),
            Err(_) => true,
        });
        if d.deny.len() == before {
            return bad("Nothing on the deny list matches this any more.");
        }
        format!("deny list entry for {remote} taken off {label} by {user}")
    } else {
        if let Some(d) = pol.devices.get_mut(&mac) {
            let before = d.deny.len();
            d.deny.retain(|e| !matches!(crate::policy::parse_entry(e), Ok(crate::policy::Entry::Port(p, n)) if p == proto && n == port));
            if d.deny.len() != before && !who.can("block_list") {
                return deny_list_refused(&label);
            }
        }
        let e = match pol.inbound.iter_mut().find(|i| i.same(&proto, port, &mac)) {
            Some(e) => e,
            None => {
                pol.inbound.push(crate::policy::InPort { proto: proto.clone(), port, mac: mac.clone(), ..Default::default() });
                match pol.inbound.last_mut() {
                    Some(e) => e,
                    None => return bad("Couldn't add port rule."),
                }
            }
        };
        if reason == "wan" {
            e.on = true;
        } else {
            e.lan_off = false;
        }
        (e.own, e.follow, e.custom, e.new) = (true, false, true, false);
        format!("{} {} for {label} by {user}", port_label(&proto, port), if reason == "wan" { "opened from the router side" } else { "allowed from the LAN side" })
    };
    let r = app.change(None, pol, &what);
    if r.is_ok() {
        let reasons: Vec<&str> = if ip_reasons.contains(&reason.as_str()) { ip_reasons.to_vec() } else { vec![reason.as_str()] };
        let (p, n) = if ip_reasons.contains(&reason.as_str()) { ("", 0) } else { (proto.as_str(), port) };
        app.log.handle_audit(&mac, &remote, p, n, &reasons);
        if p.is_empty(){app.log.handle_resolved_alerts(&mac,&remote);}else{app.log.handle_stopped_alerts(&mac,&crate::caplog::Meta{remote:remote.clone(),proto:p.into(),port:n,dir:if reason=="wan"{"in"}else{"out"}.into(),..Default::default()});}
        app.log.handle_surge(&mac);
        if ip_reasons.contains(&reason.as_str()) {
            app.log.clear_quiet_tuple(&mac, &remote, "", 0);
        } else {
            app.log.clear_quiet_tuple(&mac, &remote, &proto, port);
        }
    }
    done(r)
}

pub(super) fn deny_list_refused(label: &str) -> Resp {
    resp(403, "application/json", json!({"error": format!("{label}'s own deny list blocks this, and this user can't change block lists.")}).to_string())
}

pub fn net_has(net: &str, ip: std::net::IpAddr) -> bool {
    let (a, len) = net.split_once('/').unwrap_or((net, ""));
    match (a.parse::<std::net::IpAddr>(), ip) {
        (Ok(std::net::IpAddr::V4(n)), std::net::IpAddr::V4(i)) => {
            let len: u32 = len.parse().unwrap_or(32).min(32);
            let m = if len == 0 { 0 } else { u32::MAX << (32 - len) };
            u32::from(n) & m == u32::from(i) & m
        }
        (Ok(std::net::IpAddr::V6(n)), std::net::IpAddr::V6(i)) => {
            let len: u32 = len.parse().unwrap_or(128).min(128);
            let m = if len == 0 { 0 } else { u128::MAX << (128 - len) };
            u128::from(n) & m == u128::from(i) & m
        }
        _ => false,
    }
}
