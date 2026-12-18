use super::*;

pub(super) fn timezones() -> Vec<String> {
    let mut out = Vec::new();
    fn walk(dir: &std::path::Path, base: &str, out: &mut Vec<String>) {
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let full = if base.is_empty() { name.clone() } else { format!("{base}/{name}") };
            if e.path().is_dir() {
                if !["posix", "right", "Etc", "SystemV"].contains(&name.as_str()) {
                    walk(&e.path(), &full, out);
                }
            } else if name.chars().next().is_some_and(|c| c.is_ascii_uppercase()) && full.contains('/') {
                out.push(full);
            }
        }
    }
    walk(std::path::Path::new("/usr/share/zoneinfo"), "", &mut out);
    out.sort();
    out.insert(0, "UTC".into());
    out
}

pub(super) fn users_view(app: &App, user: &str) -> Value {
    let perms: Vec<Value> = crate::auth::PERMS.iter().map(|(id, group, label)| json!({"id": id, "group": group, "label": label})).collect();
    json!({
        "me": user,
        "users": app.auth.list(),
        "sessions": app.auth.sessions().into_iter().map(|(i, u, ip, t)| json!({"id": i, "user": u, "ip": ip, "started": t})).collect::<Vec<_>>(),
        "perms": perms,
        "implies": crate::auth::IMPLIES,
    })
}

pub(super) fn own_password(app: &App, req: &Req, user: &str) -> Result<(), String> {
    let b = body(req);
    let new = b["password"].as_str().unwrap_or("");
    if b["again"].as_str() != Some(new) {
        return Err("The two new passwords don't match.".into());
    }
    app.auth.change_own_password(user, b["current"].as_str().unwrap_or(""), new, &req.ip, &cookie(req))
}

pub(super) fn users_change(app: &Arc<App>, req: &Req, user: &str) -> Resp {
    let b = body(req);
    let name = s(&b, "name");
    let done = |line: String| {
        app.log.note("setting", &format!("{user} {line}."));
        ok(users_view(app, user))
    };
    match s(&b, "action").as_str() {
        "save" => {
            let e = crate::auth::Edit {
                old_name: s(&b, "old_name"),
                name: name.trim().to_string(),
                role: s(&b, "role"),
                perms: b["perms"].as_array().map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect()).unwrap_or_default(),
                web: b["web"].as_bool().unwrap_or(false),
                api: b["api"].as_bool().unwrap_or(false),
                password: b["password"].as_str().unwrap_or("").to_string(),
            };
            match app.auth.edit(&e) {
                Ok(line) => {
                    if !e.password.is_empty() {
                        app.auth.end_sessions(&e.name, &cookie(req));
                    }
                    done(line)
                }
                Err(e) => bad(e),
            }
        }
        "remove" => {
            if name == user {
                return bad("You can't remove the user you're signed in as.");
            }
            match app.auth.remove(&name) {
                Ok(_) => done(format!("removed user {name}")),
                Err(e) => bad(e),
            }
        }
        "new_key" => match app.auth.new_key(&name) {
            Ok(key) => {
                app.log.note("setting", &format!("{user} made a new API key for {name}."));
                let mut v = users_view(app, user);
                v["key"] = json!(key);
                ok(v)
            }
            Err(e) => bad(e),
        },
        "revoke_key" => match app.auth.revoke_key(&name) {
            Ok(_) => done(format!("revoked the API key for {name}")),
            Err(e) => bad(e),
        },
        "password" => match own_password(app, req, user) {
            Ok(_) => done("changed their password".into()),
            Err(e) => bad(e),
        },
        "end_session" => {
            let id = s(&b, "id");
            if id.len() < 8 {
                return bad("Unknown session.");
            }
            app.auth.end_prefix(&id);
            done("signed out a session".into())
        }
        _ => bad("Unknown action."),
    }
}

pub(super) fn settings(app: &App, user: &str) -> Value {
    let mut v = settings_base(app, user);
    v["modules"] = dnsapi::modules(app);
    v["modules"]["router"] = routerapi::module(app);
    v
}

pub(super) fn router_lan_ip(app: &App) -> String {
    let saved = crate::router::cfg::load(&app.dir).lan.lan_ip.to_string();
    let live: Vec<String> = net::bridge_port().map(|p| p.ips).unwrap_or_default().into_iter().map(|i| i.split('/').next().unwrap_or("").to_string()).filter(|i| i.parse::<std::net::Ipv4Addr>().is_ok()).collect();
    if live.iter().any(|i| *i == saved) { saved } else { live.into_iter().next().unwrap_or(saved) }
}

pub(super) fn settings_base(app: &App, user: &str) -> Value {
    let mut v = settings_body(app, user);
    if routerapi::on(app) && v["cfg"].is_object() {
        v["cfg"]["router_lan_ip"] = json!(router_lan_ip(app));
        v["cfg"]["router_dns_ip"] = json!(crate::router::cfg::load(&app.dir).lan.dns_addr().to_string());
        v["cfg"]["address_used"] = json!(false);
        v["cfg"]["wan2"] = json!(read_lock(&app.cfg).as_ref().map(|c| c.wan2.clone()).unwrap_or_default());
    }
    v
}

pub(super) fn settings_body(app: &App, user: &str) -> Value {
    let cfg = read_lock(&app.cfg).clone();
    json!({
        "status": status(app, user),
        "release": crate::release::info(),
        "cfg": cfg.as_ref().map(|c| json!({ "lan": c.lan, "wan": c.wan, "placement": c.placement.conf_value(), "safety": c.safety, "safety_hosts": c.safety_hosts.iter().map(|h| h.to_string()).collect::<Vec<_>>(), "safety_ports": c.safety_ports, "admin_port": c.admin_port, "admin_from": if c.admin_from_wan { "both" } else { "lan" }, "ssh_from": if c.ssh_wan() { "both" } else { "lan" }, "ssh_from_wan": c.ssh_wan(), "rollback_secs": c.rollback_secs,
            "ip_mode": if c.fixed.is_some() { "fixed" } else { "dhcp" },
            "fixed": c.fixed.as_ref().map(|f| json!({ "ip": f.ip.to_string(), "mask": std::net::Ipv4Addr::from(u32::MAX << (32 - f.prefix as u32)).to_string(), "gateway": f.gateway.map(|g| g.to_string()).unwrap_or_default(), "dns": f.dns.iter().map(|d| d.to_string()).collect::<Vec<_>>().join(", ") })) })),
        "bridge_ips": net::bridge_port().map(|p| p.ips).unwrap_or_default(),
        "log_days": read_lock(&app.policy).log_days,
        "log_count": app.log.page("", "", 0, i64::MAX, "old", 0, 1).1,
        "log_oldest": app.log.page("", "", 0, i64::MAX, "old", 0, 1).0.first().map(|r| r.last),
        "ports": net::ports(),
        "geo": geo_state(app),
        "timezone": read_lock(&app.policy).timezone,
        "hour12": read_lock(&app.policy).hour12,
        "date_fmt": read_lock(&app.policy).date_fmt.clone(),
        "timezones": timezones(),
    })
}
