use super::{bad, body, done, ok, qs, s, status, Req, Resp};
use crate::app::App;
use crate::dnsmod::server::{paused, Forward, ListCfg, Record};
use crate::dnsmod::service::{State, STARTER};
use crate::dnsmod::upstream::{from_provider, providers, Proto};
use crate::locks::{mutex, read_lock};
use serde_json::{json, Value};
use std::net::{IpAddr, ToSocketAddrs};
use std::sync::Arc;

fn now() -> i64 {
    crate::dnsmod::server::now()
}

fn state_word(app: &App) -> (&'static str, State) {
    let pol = read_lock(&app.policy);
    if !pol.dns_on {
        return ("off", State::Off);
    }
    let st = app.dns.state();
    let w = match &st {
        State::Running if paused(pol.dns.paused_until, now()) => "paused",
        State::Off => "starting",
        x => x.word(),
    };
    (w, st)
}

pub fn modules(app: &App) -> Value {
    let on = read_lock(&app.policy).dns_on;
    let (w, st) = state_word(app);
    let mut dns = json!({ "on": on, "state": w });
    match st {
        State::Conflict(who) => dns["why"] = json!(who),
        State::Error { short, .. } => dns["why"] = json!(short),
        _ => {}
    }
    json!({ "dns": dns })
}

fn service(app: &App) -> Value {
    let (w, st) = state_word(app);
    let pol = read_lock(&app.policy);
    let until = pol.dns.paused_until;
    let t = now();
    let mut v = json!({
        "state": w,
        "via": pol.dns.via,
        "listen": if matches!(st, State::Running) {
            json!(format!("Port 53 on the LAN, {}", if app.dns.v6() { "IPv4 and IPv6" } else { "IPv4" }))
        } else { Value::Null },
        "up_secs": app.dns.up_secs(),
        "paused_minutes": if until > t { json!((until - t + 59) / 60) } else { Value::Null },
        "resumes_at": if until > t { json!(until) } else { Value::Null },
    });
    match st {
        State::Error { title, why, short, fix_href, fix_label } => {
            v["title"] = json!(title);
            v["why"] = json!(why);
            v["short"] = json!(short);
            v["fix_href"] = json!(fix_href);
            v["fix_label"] = json!(fix_label);
        }
        State::Conflict(who) => v["why"] = json!(who),
        _ => {}
    }
    v
}

fn label_for(app: &App, ip: &str, mac: &str) -> String {
    let pol = read_lock(&app.policy);
    if let Some(d) = pol.devices.get(mac) {
        return App::device_label(d, mac);
    }
    if let Some((m, d)) = pol.devices.iter().find(|(_, d)| d.ip == ip) {
        return App::device_label(d, m);
    }
    ip.to_string()
}

fn pct(part: i64, whole: i64) -> Value {
    if whole > 0 { json!(((part as f64) * 100.0 / whole as f64).round() as i64) } else { Value::Null }
}

pub fn overview(app: &Arc<App>, req: &Req, user: &str) -> Resp {
    let t = now();
    let (secs, bars, label) = match qs(req, "range").as_str() {
        "1h" => (3600, 12, "EACH BAR 5 MIN"),
        "7d" => (7 * 86400, 28, "EACH BAR 6 HOURS"),
        "30d" => (30 * 86400, 30, "EACH BAR 1 DAY"),
        _ => (86400, 24, "EACH BAR 1 HOUR"),
    };
    let since = t - secs;
    let q = &app.dns.qlog;
    let (w, _) = state_word(app);
    let s = read_lock(&app.policy).dns.clone();
    let totals = if w == "off" || w == "conflict" {
        Value::Null
    } else {
        let tt = q.totals(since);
        json!({
            "queries": tt.queries,
            "blocked": tt.blocked,
            "cached_pct": pct(tt.cached, tt.queries),
            "avg_ms": if tt.ms_n > 0 { json!(tt.ms_sum / tt.ms_n) } else { Value::Null },
        })
    };
    let chart = if secs <= 3600 { q.chart_fine(since, t, bars) } else { q.chart(since, t, bars) };
    let meta = app.dns.meta();
    let lists = json!({
        "fetched": s.lists.iter().any(|l| meta.get(&l.id).is_some_and(|m| m.fetched_at > 0)),
        "domains": app.dns.unique_domains(&s.lists),
        "on": s.lists.iter().filter(|l| l.on).count(),
    });
    let names = |v: Vec<(String, i64)>| v.into_iter().map(|(n, c)| json!({ "name": n, "n": c })).collect::<Vec<_>>();
    let clients: Vec<Value> = q.top_clients(since, 10).into_iter().map(|(ip, mac, n)| json!({ "label": label_for(app, &ip, &mac), "ip": ip, "n": n })).collect();
    ok(json!({
        "status": status(app, user),
        "service": service(app),
        "totals": totals,
        "cache_on": s.cache_on,
        "lists": lists,
        "chart": chart.into_iter().map(|(a, b)| json!({ "allowed": a, "blocked": b })).collect::<Vec<_>>(),
        "bar_label": label,
        "top_domains": names(q.top_domains(since, false, 10)),
        "top_blocked": names(q.top_domains(since, true, 10)),
        "top_clients": clients,
    }))
}

pub fn log(app: &Arc<App>, req: &Req, user: &str) -> Resp {
    let q = &app.dns.qlog;
    let offset = qs(req, "offset").parse::<i64>().unwrap_or(0).max(0);
    let limit = qs(req, "limit").parse::<i64>().unwrap_or(200).clamp(1, 5000);
    let result = qs(req, "result");
    let result = if ["allowed", "blocked", "cached", "failed", "limited"].contains(&result.as_str()) { result } else { String::new() };
    let (rows, total) = q.rows_paged(&qs(req, "q"), &qs(req, "device"), &result, offset, limit);
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|r| json!({ "t": r.t, "device": label_for(app, &r.ip, &r.mac), "domain": r.domain, "type": r.qtype, "result": r.result, "why": r.why, "ms": r.ms }))
        .collect();
    let devices: Vec<Value> = q.ips().into_iter().map(|(ip, mac)| json!({ "id": ip, "label": label_for(app, &ip, &mac) })).collect();
    let t = now();
    let off = app.tz_offset();
    let midnight = (t + off).div_euclid(86400) * 86400 - off;
    let keep = read_lock(&app.policy).dns.keep_days;
    ok(json!({ "status": status(app, user), "rows": rows, "devices": devices, "total": total, "offset": offset, "limit": limit, "total_today": q.totals(midnight).queries, "keep_days": keep }))
}

pub(crate) fn change(app: &App, what: &str, f: impl FnOnce(&mut crate::policy::Policy) -> Result<(), String>) -> Result<u64, String> {
    let mut pol = read_lock(&app.policy).clone();
    f(&mut pol)?;
    app.change(None, pol, what)
}

pub fn lists(app: &Arc<App>, user: &str) -> Resp {
    let (s, hour12) = {
        let p = read_lock(&app.policy);
        (p.dns.clone(), p.hour12)
    };
    let meta = app.dns.meta();
    let prog = mutex(&app.dns.progress).clone();
    let rows: Vec<Value> = s
        .lists
        .iter()
        .map(|l| {
            let m = meta.get(&l.id).cloned().unwrap_or_default();
            let p = prog.iter().find(|(id, _)| id == &l.id);
            json!({
                "id": l.id, "name": l.name, "url": l.url, "on": l.on,
                "domains": m.domains,
                "fetched_at": if m.fetched_at > 0 { json!(m.fetched_at) } else { Value::Null },
                "updating": p.is_some(),
                "progress": p.map(|x| x.1).unwrap_or(0),
                "error": if m.error.is_empty() { Value::Null } else { json!(m.error) },
                "failed_at": if m.failed_at > 0 { json!(m.failed_at) } else { Value::Null },
                "last_good_at": if m.last_good_at > 0 { json!(m.last_good_at) } else { Value::Null },
            })
        })
        .collect();
    let h = crate::dnsmod::service::UPDATE_HOUR;
    let update_time = if hour12 { format!("{}:00 {}", if h % 12 == 0 { 12 } else { h % 12 }, if h < 12 { "AM" } else { "PM" }) } else { format!("{h:02}:00") };
    ok(json!({
        "status": status(app, user),
        "lists": rows,
        "update_time": update_time,
        "unique_domains": app.dns.unique_domains(&s.lists),
        "updating_index": if prog.is_empty() { Value::Null } else { json!(1) },
    }))
}

fn list_id(name: &str, taken: &[ListCfg]) -> String {
    let base: String = name.to_ascii_lowercase().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
    let base: String = base.split('-').filter(|x| !x.is_empty()).collect::<Vec<_>>().join("-");
    let base = if base.is_empty() { "list".to_string() } else { base.chars().take(40).collect() };
    let mut id = base.clone();
    let mut n = 2;
    while taken.iter().any(|l| l.id == id) {
        id = format!("{base}-{n}");
        n += 1;
    }
    id
}

fn list_host_name(host: &str) -> String {
    let name = if let Some(r) = host.strip_prefix('[') { r.split(']').next().unwrap_or("") } else { host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host) };
    name.trim_end_matches('.').to_ascii_lowercase()
}

fn list_url_ok(url: &str) -> Result<(), &'static str> {
    let rest = url.strip_prefix("https://").ok_or("Give the list's full address, starting with https://.")?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host.is_empty() || host.contains('@') || host.contains(char::is_whitespace) {
        return Err("Give the list's full address, starting with https://.");
    }
    if crate::notify::is_local_only(host) {
        return Err("That address is on this gateway or only works on one cable (link-local).");
    }
    let name = list_host_name(host);
    if name.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    let addrs = match (name.as_str(), 0).to_socket_addrs() {
        Ok(a) => a.map(|s| s.ip()).collect::<Vec<_>>(),
        Err(_) => return Err("Couldn't look up that name."),
    };
    if addrs.is_empty() {
        return Err("Couldn't look up that name.");
    }
    if addrs.iter().any(|ip| crate::notify::is_local_only(&ip.to_string())) {
        return Err("That address is on this gateway or only works on one cable (link-local).");
    }
    Ok(())
}

pub fn lists_post(app: &Arc<App>, req: &Req) -> Resp {
    let b = body(req);
    match s(&b, "action").as_str() {
        "list_add" => {
            let url = s(&b, "url").trim().to_string();
            if url.strip_prefix("https://").or_else(|| url.strip_prefix("http://")).map(|r| r.split('/').next().unwrap_or("")).map(|h| !h.is_empty() && !h.contains(char::is_whitespace)) != Some(true) {
                return bad("Give the list's full address, starting with https://.");
            }
            if url.len() > 2000 {
                return bad("That address is too long.");
            }
            if let Err(e) = list_url_ok(&url) {
                return bad(e);
            }
            let name = s(&b, "name").trim().to_string();
            let name = if name.is_empty() { crate::dnsmod::server::list_name_for(&url) } else { name.chars().take(80).collect() };
            let mut added = None;
            let r = change(app, &format!("added the DNS blocklist {name}"), |p| {
                if p.dns.lists.iter().any(|l| l.url == url) {
                    return Err("That list is already added.".into());
                }
                let l = ListCfg { id: list_id(&name, &p.dns.lists), name: name.clone(), url: url.clone(), on: true };
                added = Some(l.clone());
                p.dns.lists.push(l);
                Ok(())
            });
            if let (Ok(_), Some(l)) = (&r, added) {
                app.dns.update(&[l]);
            }
            done(r)
        }
        "starter_set" => {
            let mut new = vec![];
            let r = change(app, "added the starter DNS blocklists (StevenBlack, OISD Small)", |p| {
                for &(id, name, url) in STARTER {
                    if !p.dns.lists.iter().any(|l| l.id == id || l.url == url) {
                        let l = ListCfg { id: id.to_string(), name: name.to_string(), url: url.to_string(), on: true };
                        new.push(l.clone());
                        p.dns.lists.push(l);
                    }
                }
                if new.is_empty() { Err("The starter lists are already added.".into()) } else { Ok(()) }
            });
            if r.is_ok() {
                app.dns.update(&new);
            }
            done(r)
        }
        "update" => {
            let all = read_lock(&app.policy).dns.lists.clone();
            let id = s(&b, "id");
            let pick: Vec<ListCfg> = if id.is_empty() { all.into_iter().filter(|l| l.on).collect() } else { all.into_iter().filter(|l| l.id == id).collect() };
            if pick.is_empty() {
                return bad(if id.is_empty() { "No lists are on." } else { "That list is gone." });
            }
            app.dns.update(&pick);
            ok(json!({ "pending": false, "secs": 0 }))
        }
        "list_toggle" => {
            let id = s(&b, "id");
            let on = b["on"].as_bool().unwrap_or(false);
            let mut fetch = None;
            let r = change(app, &format!("turned the DNS blocklist {id} {}", if on { "on" } else { "off" }), |p| {
                let l = p.dns.lists.iter_mut().find(|l| l.id == id).ok_or("That list is gone.")?;
                l.on = on;
                fetch = Some(l.clone());
                Ok(())
            });
            if let (Ok(_), Some(l), true) = (&r, fetch, on) {
                if !app.dns.meta().get(&l.id).is_some_and(|m| m.fetched_at > 0) {
                    app.dns.update(&[l]);
                }
            }
            done(r)
        }
        "list_remove" => {
            let id = s(&b, "id");
            let r = change(app, &format!("removed the DNS blocklist {id}"), |p| {
                let n = p.dns.lists.len();
                p.dns.lists.retain(|l| l.id != id);
                if p.dns.lists.len() == n {
                    return Err("That list is gone.".into());
                }
                for v in p.dns.device_lists.values_mut().chain(p.dns.vlan_lists.values_mut()) {
                    v.retain(|x| x != &id);
                }
                Ok(())
            });
            done(r)
        }
        _ => bad("Unknown action."),
    }
}

pub fn settings(app: &Arc<App>, user: &str) -> Resp {
    let (s, block_dot) = {
        let p = read_lock(&app.policy);
        (p.dns.clone(), p.block_dot)
    };
    let up = mutex(&app.dns.engine.up).clone();
    let ups: Vec<Value> = s
        .upstreams
        .iter()
        .map(|u| {
            let st = up.get(&u.id);
            json!({
                "id": u.id, "name": u.name, "address": u.shown(), "proto": u.proto, "on": u.on,
                "state": match st.and_then(|x| x.ok) { Some(true) => "ok", Some(false) => "down", None => "unchecked" },
                "ms": st.filter(|x| x.ok == Some(true)).map(|x| x.ms),
                "since": st.filter(|x| x.since > 0).map(|x| x.since),
            })
        })
        .collect();
    let t = now();
    let off = app.tz_offset();
    let midnight = (t + off).div_euclid(86400) * 86400 - off;
    let today = app.dns.qlog.totals(midnight);
    ok(json!({
        "status": status(app, user),
        "upstreams": ups,
        "providers": providers().into_iter().map(|p| json!({ "id": p.0, "name": p.1 })).collect::<Vec<_>>(),
        "dnssec": s.dnssec,
        "encrypted_only": s.encrypted_only,
        "order": s.order,
        "router_on": super::routerapi::on(app),
        "via": s.via,
        "cache_on": s.cache_on,
        "cache_size": s.cache_size,
        "cache_count": app.dns.engine.cache_count(),
        "cache_hit_pct": pct(today.cached, today.queries),
        "rate_on": s.rate_on,
        "rate_limit": s.rate_limit,
        "keep_days": s.keep_days,
        "block_dot": block_dot,
        "rebind_protect": s.rebind_protect,
        "rebind_ok": s.rebind_ok,
        "rebind_max": REBIND_OK_MAX,
        "service": service(app),
    }))
}

pub fn settings_post(app: &Arc<App>, req: &Req) -> Resp {
    let b = body(req);
    match s(&b, "action").as_str() {
        "set" => {
            let mut pol = read_lock(&app.policy).clone();
            match set_fields(&b, &mut pol, super::routerapi::on(app)) {
                Ok(what) => done(app.change(None, pol, &what.join(", "))),
                Err(e) => bad(&e),
            }
        }
        "upstream_add" => {
            let proto = match s(&b, "proto").as_str() {
                "plain" => Proto::Plain,
                "dot" => Proto::Dot,
                "doh" => Proto::Doh,
                _ => return bad("Pick Plain, DNS over TLS or DNS over HTTPS."),
            };
            let new = if s(&b, "provider") == "custom" {
                match crate::dnsmod::upstream::custom(&s(&b, "ip"), proto, &s(&b, "tls_name")) {
                    Ok(u) => vec![u],
                    Err(e) => return bad(&e),
                }
            } else {
                let Some(new) = from_provider(&s(&b, "provider"), proto) else { return bad("Unknown provider.") };
                new
            };
            let name = new[0].name.clone();
            done(change(app, &format!("added {name} as a DNS upstream"), |p| {
                let fresh: Vec<_> = new.into_iter().filter(|u| !p.dns.upstreams.iter().any(|x| x.id == u.id)).collect();
                if fresh.is_empty() {
                    return Err("That upstream is already added.".into());
                }
                p.dns.upstreams.extend(fresh);
                Ok(())
            }))
        }
        "upstream_toggle" | "upstream_remove" => {
            let id = s(&b, "id");
            let remove = s(&b, "action") == "upstream_remove";
            let on = b["on"].as_bool().unwrap_or(false);
            let what = if remove { format!("removed the DNS upstream {id}") } else { format!("turned the DNS upstream {id} {}", onoff(on)) };
            done(change(app, &what, |p| {
                let d = &mut p.dns;
                if !d.upstreams.iter().any(|u| u.id == id) {
                    return Err("That upstream is gone.".into());
                }
                if remove {
                    d.upstreams.retain(|u| u.id != id);
                } else {
                    d.upstreams.iter_mut().filter(|u| u.id == id).for_each(|u| u.on = on);
                }
                let usable = d.upstreams.iter().filter(|u| u.on && (!d.encrypted_only || u.proto != Proto::Plain)).count();
                if usable == 0 {
                    return Err("Keep at least one upstream on, or DNS would have nowhere to ask.".into());
                }
                Ok(())
            }))
        }
        "restart" | "retry" => {
            if !read_lock(&app.policy).dns_on {
                return bad("The DNS module is off.");
            }
            app.dns.restart();
            app.log.note("change", &format!("DNS service {} by {}", if s(&b, "action") == "retry" { "retried" } else { "restarted" }, crate::app::actor()));
            ok(json!({ "pending": false, "secs": 0 }))
        }
        _ => bad("Unknown action."),
    }
}

pub(crate) const REBIND_OK_MAX: usize = 64;

pub(crate) fn rebind_name(raw: &str) -> Result<String, String> {
    let t = raw.trim();
    let shown: String = t.chars().filter(|c| c.is_ascii_alphanumeric() || ".-_* ".contains(*c)).take(40).collect();
    let base = t.strip_prefix("*.").unwrap_or(t);
    let n = base.strip_suffix('.').unwrap_or(base).to_ascii_lowercase();
    if n.is_empty() || n.len() > 253 {
        return Err(format!("\"{shown}\" isn't a domain name. Use a name like nas.example.com (up to 253 characters)."));
    }
    let labels: Vec<&str> = n.split('.').collect();
    let label_ok = |l: &&str| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-');
    if !labels.iter().all(label_ok) {
        return Err(format!("\"{shown}\" isn't a domain name. Use letters, digits, hyphens and dots only, like nas.example.com."));
    }
    if labels.len() < 2 {
        return Err(format!("\"{shown}\" is a whole top-level domain. Allow one domain you own, like nas.example.com, not every name under it."));
    }
    if labels.last().is_some_and(|l| l.bytes().all(|c| c.is_ascii_digit())) {
        return Err(format!("\"{shown}\" looks like an address. The allow-list takes domain names, like nas.example.com."));
    }
    Ok(n)
}

pub(crate) fn rebind_list(v: &Value) -> Result<Vec<String>, String> {
    let Some(items) = v.as_array() else { return Err("The rebinding allow-list must be a list of domain names.".into()) };
    if items.len() > REBIND_OK_MAX * 4 {
        return Err(format!("The rebinding allow-list holds at most {REBIND_OK_MAX} domain names."));
    }
    let mut out: Vec<String> = Vec::new();
    for i in items {
        let Some(raw) = i.as_str() else { return Err("Each allow-list entry must be a domain name.".into()) };
        let n = rebind_name(raw)?;
        if !out.contains(&n) {
            out.push(n);
        }
    }
    if out.len() > REBIND_OK_MAX {
        return Err(format!("The rebinding allow-list holds at most {REBIND_OK_MAX} domain names."));
    }
    Ok(out)
}

pub(crate) fn set_fields(b: &Value, pol: &mut crate::policy::Policy, router_on: bool) -> Result<Vec<String>, String> {
    let mut what = vec![];
    let d = &mut pol.dns;
    if let Some(v) = b["dnssec"].as_bool() {
        d.dnssec = v;
        what.push(format!("turned DNSSEC checks {}", onoff(v)));
    }
    if let Some(v) = b["encrypted_only"].as_bool() {
        if v && !d.upstreams.iter().any(|u| u.on && u.proto != Proto::Plain) {
            return Err("Turn on an encrypted upstream (DNS over TLS or HTTPS) first, or DNS would have nowhere to ask.".into());
        }
        d.encrypted_only = v;
        what.push(format!("turned encrypted-only upstreams {}", onoff(v)));
    }
    if b["order"].is_string() {
        let v = s(b, "order");
        if v != "spread" && v != "fastest" && v != "order" {
            return Err("Unknown upstream order.".into());
        }
        what.push(format!("set DNS upstream choice to {}", match v.as_str() { "order" => "In Order", "fastest" => "Fastest", _ => "Share the Load" }));
        d.order = v;
    }
    if b["via"].is_string() {
        let v = s(b, "via");
        if !matches!(v.as_str(), "handed" | "caught" | "both") {
            return Err("Pick Handed Out, Caught or Both.".into());
        }
        if v != "caught" && !router_on {
            return Err("Handing out DNS needs the Router module to be on.".into());
        }
        what.push(format!("set DNS delivery to {}", match v.as_str() { "handed" => "Handed Out", "both" => "Both", _ => "Caught" }));
        d.via = v;
    }
    if let Some(v) = b["cache_on"].as_bool() {
        d.cache_on = v;
        what.push(format!("turned the DNS cache {}", onoff(v)));
    }
    if !b["cache_size"].is_null() {
        match b["cache_size"].as_u64() {
            Some(n) if (100..=1_000_000).contains(&n) => {
                d.cache_size = n as usize;
                what.push(format!("set the DNS cache to {n} answers"));
            }
            _ => return Err("Cache size must be a whole number from 100 to 1,000,000.".into()),
        }
    }
    if let Some(v) = b["rate_on"].as_bool() {
        d.rate_on = v;
        what.push(format!("turned the DNS rate limit {}", onoff(v)));
    }
    if !b["rate_limit"].is_null() {
        match b["rate_limit"].as_u64() {
            Some(n) if (10..=100_000).contains(&n) => {
                d.rate_limit = n as u32;
                what.push(format!("set the DNS rate limit to {n} a minute"));
            }
            _ => return Err("The rate limit must be a whole number from 10 to 100,000 a minute.".into()),
        }
    }
    if !b["keep_days"].is_null() {
        match b["keep_days"].as_u64() {
            Some(n @ (1 | 7 | 30)) => {
                d.keep_days = n as u32;
                what.push(format!("set the DNS query log to keep {n} day{}", if n == 1 { "" } else { "s" }));
            }
            _ => return Err("Keep the query log 1, 7 or 30 days.".into()),
        }
    }
    if !b["rebind_protect"].is_null() {
        let Some(v) = b["rebind_protect"].as_bool() else { return Err("DNS rebinding protection must be on or off.".into()) };
        d.rebind_protect = v;
        what.push(format!("turned DNS rebinding protection {}", onoff(v)));
    }
    if !b["rebind_ok"].is_null() {
        match rebind_list(&b["rebind_ok"]) {
            Ok(v) => {
                what.push(if v.is_empty() { "cleared the DNS rebinding allow-list".to_string() } else { format!("set the DNS rebinding allow-list to {}", v.join(", ")) });
                d.rebind_ok = v;
            }
            Err(e) => return Err(e),
        }
    }
    if let Some(v) = b["block_dot"].as_bool() {
        pol.block_dot = v;
        what.push(format!("turned blocking of other encrypted DNS {}", onoff(v)));
    }
    if what.is_empty() {
        return Err("Nothing to change.".into());
    }
    Ok(what)
}

fn onoff(v: bool) -> &'static str {
    if v { "on" } else { "off" }
}

pub fn records(app: &Arc<App>, user: &str) -> Resp {
    let s = read_lock(&app.policy).dns.clone();
    ok(json!({ "status": status(app, user), "records": s.records, "forwards": s.forwards }))
}

fn next_id(prefix: &str, taken: impl Iterator<Item = String>) -> String {
    let n = taken.filter_map(|x| x.strip_prefix(prefix).and_then(|r| r.parse::<u64>().ok())).max().unwrap_or(0);
    format!("{prefix}{}", n + 1)
}

fn reverse_zone(m: &str) -> Option<String> {
    let (ip, bits) = m.split_once('/')?;
    let ip: std::net::Ipv4Addr = ip.parse().ok()?;
    let keep = match bits { "8" => 1, "16" => 2, "24" => 3, _ => return None };
    let o = ip.octets();
    let mut parts: Vec<String> = o[..keep].iter().map(|x| x.to_string()).collect();
    parts.reverse();
    Some(format!("{}.in-addr.arpa", parts.join(".")))
}

pub fn cname_target_ok(answer: &str) -> bool {
    if crate::dnsmod::block::clean(answer).is_some() {
        return true;
    }
    let a = answer.to_ascii_lowercase();
    !a.is_empty()
        && a.len() <= 63
        && !a.starts_with('-')
        && !a.ends_with('-')
        && !a.bytes().all(|c| c.is_ascii_digit())
        && a.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        && !matches!(a.as_str(), "localhost" | "local" | "broadcasthost")
}

pub fn cname_ok(r: &[Record], name: &str, answer: &str) -> Result<(), String> {
    if answer.eq_ignore_ascii_case(name) {
        return Err(format!("{name} can't be a CNAME for itself."));
    }
    let mut here = answer.to_ascii_lowercase();
    for _ in 0..=crate::dnsmod::server::MAX_CNAME_CHASE {
        let Some(next) = r.iter().find(|x| x.kind == "CNAME" && x.name.eq_ignore_ascii_case(&here)) else { return Ok(()) };
        here = next.answer.trim_end_matches('.').to_ascii_lowercase();
        if here.eq_ignore_ascii_case(name) {
            return Err(format!("{name} CNAME {answer} would make a loop back to {name}."));
        }
    }
    Err(format!("{name} CNAME {answer} would make a chain longer than {} names.", crate::dnsmod::server::MAX_CNAME_CHASE))
}

pub fn records_post(app: &Arc<App>, req: &Req) -> Resp {
    let b = body(req);
    match s(&b, "action").as_str() {
        "record_add" => {
            let Some(name) = crate::dnsmod::block::clean(s(&b, "name").trim()) else { return bad("Give a name like nas.home.") };
            let kind = s(&b, "type").to_ascii_uppercase();
            let answer = s(&b, "answer").trim().trim_end_matches('.').to_string();
            match kind.as_str() {
                "A" if answer.parse::<std::net::Ipv4Addr>().is_ok() => {}
                "AAAA" if answer.parse::<std::net::Ipv6Addr>().is_ok() => {}
                "CNAME" if cname_target_ok(&answer) => {}
                "A" => return bad("An A record answers with an IPv4 address, like 192.168.1.20."),
                "AAAA" => return bad("An AAAA record answers with an IPv6 address."),
                "CNAME" => return bad("A CNAME answers with another name, like nas.home or a device name."),
                _ => return bad("Pick A, AAAA or CNAME."),
            }
            let answer = answer.to_ascii_lowercase();
            let replace = s(&b, "replace");
            done(change(app, &format!("added the local DNS record {name} {kind} {answer}"), |p| {
                let r = &mut p.dns.records;
                if !replace.is_empty() {
                    let n = r.len();
                    r.retain(|x| x.id != replace);
                    if n == r.len() {
                        return Err("That record is gone.".into());
                    }
                }
                if r.iter().any(|x| x.name == name && x.kind == kind && x.answer == answer) {
                    return Err("That record is already there.".into());
                }
                if kind == "CNAME" && r.iter().any(|x| x.name == name) || kind != "CNAME" && r.iter().any(|x| x.name == name && x.kind == "CNAME") {
                    return Err(format!("{name} can't have a CNAME and other records at the same time."));
                }
                if kind == "CNAME" {
                    cname_ok(r, &name, &answer)?;
                }
                let id = next_id("r", r.iter().map(|x| x.id.clone()));
                r.push(Record { id, name: name.clone(), kind: kind.clone(), answer: answer.clone() });
                Ok(())
            }))
        }
        "record_remove" => {
            let id = s(&b, "id");
            done(change(app, &format!("removed local DNS record {id}"), |p| {
                let n = p.dns.records.len();
                p.dns.records.retain(|x| x.id != id);
                if n == p.dns.records.len() { Err("That record is gone.".into()) } else { Ok(()) }
            }))
        }
        "forward_add" => {
            let m = s(&b, "match").trim().to_ascii_lowercase();
            let matches = match reverse_zone(&m).or_else(|| crate::dnsmod::block::clean(&m)) {
                Some(x) => x,
                None => return bad("Give a domain like corp.example, or a range like 192.168.1.0/24."),
            };
            let to = s(&b, "to").trim().to_string();
            let good = to.parse::<IpAddr>().is_ok() || to.parse::<std::net::SocketAddr>().is_ok();
            if !good {
                return bad("Send it to an IP address, like 192.168.1.1 (add :port if it isn't 53).");
            }
            done(change(app, &format!("added a DNS forward: {matches} to {to}"), |p| {
                let f = &mut p.dns.forwards;
                if f.iter().any(|x| x.matches == matches) {
                    return Err(format!("{matches} already has a forward."));
                }
                let id = next_id("f", f.iter().map(|x| x.id.clone()));
                f.push(Forward { id, matches: matches.clone(), to: to.clone() });
                Ok(())
            }))
        }
        "forward_remove" => {
            let id = s(&b, "id");
            done(change(app, &format!("removed DNS forward {id}"), |p| {
                let n = p.dns.forwards.len();
                p.dns.forwards.retain(|x| x.id != id);
                if n == p.dns.forwards.len() { Err("That forward is gone.".into()) } else { Ok(()) }
            }))
        }
        _ => bad("Unknown action."),
    }
}

pub fn flush(app: &Arc<App>) -> Resp {
    app.dns.engine.flush();
    app.log.note("change", &format!("DNS cache cleared by {}", crate::app::actor()));
    ok(json!({ "pending": false, "secs": 0 }))
}

pub fn pause(app: &Arc<App>, req: &Req) -> Resp {
    let b = body(req);
    let resume = s(&b, "action") == "resume";
    let secs = b["secs"].as_i64().unwrap_or(-1);
    if !resume && !(0..=7 * 86400).contains(&secs) {
        return bad("Pick how long to pause.");
    }
    let until = if secs == 0 { -1 } else { now() + secs };
    let long = if secs == 0 { "until resumed".to_string() } else { format!("for {} minutes", secs / 60) };
    let mac = s(&b, "mac").to_ascii_lowercase();
    if mac.is_empty() {
        let what = if resume { "resumed DNS blocking".to_string() } else { format!("paused DNS blocking {long}") };
        done(change(app, &what, |p| {
            p.dns.paused_until = if resume { 0 } else { until };
            Ok(())
        }))
    } else {
        let label = label_for(app, "", &mac);
        let what = if resume { format!("resumed DNS blocking for {label}") } else { format!("paused DNS blocking for {label} {long}") };
        done(change(app, &what, |p| {
            if !p.devices.contains_key(&mac) {
                return Err("Unknown device.".into());
            }
            if resume { p.dns.device_paused.remove(&mac); } else { p.dns.device_paused.insert(mac.clone(), until); }
            Ok(())
        }))
    }
}

pub fn module_post(app: &Arc<App>, req: &Req) -> Resp {
    let b = body(req);
    if s(&b, "module") != "dns" {
        return bad("Unknown module.");
    }
    let Some(on) = b["on"].as_bool() else { return bad("Say on or off.") };
    let was = read_lock(&app.policy).dns_on;
    if on && was {
        app.dns.restart();
        return ok(json!({ "pending": false, "secs": 0 }));
    }
    if on == was {
        return ok(json!({ "pending": false, "secs": 0 }));
    }
    let res = change(app, if on { "turned the DNS module on" } else { "turned the DNS module off" }, |p| {
        p.dns_on = on;
        if on && p.dns.upstreams.is_empty() {
            p.dns.upstreams = crate::dnsmod::server::Settings::default().upstreams;
        }
        Ok(())
    });
    if let Some(c) = read_lock(&app.cfg).clone().filter(|c| res.is_ok() && c.mode == crate::config::NetMode::Router) {
        let (dns_on, block_v6) = { let p = read_lock(&app.policy); (p.dns_on, p.block_ipv6) };
        crate::router::run::tick(&app.dir, &c.wan, dns_on, block_v6);
    }
    done(res)
}

pub fn device_lists(p: &crate::policy::Policy, mac: &str) -> Value {
    if !p.dns_on {
        return Value::Null;
    }
    let mine = p.dns.device_lists.get(mac);
    json!(p.dns.lists.iter().filter(|l| l.on).map(|l| json!({ "id": l.id, "name": l.name, "on": mine.is_none_or(|m| m.contains(&l.id)) })).collect::<Vec<_>>())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(name: &str, kind: &str, answer: &str) -> Record {
        Record { id: name.into(), name: name.into(), kind: kind.into(), answer: answer.into() }
    }

    #[test]
    fn a_cname_for_itself_is_refused() {
        assert!(cname_ok(&[], "nas.home", "nas.home").is_err());
        assert!(cname_ok(&[], "nas.home", "NAS.home").is_err());
        assert!(cname_ok(&[], "files.home", "nas.home").is_ok());
    }

    #[test]
    fn a_cname_to_a_bare_device_name_is_accepted_and_bad_targets_are_not() {
        assert!(cname_target_ok("tony-carbon"));
        assert!(cname_target_ok("Tony-Carbon"));
        assert!(cname_target_ok("nas.home"));
        assert!(cname_target_ok("tony-carbon.lan"));
        assert!(!cname_target_ok(""));
        assert!(!cname_target_ok("12345"));
        assert!(!cname_target_ok("-bad"));
        assert!(!cname_target_ok("localhost"));
        assert!(!cname_target_ok("has space"));
        assert!(!cname_target_ok("192.168.1.5"));
        assert!(!cname_target_ok(&"a".repeat(64)));
    }

    #[test]
    fn a_cname_that_loops_back_is_refused() {
        let r = vec![rec("b.home", "CNAME", "c.home"), rec("c.home", "CNAME", "a.home")];
        assert!(cname_ok(&r, "a.home", "b.home").unwrap_err().contains("loop"));
        assert!(cname_ok(&r, "d.home", "b.home").is_ok());
        let long: Vec<Record> = (0..20).map(|i| rec(&format!("c{i}.home"), "CNAME", &format!("c{}.home", i + 1))).collect();
        assert!(cname_ok(&long, "start.home", "c0.home").unwrap_err().contains("longer"));
    }
    #[test]
    fn settings_get_reflects_real_router_mode_and_via_changes() {
        let dir = std::env::temp_dir().join(format!("fgw-dns-router-on-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let conf = dir.join("gateway.conf");
        std::fs::write(&conf, "mode=bridge\nlan=eth1\nwan=eth0\nsafety_hosts=192.168.1.2\nadmin_port=8443\n").unwrap();
        let app = Arc::new(App::open_in(conf.to_str().unwrap(), &dir.display().to_string()));
        let r1 = settings(&app, "admin");
        let j1: Value = serde_json::from_slice(&r1.body).unwrap();
        assert_eq!(j1["router_on"], false);

        {
            let mut c = crate::locks::write_lock(&app.cfg);
            if let Some(ref mut cfg) = *c {
                cfg.mode = crate::config::NetMode::Router;
            }
        }
        let r2 = settings(&app, "admin");
        let j2: Value = serde_json::from_slice(&r2.body).unwrap();
        assert_eq!(j2["router_on"], true);

        let mut pol = crate::policy::Policy::default();
        assert!(set_fields(&json!({ "via": "handed" }), &mut pol, false).is_err());
        assert!(set_fields(&json!({ "via": "handed" }), &mut pol, true).is_ok());
        assert_eq!(pol.dns.via, "handed");
        assert!(set_fields(&json!({ "via": "both" }), &mut pol, true).is_ok());
        assert_eq!(pol.dns.via, "both");
        assert!(set_fields(&json!({ "via": "caught" }), &mut pol, false).is_ok());
        assert_eq!(pol.dns.via, "caught");
        assert!(set_fields(&json!({ "via": "bogus" }), &mut pol, true).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

}
