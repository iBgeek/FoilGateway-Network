use super::*;

pub(super) fn device_sub(d: &crate::policy::Device, mac: &str) -> String {
    let named = !d.name.is_empty() || !d.hostname.is_empty();
    let mut parts = Vec::new();
    if named && !d.vendor.is_empty() {
        parts.push(d.vendor.as_str());
    }
    if !d.ip.is_empty() {
        parts.push(d.ip.as_str());
    }
    parts.push(mac);
    parts.join(" · ")
}

pub(super) fn device_with_dns(app: &App, mac: &str, d: &crate::policy::Device) -> Value {
    let mut v = device_json(app, mac, d);
    if let Some(rt) = routerapi::device_view(app, mac, &d.ip) {
        v["router"] = rt;
    }
    let dl = dnsapi::device_lists(&read_lock(&app.policy), mac);
    if !dl.is_null() {
        v["dns_lists"] = dl;
    }
    v
}

pub(super) fn device_json(app: &App, mac: &str, d: &crate::policy::Device) -> Value {
    let live = mutex(&app.live);
    let rate = live.rates.get(mac).copied().unwrap_or((0.0, 0.0));
    let tot = live.totals.get(mac).copied().unwrap_or((0, 0));
    let tel_count: i64 = app.log.telemetry_since(now() - 86400, 500).into_iter().filter(|r| r.device == mac).map(|r| r.count).sum();
    json!({
        "mac": mac, "label": App::device_label(d, mac), "sub": device_sub(d, mac), "name": d.name, "hostname": d.hostname, "ip": d.ip, "vendor": d.vendor,
        "policy": d.policy, "telemetry": d.telemetry && !d.telemetry_off, "telemetry_off": d.telemetry_off, "telemetry_mode": if d.telemetry_off { "off" } else if d.telemetry { "on" } else { "follow" }, "allow": d.allow, "deny": d.deny,
        "first_seen": d.first_seen, "last_seen": d.last_seen, "new": d.new,
        "up_rate": rate.0, "down_rate": rate.1, "up": tot.0, "down": tot.1,
        "online": now() - d.last_seen < 120,
        "audit_until": d.audit_until, "auditing": d.auditing(now()),
        "telemetry_blocked_count": tel_count,
    })
}

pub(super) fn map_dir(bytes_in: u64, bytes_out: u64, remote_started: bool) -> &'static str {
    if bytes_in > bytes_out {
        "in"
    } else if bytes_out > bytes_in {
        "out"
    } else if remote_started {
        "in"
    } else {
        "out"
    }
}

pub(super) fn side<'a>(by_ip: &'a HashMap<String, (String, String)>, c: &'a net::Conn) -> (&'a str, &'a str, &'a str, &'static str) {
    let (dev, mac, remote, remote_started, bytes_in, bytes_out) = if let Some(d) = by_ip.get(&c.src) {
        (d.0.as_str(), d.1.as_str(), c.dst.as_str(), false, c.reply_bytes, c.orig_bytes)
    } else if let Some(d) = by_ip.get(&c.dst) {
        (d.0.as_str(), d.1.as_str(), c.src.as_str(), true, c.orig_bytes, c.reply_bytes)
    } else {
        (c.src.as_str(), "", c.dst.as_str(), false, c.reply_bytes, c.orig_bytes)
    };
    (dev, mac, remote, map_dir(bytes_in, bytes_out, remote_started))
}

pub(super) fn own_addrs<'a>(port_ips:impl Iterator<Item=&'a String>,ours:&[String],by_ip:&HashMap<String,(String,String)>)->std::collections::HashSet<String> {
    let bare=|c:&String|c.split('/').next().unwrap_or("").to_string();
    let mut own:std::collections::HashSet<String>=port_ips.map(bare).collect();
    own.extend(ours.iter().map(bare).filter(|a|!a.is_empty()&&!by_ip.contains_key(a)));
    own
}

pub(super) fn conns(app: &App, only: Option<&str>) -> (Vec<Value>, Value) {
    let by_ip:HashMap<String,(String,String)>=read_lock(&app.policy).devices.iter().filter(|(_,d)|!d.ip.is_empty()).map(|(m,d)|(d.ip.clone(),(App::device_label(d,m),m.clone()))).collect();
    let own=own_addrs(net::all_ports_cached().iter().flat_map(|p|p.ips.iter()),&app.anyport.ours(),&by_ip);
    let all=net::connections_cached();
    let mut list:Vec<_>=all.iter().filter(|c|!own.contains(&c.src)&&!own.contains(&c.dst)).filter(|c|only.is_none_or(|ip|c.src==ip||c.dst==ip)).collect();
    list.sort_unstable_by_key(|c|std::cmp::Reverse(c.bytes));
    let geo=read_lock(&app.geo);let names=geo::countries();
    let rows=list.into_iter().take(200).map(|c|{
        let(dev,mac,remote,dir)=side(&by_ip,c);
        let place=remote.parse().ok().and_then(|ip|geo.locate(ip));
        let domain=app.domain_of(mac,remote);let owner=app.owner_of(remote);
        let country=place.as_ref().map(|p|names.get(p.country.as_str()).copied().unwrap_or(p.country.as_str()).to_string()).unwrap_or_default();
        let ports=[(c.proto.clone(),c.dport)];
        let desc=crate::about::describe(&crate::about::Line{device:dev,dir,remote,domain:&domain,owner:&owner,country:&country,ports:if c.dport>0{&ports}else{&[]}});
        json!({"key":format!("{} {}:{} {}:{}",c.proto,c.src,c.sport,c.dst,c.dport),"device":dev,"mac":mac,"remote":remote,"dir":dir,"proto":c.proto,"port":c.dport,"state":c.state,"bytes":c.bytes,"place":place,"domain":domain,"owner":owner,"what":crate::ports::purpose(&c.proto,c.dport),"desc":desc})
    }).collect();
    drop(geo);
    (rows,if only.is_none(){observed_map(app,false)}else{Value::Null})
}

pub(super) fn observed_map(app:&App,blocked:bool)->Value {
    let records:Vec<_>=if blocked {
        mutex(&app.recent).stopped_since(now()-60).into_iter().map(|l|(crate::maptraffic::Key{mac:l.key.mac,remote:l.key.remote,inbound:!l.key.outbound},0,l.count)).collect()
    }else{
        mutex(&app.map_traffic).current(std::time::Instant::now()).into_iter().map(|r|(r.key,r.bytes,1)).collect()
    };
    let secs=if blocked{0.0}else{mutex(&app.map_traffic).secs()};
    type Flow=(f64,f64,u64,u64,Vec<String>,Vec<String>);
    let mut flows:HashMap<(i32,i32,&str),Flow>=HashMap::new();let mut per_country:HashMap<String,u64>=HashMap::new();
    let(mut unplaced,mut unplaced_bytes)=(0u64,0u64);let total:u64=records.iter().map(|r|r.2).sum();
    let pol=read_lock(&app.policy);let geo=read_lock(&app.geo);let names=geo::countries();
    for(k,bytes,n)in records {
        let place=k.remote.parse().ok().and_then(|ip|geo.locate(ip));
        let Some(p)=place else{unplaced+=n;unplaced_bytes+=bytes;continue};
        let dir=if k.inbound{"in"}else{"out"};
        *per_country.entry(p.country.clone()).or_default()+=n;
        let f=flows.entry(((p.lat*10.0).round()as i32,(p.lon*10.0).round()as i32,dir)).or_insert((p.lat,p.lon,0,0,Vec::new(),Vec::new()));f.2+=bytes;f.3+=n;
        let domain=app.domain_of(&k.mac,&k.remote);let owner=app.owner_of(&k.remote);
        let dest=if !domain.is_empty(){domain}else if !owner.is_empty(){owner}else{k.remote.clone()};
        if f.4.len()<4&&!f.4.contains(&dest){f.4.push(dest);}
        let dev=pol.devices.get(&k.mac).map(|d|App::device_label(d,&k.mac)).unwrap_or_else(||if k.mac.is_empty(){"Unidentified device".into()}else{k.mac.clone()});
        if f.5.len()<4&&!f.5.contains(&dev){f.5.push(dev);}
    }
    let mut flows:Vec<_>=flows.into_iter().map(|((_,_,dir),(lat,lon,bytes,n,top,devices))|json!({"lat":lat,"lon":lon,"dir":dir,"bytes":bytes,"rate":if secs>=0.5{Some((bytes as f64/secs).round() as u64)}else{None},"n":n,"names":top,"devices":devices,"blocked":blocked})).collect();
    flows.sort_unstable_by_key(|f|std::cmp::Reverse(f["bytes"].as_u64().unwrap_or(0)+f["n"].as_u64().unwrap_or(0)));
    let mut countries:Vec<_>=per_country.into_iter().map(|(code,n)|json!({"name":names.get(code.as_str()).copied().unwrap_or(&code),"code":code,"n":n})).collect();
    countries.sort_by_key(|c|std::cmp::Reverse(c["n"].as_u64().unwrap_or(0)));
    json!({"flows":flows,"countries":countries,"total":total,"unplaced":unplaced,"unplaced_bytes":unplaced_bytes,"blocked":blocked,"window_secs":if blocked{60}else{4}})
}

pub(super) fn true_alerts(rows: Vec<crate::caplog::Row>, settled: &std::collections::HashSet<String>) -> Vec<Value> {
    let mut out: Vec<_> = rows.into_iter().filter(|r| !r.handled && (r.outcome!="unknown"||!settled.contains(&r.device)) && r.reason != "surge" && r.reason != "refused" && r.outcome!="dropped" && !(r.kind == "device" && r.reason == "port_observed")).collect();
    out.sort_by_key(|r| std::cmp::Reverse(r.last));
    out.truncate(100);
    out.into_iter()
        .map(|r| {
            let link = alert_link(&r);
            let mut v = json!(r);
            v["link"] = json!(link);
            v
        })
        .collect()
}

pub(super) fn alert_link(r: &crate::caplog::Row) -> String {
    format!("/?alert={}", r.id)
}

#[cfg(test)]
mod own_tests {
    use super::*;

    #[test]
    fn the_gateways_old_setup_and_fallback_addresses_are_not_shown_as_devices() {
        let ports=vec!["10.10.10.3/24".to_string()];
        let ours=vec!["192.168.30.1/24".to_string(),"172.31.250.1/24".to_string(),"169.254.42.1/16".to_string()];
        let mut by_ip=HashMap::new();
        by_ip.insert("172.31.250.1".to_string(),("Laptop".to_string(),"aa:bb:cc:dd:ee:ff".to_string()));
        let own=own_addrs(ports.iter(),&ours,&by_ip);
        assert!(own.contains("10.10.10.3")&&own.contains("192.168.30.1")&&own.contains("169.254.42.1"));
        assert!(!own.contains("172.31.250.1"));
        assert!(!own.contains("10.10.10.50")&&!own.contains(""));
    }
}
