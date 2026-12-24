use super::*;

impl App {

    pub fn tz_offset(&self) -> i64 {
        let tz = read_lock(&self.policy).timezone.clone();
        {
            let l = mutex(&self.live);
            if l.tz_for == tz && l.tz_checked.is_some_and(|t| t.elapsed() <= Duration::from_secs(600)) {
                return l.tz_offset;
            }
        }
        let off = tzif_offset_at(&tz, now()).unwrap_or_else(|| {
            let out = std::process::Command::new("date").env("TZ", &tz).arg("+%z").output();
            let z = out.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
            let sign = if z.starts_with('-') { -1 } else { 1 };
            let digits: String = z.chars().filter(|c| c.is_ascii_digit()).collect();
            let (h, m) = (digits.get(..2).and_then(|x| x.parse::<i64>().ok()).unwrap_or(0), digits.get(2..4).and_then(|x| x.parse::<i64>().ok()).unwrap_or(0));
            sign * (h * 3600 + m * 60)
        });
        let mut l = mutex(&self.live);
        l.tz_offset = off;
        l.tz_checked = Some(Instant::now());
        l.tz_for = tz;
        l.tz_offset
    }

    pub fn midnight(&self) -> i64 {
        let off = self.tz_offset();
        let t = now();
        t - (t + off).rem_euclid(86400)
    }

    pub fn path_state(&self) -> (bool, String) {
        let Some(cfg) = read_lock(&self.cfg).clone() else { return (false, "Setup isn't finished.".into()) };
        let wan = net::port_cached(&cfg.wan);
        let lan: Vec<net::Port> = cfg.lan.iter().filter_map(|l| net::port_cached(l)).collect();
        let members = crate::bridge::members();
        let mut why = Vec::new();
        if !crate::bridge::exists() {
            why.push("the bridge isn't built".to_string());
        } else if let Some(w) = missing_port(cfg.mode == crate::config::NetMode::Router, &cfg.wan, &cfg.lan, &members) {
            why.push(w);
        }
        if !wan.as_ref().is_some_and(|p| p.link) {
            why.push(format!("the WAN port {} has no cable", cfg.wan));
        }
        if !lan.iter().any(|p| p.link) {
            why.push(format!("the LAN port {} has no cable", cfg.lan.join(", ")));
        }
        if !net::bridge_filtering() {
            why.push("bridge filtering (br_netfilter) is off".into());
        }
        if why.is_empty() {
            (true, "Traffic between the router and your devices goes through the gateway.".into())
        } else {
            (false, format!("Not in the traffic path yet: {}. Below is what it would do once it is.", why.join(", ")))
        }
    }

    pub fn summary(&self) -> Vec<String> {
        let p = read_lock(&self.policy).clone();
        let cfg = read_lock(&self.cfg).clone();
        let plan = self.plan_with(&p, false);
        let mut out = Vec::new();
        if let Some(c) = &cfg {
            if c.safety {
                out.push(format!("Always let {} reach this gateway's settings page and SSH (ports {}), whatever else is set. They get no extra internet access.", c.safety_hosts.iter().map(|h| h.to_string()).collect::<Vec<_>>().join(", "), c.safety_ports.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", ")));
            } else {
                out.push("Management safety is off. A bad rule could lock you out.".into());
            }
        }
        match p.mode {
            Mode::BlockAll => out.push("Block everything: nothing passes through, trusted or not.".into()),
            Mode::LanOnly => out.push("Local Network Only: devices reach each other and the local network. The router only answers DHCP and DNS, and nothing goes to the internet.".into()),
            Mode::Normal => out.push("Normal: devices reach the internet unless something below stops them. From the router side, only the ports turned on under Ports get in.".into()),
            Mode::Audit => out.push("Audit: nothing is blocked except by Block Everything or Local Network Only. Everything the rules below would block is let through and listed under Firewall > Audit.".into()),
        }
        if !plan.audit.is_empty() {
            let names: Vec<String> = plan.audit.iter().map(|m| p.devices.get(m).map(|d| Self::device_label(d, m)).unwrap_or_else(|| m.clone())).collect();
            out.push(format!("In audit: {}. What would be blocked for them is let through and listed under Firewall > Audit.", names.join(", ")));
        }
        let open: Vec<String> = p.inbound.iter().filter(|i| i.on && !i.follow && i.mac.is_empty()).map(|i| format!("{} {}", i.proto, i.port)).collect();
        if !open.is_empty() {
            out.push(format!("Open from the router side to every device: {}.", open.join(", ")));
        }
        let lan: Vec<String> = p.inbound.iter().filter(|i| i.lan_off && i.mac.is_empty()).map(|i| format!("{} {}", i.proto, i.port)).collect();
        if !lan.is_empty() {
            out.push(format!("Blocked from the LAN side for every device: {}.", lan.join(", ")));
        }
        let count = |pol: DevicePolicy| p.devices.values().filter(|d| d.policy == pol).count();
        for (pol, what) in [(DevicePolicy::Block, "fully blocked"), (DevicePolicy::LanOnly, "kept on the LAN"), (DevicePolicy::Trusted, "trusted (skip Black list, threat lists and countries)")] {
            let n = count(pol);
            if n > 0 {
                out.push(format!("{n} device{} {what}.", if n == 1 { "" } else { "s" }));
            }
        }
        if p.telemetry_all {
            out.push(format!("Block telemetry for every device, both ways ({} addresses known).", plan.telemetry.len()));
        } else {
            let n = p.devices.values().filter(|d| d.telemetry).count();
            if n > 0 {
                out.push(format!("Block telemetry for {n} device{} ({} addresses known).", if n == 1 { "" } else { "s" }, plan.telemetry.len()));
            }
        }
        if !p.white.is_empty() {
            out.push(format!("White list: {} always allowed ({}).", plural(p.white.len(), "entry", "entries"), plural(plan.white.len(), "address", "addresses")));
        }
        if !p.black.is_empty() {
            out.push(format!("Black list: {} blocked ({}).", plural(p.black.len(), "entry", "entries"), plural(plan.black.len(), "address", "addresses")));
        }
        if p.threats {
            out.push(format!("Threat lists: {} networks blocked.", plan.threats.len()));
        }
        if !p.countries.is_empty() {
            if !p.geo {
                out.push(format!("{} countries chosen, but Geo-Blocking's location database is turned off in Settings, so nothing is blocked yet.", p.countries.len()));
            } else if !self.geo.try_read().is_ok_and(|g| g.loaded()) {
                out.push(format!("{} countries chosen, waiting for the location database.", p.countries.len()));
            } else if self.geo_elems(&p, false).is_none() {
                out.push(format!("Block {} countries (rules being prepared).", p.countries.len()));
            } else {
                out.push(format!("Block {} countries ({} address ranges).", p.countries.len(), plan.countries.n4 + plan.countries.n6));
            }
        }
        out
    }

    pub fn device_by_ip(&self, ip: &str) -> Option<(String, Device)> {
        read_lock(&self.policy).devices.iter().find(|(_, d)| d.ip == ip).map(|(m, d)| (m.clone(), d.clone()))
    }

    pub fn poll_l2(&self) {
        let Ok((handle, set)) = crate::nftnl::set("netdev", rules::TABLE, crate::l2::SET) else { return };
        let (handle, elems) = (Some(handle), crate::l2::elems(&set));
        let t = now();
        let fresh = {
            let mut l2 = mutex(&self.l2);
            let fresh = l2.merge(handle, &elems, t);
            l2.save(&format!("{}/l2seen.json", self.dir));
            fresh
        };
        if fresh.is_empty() {
            return;
        }
        let (blocked, devices, block_all) = {
            let p = read_lock(&self.policy);
            (p.l2_block.clone(), p.devices.clone(), p.mode == Mode::BlockAll)
        };
        let off = self.tz_offset();
        for (mac, ty) in fresh {
            if !crate::l2::blockable(ty) {
                continue;
            }
            let who = devices.get(&mac).map(|d| Self::device_label(d, &mac)).unwrap_or_else(|| mac.clone());
            let state = if block_all || blocked.contains(&ty) { "Blocked" } else { "Allowed" };
            self.log.add("device", &mac, &format!("{who} sent {} traffic for the first time. {state}.", crate::l2::label(ty)), t, off);
        }
    }

    pub fn device_label(d: &Device, mac: &str) -> String {
        if !d.name.is_empty() {
            d.name.clone()
        } else if !d.hostname.is_empty() {
            d.hostname.clone()
        } else if !d.vendor.is_empty() && !d.vendor.starts_with("Private") {
            format!("{} {}", d.vendor, mac.get(9..).unwrap_or(mac))
        } else {
            format!("Device {}", mac.get(9..).unwrap_or(mac))
        }
    }

    pub fn find_names(&self) {
        let t = now();
        let todo: Vec<(String, std::net::Ipv4Addr)> = {
            let p = read_lock(&self.policy);
            let mut asked = mutex(&self.asked);
            asked.retain(|m, _| p.devices.get(m).is_some_and(|d| d.hostname.is_empty()));
            let mut due: Vec<_> = p
                .devices
                .iter()
                .filter(|(m, d)| d.hostname.is_empty() && asked.get(*m).is_none_or(|&(at, tries)| t - at >= retry_after(tries)))
                .filter_map(|(m, d)| Some((d.last_seen, m.clone(), d.ip.parse().ok()?)))
                .collect();
            due.sort_by_key(|d| std::cmp::Reverse(d.0));
            due.into_iter().take(16).map(|(_, m, ip)| (m, ip)).collect()
        };
        if todo.is_empty() {
            return;
        }
        let mut dns = net::gateways();
        for r in net::resolvers() {
            if let Ok(ip) = r.parse() {
                if !crate::pdns::is_public(std::net::IpAddr::V4(ip)) && !dns.contains(&ip) {
                    dns.push(ip);
                }
            }
        }
        for (mac, ip) in todo {
            let name = crate::names::lookup(ip, &dns);
            {
                let mut asked = mutex(&self.asked);
                let tries = asked.get(&mac).map(|a| a.1 + 1).unwrap_or(0);
                asked.insert(mac.clone(), (t, tries));
            }
            if !name.is_empty() {
                if let Some(d) = write_lock(&self.policy).devices.get_mut(&mac) {
                    d.hostname = name;
                }
            }
        }
    }

    pub fn home_place(&self) -> Option<geo::Place> {
        let t = now();
        {
            let h = mutex(&self.home);
            let wait = if h.0.is_some() { 600 } else { 60 };
            if t - h.1 < wait {
                return h.0.clone();
            }
        }
        mutex(&self.home).1 = t;
        let ip = crate::lists::fetch_text("https://api.ipify.org").ok().and_then(|s| s.trim().parse::<std::net::IpAddr>().ok());
        let place = ip.and_then(|ip| read_lock(&self.geo).locate(ip));
        *mutex(&self.home) = (place.clone(), t);
        place
    }
}


pub(crate) fn tzif_offset_at(tz: &str, now_secs: i64) -> Option<i64> {
    let tz = tz.trim();
    if tz.is_empty() || tz.eq_ignore_ascii_case("UTC") || tz.eq_ignore_ascii_case("GMT") {
        return Some(0);
    }
    if tz.contains("..") || tz.starts_with('/') {
        return None;
    }
    let bytes = std::fs::read(format!("/usr/share/zoneinfo/{tz}")).ok()?;
    parse_tzif_offset(&bytes, now_secs)
}

fn parse_tzif_offset(b: &[u8], now_secs: i64) -> Option<i64> {
    if b.len() < 44 || &b[0..4] != b"TZif" {
        return None;
    }
    let ver = b[4];
    let u32_be = |off: usize| -> Option<usize> {
        let s = b.get(off..off + 4)?;
        Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]) as usize)
    };
    let i32_be = |off: usize| -> Option<i32> {
        let s = b.get(off..off + 4)?;
        Some(i32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    };
    let i64_be = |off: usize| -> Option<i64> {
        let s = b.get(off..off + 8)?;
        Some(i64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
    };
    let (hdr, time_sz) = if ver == b'2' || ver == b'3' {
        let isut1 = u32_be(20)?;
        let isstd1 = u32_be(24)?;
        let leap1 = u32_be(28)?;
        let time1 = u32_be(32)?;
        let type1 = u32_be(36)?;
        let char1 = u32_be(40)?;
        let off2 = 44 + time1 * 5 + type1 * 6 + char1 + leap1 * 8 + isstd1 + isut1;
        if b.get(off2..off2 + 4) == Some(b"TZif") { (off2, 8usize) } else { (0usize, 4usize) }
    } else {
        (0usize, 4usize)
    };
    let time_cnt = u32_be(hdr + 32)?;
    let type_cnt = u32_be(hdr + 36)?;
    if type_cnt == 0 {
        return None;
    }
    let times_off = hdr + 44;
    let idxs_off = times_off + time_cnt * time_sz;
    let types_off = idxs_off + time_cnt;
    if types_off + type_cnt * 6 > b.len() {
        return None;
    }
    let mut chosen = 0usize;
    for i in 0..time_cnt {
        let t = if time_sz == 8 { i64_be(times_off + i * 8)? } else { i32_be(times_off + i * 4)? as i64 };
        if t <= now_secs {
            chosen = *b.get(idxs_off + i)? as usize;
        } else {
            break;
        }
    }
    if chosen >= type_cnt {
        chosen = 0;
    }
    Some(i32_be(types_off + chosen * 6)? as i64)
}
