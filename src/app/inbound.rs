use super::*;

impl App {
    pub fn saw_inbound(&self, proto: &str, port: u16, mac: &str, from: &str) {
        if !mac.is_empty() && own_macs().contains(&mac.to_lowercase()) {
            return;
        }
        let mut p = write_lock(&self.policy);
        let everyone = p.inbound.iter().find(|i| i.same(proto, port, "")).map(|i| (i.on, i.lan_off));
        let t = now();
        let fresh = match p.inbound.iter_mut().find(|i| i.same(proto, port, mac)) {
            Some(i) => {
                i.hits += 1;
                i.last_seen = t;
                i.from = from.to_string();
                false
            }
            None => {
                p.inbound.push(crate::policy::InPort {
                    proto: proto.into(),
                    port,
                    mac: mac.into(),
                    on: everyone.is_some_and(|e| e.0),
                    lan_off: everyone.is_some_and(|e| e.1),
                    follow: everyone.is_some(),
                    new: everyone.is_none(),
                    hits: 1,
                    last_seen: t,
                    from: from.to_string(),
                    ..Default::default()
                });
                true
            }
        };
        if fresh {
            let trimmed = trim_seen(&mut p.inbound);
            self.save_seen(&p);
            if trimmed > 0 && !SEEN_TRIM_NOTED.swap(true, Ordering::Relaxed) {
                self.log.note("alert", &format!("Over {SEEN_PORTS_MAX} router-side ports have been seen but not looked at (a port scan?). The oldest ones are dropped from the Ports list to keep it in bounds; they come back if they're tried again."));
            }
            let label = p.devices.get(mac).map(|d| Self::device_label(d, mac)).unwrap_or(mac.to_string());
            drop(p);
            self.log.add_block("device", mac, &format!("{from} on the router side tried {proto} {port} on {label}. It's on the Ports list."), t, self.tz_offset(), &crate::caplog::Meta{reason:"port_observed".into(),..Default::default()});
        }
    }

    pub(super) fn save_seen(&self, p: &Policy) {
        {
            let last = mutex(&self.inbound_saved);
            if last.is_some_and(|l| l.elapsed() < SEEN_SAVE_EVERY) {
                self.inbound_dirty.store(true, Ordering::Relaxed);
                return;
            }
        }
        let _ = p.save(&self.policy_path());
        *mutex(&self.inbound_saved) = Some(Instant::now());
        self.inbound_dirty.store(false, Ordering::Relaxed);
    }

    pub fn flush_seen(&self) {
        if !self.inbound_dirty.load(Ordering::Relaxed) || mutex(&self.inbound_saved).is_some_and(|l| l.elapsed() < SEEN_SAVE_EVERY) {
            return;
        }
        let p = read_lock(&self.policy);
        self.save_seen(&p);
    }

    pub fn poll_inbound(&self) {
        let devs: HashMap<String, String> = read_lock(&self.policy).devices.iter().filter(|(_, d)| !d.ip.is_empty()).map(|(m, d)| (d.ip.clone(), m.clone())).collect();
        let mut seen = std::collections::HashSet::new();
        let mut out: Vec<String> = Vec::new();
        let own: std::collections::HashSet<String> = net::all_ports_cached().iter().flat_map(|p| p.ips.iter()).map(|c| c.split('/').next().unwrap_or("").to_string()).collect();
        let mut local = None;
        for c in net::connections_cached().iter() {
            if own.contains(&c.src) {
                continue;
            }
            if devs.contains_key(&c.src) && c.dport > 0 && c.proto != "icmp" && !devs.contains_key(&c.dst) {
                out.push(format!("{} {}", c.proto, c.dport));
            }
            if c.proto == "icmp" || c.dport == 0 || devs.contains_key(&c.src) || !seen.insert((c.src.clone(), c.dst.clone(), c.dport)) {
                continue;
            }
            if let Some(mac) = devs.get(&c.dst) {
                let near = c.src.parse::<std::net::Ipv4Addr>().ok().is_some_and(|ip| local.get_or_insert_with(|| self.local_nets().0).v4.iter().any(|n| in_net(ip, n)));
                if near {
                    let known = read_lock(&self.policy).inbound.iter().any(|i| i.same(&c.proto, c.dport, mac));
                    if !known {
                        self.saw_inbound(&c.proto, c.dport, mac, &c.src);
                    }
                }
            }
        }
        out.sort();
        out.dedup();
        let t = now();
        let stale: Vec<String> = { let p = read_lock(&self.policy); out.into_iter().filter(|k| p.out_seen.get(k).is_none_or(|&w| t - w > 60)).collect() };
        if !stale.is_empty() {
            let mut p = write_lock(&self.policy);
            for k in stale {
                p.out_seen.insert(k, t);
            }
            p.trim_out_seen(t);
        }
    }
}
