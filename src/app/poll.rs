use super::*;

impl App {
    pub fn poll_devices(&self) {
        let Some(lan) = read_lock(&self.cfg).as_ref().map(|c| c.lan.clone()) else { return };
        let mut leases = net::leases();
        let t0 = now().max(0) as u64;
        for (mac, (until, ip, host)) in self.own_leases(&crate::router::cfg::load(&self.dir)) {
            if until > t0 {
                leases.insert(mac, (ip.to_string(), host));
            }
        }
        let learned = net::learned();
        let neigh: HashMap<String, String> = net::neighbours().into_iter().filter(|n| n.dev == crate::bridge::NAME || lan.contains(&n.dev)).map(|n| (n.mac, n.ip)).collect();
        let found: Vec<(String, String, String)> = crate::bridge::macs_on(&lan)
            .into_iter()
            .map(|mac| {
                let ip = neigh.get(&mac).or(learned.get(&mac)).or(leases.get(&mac).map(|l| &l.0)).cloned().unwrap_or_default();
                let host = leases.get(&mac).map(|l| l.1.clone()).filter(|h| !h.is_empty() && h != "*").or_else(|| mutex(&self.heard).remove(&mac)).unwrap_or_default();
                (mac, ip, host)
            })
            .collect();
        let t = now();
        let mut changed_rules = false;
        let mut new_ones = Vec::new();
        let mut waiting = 0;
        let mut flood = false;
        let mut dirty = false;
        let forgot;
        {
            let mut p = write_lock(&self.policy);
            let default = p.new_devices;
            let mut learning = mutex(&self.learning);
            forgot = forget_old_devices(&mut p, t);
            let own = own_macs();
            let stripped = strip_own(&mut p, &own);
            changed_rules |= stripped > 0;
            dirty |= stripped > 0;
            changed_rules |= forgot > 0 && default != DevicePolicy::Normal;
            for (mac, ip, host) in found {
                if own.contains(&mac.to_lowercase()) {
                    continue;
                }
                if !p.devices.contains_key(&mac) && !learning.admit(t, p.devices.len()) {
                    waiting += 1;
                    if p.devices.len() >= DEVICES_MAX && !learning.flood_noted {
                        learning.flood_noted = true;
                        flood = true;
                    }
                    continue;
                }
                match p.devices.get_mut(&mac) {
                    Some(d) => {
                        if !ip.is_empty() && d.ip != ip {
                            d.ip = ip;
                            dirty = true;
                        }
                        if !host.is_empty() && d.hostname != host {
                            d.hostname = host;
                            dirty = true;
                        }
                        d.last_seen = t;
                    }
                    None => {
                        let sticky = sticky_name_hint(&p.devices, &mac, &ip, &host, t, p.sticky_identity);
                        let mut d = Device {
                            ip,
                            vendor: crate::oui::vendor(&mac),
                            policy: default,
                            first_seen: t,
                            last_seen: t,
                            new: true,
                            hostname: host,
                            ..Default::default()
                        };
                        if let Some((name, _)) = sticky {
                            if d.name.is_empty() {
                                d.name = name;
                            }
                        }
                        changed_rules |= default != DevicePolicy::Normal;
                        new_ones.push((mac.clone(), d.clone()));
                        p.devices.insert(mac, d);
                    }
                }
            }
        }
        let off = self.tz_offset();
        for (mac, d) in &new_ones {
            let label = Self::device_label(d, mac);
            let maker = if d.vendor.is_empty() { "unknown maker".into() } else { d.vendor.clone() };
            let sticky = if crate::oui::is_private(mac) && !d.name.is_empty() {
                " Looks like a renamed private address; kept the earlier name."
            } else {
                ""
            };
            self.log.add("device", mac, &format!("New device {label} at {} ({maker}). Set to {}.{}", d.ip, d.policy.label(), sticky), t, off);
        }
        if flood {
            self.log.note("alert", &format!("The device list is full ({DEVICES_MAX} devices), so new devices aren't being added. Something on your network may be making up addresses (a MAC flood). Remove devices you don't need on the Devices page."));
        } else if waiting > 0 && new_ones.len() == NEW_DEVICES_PER_MIN {
            self.log.note("device", &format!("More than {NEW_DEVICES_PER_MIN} new devices in a minute; {waiting} more will be added over the next minutes."));
        }
        if forgot > 0 {
            self.log.note("device", &format!("Removed {forgot} unnamed device(s) not seen for 30 days."));
        }
        if !new_ones.is_empty() || changed_rules || forgot > 0 || dirty || t % 600 < 2 {
            let _ = read_lock(&self.policy).save(&self.policy_path());
        }
        let reload = mutex(&self.learning).reload_now(changed_rules, Instant::now());
        if reload {
            self.refresh_rules();
        }
    }

    pub fn poll_traffic(&self) {
        let map_counts = crate::maptraffic::counters();
        let mut tracker=mutex(&self.map_traffic);
        match map_counts {Some(counters)=>tracker.sample(counters,Instant::now()),None=>tracker.invalidate()}
        drop(tracker);
        let up = net::device_bytes("dev_up");
        let routed = read_lock(&self.cfg).as_ref().is_some_and(|c| c.mode == crate::config::NetMode::Router);
        let down = if routed {
            let mut by_addr = net::device_bytes("dev_down4");
            by_addr.extend(net::device_bytes("dev_down6"));
            net::fold_by_mac(&by_addr, &net::addr_owners())
        } else {
            net::device_bytes("dev_down")
        };
        let ports = read_lock(&self.cfg).as_ref().map(|c| (c.wan.clone(), c.lan.clone()));
        let (cpu_on, wan_on, lan_on) = {
            let p = read_lock(&self.policy);
            (p.card_on("cpu"), p.card_on("wan"), p.card_on("lan"))
        };
        let ticks = if cpu_on { Some(net::cpu_ticks()) } else { None };
        let mut l = mutex(&self.live);
        match ticks {
            Some((busy, total)) => {
                let (pb, pt) = l.cpu_prev;
                if total > pt && pt > 0 {
                    l.cpu = (busy - pb.min(busy)) as f64 * 100.0 / (total - pt) as f64;
                }
                l.cpu_prev = (busy, total);
            }
            None => {
                l.cpu_prev = (0, 0);
                l.cpu = 0.0;
            }
        }
        let secs = l.last_at.map(|t| t.elapsed().as_secs_f64()).unwrap_or(0.0);
        let macs: std::collections::BTreeSet<&String> = up.keys().chain(down.keys()).collect();
        let mut rates = HashMap::new();
        for mac in macs {
            let now_v = (up.get(mac).copied().unwrap_or(0), down.get(mac).copied().unwrap_or(0));
            let prev = l.last.get(mac).copied();
            let delta = match prev {
                Some(p) => (if now_v.0 >= p.0 { now_v.0 - p.0 } else { now_v.0 }, if now_v.1 >= p.1 { now_v.1 - p.1 } else { now_v.1 }),
                None => now_v,
            };
            l.last.insert(mac.clone(), now_v);
            let t = l.totals.entry(mac.clone()).or_default();
            t.0 += delta.0;
            t.1 += delta.1;
            if secs > 0.0 && prev.is_some() {
                rates.insert(mac.clone(), (delta.0 as f64 / secs, delta.1 as f64 / secs));
            }
        }
        l.last.retain(|m, _| up.contains_key(m) || down.contains_key(m));
        if let Some((wan, lans)) = ports {
            let mut bps = HashMap::new();
            for n in std::iter::once(&wan).chain(&lans) {
                let now_v = net::port_bytes(n);
                let rate = match l.port_last.insert(n.clone(), now_v) {
                    Some(p) if secs > 0.0 && now_v.0 >= p.0 && now_v.1 >= p.1 => (((now_v.0 - p.0) * 8) as f64 / secs, ((now_v.1 - p.1) * 8) as f64 / secs),
                    _ => (0.0, 0.0),
                };
                bps.insert(n.clone(), rate);
            }
            l.wan_bps = if wan_on { bps[&wan] } else { (0.0, 0.0) };
            l.lan_bps = if lan_on { lans.iter().map(|n| bps[n]).fold((0.0, 0.0), |s, r| (s.0 + r.1, s.1 + r.0)) } else { (0.0, 0.0) };
            l.port_last.retain(|n, _| bps.contains_key(n));
            l.port_bps = bps;
        }
        l.rates = rates;
        l.last_at = Some(Instant::now());
    }

    pub(super) fn read_kernel_log(&self) {
        let Ok(mut f) = std::fs::File::open("/dev/kmsg") else {
            self.log.note("alert", "Can't read the kernel log, so blocks won't show in the Capture Log.");
            return;
        };
        let _ = f.seek(std::io::SeekFrom::End(0));
        let r = std::io::BufReader::new(f);
        for line in r.lines() {
            let Ok(line) = line else { continue };
            if let Some(b) = parse_block(&line) {
                self.record_block(&b);
            }
        }
    }
}
