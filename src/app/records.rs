use super::*;

impl App {
    pub fn record_block(&self, b: &Block) {
        let reason = rules::REASONS.iter().find(|r| r.0 == b.reason).map(|r| r.1).unwrap_or("not allowed in");
        let lan = read_lock(&self.cfg).as_ref().map(|c| c.lan.clone()).unwrap_or_default();
        let came_in = if b.physin.is_empty() { &b.inif } else { &b.physin };
        let outbound = lan.contains(came_in);
        let (dev_ip, other) = if outbound { (&b.src, &b.dst) } else { (&b.dst, &b.src) };
        let dev_mac = if outbound { &b.smac } else { &b.dmac };
        let known = read_lock(&self.policy).devices.get(dev_mac).cloned().map(|d| (dev_mac.clone(), d));
        let (mac, label) = match known.or_else(|| self.device_by_ip(dev_ip)) {
            Some((m, d)) => (m.clone(), Self::device_label(&d, &m)),
            None => (String::new(), dev_ip.clone()),
        };
        if b.reason == "wan" && !mac.is_empty() && b.dport > 0 && (b.proto == "tcp" || b.proto == "udp") {
            self.saw_inbound(&b.proto, b.dport, &mac, other);
        }
        let dir = if outbound { "to" } else { "from" };
        let place = other.parse().ok().and_then(|ip| read_lock(&self.geo).locate(ip)).map(|p| format!(" ({})", p.country)).unwrap_or_default();
        let at = now();
        let text = if b.audit { format!("{label} {dir} {other}{place}: would be blocked ({reason}), let through by audit") } else { format!("{label} {dir} {other}{place}: {reason}") };
        let off = self.tz_offset();
        let domain = if mac.is_empty() { String::new() } else { self.domain_of(&mac, other) };
        let meta = crate::caplog::Meta { reason: b.reason.clone(), remote: other.clone(), proto: b.proto.clone(), port: b.dport, dir: if outbound { "out" } else { "in" }.into(), domain, outcome:if b.audit{"audit_allowed"}else{"dropped"}.into() };
        self.log.add_block(if b.audit { "audit" } else { "block" }, &mac, &text, at, off, &meta);
        if !b.audit { self.log.handle_stopped_alerts(&mac,&meta); }
        mutex(&self.recent).add(
            crate::recent::Key { mac: mac.clone(), reason: b.reason.clone(), remote: other.clone(), proto: b.proto.clone(), port: b.dport, outbound, audit: b.audit },
            at,
        );
        if b.reason=="wan" && b.audit && !mac.is_empty() {
            self.log.add_block("alert",&mac,&format!("{label} received a new router-side {0} {1} attempt from {other}. Audit is on, so it was let through.",b.proto,b.dport),at,off,&meta);
        }
        if b.reason == "threat" && b.audit {
            self.log.add_block("alert", &mac, &format!("{label} reached {dir} {other}, which is on a threat list. Audit is on, so it was let through."), at, off, &meta);
        }
    }

    pub fn poll_block_count(&self) {
        static LAST: Mutex<Option<Instant>> = Mutex::new(None);
        {
            let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
            if last.is_some_and(|t| t.elapsed() < Duration::from_secs(10)) {
                return;
            }
            *last = Some(Instant::now());
        }
        if let Some(n) = crate::net::blocked_counter() {
            self.log.tally_blocks(self.midnight(), n);
        }
    }

    pub fn blocked_today(&self, logged: i64) -> i64 {
        self.log.blocks_counted(self.midnight()).map_or(logged, |n| n.max(logged))
    }

    pub fn poll_detection(&self){
        let on=read_lock(&self.policy).deep_detect;
        let epoch=mutex(&self.detection).epoch();
        let snapshot=super::jobs::timed_val("poll_detection:snapshot",||if on{crate::detection::snapshot()}else{Ok(crate::detection::Snapshot{signals:vec![],generation:0,crowd:vec![]})});
        let Some((alerts,resolved))=super::jobs::timed_val("poll_detection:ingest",||{let mut detector=mutex(&self.detection);detector.ingest_since(epoch,on,snapshot).map(|alerts|(alerts,detector.take_resolved()))}) else {return};
        if let Err(e)=super::jobs::timed_val("poll_detection:resolve_tcp",||self.log.resolve_tcp(&resolved)){mutex(&self.detection).storage_failed(e);return;}
        for a in alerts{let label=read_lock(&self.policy).devices.get(&a.mac).map(|d|Self::device_label(d,&a.mac)).unwrap_or(a.mac.clone());
            let text=if a.reason=="fan_out"{format!("{label}: TCP attempts {} {} different addresses on port {} were refused or unanswered within 60 seconds (one port tried across many hosts, as worms and network scans do).",if a.outbound{"to"}else{"from"},a.count,a.ports.first().copied().unwrap_or(0))}else if a.reason=="possible_scan"{format!("{label}: too many new connections {} {} to check one by one ({} at once, possibly a scan).",if a.outbound{"to"}else{"from"},a.remote,a.count)}else if a.reason=="port_sweep"{format!("{label}: {} distinct TCP destination ports {} {} in 60 seconds.",a.count,if a.outbound{"to"}else{"from"},a.remote)}else{format!("{label}: {} TCP attempts {} {} were refused or had no SYN-ACK within 10 seconds.",a.count,if a.outbound{"to"}else{"from"},a.remote)};
            if let Err(e)=self.log.pattern(&a,now(),&text){mutex(&self.detection).storage_failed(e);return;}
        }
    }

    pub fn check_surges(&self) { mutex(&self.recent).prune(now()); }

    pub fn mem_line(&self) -> String {
        let st = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let kb = |k: &str| st.lines().find_map(|l| l.strip_prefix(k)).map(|v| v.trim().trim_end_matches(" kB").trim().to_string()).unwrap_or_default();
        let (pd, pi) = mutex(&self.pdns).lens();
        let (sites, addrs) = {
            let s = mutex(&self.seen);
            (s.sites.len(), s.sites.values().map(|m| m.len()).sum::<usize>())
        };
        let (totals, rates) = {
            let l = mutex(&self.live);
            (l.totals.len(), l.rates.len())
        };
        format!(
            "mem: rss {} kB, threads {}, dns cache {}, pdns {pd}/{pi}, owners {}, recent {}, seen {sites} sites/{addrs} addrs, l2 {}, heard {}, asked {}, live {totals}/{rates}, rules text {} B",
            kb("VmRSS:"),
            kb("Threads:"),
            self.dns.engine.cache_len(),
            self.owners.len(),
            mutex(&self.recent).len(),
            mutex(&self.l2).seen.len(),
            mutex(&self.heard).len(),
            mutex(&self.asked).len(),
            self.applying.try_lock().map(|a| a.len()).unwrap_or(0),
        )
    }

    pub(super) fn tidy_maps(&self) {
        let known: std::collections::HashSet<String> = read_lock(&self.policy).devices.keys().cloned().collect();
        let mut l = mutex(&self.live);
        let Live { totals, last, rates, .. } = &mut *l;
        totals.retain(|m, _| known.contains(m) || last.contains_key(m));
        rates.retain(|m, _| last.contains_key(m));
        drop(l);
        mutex(&self.heard).retain(|m, _| !known.contains(m));
    }

    pub fn expire_audit(&self) {
        let t = now();
        if mutex(&self.pending).is_some() {
            return;
        }
        let done: Vec<String> = {
            let mut p = write_lock(&self.policy);
            let mut done = Vec::new();
            for (m, d) in p.devices.iter_mut() {
                if d.audit_until != 0 && d.audit_until <= t {
                    d.audit_until = 0;
                    done.push(Self::device_label(d, m));
                }
            }
            if !done.is_empty() {
                let _ = p.save(&self.policy_path());
            }
            done
        };
        if !done.is_empty() {
            self.log.note("setting", &format!("Audit time is up for {}. Blocking as normal again.", done.join(", ")));
            self.refresh_rules();
        }
    }

    pub fn expire_allows(&self) {
        if mutex(&self.pending).is_some() {
            return;
        }
        let t = now();
        let gone = {
            let mut p = write_lock(&self.policy);
            if !p.white_expiry && p.white_until.is_empty() && p.devices.values().all(|d| d.allow_until.is_empty()) {
                return;
            }
            let gone = p.expire_allows(t);
            if !gone.is_empty() {
                let _ = p.save(&self.policy_path());
            }
            gone
        };
        if !gone.is_empty() {
            self.log.note("setting", &format!("Allow time is up: {}. Blocking as normal again.", gone.join("; ")));
            self.refresh_rules();
        }
    }
}
