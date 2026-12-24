use super::*;

impl App {

    pub fn install(&self, base: &Policy, mut new: Policy) -> Result<(), String> {
        let mut live = write_lock(&self.policy);
        new.keep_found(base, &live);
        new.save(&self.policy_path())?;
        *live = new;
        Ok(())
    }

    pub fn change(&self, cfg: Option<Config>, policy: Policy, what: &str) -> Result<u64, String> {
        self.change_with_router(cfg, policy, what, None)
    }

    pub fn change_with_router(&self, cfg: Option<Config>, policy: Policy, what: &str, router: Option<&crate::router::cfg::RouterCfg>) -> Result<u64, String> {
        if let Some(np) = self.pending_port() {
            return Err(format!("A settings port change is waiting. Open the settings page on port {np} to keep it, or let it be undone, before making other changes."));
        }
        let actor = ACTOR.with(|a| a.borrow().clone());
        let refuse = mutex(&self.pending).as_ref().filter(|p| !actor.is_empty() && !p.may_keep(&actor, ACTOR_ADMIN.with(|a| a.get()))).map(|p| {
            let left = p.deadline.saturating_duration_since(Instant::now()).as_secs();
            let by = if p.by.is_empty() { String::new() } else { format!(" by {}", p.by) };
            format!("Another change ({}{by}) is waiting to be confirmed, {left} s left. Try again when it's kept or undone.", p.what)
        });
        if let Some(e) = refuse {
            return Err(e);
        }
        self.keep_pending("Kept by starting a new change");
        let _ = crate::snapshots::save(&self.dir, what, &self.backup_json());
        let mut last = mutex(&self.applying);
        let old_cfg_text = std::fs::read_to_string(&self.conf_path).ok();
        let old_policy = read_lock(&self.policy).clone();
        let cur = read_lock(&self.cfg).clone();
        let old_cfg = cur.clone();
        let addr_changed = matches!((&cur, &cfg), (Some(a), Some(b)) if a.fixed != b.fixed);
        let new_port = match (&cur, &cfg) {
            (Some(a), Some(b)) if a.admin_port != b.admin_port => Some(b.admin_port),
            _ => None,
        };
        let mut policy = policy;
        let router_file = format!("{}/{}", self.dir, crate::router::cfg::FILE);
        let old_router = router.map(|_| std::fs::read_to_string(&router_file).map_or(OldRouter::Absent, OldRouter::Text));
        let Some(c) = cfg.clone().or(cur) else {
            if let Some(r) = router {
                crate::router::cfg::save(&self.dir, r)?;
            }
            let mut live = write_lock(&self.policy);
            policy.keep_found(&old_policy, &live);
            policy.save(&self.policy_path())?;
            *live = policy;
            return Ok(0);
        };
        let mut plan = self.plan(&policy);
        self.route_plan(&mut plan, &c);
        let text = rules::policy_ruleset(&c, &plan);
        self.write_undo(&UndoRecord { old_cfg: old_cfg_text.clone(), old_policy: old_policy.clone(), what: what.into(), secs: c.rollback_secs, addr_changed, old_router: old_router.clone() })
            .map_err(|e| format!("Couldn't save the undo for this change, so nothing was changed: {e}"))?;
        if let Some(r) = router {
            if let Err(e) = crate::router::cfg::save(&self.dir, r) {
                self.clear_undo();
                return Err(format!("Couldn't save the router settings, so nothing was changed: {e}"));
            }
        }
        mutex(&self.detection).invalidate();
        if let Err(e) = crate::apply_text(&c, &text, &last, &self.dir) {
            self.put_router_file_back(&old_router);
            self.clear_undo();
            return Err(e);
        }
        *last = text;
        if matches!((&old_cfg, &cfg), (Some(a), Some(b)) if a.mode != b.mode) {
            let r = (c.mode == crate::config::NetMode::Router).then(|| crate::router::cfg::load(&self.dir));
            if let Err(e) = crate::router::switch::start(&self.dir, &c.wan, &c.lan, r.as_ref()) {
                let _ = crate::undo();
                last.clear();
                self.put_router_file_back(&old_router);
                self.clear_undo();
                return Err(e);
            }
        }
        if addr_changed {
            if let Err(e) = self.set_address(c.fixed.as_ref()) {
                let _ = crate::undo();
                let _ = self.set_address(read_lock(&self.cfg).as_ref().and_then(|c| c.fixed.as_ref()));
                self.put_router_file_back(&old_router);
                self.clear_undo();
                return Err(e);
            }
        }
        let saved = (|| -> Result<(), String> {
            if let Some(c) = &cfg {
                c.save(&self.conf_path)?;
                *write_lock(&self.cfg) = Some(c.clone());
            }
            policy.save(&self.policy_path())
        })();
        if let Err(e) = saved {
            let _ = crate::undo();
            last.clear();
            match &old_cfg_text {
                Some(t) => { let _ = crate::safefile::write(&self.conf_path, t.as_bytes(), false, false); }
                None => { let _ = std::fs::remove_file(&self.conf_path); }
            }
            *write_lock(&self.cfg) = old_cfg;
            if addr_changed {
                let _ = self.set_address(read_lock(&self.cfg).as_ref().and_then(|c| c.fixed.as_ref()));
            }
            let _ = old_policy.save(&self.policy_path());
            self.put_router_file_back(&old_router);
            self.clear_undo();
            self.log.note("alert", &format!("Couldn't save {what} ({e}), so it was undone at once."));
            return Err(format!("Couldn't save the change, so it was undone: {e}"));
        }
        {
            let mut live = write_lock(&self.policy);
            let mut policy = policy;
            policy.keep_found(&old_policy, &live);
            let _ = policy.save(&self.policy_path());
            *live = policy;
        }
        *mutex(&self.pending) = Some(Pending {
            by: ACTOR.with(|a| a.borrow().clone()),
            deadline: Instant::now() + Duration::from_secs(c.rollback_secs),
            secs: c.rollback_secs,
            old_cfg: old_cfg_text,
            old_policy,
            what: what.into(),
            new_port,
            addr_changed,
            old_router,
        });
        self.log.note("setting", &format!("Changed: {what}. Waiting for the browser to confirm."));
        Ok(c.rollback_secs)
    }

    pub fn set_address(&self, fixed: Option<&crate::config::Fixed>) -> Result<(), String> {
        *mutex(&crate::bridge::FIXED) = fixed.cloned();
        crate::bridge::LOCAL_DNS.store(read_lock(&self.policy).dns_on, std::sync::atomic::Ordering::Relaxed);
        let br = crate::bridge::NAME;
        std::thread::spawn(|| {
            for s in [2, 6] {
                std::thread::sleep(std::time::Duration::from_secs(s));
                crate::dnsmod::upstream::reset();
            }
        });
        if !crate::bridge::exists() || crate::bridge::networkd_address(fixed)? {
            return Ok(());
        }
        let run = |args: &[&str]| -> Result<(), String> {
            let out = std::process::Command::new("ip").args(args).output().map_err(|e| format!("can't run ip: {e}"))?;
            if out.status.success() { Ok(()) } else { Err(format!("ip {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim())) }
        };
        let resolv = "/etc/resolv.conf";
        let saved = format!("{}/resolv.conf.dhcp", self.dir);
        let plain_file = std::fs::symlink_metadata(resolv).map(|m| m.file_type().is_file()).unwrap_or(false);
        match fixed {
            Some(f) => {
                self.anyport.stop_dhcp(br);
                let _ = run(&["addr", "flush", "dev", br, "scope", "global"]);
                run(&["addr", "add", &f.cidr(), "dev", br])?;
                if let Some(g) = f.gateway {
                    run(&["route", "replace", "default", "via", &g.to_string(), "dev", br])?;
                }
                if plain_file && !f.dns.is_empty() {
                    if !std::path::Path::new(&saved).exists() {
                        let _ = std::fs::copy(resolv, &saved);
                    }
                    let text: String = f.dns.iter().map(|d| format!("nameserver {d}\n")).collect();
                    let body = format!("# Set by FoilGateway (fixed address).\n{text}");
                    if let Err(e) = crate::safefile::write(resolv, body.as_bytes(), false, false) {
                        eprintln!("foilgw: couldn't update {resolv}: {e}");
                    }
                }
            }
            None => {
                let _ = run(&["addr", "flush", "dev", br, "scope", "global"]);
                if std::fs::copy(&saved, resolv).is_ok() {
                    let _ = std::fs::remove_file(&saved);
                }
                if let Some(p) = net::port(br) {
                    self.anyport.start_dhcp(br, &p.mac);
                }
            }
        }
        Ok(())
    }
}
