use super::*;

impl App {
    #[cfg(test)]
    pub fn load_rules_for_test(&self) -> Result<(), String> {
        self.load_rules()
    }

    pub fn confirm_pending_as(&self, from: &str, user: &str, admin: bool) -> bool {
        let mine = mutex(&self.pending).as_ref().is_some_and(|p| p.may_keep(user, admin));
        mine && self.confirm_pending(from)
    }

    pub fn pending_port(&self) -> Option<u16> {
        mutex(&self.pending).as_ref().and_then(|p| p.new_port)
    }

    #[cfg(test)]
    pub fn wait_for_port_for_test(&self, port: u16) {
        self.test_pending("tester");
        if let Some(p) = mutex(&self.pending).as_mut() {
            p.new_port = Some(port);
        }
    }

    #[cfg(test)]
    pub fn test_pending(&self, by: &str) {
        let old_policy = read_lock(&self.policy).clone();
        *mutex(&self.pending) = Some(Pending { by: by.into(), deadline: Instant::now() + Duration::from_secs(60), secs: 60, old_cfg: None, old_policy, what: "test".into(), new_port: None, addr_changed: false, old_router: None });
    }

    pub fn confirm_pending(&self, from: &str) -> bool {
        let by = if from.is_empty() { String::new() } else { format!(" from {from}") };
        self.keep_pending(&format!("Confirmed{by}"))
    }

    pub(super) fn keep_pending(&self, how: &str) -> bool {
        let Some(p) = mutex(&self.pending).take() else { return false };
        let _ = crate::confirm();
        {
            let last = mutex(&self.applying);
            if !last.is_empty() {
                crate::remember_applied(&last);
            }
        }
        self.clear_undo();
        crate::bridge::clear_pending(&self.dir);
        self.log.note("setting", &format!("Kept: {}. {how}.", p.what));
        if p.new_port.is_some() {
            self.restart.store(true, Ordering::Relaxed);
        }
        true
    }

    pub fn undo_now(&self) {
        if let Some(p) = mutex(&self.pending).as_mut() {
            p.deadline = Instant::now();
        }
        self.undo_if_late();
    }

    pub fn wait_settled(&self) {
        drop(mutex(&self.applying));
    }

    pub(super) fn undo_if_late(&self) {
        let mut last = mutex(&self.applying);
        let mut slot = mutex(&self.pending);
        let late = slot.as_ref().is_some_and(|p| Instant::now() >= p.deadline);
        if !late {
            return;
        }
        let Some(p) = slot.take() else {
            return;
        };
        drop(slot);
        match &p.old_cfg {
            Some(t) => {
                let _ = crate::safefile::write(&self.conf_path, t.as_bytes(), false, false);
                *write_lock(&self.cfg) = Config::parse(t).ok();
            }
            None => {
                let _ = std::fs::remove_file(&self.conf_path);
                *write_lock(&self.cfg) = None;
            }
        }
        self.put_router_file_back(&p.old_router);
        let t0 = Instant::now();
        let res = crate::undo();
        let took = t0.elapsed().as_secs();
        if took > 15 {
            self.log.note("alert", &format!("Putting the ports back took {took} s."));
        }
        last.clear();
        if p.addr_changed {
            let fixed = read_lock(&self.cfg).as_ref().and_then(|c| c.fixed.clone());
            if let Err(e) = self.set_address(fixed.as_ref()) {
                self.log.note("setting", &format!("Couldn't put the old address back: {e}"));
            }
        }
        self.reapply_router_file(&p.old_router);
        let mut old = p.old_policy;
        let mut live = write_lock(&self.policy);
        let base = old.clone();
        old.keep_found(&base, &live);
        let _ = old.save(&self.policy_path());
        *live = old;
        drop(live);
        self.clear_undo();
        drop(last);
        let how = if res.is_ok() { "" } else { " (the system timer does the rules)" };
        self.log.note("setting", &format!("Undone: {}. Nobody confirmed within {} s{how}.", p.what, p.secs));
        self.setup_undone(&format!("Nobody confirmed within {} seconds, so the gateway took the bridge apart and went back to how it was. Check the cables and try again.", p.secs));
    }

    pub(super) fn put_router_file_back(&self, old: &Option<OldRouter>) {
        let Some(old) = old else { return };
        let p = format!("{}/{}", self.dir, crate::router::cfg::FILE);
        let r = match old {
            OldRouter::Text(t) => crate::safefile::write(&p, t.as_bytes(), true, true).map_err(|e| e.to_string()),
            OldRouter::Absent => match std::fs::remove_file(&p) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
                _ => Ok(()),
            },
        };
        if let Err(e) = r {
            self.log.note("alert", &format!("Couldn't put the old router settings back: {e}"));
        }
    }

    fn reapply_router_file(&self, old: &Option<OldRouter>) {
        if old.is_none() {
            return;
        }
        let Some(c) = read_lock(&self.cfg).clone().filter(|c| c.mode == crate::config::NetMode::Router) else { return };
        if crate::router::switch::pending(&self.dir) {
            return;
        }
        if let Err(e) = crate::router::switch::apply(&self.dir, &c.wan, &c.lan, &crate::router::cfg::load(&self.dir)) {
            self.log.note("alert", &format!("Couldn't put the old router settings back in force: {e}"));
        }
    }

    pub(super) fn undo_path(&self) -> String {
        format!("{}/pending-undo.json", self.dir)
    }

    pub(super) fn write_undo(&self, r: &UndoRecord) -> Result<(), String> {
        let path = self.undo_path();
        let tmp = format!("{path}.new");
        let text = serde_json::to_string(r).map_err(|e| e.to_string())?;
        std::fs::write(&tmp, text).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        if let Ok(f) = std::fs::File::open(&tmp) {
            let _ = f.sync_all();
        }
        std::fs::rename(&tmp, &path).map_err(|e| e.to_string())
    }

    pub(super) fn clear_undo(&self) {
        let _ = std::fs::remove_file(self.undo_path());
    }

    pub fn undo_after_restart(&self) {
        let path = self.undo_path();
        if crate::router::switch::pending(&self.dir) {
            if let Err(e) = crate::router::switch::undo(&self.dir) {
                self.log.note("alert", &format!("Couldn't fully put the ports back after a restart: {e}"));
            }
        }
        let Ok(text) = std::fs::read_to_string(&path) else { return };
        let r: UndoRecord = match serde_json::from_str(&text) {
            Ok(r) => r,
            Err(e) => {
                let _ = std::fs::rename(&path, format!("{path}.bad"));
                self.log.note("alert", &format!("A change was waiting for its confirm when the gateway stopped, but its undo file could not be read ({e}). The change was kept. The file was saved as pending-undo.json.bad."));
                return;
            }
        };
        match &r.old_cfg {
            Some(t) => {
                let _ = crate::safefile::write(&self.conf_path, t.as_bytes(), false, false);
                *write_lock(&self.cfg) = Config::parse(t).ok();
            }
            None => {
                let _ = std::fs::remove_file(&self.conf_path);
                *write_lock(&self.cfg) = None;
            }
        }
        self.put_router_file_back(&r.old_router);
        if r.addr_changed {
            let fixed = read_lock(&self.cfg).as_ref().and_then(|c| c.fixed.clone());
            if let Err(e) = self.set_address(fixed.as_ref()) {
                self.log.note("setting", &format!("Couldn't put the old address back: {e}"));
            }
        }
        let mut old = r.old_policy;
        let mut live = write_lock(&self.policy);
        let base = old.clone();
        old.keep_found(&base, &live);
        let _ = old.save(&self.policy_path());
        *live = old;
        drop(live);
        mutex(&self.applying).clear();
        self.clear_undo();
        self.log.note("setting", &format!("Undone after restart: {}. The gateway stopped before anyone confirmed it.", r.what));
        self.setup_undone("The gateway restarted before you confirmed, so it went back to how it was. Press Apply again.");
    }

    pub fn setup_undone(&self, why: &str) {
        let mut w = mutex(&self.wizard);
        if w.applied.take().is_none() {
            return;
        }
        if !w.created_user.is_empty() {
            let _ = self.auth.remove_last(&w.created_user);
            w.created_user.clear();
        }
        w.step = "Review".into();
        w.note = why.into();
        if let Err(e) = crate::wizard::save(&self.dir, &w) { self.log.note("alert", &e); }
    }

    #[cfg(test)]
    pub fn last_rules_build_for_test(&self) -> Option<Instant> {
        *mutex(&self.held_retry)
    }

    #[cfg(test)]
    pub fn set_last_rules_build_for_test(&self, t: Instant) {
        *mutex(&self.held_retry) = Some(t);
    }

    pub fn refresh_rules_unless_recent(&self, within: std::time::Duration) -> bool {
        if mutex(&self.held_retry).is_some_and(|t| t.elapsed() < within) {
            return false;
        }
        self.refresh_rules();
        true
    }

    pub fn refresh_rules(&self) {
        mutex(&self.detection).invalidate();
        *mutex(&self.held_retry) = Some(Instant::now());
        match self.load_rules() {
            Err(e) if e != WAITING => self.hold_for(&format!("Couldn't update the rules: {e}")),
            Err(_) => {}
            Ok(()) => self.settle_hold(),
        }
    }
}
