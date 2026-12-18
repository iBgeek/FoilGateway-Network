use super::*;

impl App {

    pub fn note_boot_hold(&self) {
        self.held.store(crate::bridge::holding(), Ordering::Relaxed);
    }

    pub(super) fn hold_for(&self, why: &str) {
        let changed = {
            let mut w = mutex(&self.held_why);
            let changed = *w != why;
            *w = why.to_string();
            changed
        };
        if self.open_anyway.load(Ordering::Relaxed) {
            if changed {
                self.log.note("alert", &format!("{why}. Traffic is passing without the rules because an admin chose to let it through."));
            }
            return;
        }
        if !(crate::bridge::exists() || crate::bridge::networkd_owned()) {
            if changed {
                self.log.note("alert", why);
            }
            return;
        }
        let was = self.held.load(Ordering::Relaxed);
        match crate::bridge::hold() {
            Ok(()) => {
                self.held.store(true, Ordering::Relaxed);
                if changed || !was {
                    self.log.note("alert", &format!("{why}. Traffic through the gateway is blocked until the rules load; the settings page and SSH still work. Open the dashboard to try again or let traffic through."));
                }
            }
            Err(e) => {
                if changed {
                    self.log.note("alert", &format!("{why}. Traffic couldn't be blocked either ({e}), so it may be passing unfiltered."));
                }
            }
        }
    }

    pub(super) fn settle_hold(&self) {
        let failing = !mutex(&self.held_why).is_empty();
        if !self.held.load(Ordering::Relaxed) && !failing {
            return;
        }
        if !self.needs_setup() && (crate::bridge::exists() || crate::bridge::networkd_owned()) {
            if let Err(e) = crate::bridge::filtering() {
                return self.hold_for(&format!("Bridged traffic can't be filtered: {e}"));
            }
        }
        if self.held.load(Ordering::Relaxed) {
            if let Err(e) = crate::bridge::release() {
                self.log.note("alert", &format!("The rules loaded, but traffic is still blocked: {e}. Restart the gateway."));
                return;
            }
            self.held.store(false, Ordering::Relaxed);
        }
        self.open_anyway.store(false, Ordering::Relaxed);
        mutex(&self.held_why).clear();
        if failing {
            self.log.note("setting", "The rules loaded, so traffic through the gateway is flowing again.");
        }
    }

    pub(super) fn retry_hold(&self) {
        if mutex(&self.held_why).is_empty() {
            return;
        }
        let due = mutex(&self.held_retry).is_none_or(|t| t.elapsed() > Duration::from_secs(30));
        if due && mutex(&self.pending).is_none() {
            self.refresh_rules();
        }
    }

    pub fn open_hold(&self, user: &str) -> Result<(), String> {
        self.open_anyway.store(true, Ordering::Relaxed);
        crate::bridge::release()?;
        self.held.store(false, Ordering::Relaxed);
        self.log.note("alert", &format!("{user} let traffic through the gateway without the rules. It is not filtered until the rules load."));
        Ok(())
    }

    pub fn adopt_loaded_rules(&self) -> bool {
        let mut last = mutex(&self.applying);
        if !last.is_empty() {
            return false;
        }
        match crate::applied_still_loaded() {
            Some(t) => {
                eprintln!("rules: the kernel still has the rules the last run loaded (same generation), no reload needed for them");
                *last = t;
                true
            }
            None => false,
        }
    }

    pub(super) fn load_rules(&self) -> Result<(), String> {
        if self.needs_setup() {
            return Ok(());
        }
        let mut last = mutex(&self.applying);
        if mutex(&self.pending).is_some() {
            return Err(WAITING.into());
        }
        let Some(cfg) = read_lock(&self.cfg).clone() else { return Ok(()) };
        if last.is_empty() {
            if let Some(t) = crate::applied_still_loaded() {
                eprintln!("rules: the kernel still has the rules the last run loaded (same generation), no reload needed for them");
                *last = t;
            }
        }
        let text = self.ruleset(&cfg);
        if *last == text {
            return Ok(());
        }
        mutex(&self.detection).invalidate();
        if let Some(batch) = (!last.is_empty()).then(|| crate::rules::element_update(&last, &text)).flatten() {
            let t = std::time::Instant::now();
            match crate::apply_elements(&batch, &text) {
                Ok(()) => {
                    eprintln!("rules: list sets updated in place in {} ms ({} nft lines, no reload)", t.elapsed().as_millis(), batch.lines().count());
                    mutex(&self.detection).rules_changed();
                    crate::remember_applied(&text);
                    *last = text;
                    return Ok(());
                }
                Err(e) => eprintln!("rules: in-place list update failed ({e}), reloading the whole ruleset"),
            }
        }
        let applied = crate::apply_text(&cfg, &text, &last, &self.dir);
        mutex(&self.detection).rules_changed();
        applied.and_then(|_| crate::confirm())?;
        crate::remember_applied(&text);
        *last = text;
        Ok(())
    }
}
