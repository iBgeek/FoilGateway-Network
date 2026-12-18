use super::*;

impl App {

    pub fn recover_setup(&self) {
        let w = mutex(&self.wizard).clone();
        if w.applied.is_none() {
            return;
        }
        let _ = crate::undo();
        match &w.old_cfg {
            Some(t) => {
                let _ = crate::safefile::write(&self.conf_path, t.as_bytes(), false, false);
                *write_lock(&self.cfg) = Config::parse(t).ok();
            }
            None => {
                let _ = std::fs::remove_file(&self.conf_path);
                *write_lock(&self.cfg) = None;
            }
        }
        self.log.note("setting", "Setup was undone: the service restarted before anyone confirmed it.");
        self.setup_undone("The gateway restarted before you confirmed, so it went back to how it was. Press Apply again.");
    }

    pub fn setup_mode(&self) -> bool {
        let applied = mutex(&self.wizard).applied.is_some();
        applied || self.needs_setup()
    }

    pub fn start_setup_jobs(self: &Arc<Self>) {
        let a = self.clone();
        std::thread::spawn(move || loop {
                if a.setup_mode() {
                    a.anyport.tick(|| a.setup_mode());
                }
                for n in std::mem::take(&mut *mutex(&a.anyport.notes)) {
                    a.log.note("setting", &n);
                }
                std::thread::sleep(Duration::from_secs(1));
        });
        if !self.setup_mode() {
            self.anyport.resume();
        }
        let a = self.clone();
        let b = self.clone();
        let c = self.clone();
        std::thread::spawn(move || {
            crate::mdns::run(
                move || {
                    let mut v: Vec<String> = if a.setup_mode() { net::ports().into_iter().map(|p| p.name).filter(|n| !net::enslaved(n)).collect() } else { vec![] };
                    if crate::bridge::exists() {
                        v.push(crate::bridge::NAME.to_string());
                    }
                    v
                },
                move |port, asker| {
                    let p = net::port(port)?;
                    let own = p.ips.iter().filter_map(|i| i.split_once('/')).filter_map(|(ip, len)| Some((ip.parse::<std::net::Ipv4Addr>().ok()?, len.parse::<u32>().ok()?)));
                    let mut first = None;
                    for (ip, len) in own {
                        let m = if len == 0 { 0 } else { u32::MAX << (32 - len.min(32)) };
                        if u32::from(ip) & m == u32::from(asker) & m {
                            return Some(ip);
                        }
                        first.get_or_insert(ip);
                    }
                    if b.anyport.owned().setup.iter().any(|s| s == port) && (asker.is_link_local() || asker.is_unspecified() || first.is_none()) {
                        return Some(crate::anyport::SETUP_ADDR);
                    }
                    first.or(b.anyport.owned().setup.iter().any(|s| s == port).then_some(crate::anyport::SETUP_ADDR))
                },
                move |n| c.log.note("setting", n),
            )
        });
    }

    pub(super) fn watch_dhcp(&self) {
        let mut on: Option<(String, crate::dhcpwatch::Watch)> = None;
        loop {
            let wan = read_lock(&self.cfg).as_ref().map(|c| c.wan.clone()).filter(|_| crate::bridge::exists());
            if on.as_ref().map(|o| &o.0) != wan.as_ref() {
                on = wan.and_then(|w| crate::dhcpwatch::Watch::open(&w).map(|s| (w, s)));
            }
            let Some((_, w)) = &on else {
                std::thread::sleep(Duration::from_secs(2));
                continue;
            };
            if let Some(d) = w.next() {
                let text = crate::dhcpwatch::text(&d);
                eprintln!("foilgw: {text}");
                let host = crate::names::tidy(&d.host);
                if !host.is_empty() && d.own {
                    let known = write_lock(&self.policy).devices.get_mut(&d.mac).map(|v| v.hostname = host.clone()).is_some();
                    if !known {
                        let mut heard = mutex(&self.heard);
                        if heard.len() >= 4096 {
                            heard.clear();
                        }
                        heard.insert(d.mac.clone(), host);
                    }
                }
                self.log.add("dhcp", &d.mac, &text, now(), self.tz_offset());
            }
        }
    }

    pub fn restore_bridge(&self) {
        if self.needs_setup() {
            return;
        }
        if crate::bridge::exists() || crate::bridge::networkd_owned() {
            if let Err(e) = crate::bridge::filtering() {
                self.hold_for(&format!("Bridged traffic can't be filtered: {e}"));
            }
            let cfg = read_lock(&self.cfg).clone();
            if let Some(c) = cfg.filter(|c| c.mode == crate::config::NetMode::Router && !crate::router::switch::pending(&self.dir)) {
                if let Err(e) = crate::router::switch::resume(&self.dir, &c.wan, &c.lan, &crate::router::cfg::load(&self.dir)) {
                    self.log.note("alert", &format!("Couldn't turn on routing and NAT: {e}"));
                }
            }
            return;
        }
        let Some(cfg) = read_lock(&self.cfg).clone() else { return };
        match crate::bridge::up(&self.dir, &cfg.wan, &cfg.lan, &self.anyport.ours()) {
            Ok(_) => self.log.note("setting", &format!("Bridge {} rebuilt with {} and {}.", crate::bridge::NAME, cfg.wan, cfg.lan.join(", "))),
            Err(e) => self.log.note("alert", &format!("Couldn't rebuild the bridge: {e}")),
        }
    }
}
