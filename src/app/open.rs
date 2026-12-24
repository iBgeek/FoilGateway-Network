use super::*;

impl App {
    pub fn geo_wait(&self) {
        let mut h = mutex(&self.geo_loading);
        if let Some(t) = h.take() {
            if let Ok(db) = t.join() {
                *write_lock(&self.geo) = db;
                self.geo_reloaded();
            }
            crate::startup("location database opened");
        }
    }

    pub fn open(conf_path: &str) -> App {
        App::open_in(conf_path, &crate::state_dir())
    }

    pub fn open_in(conf_path: &str, dir: &str) -> App {
        let dir = dir.to_string();
        let _ = std::fs::create_dir_all(&dir);
        let installed = [format!("{dir}/users.json"), format!("{dir}/capture.db")].iter().any(|p| std::path::Path::new(p).exists());
        let log = Log::open(&format!("{dir}/capture.db")).unwrap_or_else(|e| {
            eprintln!("{e}; logging to memory only");
            match Log::open(":memory:") {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("foilgw: cannot open in-memory capture log: {e}");
                    std::process::exit(1);
                }
            }
        });
        crate::startup("log database opened");
        *mutex(&crate::bridge::FIXED) = Config::load(conf_path).ok().and_then(|c| c.fixed);
        let (policy, policy_notes) = Policy::open_with_notes(&format!("{dir}/policy.json"), installed);
        crate::startup("settings file read");
        let geo_dir = std::path::PathBuf::from(format!("{dir}/geo"));
        let geo_loading = std::thread::Builder::new().name("geo-open".into()).spawn({
            let d = geo_dir.clone();
            move || geo::Db::open(&d)
        });
        let (geo, geo_loading) = match geo_loading {
            Ok(h) => (geo::Db::default(), Some(h)),
            Err(_) => (geo::Db::open(&geo_dir), None),
        };
        crate::startup("location database opening");
        let anyport = Arc::new(crate::anyport::AnyPort::open(&dir));
        crate::startup("anyport opened");
        let dns = Arc::new(crate::dnsmod::service::Dns::new(&dir));
        crate::startup("DNS state opened");
        crate::bridge::LOCAL_DNS.store(policy.dns_on, std::sync::atomic::Ordering::Relaxed);
        let app = App {
            conf_path: conf_path.into(),
            cfg: RwLock::new(Config::load(conf_path).ok()),
            policy: RwLock::new({
                let mut p = policy;
                for d in p.devices.values_mut() {
                    d.vendor = crate::oui::tidy(&d.vendor);
                }
                p
            }),
            auth: Auth::load(&format!("{dir}/users.json")),
            log,
            storage: RwLock::new(crate::storage::load(&dir)),
            storage_status: Mutex::new(Default::default()),
            seen: Mutex::new(lists::SeenAddrs::load(&format!("{dir}/addresses.json"))),
            l2: Mutex::new(crate::l2::Tracker::load(&format!("{dir}/l2seen.json"))),
            feeds: RwLock::new(Feeds::default()),
            geo: RwLock::new(geo),
            geo_loading: Mutex::new(geo_loading),
            pending: Mutex::new(None),
            inbound_dirty: AtomicBool::new(false),
            inbound_saved: Mutex::new(None),
            learning: Mutex::new(Learning::default()),
            live: Mutex::new(Live::default()),
            map_traffic: Mutex::new(Default::default()),
            speed_test: Arc::new(Default::default()),
            detection: Mutex::new(Default::default()),
            heard: Mutex::new(HashMap::new()),
            asked: Mutex::new(HashMap::new()),
            home: Mutex::new((None, 0)),
            started: Instant::now(),
            wizard: Mutex::new(crate::wizard::load(&dir)),
            anyport,
            setup_step: Mutex::new(()),
            applying: Mutex::new(String::new()),
            held: AtomicBool::new(false),
            held_why: Mutex::new(String::new()),
            open_anyway: AtomicBool::new(false),
            held_retry: Mutex::new(None),
            geo_cache: Mutex::new((Vec::new(), u64::MAX, Arc::default())),
            geo_gen: Default::default(),
            geo_dirty: AtomicBool::new(false),
            geo_running: AtomicBool::new(false),
            geo_job: Mutex::new(GeoJob::default()),
            restart: AtomicBool::new(false),
            recent: Mutex::new(Default::default()),
            pdns: Mutex::new(Default::default()),
            owners: Default::default(),
            dns,
            dir,
        };
        crate::startup("settings, log and location database opened");
        for n in policy_notes {
            app.log.note("alert", &format!("Settings file: {n}."));
        }
        app.load_feeds();
        crate::startup("block lists loaded");
        if let Some(n) = app.auth.load_note() {
            app.log.add("alert", "", &n, now(), app.tz_offset());
        }
        app
    }

    pub fn policy_path(&self) -> String {
        format!("{}/policy.json", self.dir)
    }

    pub fn needs_setup(&self) -> bool {
        !self.auth.has_users() || read_lock(&self.cfg).is_none() || mutex(&self.wizard).active
    }
}
