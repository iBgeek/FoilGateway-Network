use super::*;
use std::sync::atomic::AtomicBool;

pub fn serve(app: App) -> Result<(), String> {
    let acct = "/proc/sys/net/netfilter/nf_conntrack_acct";
    if std::fs::read_to_string(acct).map(|v| v.trim() != "1").unwrap_or(true) {
        let _ = std::fs::write(acct, "1");
    }
    let app = Arc::new(app);
    std::thread::spawn(|| {
        crate::net::all_ports_cached();
    });
    let tls = cert(&app.dir)?;
    crate::startup("certificate ready");
    app.undo_after_restart();
    let want = read_lock(&app.cfg).as_ref().map(|c| c.admin_port).unwrap_or(FALLBACK_PORT);
    let want = std::env::var("FOILGW_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(want);
    let (conns, port) = match bind_settings(&app, want) {
        Ok(c) => (c, want),
        Err(e) if want != FALLBACK_PORT => match bind_settings(&app, FALLBACK_PORT) {
            Ok(c) => {
                if let Some(c) = write_lock(&app.cfg).as_mut() {
                    c.admin_port = FALLBACK_PORT;
                    if !c.safety_ports.contains(&FALLBACK_PORT) {
                        c.safety_ports.push(FALLBACK_PORT);
                    }
                }
                app.log.note("alert", &format!("The settings page couldn't use port {want} ({e}), so it is on port {FALLBACK_PORT} for now. Pick a free port in Settings."));
                (c, FALLBACK_PORT)
            }
            Err(e2) => return Err(format!("can't listen on port {want} ({e}) or {FALLBACK_PORT} ({e2})")),
        },
        Err(e) => return Err(format!("can't listen on port {want}: {e}")),
    };
    crate::startup("settings port bound");
    crate::notify::start(&app.dir);
    app.log.note("setting", &format!("FoilGateway {} started, settings page on port {port}.", env!("CARGO_PKG_VERSION")));
    app.note_boot_hold();
    let configured = read_lock(&app.cfg).is_some() && !app.needs_setup();
    if configured && mutex(&app.wizard).applied.is_none() && app.adopt_loaded_rules() {
        crate::WARM.store(true, Ordering::Relaxed);
        crate::startup("warm restart: kernel rules match, services first");
        app.start_jobs();
        crate::startup("jobs started");
        let a = app.clone();
        std::thread::spawn(move || {
            a.refresh_rules();
            crate::startup("rules loaded");
        });
    } else {
        if configured {
            app.refresh_rules();
        }
        crate::startup("rules loaded");
        app.recover_setup();
        app.start_jobs();
        crate::startup("jobs started");
    }
    let rollback = read_lock(&app.cfg).as_ref().map(|c| c.rollback_secs).unwrap_or(180);
    crate::updater::start_background(app.dir.clone(), rollback);
    install_signal_handlers();
    let stop_wd = Arc::new(AtomicBool::new(false));
    crate::sdnotify::start_watchdog(stop_wd.clone());
    crate::router::multiwan::start_monitor(app.clone(), stop_wd.clone());
    let a = app.clone();
    let stop_wd_clone = stop_wd.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_millis(250));
        if a.restart.load(Ordering::Relaxed) || SHUTDOWN_SIGNAL.load(Ordering::Relaxed) {
            let is_restart = a.restart.load(Ordering::Relaxed);
            stop_wd_clone.store(true, Ordering::Relaxed);
            crate::sdnotify::stopping();
            if is_restart {
                std::thread::sleep(Duration::from_millis(500));
            }
            let deadline = std::time::Instant::now() + Duration::from_millis(1500);
            while OPEN.load(Ordering::Relaxed) > 0 && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(50));
            }
            a.log.checkpoint();
            a.dns.qlog.checkpoint();
            std::process::exit(0);
        }
    });
    crate::startup("settings page accepting");
    crate::sdnotify::ready();
    listen_on(app, tls, conns, port)
}

pub(super) const FALLBACK_PORT: u16 = 8443;

pub(super) static LISTENING: Mutex<Vec<u16>> = Mutex::new(Vec::new());

pub(super) fn bind_any(port: u16) -> std::io::Result<TcpListener> {
    TcpListener::bind(("::", port)).or_else(|_| TcpListener::bind(("0.0.0.0", port)))
}

pub(super) fn bind_settings(app: &Arc<App>, port: u16) -> std::io::Result<std::sync::mpsc::IntoIter<TcpStream>> {
    let conns = follow(app.clone(), port)?;
    LISTENING.lock().unwrap_or_else(|e| e.into_inner()).push(port);
    Ok(conns)
}

pub(super) fn port_free(port: u16) -> bool {
    if LISTENING.lock().unwrap_or_else(|e| e.into_inner()).contains(&port) {
        return true;
    }
    let began = std::time::Instant::now();
    loop {
        match bind_any(port) {
            Ok(_) => return true,
            Err(e) if e.raw_os_error() == Some(libc::EADDRINUSE) && began.elapsed() < crate::dnsmod::listen::HANDOFF_WAIT && crate::dnsmod::listen::only_starting_helpers_hold(port, false) => std::thread::sleep(std::time::Duration::from_millis(2)),
            Err(_) => return false,
        }
    }
}

pub(super) fn port_problem(port: u64, current: u16) -> Option<String> {
    if !(1..=65535).contains(&port) || port == 22 {
        return Some("Pick a port from 1 to 65535, but not 22 (that's SSH).".into());
    }
    if port == 53 {
        return Some("Pick another port; 53 is for DNS.".into());
    }
    if port as u16 != current && !port_free(port as u16) {
        return Some(format!("Port {port} is already in use by another program on the gateway. Pick another."));
    }
    None
}

pub(super) fn listen_on(app: Arc<App>, tls: Arc<rustls::ServerConfig>, conns: impl Iterator<Item = TcpStream>, port: u16) -> Result<(), String> {
    eprintln!("foilgw: settings page on https://0.0.0.0:{port}/");
    let (tx, rx) = std::sync::mpsc::channel::<(TcpStream, Slot)>();
    let rx = Arc::new(Mutex::new(rx));
    let mut workers = 0;
    for s in conns {
        let ip = peer_ip(&s);
        if !admin_reachable(&app, &ip) {
            continue;
        }
        let safety = ip.parse::<IpAddr>().is_ok_and(|a| app.cfg.read().unwrap_or_else(|e| e.into_inner()).as_ref().is_some_and(|c| c.safety_hosts.iter().any(|h| *h == a)));
        let Some(slot) = Slot::take(&ip, safety) else {
            if idle_from(&ip) == 0 {
                continue;
            }
            shed(&ip);
            if DEFERRED.fetch_add(1, Ordering::Relaxed) < MAX_DEFERRED {
                let tx = tx.clone();
                std::thread::spawn(move || {
                    for _ in 0..40 {
                        std::thread::sleep(Duration::from_millis(50));
                        if let Some(slot) = Slot::take(&ip, safety) {
                            let _ = tx.send((s, slot));
                            break;
                        }
                    }
                    DEFERRED.fetch_sub(1, Ordering::Relaxed);
                });
            } else {
                DEFERRED.fetch_sub(1, Ordering::Relaxed);
            }
            continue;
        };
        let busy = OPEN.load(Ordering::Relaxed);
        if busy > workers && workers < MAX_OPEN {
            workers += 1;
            let (app, tls, rx) = (app.clone(), tls.clone(), rx.clone());
            std::thread::spawn(move || loop {
                let next = rx.lock().unwrap_or_else(|e| e.into_inner()).recv();
                let Ok((s, slot)) = next else { return };
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handle(&app, tls.clone(), s)));
                drop(slot);
            });
        }
        let _ = tx.send((s, slot));
    }
    Ok(())
}

pub(super) fn spawn_listener(app: &Arc<App>, port: u16) {
    let tls = match cert(&app.dir) {
        Ok(t) => t,
        Err(e) => return app.log.note("alert", &format!("The settings page couldn't open port {port} ({e}). The port change will be undone when its timer runs out.")),
    };
    if LISTENING.lock().unwrap_or_else(|e| e.into_inner()).contains(&port) {
        return;
    }
    match bind_settings(app, port) {
        Ok(conns) => {
            let a = app.clone();
            std::thread::spawn(move || {
                let _ = listen_on(a, tls, conns, port);
            });
        }
        Err(e) => app.log.note("alert", &format!("The settings page couldn't open port {port} ({e}). The port change will be undone when its timer runs out.")),
    }
}

pub(super) fn port_not_kept_here(app: &App, req: &Req) -> Option<Resp> {
    let np = app.pending_port().filter(|np| *np != req.local_port)?;
    Some(ok(json!({ "kept": false, "port": np, "error": format!("To keep the port change, open the settings page on its new port ({np}).") })))
}

pub(super) fn peer_ip(s: &TcpStream) -> String {
    match s.peer_addr().map(|a| a.ip()) {
        Ok(IpAddr::V6(v)) => v.to_ipv4_mapped().map(|x| x.to_string()).unwrap_or(v.to_string()),
        Ok(ip) => ip.to_string(),
        Err(_) => String::new(),
    }
}

pub(super) fn admin_reachable(app: &App, ip: &str) -> bool {
    let Ok(a) = ip.parse::<IpAddr>() else { return false };
    let cfg = read_lock(&app.cfg);
    cfg.as_ref().is_none_or(|c| crate::side_probe::admin_allowed(a, c, &app.dir))
}


static SHUTDOWN_SIGNAL: AtomicBool = AtomicBool::new(false);

pub(super) fn shutdown_requested() -> bool {
    SHUTDOWN_SIGNAL.load(Ordering::Relaxed)
}

extern "C" fn handle_term_signal(_: libc::c_int) {
    SHUTDOWN_SIGNAL.store(true, Ordering::Relaxed);
}

fn install_signal_handlers() {
    unsafe {
        libc::signal(libc::SIGTERM, handle_term_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, handle_term_signal as *const () as libc::sighandler_t);
    }
}
