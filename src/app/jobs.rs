use super::*;

impl App {
    pub fn start_jobs(self: &Arc<Self>) {
        self.restore_bridge();
        crate::startup("bridge restored");
        self.start_dns();
        crate::startup("DNS started");
        let a = self.clone();
        job_thread("router-tick", move || {
            let mut first = true;
            let began = std::time::Instant::now();
            loop {
                let wan = read_lock(&a.cfg).as_ref().map(|c| c.wan.clone()).unwrap_or_default();
                let (dns_on, block_v6) = { let p = read_lock(&a.policy); (p.dns_on, p.block_ipv6) };
                let serving = crate::router::run::tick(&a.dir, &wan, dns_on, block_v6);
                if std::mem::take(&mut first) {
                    crate::startup(if serving { "router tick done (DHCP servers started)" } else { "router tick done (LAN not up yet, DHCP retried every 250 ms)" });
                }
                std::thread::sleep(crate::router::run::next_tick_wait(serving, began.elapsed()));
            }
        });
        let a = self.clone();
        job_thread("dhcp-watch", move || loop {
            let w = a.clone();
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || w.watch_dhcp()));
            a.log.note("alert", "The DHCP watcher stopped unexpectedly and was started again. If this keeps happening, restart the gateway.");
            std::thread::sleep(Duration::from_secs(5));
        });
        self.start_setup_jobs();
        let a = self.clone();
        job_thread("storage-job", move || {
            let started = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
            loop {
                let w = a.clone();
                if std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || w.storage_tick(started))).is_err() {
                    a.log.note("alert", "The storage job stopped unexpectedly and was started again.");
                }
                std::thread::sleep(Duration::from_secs(60));
            }
        });
        let a = self.clone();
        job_thread("poll-l2", move || loop {
            std::thread::sleep(Duration::from_secs(10));
            a.poll_l2();
        });
        let a = self.clone();
        job_thread("undo-late", move || loop {
            a.undo_if_late();
            std::thread::sleep(Duration::from_millis(500));
        });
        let a = self.clone();
        job_thread("poll-2s", move || loop {
            timed("poll_devices", || a.poll_devices());
            timed("poll_traffic", || a.poll_traffic());
            timed("poll_inbound", || a.poll_inbound());
            timed("poll_detection", || a.poll_detection());
            timed("poll_block_count", || a.poll_block_count());
            timed("expire_audit", || a.expire_audit());
            timed("expire_allows", || a.expire_allows());
            timed("flush_seen", || a.flush_seen());
            timed("retry_hold", || a.retry_hold());
            let wan = read_lock(&a.cfg).as_ref().map(|c| c.wan.clone()).unwrap_or_default();
            timed("upnp_tick", || a.upnp_tick(&wan));
            timed("vlan_tick", || a.vlan_tick(&wan));
            timed("names_tick", || a.names_tick());
            timed("vpn_tick", || a.vpn_tick());
            timed("old_lan_tick", || crate::web::routerapi::old_lan_tick(&a));
            timed("qos_tick", || crate::web::routerapi::qos_tick(&a));
            std::thread::sleep(Duration::from_secs(2));
        });
        let a = self.clone();
        job_thread("kmsg-read", move || a.read_kernel_log());
        self.start_name_jobs();
        let a = self.clone();
        job_thread("port-job", move || loop {
            if let Some(c) = read_lock(&a.cfg).clone() {
                let mut ports = c.lan.clone();
                ports.push(c.wan.clone());
                crate::router::spread::apply(&ports);
            }
            std::thread::sleep(Duration::from_secs(60));
        });
        let a = self.clone();
        job_thread("mem-job", move || {
            let mut n = 0u64;
            loop {
                std::thread::sleep(Duration::from_secs(60));
                timed("check_surges", || a.check_surges());
                timed("tidy_maps", || a.tidy_maps());
                if n % 10 == 0 {
                    eprintln!("{}", a.mem_line());
                    if let Some(l) = take_cpu_line() {
                        eprintln!("foilgw: {l}");
                    }
                }
                n += 1;
            }
        });
        let a = self.clone();
        job_thread("cert-job", move || loop {
            std::thread::sleep(Duration::from_secs(60));
            match crate::certs::check(&a.dir) {
                Some(Ok(_)) => a.log.note("setting", "New certificate for the settings page (address changed or due to renew)."),
                Some(Err(e)) => a.log.note("alert", &format!("Couldn't renew the settings page certificate: {e}")),
                None => {}
            }
        });
        let a = self.clone();
        job_thread("find-names", move || loop {
            a.find_names();
            std::thread::sleep(Duration::from_secs(30));
        });
        let a = self.clone();
        job_thread("geo-job", move || {
            a.geo_wait();
            let dir = format!("{}/geo", a.dir);
            if read_lock(&a.policy).geo {
                eprintln!("foilgw: location database on, files in {dir}");
            } else {
                eprintln!("foilgw: location database is off in Settings, nothing to download");
            }
            let mut done = None;
            loop {
                let up = timed_val("update_geo", || a.update_geo());
                if let Some(gen) = a.geo_rules_due(up, done) {
                    timed("refresh_rules(geo)", || a.refresh_rules());
                    done = Some(gen);
                }
                if read_lock(&a.geo).loaded() {
                    timed("home_place", || { a.home_place(); });
                }
                std::thread::sleep(Duration::from_secs(60));
            }
        });
        let a = self.clone();
        job_thread("site-resolve", move || loop {
            if timed_val("resolve_sites", || a.resolve_sites()) {
                timed("refresh_rules(sites)", || a.refresh_rules());
            }
            std::thread::sleep(Duration::from_secs(300));
        });
        let a = self.clone();
        job_thread("feeds-job", move || loop {
            timed("update_feeds", || a.update_feeds());
            timed("refresh_rules(feeds)", || { a.refresh_rules_unless_recent(Duration::from_secs(240)); });
            let days = read_lock(&a.policy).log_days.max(1);
            timed("log_prune", || a.log.prune(days));
            std::thread::sleep(Duration::from_secs(300));
        });
    }

    pub(super) fn start_dns(self: &Arc<Self>) {
        if !crate::warm() {
            crate::dnsmod::service::Dns::clean_start();
        }
        let a = self.clone();
        let may_ask: Arc<crate::dnsmod::listen::MayAsk> = {
            let a = a.clone();
            Arc::new(move |ip: std::net::IpAddr| read_lock(&a.cfg).as_ref().is_none_or(|c| crate::side_probe::dns_allowed(ip, c)))
        };
        let mac_of: Arc<crate::dnsmod::listen::MacOf> = {
            let a = a.clone();
            Arc::new(move |ip: std::net::IpAddr| a.device_by_ip(&ip.to_string()).map(|(m, _)| m).unwrap_or_default())
        };
        let on_done: Arc<crate::dnsmod::listen::OnDone> = {
            let a = a.clone();
            let mac_of = mac_of.clone();
            Arc::new(move |ip: std::net::IpAddr, req: &[u8], d: &crate::dnsmod::server::Done| {
                let mac = mac_of(ip);
                a.dns.log(ip, &mac, req, d);
                if let (Some(m), Some(ans)) = (crate::pdns::parse_mac(&mac), crate::pdns::parse_dns(&d.reply)) {
                    mutex(&a.pdns).record(m, &ans, now());
                }
            })
        };
        let started = std::thread::Builder::new()
            .name("dns-sync".into())
            .spawn(move || {
                let mut n: u64 = 0;
                loop {
                    let (on, s, white, black) = {
                        let p = read_lock(&a.policy);
                        (p.dns_on, p.dns.clone(), p.white.clone(), p.black.clone())
                    };
                    let s = a.dns_without_self(s);
                    if n == 0 {
                        crate::startup("DNS settings ready");
                    }
                    a.dns.sync(on, &s, &white, &black, may_ask.clone(), mac_of.clone(), on_done.clone());
                    if n == 0 {
                        crate::startup("DNS first sync done");
                    }
                    if n % 30 == 0 {
                        timed("dns_tick", || a.dns.tick(on, &s, a.tz_offset()));
                        timed("dns_rate_alerts", || a.dns_rate_alerts(&s));
                    }
                    n += 1;
                    std::thread::sleep(Duration::from_secs(2));
                }
            });
        if let Err(e) = started {
            eprintln!("foilgw: can't start DNS sync: {e}");
        }
    }

    pub(super) fn dns_without_self(&self, mut s: crate::dnsmod::server::Settings) -> crate::dnsmod::server::Settings {
        let own: Vec<std::net::IpAddr> = net::all_ports_cached().iter().flat_map(|p| p.ips.iter()).filter_map(|i| i.split('/').next()?.parse().ok()).collect();
        let fallback = match read_lock(&self.cfg).as_ref() {
            Some(c) if c.mode == crate::config::NetMode::Router => crate::router::run::isp_dns(&crate::router::cfg::load(&self.dir), &c.wan),
            _ => Vec::new(),
        };
        s.upstreams = crate::dnsmod::upstream::not_self(&s.upstreams, &own, &fallback);
        s
    }

    pub(super) fn dns_rate_alerts(&self, s: &crate::dnsmod::server::Settings) {
        let ips: Vec<std::net::IpAddr> = std::mem::take(&mut *mutex(&self.dns.engine.limited));
        for ip in ips {
            let who = self.device_by_ip(&ip.to_string()).map(|(m, d)| format!("{} ({ip})", App::device_label(&d, &m))).unwrap_or_else(|| ip.to_string());
            self.log.note("alert", &format!("DNS: {who} asked for more than {} names in a minute, so its lookups were slowed down. A device doing this may be misbehaving or infected.", s.rate_limit));
        }
    }
}

pub(crate) fn rss_kb() -> i64 {
    std::fs::read_to_string("/proc/self/statm").ok().and_then(|t| t.split_whitespace().nth(1).and_then(|v| v.parse::<i64>().ok())).map(|p| p * 4).unwrap_or(0)
}

pub(crate) fn slow_line(name: &str, ms: u128, rss_delta_kb: i64) -> Option<String> {
    (ms >= 250 || rss_delta_kb.abs() >= 4096).then(|| format!("slow job: {name} {ms} ms, rss {rss_delta_kb:+} kB"))
}

pub(crate) fn job_thread(name: &str, f: impl FnOnce() + Send + 'static) {
    if let Err(e) = std::thread::Builder::new().name(name.into()).spawn(f) {
        eprintln!("foilgw: could not start the {name} thread: {e}");
    }
}

pub(crate) fn thread_cpu_us() -> u64 {
    let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    if unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t) } != 0 {
        return 0;
    }
    t.tv_sec as u64 * 1_000_000 + t.tv_nsec as u64 / 1000
}

static JOB_CPU: Mutex<BTreeMap<String, u64>> = Mutex::new(BTreeMap::new());

pub(crate) fn note_cpu(name: &str, us: u64) {
    let mut m = mutex(&JOB_CPU);
    match m.get_mut(name) {
        Some(v) => *v += us,
        None => {
            m.insert(name.to_string(), us);
        }
    }
}

pub(crate) fn cpu_line(m: &mut BTreeMap<String, u64>, top: usize) -> Option<String> {
    let mut v: Vec<(String, u64)> = std::mem::take(m).into_iter().filter(|(_, us)| *us >= 1000).collect();
    if v.is_empty() {
        return None;
    }
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let total: u64 = v.iter().map(|(_, us)| us).sum();
    let parts: Vec<String> = v.iter().take(top).map(|(n, us)| format!("{n} {} ms", us / 1000)).collect();
    Some(format!("cpu by job: {} ms in total, top {}", total / 1000, parts.join(", ")))
}

pub(crate) fn take_cpu_line() -> Option<String> {
    cpu_line(&mut mutex(&JOB_CPU), 8)
}

pub(crate) fn timed_val<T>(name: &str, f: impl FnOnce() -> T) -> T {
    let r0 = rss_kb();
    let c0 = thread_cpu_us();
    let t = std::time::Instant::now();
    let v = f();
    note_cpu(name, thread_cpu_us().saturating_sub(c0));
    let grew = rss_kb() - r0;
    if grew >= PURGE_KB {
        purge();
    }
    if let Some(l) = slow_line(name, t.elapsed().as_millis(), grew) {
        eprintln!("foilgw: {l}");
    }
    v
}

const PURGE_KB: i64 = 2048;

#[cfg(target_env = "musl")]
unsafe extern "C" {
    fn mi_collect(force: bool);
}

pub(crate) fn purge() {
    #[cfg(target_env = "musl")]
    unsafe {
        mi_collect(true)
    }
    #[cfg(target_env = "gnu")]
    unsafe {
        libc::malloc_trim(0);
    }
}

pub(crate) fn timed(name: &str, f: impl FnOnce()) {
    timed_val(name, f)
}

#[cfg(test)]
mod timed_tests {
    #[test]
    fn job_cpu_is_summed_per_job_and_reported_busiest_first_then_cleared() {
        let mut m = std::collections::BTreeMap::new();
        m.insert("poll_devices".to_string(), 1_500_000u64);
        m.insert("poll_traffic".to_string(), 2_400_000);
        m.insert("flush_seen".to_string(), 200);
        m.insert("names_tick".to_string(), 30_000);
        assert_eq!(super::cpu_line(&mut m, 2).as_deref(), Some("cpu by job: 3930 ms in total, top poll_traffic 2400 ms, poll_devices 1500 ms"));
        assert!(m.is_empty());
        assert_eq!(super::cpu_line(&mut m, 2), None);
    }

    #[test]
    fn a_timed_job_adds_its_own_thread_cpu_not_wall_time() {
        let name = "cpu_test_job_r37";
        super::timed(name, || std::thread::sleep(std::time::Duration::from_millis(60)));
        super::timed(name, || {
            let t = std::time::Instant::now();
            let mut x = 0u64;
            while t.elapsed() < std::time::Duration::from_millis(30) {
                x = x.wrapping_mul(31).wrapping_add(7);
            }
            std::hint::black_box(x);
        });
        let us = super::mutex(&super::JOB_CPU).get(name).copied().unwrap_or(0);
        assert!(us >= 10_000, "a busy job is counted: {us} us");
        assert!(us < 60_000 + 30_000, "sleeping is not CPU: {us} us");
        super::mutex(&super::JOB_CPU).remove(name);
    }

    #[test]
    fn job_threads_carry_their_name_for_per_thread_profiles() {
        let (tx, rx) = std::sync::mpsc::channel();
        super::job_thread("poll-2s", move || {
            let _ = tx.send(std::thread::current().name().map(String::from));
        });
        assert_eq!(rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap().as_deref(), Some("poll-2s"));
        let comm = std::fs::read_dir("/proc/self/task").unwrap().flatten().filter_map(|e| std::fs::read_to_string(e.path().join("comm")).ok()).count();
        assert!(comm > 0);
    }
    #[test]
    fn slow_or_memory_heavy_jobs_are_named() {
        assert_eq!(super::slow_line("poll_devices", 10, 100), None);
        assert_eq!(super::slow_line("poll_devices", 300, 0).as_deref(), Some("slow job: poll_devices 300 ms, rss +0 kB"));
        assert_eq!(super::slow_line("poll_detection", 5, 16000).as_deref(), Some("slow job: poll_detection 5 ms, rss +16000 kB"));
        assert_eq!(super::slow_line("tidy_maps", 5, -5000).as_deref(), Some("slow job: tidy_maps 5 ms, rss -5000 kB"));
        assert!(super::rss_kb() > 0);
    }

    fn alone(name: &str) {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--ignored", "--test-threads=1", "--nocapture"])
            .env("FOILGW_ALONE", "1")
            .output()
            .unwrap();
        let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert!(out.status.success() && text.contains("1 passed"), "{name} in its own process:
{text}");
    }

    #[test]
    fn memory_checks_run_in_their_own_process_so_other_tests_cannot_move_the_numbers() {
        alone("app::jobs::timed_tests::memory_a_job_freed_is_given_back_after_the_job");
        alone("app::jobs::timed_tests::memory_a_batch_of_parallel_site_lookups_leaves_nothing_behind");
    }

    #[test]
    #[ignore]
    fn memory_a_batch_of_parallel_site_lookups_leaves_nothing_behind() {
        if std::env::var_os("FOILGW_ALONE").is_none() {
            return;
        }
        let sites: Vec<String> = (0..320).map(|i| format!("site{i:03}.example")).collect();
        let look = |s: &str| {
            let v: Vec<String> = (0..2_000).map(|i| format!("{s}-{i}-198.51.100.{}", i % 250)).collect();
            Ok(vec![v[v.len() - 1].clone()])
        };
        let _ = crate::app::feeds_test_batched(&sites, look);
        super::purge();
        let r0 = super::rss_kb();
        for _ in 0..5 {
            let (found, _) = crate::app::feeds_test_batched(&sites, look);
            assert_eq!(found.len(), 320);
            super::purge();
        }
        let threads = std::fs::read_dir("/proc/self/task").map(|d| d.count()).unwrap_or(0);
        assert!(threads <= 3, "lookup threads left running: {threads}");
        assert!(super::rss_kb() - r0 < 4_096, "rss grew {} kB over 5 passes of 320 parallel lookups", super::rss_kb() - r0);
    }

    #[test]
    #[ignore]
    fn memory_a_job_freed_is_given_back_after_the_job() {
        if std::env::var_os("FOILGW_ALONE").is_none() {
            return;
        }
        let (before, after) = std::thread::spawn(|| {
            let mut v: Vec<String> = (0..400_000).map(|i| format!("telemetry-host-{i}.example.com")).collect();
            v.retain(|s| s.ends_with('7'));
            let keep = v;
            let before = super::rss_kb();
            super::purge();
            let after = super::rss_kb();
            drop(keep);
            (before, after)
        })
        .join()
        .unwrap();
        assert!(after <= before, "rss before purge {before} kB, after {after} kB");
        let r0 = super::rss_kb();
        for _ in 0..5 {
            super::timed("refresh_rules(test)", || {
                let text: String = (0..60_000).map(|i| format!("add element inet fgw telemetry {{ 10.{}.{}.{} }}
", i % 250, (i / 250) % 250, i % 7)).collect();
                assert!(text.len() > 1_000_000);
            });
        }
        assert!(super::rss_kb() - r0 < 16_384, "rss grew {} kB over 5 rule cycles", super::rss_kb() - r0);
    }
}
