use super::*;

impl App {
    pub fn resolve_sites(&self) -> bool {
        let Some(_busy) = Busy::take(&RESOLVING) else { return false };
        self.resolve_sites_once()
    }

    pub(super) fn resolve_sites_once(&self) -> bool {
        let p = read_lock(&self.policy).clone();
        let mut sites: Vec<String> = Vec::new();
        for e in p.white.iter().chain(&p.black).chain(p.devices.values().flat_map(|d| d.allow.iter().chain(&d.deny))) {
            if let Ok(Entry::Site(s)) = parse_entry(e) {
                sites.push(s);
            }
        }
        if p.telemetry_all || p.devices.values().any(|d| d.telemetry && !d.telemetry_off) {
            sites.extend(read_lock(&self.feeds).telemetry_hosts.iter().cloned());
        }
        sites.sort();
        sites.dedup();
        let pace = sites.len() > 30;
        let gap = if pace { Duration::from_millis(SITE_GAP_MS) } else { Duration::ZERO };
        let look = |s: &str| {
            let mut tmp = lists::SeenAddrs::default();
            tmp.refresh_checked(s).map(|_| tmp.of(s))
        };
        let answers = |n: &str| !pace || lists::lookup(n).is_ok();
        let (found, _stopped) = resolve_batched(&sites, gap, look, answers);
        let mut seen = mutex(&self.seen);
        let mut changed = false;
        for (s, addrs) in found {
            changed |= seen.merge(&s, &addrs, now());
        }
        drop(seen);
        mutex(&self.seen).save(&format!("{}/addresses.json", self.dir));
        changed
    }

    pub fn warm_lists(&self) {
        let p = read_lock(&self.policy).clone();
        p.white.iter().chain(&p.black).chain(p.devices.values().flat_map(|d| d.allow.iter().chain(&d.deny))).for_each(|e| self.warm(e));
    }

    pub fn warm(&self, entry: &str) {
        if let Ok(Entry::Site(s)) = parse_entry(entry) {
            let mut tmp = lists::SeenAddrs::default();
            tmp.refresh(&s);
            mutex(&self.seen).merge(&s, &tmp.of(&s), now());
        }
    }

    pub(super) fn feed_dir(&self) -> String {
        format!("{}/feeds", self.dir)
    }

    pub(super) fn load_feeds(&self) {
        let dir = self.feed_dir();
        let off_ids = read_lock(&self.policy).feeds_off.clone();
        let mut f = Feeds::default();
        for (feed, threat) in lists::TELEMETRY.iter().map(|x| (x, false)).chain(lists::THREATS.iter().map(|x| (x, true))) {
            let path = format!("{dir}/{}.txt", feed.id);
            let off = off_ids.contains(feed.id);
            let text = if off { String::new() } else { std::fs::read_to_string(&path).unwrap_or_default() };
            let fetched = std::fs::metadata(&path).ok().and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs() as i64).unwrap_or(0);
            let entries = if feed.hosts {
                let h = lists::parse_hosts(&text);
                let n = h.len();
                for x in &h {
                    f.host_feed.entry(x.clone()).or_insert(feed.id);
                }
                f.telemetry_hosts.extend(h);
                n
            } else {
                let a = lists::parse_addresses(&text);
                let target = if threat { &mut f.threats } else { &mut f.telemetry };
                a.iter().for_each(|x| target.add(x));
                let n = a.len();
                f.addr_feeds.push((feed.id, a));
                n
            };
            let old_err = read_lock(&self.feeds).status.get(feed.id).map(|s| s.error.clone()).unwrap_or_default();
            f.status.insert(feed.id.into(), FeedStatus { id: feed.id.into(), name: feed.name.into(), url: feed.url.into(), entries, fetched_at: fetched, error: old_err, off });
        }
        f.telemetry_hosts.sort();
        f.telemetry_hosts.dedup();
        *write_lock(&self.feeds) = f;
    }

    pub fn update_feeds(&self) {
        let Some(_busy) = Busy::take(&FEEDS_BUSY) else { return };
        self.update_feeds_once();
    }

    pub(super) fn update_feeds_once(&self) {
        let p = read_lock(&self.policy).clone();
        let tele = p.telemetry_all || p.devices.values().any(|d| d.telemetry && !d.telemetry_off);
        let dir = self.feed_dir();
        let _ = std::fs::create_dir_all(&dir);
        let mut got = false;
        for (feed, on) in lists::TELEMETRY.iter().map(|x| (x, tele)).chain(lists::THREATS.iter().map(|x| (x, p.threats))) {
            let forced = mutex(&FEED_FORCE).remove(feed.id);
            if !on || p.feeds_off.contains(feed.id) {
                continue;
            }
            let path = format!("{dir}/{}.txt", feed.id);
            let age = std::fs::metadata(&path).ok().and_then(|m| m.modified().ok()).and_then(|t| t.elapsed().ok());
            if !forced && age.is_some_and(|a| a < Duration::from_secs(24 * 3600)) {
                continue;
            }
            match lists::fetch_text(feed.url) {
                Ok(text) => {
                    let count = |t: &str| if feed.hosts { lists::parse_hosts(t).len() } else { lists::parse_addresses(t).len() };
                    let old = std::fs::read_to_string(&path).map(|t| count(&t)).unwrap_or(0);
                    let new = count(&text);
                    let error = match lists::suspicious_drop(new, old) {
                        Some(why) => {
                            self.log.note("download", &format!("{} from {}: {why}.", feed.name, feed.url));
                            why
                        }
                        None => {
                            if let Err(e) = crate::safefile::write(&path, text.as_bytes(), false, false) {
                                self.log.note("download", &format!("{} couldn't be saved: {e}", feed.name));
                            }
                            self.log.note("download", &format!("Downloaded {} from {}, {:.0} KB, {new} entries.", feed.name, feed.url, text.len() as f64 / 1000.0));
                            got = true;
                            String::new()
                        }
                    };
                    if let Some(s) = write_lock(&self.feeds).status.get_mut(feed.id) {
                        s.error = error;
                    }
                }
                Err(e) => {
                    self.log.note("download", &format!("{} from {} didn't download: {e}", feed.name, feed.url));
                    if let Some(s) = write_lock(&self.feeds).status.get_mut(feed.id) {
                        s.error = e;
                    }
                }
            }
        }
        if got {
            self.load_feeds();
            self.refresh_rules();
            if self.resolve_sites() {
                self.refresh_rules();
            }
        }
    }

    pub fn feeds_changed(&self) {
        self.load_feeds();
        self.refresh_rules();
    }

    pub fn update_geo(&self) -> GeoUpdate {
        if !read_lock(&self.policy).geo {
            return GeoUpdate::Unchanged;
        }
        if now() < geo::NEXT_TRY.load(Ordering::Relaxed) {
            return GeoUpdate::Failed;
        }
        self.geo_wait();
        let Some(_busy) = Busy::take(&geo::BUSY) else { return GeoUpdate::Failed };
        let dir = std::path::PathBuf::from(format!("{}/geo", self.dir));
        let force = geo::FORCE.swap(false, Ordering::AcqRel);
        let first = !read_lock(&self.geo).loaded() || force;
        let (m, prev) = month_of(now());
        let res = geo::refresh(&dir, &m, &prev, first, force);
        let out = match &res {
            Some(Ok(_)) => GeoUpdate::Changed,
            Some(Err(_)) => GeoUpdate::Failed,
            None => GeoUpdate::Unchanged,
        };
        match res {
            Some(Ok(line)) => {
                self.log.note("download", &line);
                let db = geo::Db::open(&dir);
                *write_lock(&self.geo) = db;
                self.geo_reloaded();
            }
            Some(Err(e)) => {
                let n = geo::FAILS.fetch_add(1, Ordering::Relaxed) + 1;
                geo::NEXT_TRY.store(now() + geo::backoff(n), Ordering::Relaxed);
                if force {
                    geo::FORCE.store(true, Ordering::Release);
                }
                let mins = geo::backoff(n) / 60;
                let line = format!("{e} Trying again in {mins} minute{}.", if mins == 1 { "" } else { "s" });
                eprintln!("foilgw: {line}");
                self.log.note("download", &line);
            }
            None => {}
        }
        if out != GeoUpdate::Failed {
            geo::FAILS.store(0, Ordering::Relaxed);
            geo::NEXT_TRY.store(0, Ordering::Relaxed);
        }
        out
    }

    pub fn geo_rules_due(&self, up: GeoUpdate, done: Option<u64>) -> Option<u64> {
        let gen = self.geo_gen.load(Ordering::Relaxed);
        geo_refresh_due(up, done, gen, read_lock(&self.geo).loaded()).then_some(gen)
    }

    pub fn geo_now(self: &Arc<Self>) {
        geo::NEXT_TRY.store(0, Ordering::Relaxed);
        geo::FAILS.store(0, Ordering::Relaxed);
        let a = self.clone();
        std::thread::spawn(move || {
            while a.update_geo() == GeoUpdate::Failed && read_lock(&a.policy).geo && geo::FAILS.load(Ordering::Relaxed) < 4 {
                let wait = (geo::NEXT_TRY.load(Ordering::Relaxed) - now()).clamp(1, 3600);
                std::thread::sleep(Duration::from_secs(wait as u64));
            }
            a.refresh_rules();
        });
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeoUpdate {
    Failed,
    Unchanged,
    Changed,
}

pub fn geo_refresh_due(up: GeoUpdate, done: Option<u64>, gen: u64, loaded: bool) -> bool {
    loaded && (up == GeoUpdate::Changed || done != Some(gen))
}

pub(super) const SITE_BATCH: usize = 16;

#[cfg(test)]
pub(crate) fn test_batched<F: Fn(&str) -> Result<Vec<String>, ()> + Sync>(sites: &[String], look: F) -> (Vec<(String, Vec<String>)>, bool) {
    resolve_batched(sites, Duration::ZERO, look, |_| true)
}
const STEADY: &str = "github.com";

pub(super) fn resolve_batched<F, A>(sites: &[String], gap: Duration, look: F, answers: A) -> (Vec<(String, Vec<String>)>, bool)
where
    F: Fn(&str) -> Result<Vec<String>, ()> + Sync,
    A: Fn(&str) -> bool,
{
    let mut out = Vec::with_capacity(sites.len());
    let mut known = String::from(STEADY);
    for (i, chunk) in sites.chunks(SITE_BATCH).enumerate() {
        if i > 0 && !gap.is_zero() {
            std::thread::sleep(gap);
        }
        let got: Vec<Result<Vec<String>, ()>> = std::thread::scope(|sc| {
            let look = &look;
            let hs: Vec<_> = chunk.iter().map(|site| std::thread::Builder::new().name("site-lookup".into()).stack_size(256 * 1024).spawn_scoped(sc, move || look(site))).collect();
            hs.into_iter().map(|h| h.ok().and_then(|h| h.join().ok()).unwrap_or(Err(()))).collect()
        });
        let all_failed = got.iter().all(|r| r.is_err());
        for (site, r) in chunk.iter().zip(got) {
            if r.is_ok() {
                known = site.clone();
            }
            out.push((site.clone(), r.unwrap_or_default()));
        }
        if all_failed && !answers(STEADY) && !answers(&known) {
            eprintln!("foilgw: DNS stopped answering (a whole batch of {} site lookups failed, then {STEADY} and {known}); site lookups paused until the next pass", chunk.len());
            return (out, true);
        }
    }
    (out, false)
}

#[cfg(test)]
mod batch_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn names(n: usize) -> Vec<String> {
        (0..n).map(|i| format!("site{i:03}.example")).collect()
    }

    #[test]
    fn sites_are_looked_up_in_parallel_batches_of_16_and_kept_in_order() {
        let sites = names(40);
        let (now_in, peak) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let look = |s: &str| {
            let n = now_in.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(n, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(40));
            now_in.fetch_sub(1, Ordering::SeqCst);
            Ok(vec![format!("192.0.2.{}", s[4..7].parse::<u8>().unwrap())])
        };
        let t = std::time::Instant::now();
        let (found, stopped) = resolve_batched(&sites, Duration::ZERO, look, |_| true);
        assert!(!stopped);
        assert_eq!(found.iter().map(|(s, _)| s.clone()).collect::<Vec<_>>(), sites);
        assert_eq!(found[39].1, vec!["192.0.2.39".to_string()]);
        let p = peak.load(Ordering::SeqCst);
        assert!(p > 1 && p <= SITE_BATCH, "peak parallel lookups {p}");
        assert!(t.elapsed() < Duration::from_millis(40 * 40 / 4), "40 lookups of 40 ms took {:?}", t.elapsed());
    }

    #[test]
    fn a_whole_failed_batch_stops_the_pass_only_when_dns_itself_stopped_answering() {
        let sites = names(40);
        let (found, stopped) = resolve_batched(&sites, Duration::ZERO, |_| Err(()), |_| false);
        assert!(stopped);
        assert_eq!(found.len(), SITE_BATCH);
        let (found, stopped) = resolve_batched(&sites, Duration::ZERO, |_| Err(()), |_| true);
        assert!(!stopped);
        assert_eq!(found.len(), 40);
        assert!(found.iter().all(|(_, a)| a.is_empty()));
        let (found, stopped) = resolve_batched(&sites, Duration::ZERO, |s| if s < "site020" { Ok(vec!["192.0.2.1".into()]) } else { Err(()) }, |n| n != STEADY && n == "site019.example");
        assert!(!stopped, "the last site that answered still answers, so DNS works");
        assert_eq!(found.len(), 40);
    }

    #[test]
    fn batched_answers_still_keep_shared_login_addresses_out_of_the_telemetry_block() {
        let hosts = vec!["telemetry.example".to_string(), "vortex.data.microsoft.com".to_string()];
        let sites = vec!["login.live.com".to_string(), "telemetry.example".to_string(), "vortex.data.microsoft.com".to_string()];
        let look = |s: &str| {
            Ok(match s {
                "login.live.com" => vec!["150.171.22.11".to_string()],
                "vortex.data.microsoft.com" => vec!["150.171.22.11".to_string(), "20.42.65.92".to_string()],
                _ => vec!["203.0.113.9".to_string()],
            })
        };
        let (found, _) = resolve_batched(&sites, Duration::ZERO, look, |_| true);
        let mut seen = lists::SeenAddrs::default();
        for (s, a) in &found {
            seen.merge(s, a, 100);
        }
        let others = super::super::plan::shared_addrs(&seen, &hosts);
        assert!(super::super::plan::is_shared("150.171.22.11", &hosts, &others, None), "the sign-in address is never blocked by IP");
        assert!(!super::super::plan::is_shared("20.42.65.92", &hosts, &others, None));
        assert!(!super::super::plan::is_shared("203.0.113.9", &hosts, &others, None));
    }
}
