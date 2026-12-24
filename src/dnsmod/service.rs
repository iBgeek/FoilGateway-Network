use crate::locks::{mutex, read_lock, write_lock};
use super::capture;
use super::listen::{self, Listener, MacOf, MayAsk, OnDone};
use super::qlog::{QLog, Row};
use super::server::{self, Done, Engine, ListCfg, Outcome, Settings};
use super::upstream::{self, Mode};
use super::block;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

pub use server::now;

#[derive(Clone, Debug, PartialEq)]
pub enum State {
    Off,
    Starting,
    Running,
    Error { title: String, why: String, short: String, fix_href: String, fix_label: String },
    Conflict(String),
}

impl State {
    pub fn word(&self) -> &'static str {
        match self {
            State::Off => "off",
            State::Starting => "starting",
            State::Running => "running",
            State::Error { .. } => "error",
            State::Conflict(_) => "conflict",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ListMeta {
    #[serde(default)]
    pub fetched_at: i64,
    #[serde(default)]
    pub domains: Option<usize>,
    #[serde(default)]
    pub failed_at: i64,
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub last_good_at: i64,
}

pub const QLOG_MAX_BYTES: i64 = 200 * 1024 * 1024;
pub const QLOG_MIN_FREE: u64 = 500 * 1024 * 1024;

pub const STARTER: &[(&str, &str, &str)] = &[
    ("stevenblack", "StevenBlack Unified Hosts", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"),
    ("oisd-small", "OISD Small", "https://small.oisd.nl/domainswild2"),
];

pub const UPDATE_HOUR: i64 = 4;
const LIST_CAP: u64 = 64 * 1024 * 1024;

struct Run {
    listener: Option<Listener>,
    state: State,
    since: i64,
    retry: bool,
    last_capture_check: i64,
}

pub struct Dns {
    pub engine: Arc<Engine>,
    pub qlog: Arc<QLog>,
    to_log: Option<std::sync::mpsc::SyncSender<Row>>,
    dir: String,
    run: Mutex<Run>,
    meta: Mutex<BTreeMap<String, ListMeta>>,
    pub progress: Mutex<Vec<(String, u8)>>,
    loaded: Mutex<BTreeMap<String, String>>,
    last_daily: Mutex<i64>,
    last_probe: Mutex<i64>,
    last_prune: Mutex<i64>,
}

impl Dns {
    pub fn new(state_dir: &str) -> Dns {
        let dir = format!("{state_dir}/dns");
        let _ = std::fs::create_dir_all(format!("{dir}/lists"));
        let qlog = QLog::open(&format!("{dir}/queries.db")).unwrap_or_else(|e| {
            eprintln!("foilgw: DNS query log unavailable ({e}), keeping it in memory");
            match QLog::open(":memory:") {
                Ok(q) => q,
                Err(e) => {
                    eprintln!("foilgw: cannot open in-memory DNS query log: {e}");
                    std::process::exit(1);
                }
            }
        });
        let qlog = Arc::new(qlog);
        let (tx, rx) = std::sync::mpsc::sync_channel(LOG_QUEUE);
        let q = qlog.clone();
        let to_log = std::thread::Builder::new().name("dns-log".into()).spawn(move || write_log(&q, rx)).ok().map(|_| tx);
        let w = qlog.clone();
        let _ = std::thread::Builder::new().name("dns-rollup".into()).spawn(move || {
            loop {
                std::thread::sleep(std::time::Duration::from_secs(90));
                w.build_rollup();
            }
        });
        let meta = std::fs::read_to_string(format!("{dir}/lists.json")).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
        Dns {
            engine: Arc::new(Engine::new(Settings::default())),
            qlog,
            to_log,
            dir,
            run: Mutex::new(Run { listener: None, state: State::Off, since: 0, retry: false, last_capture_check: 0 }),
            meta: Mutex::new(meta),
            progress: Mutex::new(vec![]),
            loaded: Mutex::new(BTreeMap::new()),
            last_daily: Mutex::new(0),
            last_probe: Mutex::new(0),
            last_prune: Mutex::new(0),
        }
    }

    pub fn state(&self) -> State {
        mutex(&self.run).state.clone()
    }
    pub fn up_secs(&self) -> Option<i64> {
        let r = mutex(&self.run);
        (r.state == State::Running && r.listener.is_some()).then(|| now() - r.since)
    }
    pub fn v6(&self) -> bool {
        mutex(&self.run).listener.as_ref().is_some_and(|l| l.v6)
    }
    pub fn meta(&self) -> BTreeMap<String, ListMeta> {
        mutex(&self.meta).clone()
    }
    pub fn restart(&self) {
        let mut r = mutex(&self.run);
        stop_run(&mut r);
        r.retry = true;
        r.state = State::Starting;
    }

    pub fn clean_start() {
        capture::off();
    }

    pub fn sync(&self, on: bool, s: &Settings, white: &[String], black: &[String], may_ask: Arc<MayAsk>, mac_of: Arc<MacOf>, on_done: Arc<OnDone>) {
        {
            let cur = read_lock(&self.engine.settings).clone();
            if cur != *s {
                let resolving_changed = cur.upstreams != s.upstreams || cur.dnssec != s.dnssec || cur.encrypted_only != s.encrypted_only || cur.forwards != s.forwards || cur.cache_on != s.cache_on || cur.records != s.records;
                *write_lock(&self.engine.settings) = s.clone();
                if resolving_changed {
                    self.engine.flush();
                }
            }
        }
        static FIRST: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);
        let first = FIRST.swap(false, std::sync::atomic::Ordering::Relaxed);
        self.sync_exact(white, black);
        if first {
            crate::startup("DNS exact lists synced");
        }
        self.load_lists(&s.lists);
        if first {
            crate::startup("DNS block lists loaded");
        }
        let mut r = mutex(&self.run);
        if !on {
            if r.listener.is_some() || r.state != State::Off {
                stop_run(&mut r);
            }
            r.state = State::Off;
            r.retry = false;
            return;
        }
        if r.listener.is_none() {
            let stuck = matches!(r.state, State::Error { .. } | State::Conflict(_));
            if stuck && !r.retry {
                return;
            }
            r.retry = false;
            r.state = State::Starting;
            let warm = crate::warm() && capture::is_on();
            if let Some(other) = other_dns_server() {
                r.state = State::Conflict(other);
                return;
            }
            if first {
                crate::startup(if warm { "DNS other-server scan done, redirect kept (warm)" } else { "DNS other-server scan done" });
            }
            let started = listen::start(self.engine.clone(), capture::PORT, may_ask, mac_of, on_done);
            if first {
                crate::startup("DNS listener bound");
            }
            match started {
                Err(e) if e.contains("already answers DNS") => r.state = State::Conflict(format!("a program on port {}", capture::PORT)),
                Err(e) => {
                    r.state = State::Error { title: "DNS couldn't start. ".into(), why: e, short: "Couldn't start".into(), fix_href: String::new(), fix_label: String::new() };
                }
                Ok(l) => match if warm { Ok(()) } else { capture::on(capture::PORT) } {
                    Ok(()) => {
                        r.listener = Some(l);
                        r.state = State::Running;
                        r.since = now();
                        r.last_capture_check = now();
                    }
                    Err(e) => {
                        l.stop();
                        r.state = State::Error { title: "DNS couldn't start. ".into(), why: format!("{e}. Devices keep using their own DNS."), short: "Can't catch port 53".into(), fix_href: String::new(), fix_label: String::new() };
                    }
                },
            }
            return;
        }
        let t = now();
        if t - r.last_capture_check >= 10 {
            r.last_capture_check = t;
            if !capture::is_on() {
                if let Err(e) = capture::on(capture::PORT) {
                    stop_run(&mut r);
                    r.state = State::Error { title: "DNS stopped. ".into(), why: format!("{e}. Devices are using their own DNS."), short: "Can't catch port 53".into(), fix_href: String::new(), fix_label: String::new() };
                }
            }
        }
    }

    fn sync_exact(&self, white: &[String], black: &[String]) {
        let w: HashSet<String> = white.iter().filter_map(|e| domain_entry(e)).collect();
        let b: HashSet<String> = black.iter().filter_map(|e| domain_entry(e)).collect();
        let mut sets = write_lock(&self.engine.sets);
        if sets.allow != w {
            sets.allow = w;
        }
        if sets.deny != b {
            sets.deny = b;
        }
    }

    pub fn tick(self: &Arc<Self>, on: bool, s: &Settings, tz: i64) {
        let t = now();
        self.load_lists(&s.lists);
        let gone: Vec<String> = self.meta().keys().filter(|id| !s.lists.iter().any(|l| &l.id == *id)).cloned().collect();
        for id in gone {
            self.forget_list(&id);
        }
        if !on {
            return;
        }
        let local = t + tz;
        let today = local - local.rem_euclid(86_400);
        let due_at = today + UPDATE_HOUR * 3600;
        let mut last = mutex(&self.last_daily);
        let meta = self.meta();
        let mut want: Vec<ListCfg> = s.lists.iter().filter(|l| l.on && meta.get(&l.id).is_none_or(|m| m.fetched_at == 0 && m.failed_at == 0)).cloned().collect();
        if local >= due_at && *last < due_at {
            *last = local;
            if meta.values().map(|m| m.fetched_at.max(m.failed_at)).filter(|&x| x > 0).all(|x| x + tz < due_at) {
                want = s.lists.iter().filter(|l| l.on).cloned().collect();
            }
        }
        drop(last);
        if !want.is_empty() {
            self.update(&want);
        }
        {
            let mut p = mutex(&self.last_probe);
            if t - *p >= 60 {
                *p = t;
                drop(p);
                let me = self.clone();
                let s = s.clone();
                std::thread::Builder::new().name("dns-probe".into()).spawn(move || me.probe(&s)).ok();
            }
        }
        let mut pr = mutex(&self.last_prune);
        if t - *pr >= 3600 {
            *pr = t;
            self.qlog.prune(t, s.keep_days.max(1) as i64);
            let dir = self.dir.clone();
            let free = move || { let (u, tot) = crate::net::disk(&dir); if tot == 0 { u64::MAX } else { tot - u } };
            let gone = self.qlog.cap(QLOG_MAX_BYTES, QLOG_MIN_FREE, &free);
            if gone > 0 {
                eprintln!("foilgw: DNS query log trimmed by {gone} oldest rows to protect storage");
            }
        }
    }

    fn probe(&self, s: &Settings) {
        let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() else { return };
        let Ok(name) = hickory_proto::rr::Name::from_ascii("example.com.") else { return };
        let q = hickory_proto::op::Query::query(name, hickory_proto::rr::RecordType::A);
        for u in s.upstreams.iter().filter(|u| u.on) {
            let started = std::time::Instant::now();
            let r = rt.block_on(upstream::check(u, &q, Mode { validate: false, cd: true, dnssec_ok: false }));
            let res = match r {
                Ok(_) => Ok(started.elapsed().as_millis().min(u32::MAX as u128) as u32),
                Err(e) => Err(e),
            };
            self.engine.note(u, &res);
        }
    }

    pub fn update(self: &Arc<Self>, lists: &[ListCfg]) {
        let mut p = mutex(&self.progress);
        let fresh: Vec<ListCfg> = lists.iter().filter(|l| !p.iter().any(|(id, _)| *id == l.id)).cloned().collect();
        if fresh.is_empty() {
            return;
        }
        let start = p.is_empty();
        p.extend(fresh.iter().map(|l| (l.id.clone(), 0)));
        drop(p);
        if start {
            let me = self.clone();
            std::thread::Builder::new().name("dns-lists".into()).spawn(move || me.download_queue(fresh)).ok();
        }
    }

    fn download_queue(&self, first: Vec<ListCfg>) {
        let mut todo = first;
        loop {
            for l in todo.drain(..) {
                self.download(&l);
            }
            let p = mutex(&self.progress);
            if p.is_empty() {
                return;
            }
            let s = read_lock(&self.engine.settings).clone();
            todo = p.iter().filter_map(|(id, _)| s.lists.iter().find(|l| l.id == *id).cloned()).collect();
            if todo.is_empty() {
                drop(p);
                mutex(&self.progress).clear();
                return;
            }
        }
    }

    fn download(&self, l: &ListCfg) {
        let path = self.list_path(&l.id);
        let set_pct = |pct: u8| {
            if let Some(e) = mutex(&self.progress).iter_mut().find(|(id, _)| *id == l.id) {
                e.1 = pct;
            }
        };
        let tmp = PathBuf::from(format!("{}.new", path.display()));
        let r = crate::lists::download_to(&l.url, &tmp, LIST_CAP, &|done, total| {
            if total > 0 {
                set_pct((done * 100 / total).min(99) as u8);
            }
        });
        let t = now();
        let result = r.and_then(|_| {
            let text = std::fs::read_to_string(&tmp).map_err(|_| "The list isn't text.".to_string())?;
            let set = block::parse(&text);
            if set.is_empty() {
                return Err("No domains found in it. Check that the address is a blocklist.".into());
            }
            std::fs::rename(&tmp, &path).map_err(|e| e.to_string())?;
            Ok(set)
        });
        let _ = std::fs::remove_file(&tmp);
        {
            let mut m = mutex(&self.meta);
            let e = m.entry(l.id.clone()).or_default();
            match &result {
                Ok(set) => {
                    e.fetched_at = t;
                    e.last_good_at = t;
                    e.domains = Some(set.len());
                    e.error.clear();
                    e.failed_at = 0;
                }
                Err(why) => {
                    e.failed_at = t;
                    e.error = plain_error(why);
                }
            }
            let _ = crate::safefile::write(&format!("{}/lists.json", self.dir), serde_json::to_string(&*m).unwrap_or_default().as_bytes(), false, false);
        }
        if let Ok(set) = result {
            write_lock(&self.engine.sets).lists.insert(l.id.clone(), set);
            mutex(&self.loaded).insert(l.id.clone(), l.url.clone());
        }
        mutex(&self.progress).retain(|(id, _)| *id != l.id);
    }

    fn list_path(&self, id: &str) -> PathBuf {
        let safe: String = id.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').collect();
        PathBuf::from(format!("{}/lists/{safe}.txt", self.dir))
    }

    fn load_lists(&self, lists: &[ListCfg]) {
        let mut loaded = mutex(&self.loaded);
        let want: BTreeMap<String, String> = lists.iter().filter(|l| l.on).map(|l| (l.id.clone(), l.url.clone())).collect();
        let stray = read_lock(&self.engine.sets).lists.keys().any(|id| !want.contains_key(id));
        if *loaded == want && !stray {
            return;
        }
        let mut sets = write_lock(&self.engine.sets);
        sets.lists.retain(|id, _| want.contains_key(id));
        loaded.retain(|id, url| want.get(id) == Some(url));
        for (id, url) in &want {
            if loaded.contains_key(id) {
                continue;
            }
            if let Ok(text) = std::fs::read_to_string(self.list_path(id)) {
                sets.lists.insert(id.clone(), block::parse(&text));
            }
            loaded.insert(id.clone(), url.clone());
        }
    }

    pub fn forget_list(&self, id: &str) {
        let _ = std::fs::remove_file(self.list_path(id));
        let mut m = mutex(&self.meta);
        m.remove(id);
        let _ = crate::safefile::write(&format!("{}/lists.json", self.dir), serde_json::to_string(&*m).unwrap_or_default().as_bytes(), false, false);
        write_lock(&self.engine.sets).lists.remove(id);
        mutex(&self.loaded).remove(id);
    }

    pub fn unique_domains(&self, lists: &[ListCfg]) -> Option<usize> {
        let sets = read_lock(&self.engine.sets);
        let on: Vec<&HashSet<String>> = lists.iter().filter(|l| l.on).filter_map(|l| sets.lists.get(&l.id)).collect();
        if on.is_empty() {
            return None;
        }
        let mut all: HashSet<&str> = HashSet::new();
        for s in on {
            all.extend(s.iter().map(|x| x.as_str()));
        }
        Some(all.len())
    }

    pub fn log(&self, ip: IpAddr, mac: &str, req: &[u8], d: &Done) {
        let Ok(m) = hickory_proto::op::Message::from_vec(req) else { return };
        let Some(q) = m.queries.first() else { return };
        let (result, why) = log_label(d.outcome, &d.why);
        let row = Row {
            t: now(),
            ip: ip.to_string(),
            mac: mac.to_string(),
            domain: q.name().to_ascii().trim_end_matches('.').to_ascii_lowercase(),
            qtype: q.query_type().to_string(),
            result: result.into(),
            why,
            ms: d.ms as i64,
        };
        match &self.to_log {
            Some(tx) => {
                let _ = tx.try_send(row);
            }
            None => self.qlog.add(&row),
        }
    }
}

const LOG_QUEUE: usize = 20_000;

fn write_log(q: &QLog, rx: std::sync::mpsc::Receiver<Row>) {
    while let Ok(first) = rx.recv() {
        let mut rows = vec![first];
        rows.extend(rx.try_iter().take(500));
        q.add_all(&rows);
    }
}

fn stop_run(r: &mut Run) {
    capture::off();
    if let Some(l) = r.listener.take() {
        l.stop();
    }
}

pub fn domain_entry(e: &str) -> Option<String> {
    let e = e.trim();
    if e.parse::<IpAddr>().is_ok() || e.contains('/') || !e.contains('.') {
        return None;
    }
    block::clean(e)
}

fn plain_error(e: &str) -> String {
    let e = e.trim();
    let e = e.strip_prefix("download failed: ").unwrap_or(e);
    let mut s: String = e.chars().take(200).collect();
    let first = s.split_whitespace().next().unwrap_or("");
    if !first.contains("://") && !first.contains('/') {
        if let Some(f) = s.get(..1) {
            s = f.to_uppercase() + &s[1..];
        }
    }
    if !s.ends_with('.') {
        s.push('.');
    }
    s
}

pub fn other_dns_server() -> Option<String> {
    let mut inodes = vec![];
    for (f, v6) in [("/proc/net/udp", false), ("/proc/net/tcp", false), ("/proc/net/udp6", true), ("/proc/net/tcp6", true)] {
        let Ok(t) = std::fs::read_to_string(f) else { continue };
        inodes.extend(port53_inodes(&t, v6, f.contains("tcp")));
    }
    if inodes.is_empty() {
        return None;
    }
    Some(match owner_of(&inodes) {
        Some(p) => format!("{p} on port 53"),
        None => "a program on port 53".into(),
    })
}

fn port53_inodes(table: &str, v6: bool, tcp: bool) -> Vec<String> {
    let mut out = vec![];
    for line in table.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 {
            continue;
        }
        let Some((addr, port)) = f[1].split_once(':') else { continue };
        if port != "0035" || (tcp && f[3] != "0A") {
            continue;
        }
        let loopback = if v6 {
            addr == "00000000000000000000000001000000" || addr.starts_with("0000000000000000FFFF0000") && addr.ends_with("7F")
        } else {
            addr.ends_with("7F")
        };
        if !loopback {
            out.push(f[9].to_string());
        }
    }
    out
}

fn owner_of(inodes: &[String]) -> Option<String> {
    let want: HashSet<String> = inodes.iter().map(|i| format!("socket:[{i}]")).collect();
    for p in std::fs::read_dir("/proc").ok()?.flatten() {
        let pid = p.file_name();
        if !pid.to_string_lossy().chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let Ok(fds) = std::fs::read_dir(p.path().join("fd")) else { continue };
        for fd in fds.flatten() {
            if let Ok(l) = std::fs::read_link(fd.path()) {
                if want.contains(&*l.to_string_lossy()) {
                    return std::fs::read_to_string(p.path().join("comm")).ok().map(|c| c.trim().to_string());
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_network_dns_server_is_a_conflict() {
        let hdr = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
        let ok = format!("{hdr}   0: 3500007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   991        0 111 2\n   1: 3600007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   991        0 112 2\n   2: 00000000:14D7 00000000:0000 07 00000000:00000000 00:00000000 00000000   0        0 113 2\n");
        assert!(port53_inodes(&ok, false, false).is_empty());
        let bad = format!("{hdr}   0: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   0        0 222 2\n");
        assert_eq!(port53_inodes(&bad, false, false), vec!["222"]);
        let est = format!("{hdr}   0: 370A0A0A:0035 2A0A0A0A:D431 01 00000000:00000000 00:00000000 00000000   0        0 333 2\n   1: 370A0A0A:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000   0        0 334 2\n");
        assert_eq!(port53_inodes(&est, false, true), vec!["334"]);
        let v6 = format!("{hdr}   0: 00000000000000000000000001000000:0035 00000000000000000000000000000000:0000 07 x x x 0 0 444 2\n   1: 00000000000000000000000000000000:0035 00000000000000000000000000000000:0000 07 x x x 0 0 445 2\n");
        assert_eq!(port53_inodes(&v6, true, false), vec!["445"]);
    }

    #[test]
    fn white_and_black_domains_only() {
        assert_eq!(domain_entry("Ads.Example.com"), Some("ads.example.com".into()));
        assert_eq!(domain_entry("1.2.3.4"), None);
        assert_eq!(domain_entry("10.0.0.0/8"), None);
        assert_eq!(domain_entry("2001:db8::1"), None);
        assert_eq!(domain_entry("localhost"), None);
    }

    #[test]
    fn errors_read_plainly() {
        assert_eq!(plain_error("download failed: couldn't look up x.y (DNS refused or didn't answer)."), "Couldn't look up x.y (DNS refused or didn't answer).");
        assert_eq!(plain_error("no domains"), "No domains.");
        assert_eq!(plain_error("http://lists.example/x.txt: status code 404"), "http://lists.example/x.txt: status code 404.");
    }

    #[test]
    fn logging_never_waits_on_the_database() {
        let dir = std::env::temp_dir().join(format!("dns-log-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let dns = Arc::new(Dns::new(dir.to_str().unwrap()));
        let req = crate::dnsmod::wire::make_query(3, "a.example", crate::dnsmod::wire::T_A);
        let d = Done { reply: vec![], outcome: Outcome::Allowed, why: "Test".into(), ms: 12, check: None };
        let q = dns.qlog.clone();
        let reader = std::thread::spawn(move || q.hold(std::time::Duration::from_millis(1500)));
        std::thread::sleep(std::time::Duration::from_millis(100));
        let t = std::time::Instant::now();
        for _ in 0..50 {
            dns.log("10.0.0.2".parse().unwrap(), "aa", &req, &d);
        }
        assert!(t.elapsed() < std::time::Duration::from_millis(200), "took {:?}", t.elapsed());
        reader.join().unwrap();
        let mut n = 0;
        for _ in 0..50 {
            n = dns.qlog.rows("a.example", "", "", 100).1;
            if n == 50 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert_eq!(n, 50, "every row written once the database is free");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

pub fn log_label(outcome: Outcome, why: &str) -> (&'static str, String) {
    match outcome {
        Outcome::Allowed => ("allowed", why.to_string()),
        Outcome::Cached if why.is_empty() => ("cached", "Cache".to_string()),
        Outcome::Cached => ("cached", why.to_string()),
        Outcome::Blocked => ("blocked", why.to_string()),
        Outcome::Local => ("allowed", "Local record".to_string()),
        Outcome::Failed => ("failed", why.to_string()),
        Outcome::Limited => ("limited", "Over the rate limit".to_string()),
    }
}

#[cfg(test)]
mod log_label_tests {
    use super::*;

    #[test]
    fn cache_answers_say_when_they_were_expired_or_refreshed_in_the_background() {
        assert_eq!(log_label(Outcome::Cached, ""), ("cached", "Cache".to_string()));
        assert_eq!(log_label(Outcome::Cached, "Expired answer given while a fresh one is fetched").1, "Expired answer given while a fresh one is fetched");
        assert_eq!(log_label(Outcome::Cached, "Answered from cache, refreshing it in the background").1, "Answered from cache, refreshing it in the background");
        assert_eq!(log_label(Outcome::Limited, "x").1, "Over the rate limit");
    }
}
