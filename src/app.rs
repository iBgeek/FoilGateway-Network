//! The daemon's state and the jobs that keep it current: device discovery,
//! traffic counting, block logging, list downloads, and every change to the
//! rules going through the apply-with-undo path.

use crate::caplog::{now, Log};
use crate::config::Config;
use crate::policy::{parse_entry, Device, DevicePolicy, Entry, Policy};
use crate::rules::{self, DeviceRules, Match, Mode, Nets, Plan};
use crate::{auth::Auth, geo, lists, net};
use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, Seek};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

thread_local! {
    /// Who the request on this thread is for. Set by the web layer before a
    /// route runs, so a change can record its owner. Empty: the gateway itself.
    static ACTOR: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
    static ACTOR_ADMIN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub fn set_actor(name: &str, admin: bool) {
    ACTOR.with(|a| *a.borrow_mut() = name.to_string());
    ACTOR_ADMIN.with(|a| a.set(admin));
}

impl Pending {
    /// Only the user who made the change, or an admin, can keep it.
    pub fn may_keep(&self, user: &str, admin: bool) -> bool {
        admin || (!self.by.is_empty() && self.by == user)
    }
}

pub struct Pending {
    /// The user who made the change. Only they or an admin can keep it.
    pub by: String,
    pub deadline: Instant,
    pub secs: u64,
    old_cfg: Option<String>,
    old_policy: Policy,
    pub what: String,
    pub new_port: Option<u16>,
    /// The gateway's own address changed too, so undo puts the old one back.
    addr_changed: bool,
}

/// What is needed to undo a change that is waiting for its confirm, kept on
/// disk so a restart or power cut before the confirm still undoes it.
#[derive(serde::Serialize, serde::Deserialize)]
struct UndoRecord {
    old_cfg: Option<String>,
    old_policy: Policy,
    what: String,
    secs: u64,
    addr_changed: bool,
}

#[derive(Default, Clone, serde::Serialize)]
pub struct FeedStatus {
    pub id: String,
    pub name: String,
    pub url: String,
    pub entries: usize,
    pub fetched_at: i64,
    pub error: String,
    /// Turned off on Hardening: not downloaded and not used.
    pub off: bool,
}

/// Lists the owner asked to download now (Update now on Hardening).
pub static FEED_FORCE: Mutex<std::collections::BTreeSet<String>> = Mutex::new(std::collections::BTreeSet::new());
/// A list download pass is running.
pub static FEEDS_BUSY: AtomicBool = AtomicBool::new(false);
/// A background site lookup pass is running.
static RESOLVING: AtomicBool = AtomicBool::new(false);
/// Gap between sites in a big background pass. Each site is an A and an
/// AAAA query for it and its www name, so one a second is about 240
/// queries a minute, well under the 1000 a minute Pi-hole refuses past.
const SITE_GAP_MS: u64 = 1000;

#[derive(Default)]
pub struct Feeds {
    pub telemetry_hosts: Vec<String>,
    pub telemetry: Nets,
    pub threats: Nets,
    /// Which list each telemetry host came from, and each address list's
    /// entries, so a block can name its list.
    pub host_feed: HashMap<String, &'static str>,
    pub addr_feeds: Vec<(&'static str, Vec<String>)>,
    pub status: BTreeMap<String, FeedStatus>,
}

#[derive(Default)]
pub struct Live {
    pub rates: HashMap<String, (f64, f64)>,
    pub totals: HashMap<String, (u64, u64)>,
    last: HashMap<String, (u64, u64)>,
    last_at: Option<Instant>,
    cpu_prev: (u64, u64),
    pub cpu: f64,
    /// Bits per second (down, up) on the WAN port and on all LAN ports
    /// together, from the ports' own counters.
    pub wan_bps: (f64, f64),
    pub lan_bps: (f64, f64),
    port_last: HashMap<String, (u64, u64)>,
    pub tz_offset: i64,
    tz_checked: Option<Instant>,
    tz_for: String,
}

pub struct App {
    pub conf_path: String,
    pub dir: String,
    pub cfg: RwLock<Option<Config>>,
    pub policy: RwLock<Policy>,
    pub auth: Auth,
    pub log: Log,
    pub seen: Mutex<lists::SeenAddrs>,
    /// Non-IP frame types by device (B-1, l2.rs).
    pub l2: Mutex<crate::l2::Tracker>,
    pub feeds: RwLock<Feeds>,
    pub geo: RwLock<geo::Db>,
    pub pending: Mutex<Option<Pending>>,
    pub live: Mutex<Live>,
    pub map_traffic: Mutex<crate::maptraffic::Tracker>,
    pub speed_test: Arc<crate::speedtest::SpeedTest>,
    pub detection: Mutex<crate::detection::Detector>,
    /// Host names devices gave in DHCP before we knew them, by MAC.
    pub heard: Mutex<HashMap<String, String>>,
    /// When we last asked the network for a device's name, by MAC.
    pub asked: Mutex<HashMap<String, (i64, u32)>>,
    /// Where the gateway's public address is, and when we looked.
    pub home: Mutex<(Option<geo::Place>, i64)>,
    pub started: Instant,
    pub wizard: Mutex<crate::wizard::Wizard>,
    pub anyport: Arc<crate::anyport::AnyPort>,
    applying: Mutex<String>,
    /// Seen ports not saved yet, and when they last were, so a port scan
    /// can't rewrite the settings file thousands of times.
    inbound_dirty: AtomicBool,
    inbound_saved: Mutex<Option<Instant>>,
    /// How fast new devices are being learned (B-6).
    learning: Mutex<Learning>,
    pub restart: AtomicBool,
    /// Country ranges for (countries, database load), built once.
    geo_cache: Mutex<(Vec<String>, u64, Arc<rules::Elems>)>,
    /// Bumped each time the location database is loaded again.
    geo_gen: std::sync::atomic::AtomicU64,
    /// A country change waiting for the background apply, and that apply's state.
    geo_dirty: AtomicBool,
    geo_running: AtomicBool,
    pub geo_job: Mutex<GeoJob>,
    /// Blocks from the last hour, for the troubleshooter.
    pub recent: Mutex<crate::recent::Recent>,
    /// Names devices looked up (passive DNS) and owners of addresses.
    pub pdns: Mutex<crate::pdns::Pdns>,
    pub owners: crate::pdns::Owners,
    /// B-3: bridged traffic is held shut (bridge::hold), why (empty when
    /// it's only the boot hold, waiting for the first load), whether an
    /// admin let traffic through anyway, and when it was last retried.
    pub held: AtomicBool,
    pub held_why: Mutex<String>,
    pub open_anyway: AtomicBool,
    held_retry: Mutex<Option<Instant>>,
}

/// The last country apply, for the Geo-Blocking page.
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct GeoJob {
    /// "", "applying", "done" or "failed".
    pub state: String,
    pub countries: usize,
    pub ranges: usize,
    pub ms: u64,
    pub error: String,
    pub at: i64,
}

/// New devices learned in one minute; more wait for the next minute.
pub const NEW_DEVICES_PER_MIN: usize = 20;
/// Devices on the list; past this no more are learned (a MAC flood).
pub const DEVICES_MAX: usize = 1024;
/// Untouched devices not seen for this long drop off the list.
pub const DEVICE_FORGET_SECS: i64 = 30 * 86400;
/// Rules reload for new devices at most this often (the first one at once).
const NEW_DEVICE_RELOAD_EVERY: Duration = Duration::from_secs(30);

/// Keeps a flood of made-up MAC addresses from growing the device list,
/// the log and the rules without end (B-6).
#[derive(Default)]
pub struct Learning {
    minute: i64,
    this_minute: usize,
    flood_noted: bool,
    last_reload: Option<Instant>,
    reload_due: bool,
}

impl Learning {
    /// Whether one more new device may be added now, with `known` on the list.
    pub fn admit(&mut self, t: i64, known: usize) -> bool {
        if t / 60 != self.minute {
            self.minute = t / 60;
            self.this_minute = 0;
        }
        if known >= DEVICES_MAX || self.this_minute >= NEW_DEVICES_PER_MIN {
            return false;
        }
        self.this_minute += 1;
        true
    }

    /// Whether to reload the rules now for new devices. A reload that has to
    /// wait is remembered and happens on a later poll.
    pub fn reload_now(&mut self, wanted: bool, at: Instant) -> bool {
        self.reload_due |= wanted;
        if !self.reload_due || self.last_reload.is_some_and(|l| at.duration_since(l) < NEW_DEVICE_RELOAD_EVERY) {
            return false;
        }
        self.reload_due = false;
        self.last_reload = Some(at);
        true
    }
}

/// Drops devices nobody named or changed that haven't been seen for
/// DEVICE_FORGET_SECS. Learning one again gives it the same setting.
pub fn forget_old_devices(p: &mut Policy, t: i64) -> usize {
    let default = p.new_devices;
    let ports: std::collections::BTreeSet<String> = p.inbound.iter().map(|i| i.mac.clone()).collect();
    let before = p.devices.len();
    p.devices.retain(|mac, d| {
        let untouched = d.name.is_empty() && d.policy == default && !d.telemetry && d.allow.is_empty() && d.deny.is_empty() && d.allow_until.is_empty() && d.audit_until == 0 && !ports.contains(mac);
        !(untouched && t - d.last_seen > DEVICE_FORGET_SECS)
    });
    before - p.devices.len()
}

/// Most seen-but-not-looked-at device ports kept on the Ports list.
pub const SEEN_PORTS_MAX: usize = 500;
const SEEN_SAVE_EVERY: Duration = Duration::from_secs(10);
static SEEN_TRIM_NOTED: AtomicBool = AtomicBool::new(false);
/// load_rules skipped because an owner change is waiting for its Keep.
const WAITING: &str = "a change is waiting to be kept";
#[cfg(test)]
pub const WAITING_FOR_TEST: &str = WAITING;

/// Drops the oldest seen-only device ports past SEEN_PORTS_MAX. Anything
/// the owner set, added, or already looked at stays. Returns how many went.
pub fn trim_seen(list: &mut Vec<crate::policy::InPort>) -> usize {
    let seen_only = |i: &crate::policy::InPort| !i.mac.is_empty() && i.new && !i.custom && !i.is_own();
    let n = list.iter().filter(|i| seen_only(i)).count();
    if n <= SEEN_PORTS_MAX {
        return 0;
    }
    let mut ages: Vec<i64> = list.iter().filter(|i| seen_only(i)).map(|i| i.last_seen).collect();
    ages.sort_unstable();
    let extra = n - SEEN_PORTS_MAX;
    let cut = ages[extra - 1];
    // Everything older than the cut goes; ties at the cut go in list order.
    let mut ties = extra - ages.iter().filter(|a| **a < cut).count();
    list.retain(|i| {
        if !seen_only(i) || i.last_seen > cut {
            return true;
        }
        if i.last_seen < cut {
            return false;
        }
        if ties > 0 {
            ties -= 1;
            return false;
        }
        true
    });
    extra
}

pub fn month_of(t: i64) -> (String, String) {
    let days = t.div_euclid(86400);
    // civil-from-days, Howard Hinnant's method
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let mp = (5 * (doe - (365 * yoe + yoe / 4 - yoe / 100)) + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    let (py, pm) = if m == 1 { (y - 1, 12) } else { (y, m - 1) };
    (format!("{y:04}-{m:02}"), format!("{py:04}-{pm:02}"))
}

impl App {
    pub fn open(conf_path: &str) -> App {
        let dir = crate::state_dir();
        let _ = std::fs::create_dir_all(&dir);
        // Signs of an earlier install, checked before the log file is made:
        // every earlier version made its log on the first start, and setup
        // makes an account. A config written by hand is still a fresh install.
        let installed = [format!("{dir}/users.json"), format!("{dir}/capture.db")].iter().any(|p| std::path::Path::new(p).exists());
        let log = Log::open(&format!("{dir}/capture.db")).unwrap_or_else(|e| {
            eprintln!("{e}; logging to memory only");
            Log::open(":memory:").unwrap()
        });
        *crate::bridge::FIXED.lock().unwrap() = Config::load(conf_path).ok().and_then(|c| c.fixed);
        let (policy, policy_notes) = Policy::open_with_notes(&format!("{dir}/policy.json"), installed);
        let app = App {
            conf_path: conf_path.into(),
            cfg: RwLock::new(Config::load(conf_path).ok()),
            policy: RwLock::new({
                let mut p = policy;
                // Makers saved by older versions keep the list's stray punctuation.
                for d in p.devices.values_mut() {
                    d.vendor = crate::oui::tidy(&d.vendor);
                }
                p
            }),
            auth: Auth::load(&format!("{dir}/users.json")),
            log,
            seen: Mutex::new(lists::SeenAddrs::load(&format!("{dir}/addresses.json"))),
            l2: Mutex::new(crate::l2::Tracker::load(&format!("{dir}/l2seen.json"))),
            feeds: RwLock::new(Feeds::default()),
            geo: RwLock::new(geo::Db::open(std::path::Path::new(&format!("{dir}/geo")))),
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
            anyport: Arc::new(crate::anyport::AnyPort::open(&dir)),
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
            dir,
        };
        // A damaged settings file is never fixed silently.
        for n in policy_notes {
            app.log.note("alert", &format!("Settings file: {n}."));
        }
        app.load_feeds();
        if let Some(n) = app.auth.load_note() {
            app.log.add("alert", "", &n, now(), app.tz_offset());
        }
        app
    }

    pub fn policy_path(&self) -> String {
        format!("{}/policy.json", self.dir)
    }

    pub fn needs_setup(&self) -> bool {
        !self.auth.has_users() || self.cfg.read().unwrap().is_none() || self.wizard.lock().unwrap().active
    }

    // ---- building the rules ----

    fn resolve_entries(&self, list: &[String]) -> Nets {
        let seen = self.seen.lock().unwrap();
        let mut n = Nets::default();
        for e in list {
            match parse_entry(e) {
                Ok(Entry::Net(x)) => n.add(&x),
                Ok(Entry::Site(s)) => seen.of(&s).iter().for_each(|a| n.add(a)),
                _ => {}
            }
        }
        n
    }

    fn device_matches(&self, list: &[String]) -> Vec<Match> {
        let mut nets = Nets::default();
        let mut out = Vec::new();
        let seen = self.seen.lock().unwrap();
        for e in list {
            match parse_entry(e) {
                Ok(Entry::Net(x)) => nets.add(&x),
                Ok(Entry::Site(s)) => seen.of(&s).iter().for_each(|a| nets.add(a)),
                Ok(Entry::Port(p, n)) => out.push(Match::Port(p, n)),
                Err(_) => {}
            }
        }
        if !nets.is_empty() {
            out.insert(0, Match::Nets(nets));
        }
        out
    }

    pub fn plan(&self, p: &Policy) -> Plan {
        self.plan_with(p, true)
    }

    fn plan_with(&self, p: &Policy, build_geo: bool) -> Plan {
        let feeds = self.feeds.read().unwrap();
        let at = now();
        let white_live: Vec<String> = p.white.iter().filter(|e| p.white_live(e, at)).cloned().collect();
        let white = self.resolve_entries(&white_live);
        let mut telemetry = Nets::default();
        let tele_on = p.telemetry_all || p.devices.values().any(|d| d.telemetry);
        if tele_on {
            for a in feeds.telemetry.v4.iter().chain(&feeds.telemetry.v6) {
                telemetry.add(a);
            }
            let seen = self.seen.lock().unwrap();
            for h in &feeds.telemetry_hosts {
                for a in seen.of(h) {
                    // An address the owner allowed stays allowed.
                    if !white.v4.contains(&a) && !white.v6.contains(&a) {
                        telemetry.add(&a);
                    }
                }
            }
        }
        let countries = self.geo_elems(p, build_geo).unwrap_or_default();
        let (local, router, dns) = self.local_nets();
        let t = now();
        Plan {
            audit: p.devices.iter().filter(|(_, d)| d.auditing(t)).map(|(m, _)| m.clone()).collect(),
            mode: p.mode,
            telemetry_all: p.telemetry_all,
            black: self.resolve_entries(&p.black),
            white,
            telemetry,
            threats: if p.threats { feeds.threats.clone() } else { Nets::default() },
            countries,
            local,
            router,
            dns,
            strict_outbound: p.strict_outbound,
            strict_ports: p.strict_ports.iter().flatten().filter_map(|k| crate::policy::port_key(k).map(|(a, b)| (a.to_string(), b))).collect(),
            ipv6_enabled: !p.block_ipv6,
            block_vpn: p.block_vpn,
            block_dot: p.block_dot,
            dns_proxy: p.dns_proxy,
            deep_detect: p.deep_detect,
            l2_block: p.l2_block.clone(),
            inbound: p
                .inbound
                .iter()
                .filter(|i| !i.follow)
                // A port that was only seen is shut by the catch-all router-side
                // drop already; a rule each would let a port scan grow the
                // ruleset without limit.
                .filter(|i| i.mac.is_empty() || i.is_own())
                .filter_map(|i| {
                    let proto = match i.proto.as_str() {
                        "tcp" => "tcp",
                        "udp" => "udp",
                        _ => return None,
                    };
                    Some(rules::Inbound { proto, port: i.port, mac: (!i.mac.is_empty()).then(|| i.mac.clone()), on: i.on, lan_off: i.lan_off, group: i.group })
                })
                .collect(),
            devices: p
                .devices
                .iter()
                .map(|(mac, d)| {
                    let allow: Vec<String> = d.allow.iter().filter(|e| d.allow_live(e, at)).cloned().collect();
                    DeviceRules {
                        mac: mac.clone(),
                        policy: d.policy,
                        telemetry: d.telemetry,
                        allow: self.device_matches(&allow),
                        deny: self.device_matches(&d.deny),
                    }
                })
                .collect(),
        }
    }

    /// The bridge's network, the router and the DNS servers it named, from
    /// our lease on the bridge (or what the system has, if it got the address).
    pub fn local_nets(&self) -> (Nets, Nets, Nets) {
        let (mut local, mut router, mut dns) = (Nets::default(), Nets::default(), Nets::default());
        let o = self.anyport.owned();
        let name = crate::bridge::NAME;
        let cidrs: Vec<String> = match o.leases.get(name) {
            Some(c) => vec![c.clone()],
            None => net::bridge_port().map(|p| p.ips).unwrap_or_default(),
        };
        for c in cidrs {
            if let Some(n) = crate::policy::parse_net(&c) {
                local.add(&n);
            }
        }
        match o.routes.get(name) {
            Some(r) => router.add(r),
            None => net::default_gateways().iter().for_each(|g| router.add(g)),
        }
        for g in net::default_gateways6() {
            if !router.v6.contains(&g) {
                router.add(&g);
            }
        }
        let named = o.dns.get(name).cloned().unwrap_or_default();
        for d in if named.is_empty() { net::resolvers() } else { named } {
            dns.add(&d);
        }
        // Nothing named a DNS server: most routers answer DNS themselves, so
        // Local Network Only lets DNS to the router through (B-10).
        if dns.is_empty() {
            router.v4.iter().chain(router.v6.iter()).for_each(|r| dns.add(r));
        }
        (local, router, dns)
    }

    pub fn ruleset(&self, cfg: &Config) -> String {
        let p = self.policy.read().unwrap().clone();
        rules::policy_ruleset(cfg, &self.plan(&p))
    }

    /// The country ranges for a policy. With `build` false only a ready
    /// copy is handed out, so a page request never waits for a build.
    pub fn geo_elems(&self, p: &Policy, build: bool) -> Option<Arc<rules::Elems>> {
        if !p.geo || p.countries.is_empty() {
            return Some(Arc::default());
        }
        let gen = self.geo_gen.load(Ordering::Relaxed);
        let ready = |c: &(Vec<String>, u64, Arc<rules::Elems>)| (c.0 == p.countries && c.1 == gen).then(|| c.2.clone());
        if !build {
            return self.geo_cache.try_lock().ok().and_then(|c| ready(&c));
        }
        let mut c = self.geo_cache.lock().unwrap();
        if let Some(e) = ready(&c) {
            return Some(e);
        }
        let geo = self.geo.read().unwrap();
        if !geo.loaded() {
            return Some(Arc::default());
        }
        let e = Arc::new(geo.block_ranges(&p.countries));
        *c = (p.countries.clone(), gen, e.clone());
        Some(e)
    }

    /// The rules as the Rules page shows them: country sets as a count.
    pub fn ruleset_view(&self, cfg: &Config) -> String {
        let p = self.policy.read().unwrap().clone();
        let mut plan = self.plan_with(&p, false);
        let c = &plan.countries;
        plan.countries = Arc::new(rules::Elems { v4: String::new(), v6: String::new(), n4: c.n4, n6: c.n6, hidden: true });
        rules::policy_ruleset(cfg, &plan)
    }

    /// The location database was loaded again.
    pub fn geo_reloaded(&self) {
        self.geo_gen.fetch_add(1, Ordering::Relaxed);
    }

    /// Countries changed: save now, load the rules in the background. A
    /// country set only touches traffic crossing the bridge, never the way
    /// to this page or SSH (input chain, safety rules first), so it needs no
    /// browser confirm. Changes made while one loads are folded into one
    /// more load afterwards.
    pub fn geo_apply(self: &Arc<Self>) {
        self.geo_dirty.store(true, Ordering::Release);
        if self.geo_running.swap(true, Ordering::AcqRel) {
            return;
        }
        let a = self.clone();
        std::thread::spawn(move || loop {
            while a.geo_dirty.swap(false, Ordering::AcqRel) {
                let n = a.policy.read().unwrap().countries.len();
                *a.geo_job.lock().unwrap() = GeoJob { state: "applying".into(), countries: n, at: now(), ..Default::default() };
                // An owner change waiting for its confirm goes first.
                while a.pending.lock().unwrap().is_some() {
                    std::thread::sleep(Duration::from_millis(500));
                }
                let t = Instant::now();
                let res = a.load_rules();
                if res.as_ref().is_err_and(|e| e == WAITING) {
                    // A change came in first; load the countries after it.
                    a.geo_dirty.store(true, Ordering::Release);
                    continue;
                }
                let p = a.policy.read().unwrap().clone();
                let ranges = a.geo_elems(&p, false).map(|e| e.n4 + e.n6).unwrap_or(0);
                let ms = t.elapsed().as_millis() as u64;
                let job = match res {
                    Ok(_) => GeoJob { state: "done".into(), countries: n, ranges, ms, at: now(), ..Default::default() },
                    Err(e) => GeoJob { state: "failed".into(), countries: n, ranges, ms, error: e, at: now() },
                };
                a.log.note("setting", &match job.state.as_str() {
                    "done" => format!("Geo-Blocking: {n} countries blocked ({ranges} ranges), loaded in {:.1} s.", ms as f64 / 1000.0),
                    _ => format!("Geo-Blocking: couldn't load the country rules: {}", job.error),
                });
                *a.geo_job.lock().unwrap() = job;
            }
            a.geo_running.store(false, Ordering::Release);
            // A change that came in just as this one ended.
            if !a.geo_dirty.load(Ordering::Acquire) || a.geo_running.swap(true, Ordering::AcqRel) {
                return;
            }
        });
    }

    // ---- changes ----

    /// Saves an owner edit that loads no rules, keeping what the
    /// background jobs found since `base` was read (A-12).
    pub fn install(&self, base: &Policy, mut new: Policy) -> Result<(), String> {
        let mut live = self.policy.write().unwrap();
        new.keep_found(base, &live);
        let r = new.save(&self.policy_path());
        *live = new;
        r
    }

    /// Every owner change comes through here: rules go in with the undo
    /// timer armed, and the files are only written once nft took them.
    /// Returns how many seconds the browser has to confirm.
    pub fn change(&self, cfg: Option<Config>, policy: Policy, what: &str) -> Result<u64, String> {
        // A new change normally keeps the waiting one, but a waiting port
        // change is only kept from the new port's page.
        if let Some(np) = self.pending_port() {
            return Err(format!("A settings port change is waiting. Open the settings page on port {np} to keep it, or let it be undone, before making other changes."));
        }
        // A new change keeps the one waiting, so only someone who may keep
        // that one can start it (B-10). The gateway's own jobs may.
        let actor = ACTOR.with(|a| a.borrow().clone());
        let refuse = self.pending.lock().unwrap().as_ref().filter(|p| !actor.is_empty() && !p.may_keep(&actor, ACTOR_ADMIN.with(|a| a.get()))).map(|p| {
            let left = p.deadline.saturating_duration_since(Instant::now()).as_secs();
            let by = if p.by.is_empty() { String::new() } else { format!(" by {}", p.by) };
            format!("Another change ({}{by}) is waiting to be confirmed, {left} s left. Try again when it's kept or undone.", p.what)
        });
        if let Some(e) = refuse {
            return Err(e);
        }
        self.keep_pending("Kept by starting a new change");
        let mut last = self.applying.lock().unwrap();
        let old_cfg_text = std::fs::read_to_string(&self.conf_path).ok();
        let old_policy = self.policy.read().unwrap().clone();
        let cur = self.cfg.read().unwrap().clone();
        let old_cfg = cur.clone();
        let addr_changed = matches!((&cur, &cfg), (Some(a), Some(b)) if a.fixed != b.fixed);
        let new_port = match (&cur, &cfg) {
            (Some(a), Some(b)) if a.admin_port != b.admin_port => Some(b.admin_port),
            _ => None,
        };
        let mut policy = policy;
        let Some(c) = cfg.clone().or(cur) else {
            // A-11: keep what the background jobs found meanwhile.
            let mut live = self.policy.write().unwrap();
            policy.keep_found(&old_policy, &live);
            policy.save(&self.policy_path())?;
            *live = policy;
            return Ok(0);
        };
        let text = rules::policy_ruleset(&c, &self.plan(&policy));
        // Save the undo first. If that fails the change is not made, because
        // a restart could then keep a change nobody confirmed.
        self.write_undo(&UndoRecord { old_cfg: old_cfg_text.clone(), old_policy: old_policy.clone(), what: what.into(), secs: c.rollback_secs, addr_changed })
            .map_err(|e| format!("Couldn't save the undo for this change, so nothing was changed: {e}"))?;
        self.detection.lock().unwrap().invalidate();
        if let Err(e) = crate::apply_text(&c, &text, &last) {
            self.clear_undo();
            return Err(e);
        }
        *last = text;
        if addr_changed {
            if let Err(e) = self.set_address(c.fixed.as_ref()) {
                let _ = crate::undo();
                let _ = self.set_address(self.cfg.read().unwrap().as_ref().and_then(|c| c.fixed.as_ref()));
                self.clear_undo();
                return Err(e);
            }
        }
        let saved = (|| -> Result<(), String> {
            if let Some(c) = &cfg {
                c.save(&self.conf_path)?;
                *self.cfg.write().unwrap() = Some(c.clone());
            }
            policy.save(&self.policy_path())
        })();
        if let Err(e) = saved {
            // The new rules are in but the files couldn't be written (B-14).
            // Put everything back now rather than leave live rules with no
            // undo, or settings and policy out of step.
            let _ = crate::undo();
            last.clear();
            match &old_cfg_text {
                Some(t) => { let _ = std::fs::write(&self.conf_path, t); }
                None => { let _ = std::fs::remove_file(&self.conf_path); }
            }
            *self.cfg.write().unwrap() = old_cfg;
            if addr_changed {
                let _ = self.set_address(self.cfg.read().unwrap().as_ref().and_then(|c| c.fixed.as_ref()));
            }
            let _ = old_policy.save(&self.policy_path());
            self.clear_undo();
            self.log.note("alert", &format!("Couldn't save {what} ({e}), so it was undone at once."));
            return Err(format!("Couldn't save the change, so it was undone: {e}"));
        }
        {
            // A-12: anything found while the rules were loading is kept.
            let mut live = self.policy.write().unwrap();
            let mut policy = policy;
            policy.keep_found(&old_policy, &live);
            let _ = policy.save(&self.policy_path());
            *live = policy;
        }
        *self.pending.lock().unwrap() = Some(Pending {
            by: ACTOR.with(|a| a.borrow().clone()),
            deadline: Instant::now() + Duration::from_secs(c.rollback_secs),
            secs: c.rollback_secs,
            old_cfg: old_cfg_text,
            old_policy,
            what: what.into(),
            new_port,
            addr_changed,
        });
        self.log.note("setting", &format!("Changed: {what}. Waiting for the browser to confirm."));
        Ok(c.rollback_secs)
    }

    /// Puts a fixed address (or DHCP) on the bridge. networkd gets a new
    /// file when it owns the bridge; otherwise we set it ourselves.
    pub fn set_address(&self, fixed: Option<&crate::config::Fixed>) -> Result<(), String> {
        *crate::bridge::FIXED.lock().unwrap() = fixed.cloned();
        let br = crate::bridge::NAME;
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
                    let _ = std::fs::write(resolv, format!("# Set by FoilGateway (fixed address).\n{text}"));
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

    #[cfg(test)]
    pub fn load_rules_for_test(&self) -> Result<(), String> {
        self.load_rules()
    }

    /// The browser reached us after a change, so keep it.
    /// Keep the waiting change for a user: only the user who made it, or an admin.
    pub fn confirm_pending_as(&self, from: &str, user: &str, admin: bool) -> bool {
        let mine = self.pending.lock().unwrap().as_ref().is_some_and(|p| p.may_keep(user, admin));
        mine && self.confirm_pending(from)
    }

    /// The new settings port while a port change waits to be kept.
    pub fn pending_port(&self) -> Option<u16> {
        self.pending.lock().unwrap().as_ref().and_then(|p| p.new_port)
    }

    #[cfg(test)]
    pub fn wait_for_port_for_test(&self, port: u16) {
        self.test_pending("tester");
        if let Some(p) = self.pending.lock().unwrap().as_mut() {
            p.new_port = Some(port);
        }
    }

    /// For tests: a change waiting to be kept, made by `by`.
    #[cfg(test)]
    pub fn test_pending(&self, by: &str) {
        let old_policy = self.policy.read().unwrap().clone();
        *self.pending.lock().unwrap() = Some(Pending { by: by.into(), deadline: Instant::now() + Duration::from_secs(60), secs: 60, old_cfg: None, old_policy, what: "test".into(), new_port: None, addr_changed: false });
    }

    pub fn confirm_pending(&self, from: &str) -> bool {
        let by = if from.is_empty() { String::new() } else { format!(" from {from}") };
        self.keep_pending(&format!("Confirmed{by}"))
    }

    fn keep_pending(&self, how: &str) -> bool {
        let Some(p) = self.pending.lock().unwrap().take() else { return false };
        let _ = crate::confirm();
        self.clear_undo();
        crate::bridge::clear_pending(&self.dir);
        self.log.note("setting", &format!("Kept: {}. {how}.", p.what));
        if p.new_port.is_some() {
            // systemd starts us again on the new port.
            self.restart.store(true, Ordering::Relaxed);
        }
        true
    }

    /// Undo the waiting change at once, as if its time ran out.
    pub fn undo_now(&self) {
        if let Some(p) = self.pending.lock().unwrap().as_mut() {
            p.deadline = Instant::now();
        }
        self.undo_if_late();
    }

    fn undo_if_late(&self) {
        // Held until the old settings are back, so a background refresh
        // can't load and confirm the change being undone (B-15).
        let mut last = self.applying.lock().unwrap();
        let mut slot = self.pending.lock().unwrap();
        let late = slot.as_ref().is_some_and(|p| Instant::now() >= p.deadline);
        if !late {
            return;
        }
        let p = slot.take().unwrap();
        drop(slot);
        let res = crate::undo();
        // What is loaded now is the undo file, not the last text.
        last.clear();
        match &p.old_cfg {
            Some(t) => {
                let _ = std::fs::write(&self.conf_path, t);
                *self.cfg.write().unwrap() = Config::parse(t).ok();
            }
            None => {
                let _ = std::fs::remove_file(&self.conf_path);
                *self.cfg.write().unwrap() = None;
            }
        }
        if p.addr_changed {
            let fixed = self.cfg.read().unwrap().as_ref().and_then(|c| c.fixed.clone());
            if let Err(e) = self.set_address(fixed.as_ref()) {
                self.log.note("setting", &format!("Couldn't put the old address back: {e}"));
            }
        }
        let mut old = p.old_policy;
        // What was found meanwhile is kept (devices with their first settings).
        let mut live = self.policy.write().unwrap();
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

    fn undo_path(&self) -> String {
        format!("{}/pending-undo.json", self.dir)
    }

    fn write_undo(&self, r: &UndoRecord) -> Result<(), String> {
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

    fn clear_undo(&self) {
        let _ = std::fs::remove_file(self.undo_path());
    }

    /// At start: a change that was still waiting for its confirm when the
    /// service stopped (crash, restart, power cut) is undone, exactly as if
    /// its time had run out. Call before the saved rules are loaded.
    pub fn undo_after_restart(&self) {
        let path = self.undo_path();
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
                let _ = std::fs::write(&self.conf_path, t);
                *self.cfg.write().unwrap() = Config::parse(t).ok();
            }
            None => {
                let _ = std::fs::remove_file(&self.conf_path);
                *self.cfg.write().unwrap() = None;
            }
        }
        if r.addr_changed {
            let fixed = self.cfg.read().unwrap().as_ref().and_then(|c| c.fixed.clone());
            if let Err(e) = self.set_address(fixed.as_ref()) {
                self.log.note("setting", &format!("Couldn't put the old address back: {e}"));
            }
        }
        let mut old = r.old_policy;
        // What was found meanwhile is kept (devices with their first settings).
        let mut live = self.policy.write().unwrap();
        let base = old.clone();
        old.keep_found(&base, &live);
        let _ = old.save(&self.policy_path());
        *live = old;
        drop(live);
        self.applying.lock().unwrap().clear();
        self.clear_undo();
        self.log.note("setting", &format!("Undone after restart: {}. The gateway stopped before anyone confirmed it.", r.what));
        self.setup_undone("The gateway restarted before you confirmed, so it went back to how it was. Press Apply again.");
    }

    /// Setup's part of an undo: the account it made goes too, and the
    /// wizard is back on Review with everything else still filled in.
    pub fn setup_undone(&self, why: &str) {
        let mut w = self.wizard.lock().unwrap();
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

    /// New addresses for the same choices: no owner change, so once the
    /// safety rules check out it is kept straight away.
    pub fn refresh_rules(&self) {
        self.detection.lock().unwrap().invalidate();
        *self.held_retry.lock().unwrap() = Some(Instant::now());
        match self.load_rules() {
            Err(e) if e != WAITING => self.hold_for(&format!("Couldn't update the rules: {e}")),
            Err(_) => {}
            Ok(()) => self.settle_hold(),
        }
    }

    // ---- the hold (B-3): no rules, no bridged traffic ----

    /// At start: is the early boot hold (foilgw hold) in place?
    pub fn note_boot_hold(&self) {
        self.held.store(crate::bridge::holding(), Ordering::Relaxed);
    }

    /// The rules or the bridge filter failed: keep bridged traffic shut
    /// until they load, unless an admin chose to let it through.
    fn hold_for(&self, why: &str) {
        let changed = {
            let mut w = self.held_why.lock().unwrap();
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

    /// The rules are in: let bridged traffic through again.
    fn settle_hold(&self) {
        let failing = !self.held_why.lock().unwrap().is_empty();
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
        self.held_why.lock().unwrap().clear();
        if failing {
            self.log.note("setting", "The rules loaded, so traffic through the gateway is flowing again.");
        }
    }

    /// While the rules fail, try again every 30 s.
    fn retry_hold(&self) {
        if self.held_why.lock().unwrap().is_empty() {
            return;
        }
        let due = self.held_retry.lock().unwrap().is_none_or(|t| t.elapsed() > Duration::from_secs(30));
        if due && self.pending.lock().unwrap().is_none() {
            self.refresh_rules();
        }
    }

    /// An admin chose to let traffic through without the rules.
    pub fn open_hold(&self, user: &str) -> Result<(), String> {
        self.open_anyway.store(true, Ordering::Relaxed);
        crate::bridge::release()?;
        self.held.store(false, Ordering::Relaxed);
        self.log.note("alert", &format!("{user} let traffic through the gateway without the rules. It is not filtered until the rules load."));
        Ok(())
    }

    /// Loads the rules for the saved settings and keeps them, unless they
    /// are already what is loaded.
    fn load_rules(&self) -> Result<(), String> {
        if self.needs_setup() {
            return Ok(());
        }
        let mut last = self.applying.lock().unwrap();
        // A change waiting for its Keep is the owner's to keep or undo; a
        // refresh now would load it and confirm it (B-15). Checked under
        // the same lock change() holds, and the rules are built after it,
        // so they are never from settings older than what is loaded.
        if self.pending.lock().unwrap().is_some() {
            return Err(WAITING.into());
        }
        let Some(cfg) = self.cfg.read().unwrap().clone() else { return Ok(()) };
        let text = self.ruleset(&cfg);
        if *last == text {
            return Ok(());
        }
        self.detection.lock().unwrap().invalidate();
        crate::apply_text(&cfg, &text, &last).and_then(|_| crate::confirm())?;
        *last = text;
        Ok(())
    }

    // ---- what the owner sees ----

    pub fn tz_offset(&self) -> i64 {
        let tz = self.policy.read().unwrap().timezone.clone();
        let mut l = self.live.lock().unwrap();
        if l.tz_for != tz || l.tz_checked.is_none_or(|t| t.elapsed() > Duration::from_secs(600)) {
            let out = std::process::Command::new("date").env("TZ", &tz).arg("+%z").output();
            let z = out.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
            let sign = if z.starts_with('-') { -1 } else { 1 };
            let digits: String = z.chars().filter(|c| c.is_ascii_digit()).collect();
            let (h, m) = (digits.get(..2).and_then(|x| x.parse::<i64>().ok()).unwrap_or(0), digits.get(2..4).and_then(|x| x.parse::<i64>().ok()).unwrap_or(0));
            l.tz_offset = sign * (h * 3600 + m * 60);
            l.tz_checked = Some(Instant::now());
            l.tz_for = tz;
        }
        l.tz_offset
    }

    pub fn midnight(&self) -> i64 {
        let off = self.tz_offset();
        let t = now();
        t - (t + off).rem_euclid(86400)
    }

    /// Is traffic actually going through us?
    pub fn path_state(&self) -> (bool, String) {
        let Some(cfg) = self.cfg.read().unwrap().clone() else { return (false, "Setup isn't finished.".into()) };
        let wan = net::port_cached(&cfg.wan);
        let lan: Vec<net::Port> = cfg.lan.iter().filter_map(|l| net::port_cached(l)).collect();
        let members = crate::bridge::members();
        let mut why = Vec::new();
        if !crate::bridge::exists() {
            why.push("the bridge isn't built".to_string());
        } else if !members.contains(&cfg.wan) || !cfg.lan.iter().any(|l| members.contains(l)) {
            why.push(format!("the bridge is missing a port ({} has {})", crate::bridge::NAME, members.join(", ")));
        }
        if !wan.as_ref().is_some_and(|p| p.link) {
            why.push(format!("the WAN port {} has no cable", cfg.wan));
        }
        if !lan.iter().any(|p| p.link) {
            why.push(format!("the LAN port {} has no cable", cfg.lan.join(", ")));
        }
        if !net::bridge_filtering() {
            why.push("bridge filtering (br_netfilter) is off".into());
        }
        if why.is_empty() {
            (true, "Traffic between the router and your devices goes through the gateway.".into())
        } else {
            (false, format!("Not in the traffic path yet: {}. Below is what it would do once it is.", why.join(", ")))
        }
    }

    /// Plain lines for "What it would do".
    pub fn summary(&self) -> Vec<String> {
        let p = self.policy.read().unwrap().clone();
        let cfg = self.cfg.read().unwrap().clone();
        let plan = self.plan_with(&p, false);
        let mut out = Vec::new();
        if let Some(c) = &cfg {
            if c.safety {
                out.push(format!("Always let {} reach this gateway's settings page and SSH (ports {}), whatever else is set. They get no extra internet access.", c.safety_hosts.iter().map(|h| h.to_string()).collect::<Vec<_>>().join(", "), c.safety_ports.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", ")));
            } else {
                out.push("Management safety is off. A bad rule could lock you out.".into());
            }
        }
        match p.mode {
            Mode::BlockAll => out.push("Block everything: nothing passes through, trusted or not.".into()),
            Mode::LanOnly => out.push("Local Network Only: devices reach each other and the local network. The router only answers DHCP and DNS, and nothing goes to the internet.".into()),
            Mode::Normal => out.push("Normal: devices reach the internet unless something below stops them. From the router side, only the ports turned on under Ports get in.".into()),
            Mode::Audit => out.push("Audit: nothing is blocked except by Block Everything or Local Network Only. Everything the rules below would block is let through and listed under Firewall > Audit.".into()),
        }
        if !plan.audit.is_empty() {
            let names: Vec<String> = plan.audit.iter().map(|m| p.devices.get(m).map(|d| Self::device_label(d, m)).unwrap_or_else(|| m.clone())).collect();
            out.push(format!("In audit: {}. What would be blocked for them is let through and listed under Firewall > Audit.", names.join(", ")));
        }
        let open: Vec<String> = p.inbound.iter().filter(|i| i.on && !i.follow && i.mac.is_empty()).map(|i| format!("{} {}", i.proto, i.port)).collect();
        if !open.is_empty() {
            out.push(format!("Open from the router side to every device: {}.", open.join(", ")));
        }
        let lan: Vec<String> = p.inbound.iter().filter(|i| i.lan_off && i.mac.is_empty()).map(|i| format!("{} {}", i.proto, i.port)).collect();
        if !lan.is_empty() {
            out.push(format!("Blocked from the LAN side for every device: {}.", lan.join(", ")));
        }
        let count = |pol: DevicePolicy| p.devices.values().filter(|d| d.policy == pol).count();
        for (pol, what) in [(DevicePolicy::Block, "fully blocked"), (DevicePolicy::LanOnly, "kept on the LAN"), (DevicePolicy::Trusted, "trusted (skip Black list, threat lists and countries)")] {
            let n = count(pol);
            if n > 0 {
                out.push(format!("{n} device{} {what}.", if n == 1 { "" } else { "s" }));
            }
        }
        if p.telemetry_all {
            out.push(format!("Block telemetry for every device, both ways ({} addresses known).", plan.telemetry.len()));
        } else {
            let n = p.devices.values().filter(|d| d.telemetry).count();
            if n > 0 {
                out.push(format!("Block telemetry for {n} device{} ({} addresses known).", if n == 1 { "" } else { "s" }, plan.telemetry.len()));
            }
        }
        if !p.white.is_empty() {
            out.push(format!("White list: {} always allowed ({}).", plural(p.white.len(), "entry", "entries"), plural(plan.white.len(), "address", "addresses")));
        }
        if !p.black.is_empty() {
            out.push(format!("Black list: {} blocked ({}).", plural(p.black.len(), "entry", "entries"), plural(plan.black.len(), "address", "addresses")));
        }
        if p.threats {
            out.push(format!("Threat lists: {} networks blocked.", plan.threats.len()));
        }
        if !p.countries.is_empty() {
            if !p.geo {
                // B-23: with the database off nothing will ever download.
                out.push(format!("{} countries chosen, but Geo-Blocking's location database is turned off in Settings, so nothing is blocked yet.", p.countries.len()));
            } else if !self.geo.try_read().is_ok_and(|g| g.loaded()) {
                out.push(format!("{} countries chosen, waiting for the location database.", p.countries.len()));
            } else if self.geo_elems(&p, false).is_none() {
                out.push(format!("Block {} countries (rules being prepared).", p.countries.len()));
            } else {
                out.push(format!("Block {} countries ({} address ranges).", p.countries.len(), plan.countries.n4 + plan.countries.n6));
            }
        }
        out
    }

    pub fn device_by_ip(&self, ip: &str) -> Option<(String, Device)> {
        self.policy.read().unwrap().devices.iter().find(|(_, d)| d.ip == ip).map(|(m, d)| (m.clone(), d.clone()))
    }

    /// Adds the kernel's latest non-IP counts (B-1) and notes each device's
    /// first frame of a type.
    pub fn poll_l2(&self) {
        let Ok(out) = crate::nft(&["-j", "list", "set", "netdev", rules::TABLE, crate::l2::SET], None) else { return };
        let (handle, elems) = crate::l2::parse(&out);
        let t = now();
        let fresh = {
            let mut l2 = self.l2.lock().unwrap();
            let fresh = l2.merge(handle, &elems, t);
            l2.save(&format!("{}/l2seen.json", self.dir));
            fresh
        };
        if fresh.is_empty() {
            return;
        }
        let (blocked, devices, block_all) = {
            let p = self.policy.read().unwrap();
            (p.l2_block.clone(), p.devices.clone(), p.mode == Mode::BlockAll)
        };
        let off = self.tz_offset();
        for (mac, ty) in fresh {
            if !crate::l2::blockable(ty) {
                continue;
            }
            let who = devices.get(&mac).map(|d| Self::device_label(d, &mac)).unwrap_or_else(|| mac.clone());
            let state = if block_all || blocked.contains(&ty) { "Blocked" } else { "Allowed" };
            self.log.add("device", &mac, &format!("{who} sent {} traffic for the first time. {state}.", crate::l2::label(ty)), t, off);
        }
    }

    pub fn device_label(d: &Device, mac: &str) -> String {
        if !d.name.is_empty() {
            d.name.clone()
        } else if !d.hostname.is_empty() {
            d.hostname.clone()
        } else if !d.vendor.is_empty() && !d.vendor.starts_with("Private") {
            format!("{} {}", d.vendor, mac.get(9..).unwrap_or(mac))
        } else {
            format!("Device {}", mac.get(9..).unwrap_or(mac))
        }
    }

    /// Devices with no host name yet: ask the router's DNS, then the
    /// device itself (mDNS, NetBIOS). Every known device with an address is
    /// asked, not only ones seen in the last minutes: devices on the router
    /// side are seen once and then only now and then, and 0.5.2 skipped them
    /// for good. A device that doesn't answer is asked again after 2, 4, 8 ..
    /// up to 60 minutes; 16 per round, most recently seen first.
    pub fn find_names(&self) {
        let t = now();
        let todo: Vec<(String, std::net::Ipv4Addr)> = {
            let p = self.policy.read().unwrap();
            let mut asked = self.asked.lock().unwrap();
            asked.retain(|m, _| p.devices.get(m).is_some_and(|d| d.hostname.is_empty()));
            let mut due: Vec<_> = p
                .devices
                .iter()
                .filter(|(m, d)| d.hostname.is_empty() && asked.get(*m).is_none_or(|&(at, tries)| t - at >= retry_after(tries)))
                .filter_map(|(m, d)| Some((d.last_seen, m.clone(), d.ip.parse().ok()?)))
                .collect();
            due.sort_by_key(|d| std::cmp::Reverse(d.0));
            due.into_iter().take(16).map(|(_, m, ip)| (m, ip)).collect()
        };
        if todo.is_empty() {
            return;
        }
        let mut dns = net::gateways();
        for r in net::resolvers() {
            if let Ok(ip) = r.parse() {
                // A public resolver (1.1.1.1, 8.8.8.8) can't know local
                // names, and asking it tells it the LAN addresses (C-17).
                if !crate::pdns::is_public(std::net::IpAddr::V4(ip)) && !dns.contains(&ip) {
                    dns.push(ip);
                }
            }
        }
        for (mac, ip) in todo {
            let name = crate::names::lookup(ip, &dns);
            {
                let mut asked = self.asked.lock().unwrap();
                let tries = asked.get(&mac).map(|a| a.1 + 1).unwrap_or(0);
                asked.insert(mac.clone(), (t, tries));
            }
            if !name.is_empty() {
                if let Some(d) = self.policy.write().unwrap().devices.get_mut(&mac) {
                    d.hostname = name;
                }
            }
        }
    }

    /// Where the gateway's public address is, for the map. Looked up once
    /// every 10 minutes, or every minute while it keeps failing.
    pub fn home_place(&self) -> Option<geo::Place> {
        let t = now();
        {
            let h = self.home.lock().unwrap();
            let wait = if h.0.is_some() { 600 } else { 60 };
            if t - h.1 < wait {
                return h.0.clone();
            }
        }
        self.home.lock().unwrap().1 = t;
        let ip = crate::lists::fetch_text("https://api.ipify.org").ok().and_then(|s| s.trim().parse::<std::net::IpAddr>().ok());
        let place = ip.and_then(|ip| self.geo.read().unwrap().locate(ip));
        *self.home.lock().unwrap() = (place.clone(), t);
        place
    }

    // ---- background jobs ----

    /// The service stopped while a setup waited for its confirm, so the
    /// timer that would undo it is gone. Undo it now instead.
    pub fn recover_setup(&self) {
        let w = self.wizard.lock().unwrap().clone();
        if w.applied.is_none() {
            return;
        }
        let _ = crate::undo();
        match &w.old_cfg {
            Some(t) => {
                let _ = std::fs::write(&self.conf_path, t);
                *self.cfg.write().unwrap() = Config::parse(t).ok();
            }
            None => {
                let _ = std::fs::remove_file(&self.conf_path);
                *self.cfg.write().unwrap() = None;
            }
        }
        self.log.note("setting", "Setup was undone: the service restarted before anyone confirmed it.");
        self.setup_undone("The gateway restarted before you confirmed, so it went back to how it was. Press Apply again.");
    }

    /// Whether the ports answer setup traffic: until the roles are set,
    /// and while a new layout waits for its confirm.
    pub fn setup_mode(&self) -> bool {
        let applied = self.wizard.lock().unwrap().applied.is_some();
        applied || self.needs_setup()
    }

    pub fn start_setup_jobs(self: &Arc<Self>) {
        let a = self.clone();
        std::thread::spawn(move || loop {
                if a.setup_mode() {
                    a.anyport.tick();
                }
                for n in std::mem::take(&mut *a.anyport.notes.lock().unwrap()) {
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

    /// After a restart with setup done, the bridge comes back as it was.
    /// DHCP crossing the bridge goes in the Capture Log and the journal.
    fn watch_dhcp(&self) {
        let mut on: Option<(String, crate::dhcpwatch::Watch)> = None;
        loop {
            let wan = self.cfg.read().unwrap().as_ref().map(|c| c.wan.clone()).filter(|_| crate::bridge::exists());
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
                    let known = self.policy.write().unwrap().devices.get_mut(&d.mac).map(|v| v.hostname = host.clone()).is_some();
                    if !known {
                        let mut heard = self.heard.lock().unwrap();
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
        // networkd builds it at boot from our files; we only filter it.
        if crate::bridge::exists() || crate::bridge::networkd_owned() {
            if let Err(e) = crate::bridge::filtering() {
                self.hold_for(&format!("Bridged traffic can't be filtered: {e}"));
            }
            return;
        }
        let Some(cfg) = self.cfg.read().unwrap().clone() else { return };
        match crate::bridge::up(&self.dir, &cfg.wan, &cfg.lan, &self.anyport.ours()) {
            Ok(_) => self.log.note("setting", &format!("Bridge {} rebuilt with {} and {}.", crate::bridge::NAME, cfg.wan, cfg.lan.join(", "))),
            Err(e) => self.log.note("alert", &format!("Couldn't rebuild the bridge: {e}")),
        }
    }

    pub fn start_jobs(self: &Arc<Self>) {
        self.restore_bridge();
        let a = self.clone();
        std::thread::spawn(move || loop {
            // If the watcher ever stops, say so and start it again instead
            // of going quiet (C-6).
            let w = a.clone();
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || w.watch_dhcp()));
            a.log.note("alert", "The DHCP watcher stopped unexpectedly and was started again. If this keeps happening, restart the gateway.");
            std::thread::sleep(Duration::from_secs(5));
        });
        self.start_setup_jobs();
        let a = self.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(10));
            a.poll_l2();
        });
        let a = self.clone();
        std::thread::spawn(move || loop {
            a.undo_if_late();
            std::thread::sleep(Duration::from_millis(500));
        });
        let a = self.clone();
        std::thread::spawn(move || loop {
            a.poll_devices();
            a.poll_traffic();
            a.poll_inbound();
            a.poll_detection();
            a.poll_block_count();
            a.expire_audit();
            a.expire_allows();
            a.flush_seen();
            a.retry_hold();
            std::thread::sleep(Duration::from_secs(2));
        });
        let a = self.clone();
        std::thread::spawn(move || a.read_kernel_log());
        self.start_name_jobs();
        let a = self.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(60));
            a.check_surges();
            a.tidy_maps();
        });
        // The page's certificate follows the gateway's addresses.
        let a = self.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(60));
            match crate::certs::check(&a.dir) {
                Some(Ok(_)) => a.log.note("setting", "New certificate for the settings page (address changed or due to renew)."),
                Some(Err(e)) => a.log.note("alert", &format!("Couldn't renew the settings page certificate: {e}")),
                None => {}
            }
        });
        let a = self.clone();
        std::thread::spawn(move || loop {
            a.find_names();
            std::thread::sleep(Duration::from_secs(30));
        });
        // Its own loop, so it starts with the service instead of waiting
        // behind the feed downloads.
        let a = self.clone();
        std::thread::spawn(move || {
            let dir = format!("{}/geo", a.dir);
            if a.policy.read().unwrap().geo {
                eprintln!("foilgw: location database on, files in {dir}");
            } else {
                eprintln!("foilgw: location database is off in Settings, nothing to download");
            }
            loop {
                if a.update_geo() && a.geo.read().unwrap().loaded() {
                    a.refresh_rules();
                }
                if a.geo.read().unwrap().loaded() {
                    a.home_place();
                }
                std::thread::sleep(Duration::from_secs(60));
            }
        });
        // Site lookups run on their own: a paced pass takes a few minutes
        // and the list downloads mustn't wait behind it.
        let a = self.clone();
        std::thread::spawn(move || loop {
            a.resolve_sites();
            a.refresh_rules();
            std::thread::sleep(Duration::from_secs(300));
        });
        let a = self.clone();
        std::thread::spawn(move || loop {
            a.update_feeds();
            a.refresh_rules();
            let days = a.policy.read().unwrap().log_days.max(1);
            a.log.prune(days);
            std::thread::sleep(Duration::from_secs(300));
        });
    }

    /// Devices are whatever the bridge learned on the LAN ports, with the
    /// address from the neighbour table or from their own packets.
    pub fn poll_devices(&self) {
        let Some(lan) = self.cfg.read().unwrap().as_ref().map(|c| c.lan.clone()) else { return };
        let leases = net::leases();
        let learned = net::learned();
        let neigh: HashMap<String, String> = net::neighbours().into_iter().filter(|n| n.dev == crate::bridge::NAME || lan.contains(&n.dev)).map(|n| (n.mac, n.ip)).collect();
        let found: Vec<(String, String, String)> = crate::bridge::macs_on(&lan)
            .into_iter()
            .map(|mac| {
                let ip = neigh.get(&mac).or(learned.get(&mac)).or(leases.get(&mac).map(|l| &l.0)).cloned().unwrap_or_default();
                let host = leases.get(&mac).map(|l| l.1.clone()).filter(|h| !h.is_empty() && h != "*").or_else(|| self.heard.lock().unwrap().remove(&mac)).unwrap_or_default();
                (mac, ip, host)
            })
            .collect();
        let t = now();
        let mut changed_rules = false;
        let mut new_ones = Vec::new();
        let mut waiting = 0;
        let mut flood = false;
        let mut dirty = false;
        let forgot;
        {
            let mut p = self.policy.write().unwrap();
            let default = p.new_devices;
            let mut learning = self.learning.lock().unwrap();
            forgot = forget_old_devices(&mut p, t);
            changed_rules |= forgot > 0 && default != DevicePolicy::Normal;
            for (mac, ip, host) in found {
                if !p.devices.contains_key(&mac) && !learning.admit(t, p.devices.len()) {
                    waiting += 1;
                    if p.devices.len() >= DEVICES_MAX && !learning.flood_noted {
                        learning.flood_noted = true;
                        flood = true;
                    }
                    continue;
                }
                match p.devices.get_mut(&mac) {
                    Some(d) => {
                        // Rules go by MAC, so a new address changes nothing there.
                        if !ip.is_empty() && d.ip != ip {
                            d.ip = ip;
                            dirty = true;
                        }
                        if !host.is_empty() && d.hostname != host {
                            d.hostname = host;
                            dirty = true;
                        }
                        d.last_seen = t;
                    }
                    None => {
                        let sticky = sticky_name_hint(&p.devices, &mac, &ip, &host, t, p.sticky_identity);
                        let mut d = Device {
                            ip,
                            vendor: crate::oui::vendor(&mac),
                            policy: default,
                            first_seen: t,
                            last_seen: t,
                            new: true,
                            hostname: host,
                            ..Default::default()
                        };
                        if let Some((name, _)) = sticky {
                            if d.name.is_empty() {
                                d.name = name; // soft: keep the earlier name; do not migrate policy
                            }
                        }
                        changed_rules |= default != DevicePolicy::Normal;
                        new_ones.push((mac.clone(), d.clone()));
                        p.devices.insert(mac, d);
                    }
                }
            }
        }
        let off = self.tz_offset();
        for (mac, d) in &new_ones {
            let label = Self::device_label(d, mac);
            let maker = if d.vendor.is_empty() { "unknown maker".into() } else { d.vendor.clone() };
            let sticky = if crate::oui::is_private(mac) && !d.name.is_empty() {
                " Looks like a renamed private address; kept the earlier name."
            } else {
                ""
            };
            self.log.add("device", mac, &format!("New device {label} at {} ({maker}). Set to {}.{}", d.ip, d.policy.label(), sticky), t, off);
        }
        if flood {
            self.log.note("alert", &format!("The device list is full ({DEVICES_MAX} devices), so new devices aren't being added. Something on your network may be making up addresses (a MAC flood). Remove devices you don't need on the Devices page."));
        } else if waiting > 0 && new_ones.len() == NEW_DEVICES_PER_MIN {
            self.log.note("device", &format!("More than {NEW_DEVICES_PER_MIN} new devices in a minute; {waiting} more will be added over the next minutes."));
        }
        if forgot > 0 {
            self.log.note("device", &format!("Removed {forgot} unnamed device(s) not seen for 30 days."));
        }
        // Only "last seen" changed: save that every ten minutes, not every
        // minute, to spare SD cards (B-31).
        if !new_ones.is_empty() || changed_rules || forgot > 0 || dirty || t % 600 < 2 {
            let _ = self.policy.read().unwrap().save(&self.policy_path());
        }
        let reload = self.learning.lock().unwrap().reload_now(changed_rules, Instant::now());
        if reload {
            self.refresh_rules();
        }
    }

    pub fn poll_traffic(&self) {
        let map_counts = crate::maptraffic::counters();
        let mut tracker=self.map_traffic.lock().unwrap();
        match map_counts {Some(counters)=>tracker.sample(counters,Instant::now()),None=>tracker.invalidate()}
        drop(tracker);
        let up = net::device_bytes("dev_up");
        let down = net::device_bytes("dev_down");
        let ports = self.cfg.read().unwrap().as_ref().map(|c| (c.wan.clone(), c.lan.clone()));
        // Dashboard cards that are off (Settings > View) don't get sampled.
        let (cpu_on, wan_on, lan_on) = {
            let p = self.policy.read().unwrap();
            (p.card_on("cpu"), p.card_on("wan"), p.card_on("lan"))
        };
        let ticks = if cpu_on { Some(net::cpu_ticks()) } else { None };
        let mut l = self.live.lock().unwrap();
        match ticks {
            Some((busy, total)) => {
                let (pb, pt) = l.cpu_prev;
                if total > pt && pt > 0 {
                    l.cpu = (busy - pb.min(busy)) as f64 * 100.0 / (total - pt) as f64;
                }
                l.cpu_prev = (busy, total);
            }
            // Start fresh when it comes back, not with an average since it went off.
            None => {
                l.cpu_prev = (0, 0);
                l.cpu = 0.0;
            }
        }
        let secs = l.last_at.map(|t| t.elapsed().as_secs_f64()).unwrap_or(0.0);
        // A device usually shows in both sets; each once.
        let macs: std::collections::BTreeSet<&String> = up.keys().chain(down.keys()).collect();
        let mut rates = HashMap::new();
        for mac in macs {
            let now_v = (up.get(mac).copied().unwrap_or(0), down.get(mac).copied().unwrap_or(0));
            let prev = l.last.get(mac).copied();
            // Counters start again from zero whenever the rules reload.
            let delta = match prev {
                Some(p) => (if now_v.0 >= p.0 { now_v.0 - p.0 } else { now_v.0 }, if now_v.1 >= p.1 { now_v.1 - p.1 } else { now_v.1 }),
                None => now_v,
            };
            l.last.insert(mac.clone(), now_v);
            let t = l.totals.entry(mac.clone()).or_default();
            t.0 += delta.0;
            t.1 += delta.1;
            if secs > 0.0 && prev.is_some() {
                rates.insert(mac.clone(), (delta.0 as f64 / secs, delta.1 as f64 / secs));
            }
        }
        // Gone from the kernel's sets (an hour quiet): nothing to compare with.
        l.last.retain(|m, _| up.contains_key(m) || down.contains_key(m));
        // Port throughput for the dashboard, from /sys counters.
        if let Some((wan, lans)) = ports {
            let port_rate = |name: &str, l: &mut Live| -> (f64, f64) {
                let now_v = net::port_bytes(name);
                let prev = l.port_last.insert(name.to_string(), now_v);
                match prev {
                    Some(p) if secs > 0.0 && now_v.0 >= p.0 && now_v.1 >= p.1 => (((now_v.0 - p.0) * 8) as f64 / secs, ((now_v.1 - p.1) * 8) as f64 / secs),
                    _ => (0.0, 0.0),
                }
            };
            l.wan_bps = if wan_on { port_rate(&wan, &mut l) } else { (0.0, 0.0) };
            let mut sum = (0.0, 0.0);
            if lan_on {
                for n in &lans {
                    let r = port_rate(n, &mut l);
                    // A LAN port sends what goes down to devices.
                    sum = (sum.0 + r.1, sum.1 + r.0);
                }
            }
            l.lan_bps = sum;
            // A port whose card is off drops its last reading, so turning it
            // back on starts from a fresh one.
            l.port_last.retain(|n, _| (wan_on && *n == wan) || (lan_on && lans.contains(n)));
        }
        l.rates = rates;
        l.last_at = Some(Instant::now());
    }

    /// Block lines come from the kernel log: each drop chain logs with a
    /// "fgw:<reason> " prefix, rate limited in the rule itself.
    fn read_kernel_log(&self) {
        let Ok(mut f) = std::fs::File::open("/dev/kmsg") else {
            self.log.note("alert", "Can't read the kernel log, so blocks won't show in the Capture Log.");
            return;
        };
        let _ = f.seek(std::io::SeekFrom::End(0));
        let r = std::io::BufReader::new(f);
        for line in r.lines() {
            let Ok(line) = line else { continue };
            if let Some(b) = parse_block(&line) {
                self.record_block(&b);
            }
        }
    }

    pub fn record_block(&self, b: &Block) {
        let reason = rules::REASONS.iter().find(|r| r.0 == b.reason).map(|r| r.1).unwrap_or("not allowed in");
        let lan = self.cfg.read().unwrap().as_ref().map(|c| c.lan.clone()).unwrap_or_default();
        let came_in = if b.physin.is_empty() { &b.inif } else { &b.physin };
        let outbound = lan.contains(came_in);
        let (dev_ip, other) = if outbound { (&b.src, &b.dst) } else { (&b.dst, &b.src) };
        let dev_mac = if outbound { &b.smac } else { &b.dmac };
        let known = self.policy.read().unwrap().devices.get(dev_mac).cloned().map(|d| (dev_mac.clone(), d));
        let (mac, label) = match known.or_else(|| self.device_by_ip(dev_ip)) {
            Some((m, d)) => (m.clone(), Self::device_label(&d, &m)),
            None => (String::new(), dev_ip.clone()),
        };
        if b.reason == "wan" && !mac.is_empty() && b.dport > 0 && (b.proto == "tcp" || b.proto == "udp") {
            self.saw_inbound(&b.proto, b.dport, &mac, other);
        }
        // The port isn't in the text: one line covers every port on the
        // address, listed apart.
        let dir = if outbound { "to" } else { "from" };
        let place = other.parse().ok().and_then(|ip| self.geo.read().unwrap().locate(ip)).map(|p| format!(" ({})", p.country)).unwrap_or_default();
        let at = now();
        let text = if b.audit { format!("{label} {dir} {other}{place}: would be blocked ({reason}), let through by audit") } else { format!("{label} {dir} {other}{place}: {reason}") };
        let off = self.tz_offset();
        let domain = if mac.is_empty() { String::new() } else { self.domain_of(&mac, other) };
        let meta = crate::caplog::Meta { reason: b.reason.clone(), remote: other.clone(), proto: b.proto.clone(), port: b.dport, dir: if outbound { "out" } else { "in" }.into(), domain, outcome:if b.audit{"audit_allowed"}else{"dropped"}.into() };
        self.log.add_block(if b.audit { "audit" } else { "block" }, &mac, &text, at, off, &meta);
        if !b.audit { self.log.handle_stopped_alerts(&mac,&meta); }
        self.recent.lock().unwrap().add(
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

    /// Adds the kernel's drop count to today's total (C-3), at most every
    /// 10 s. Nothing is tallied while the rules aren't loaded or the counter
    /// can't be read.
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

    /// Blocked Today: the kernel's count, or the logged count when that is
    /// higher (the day the counter was first added) or nothing was tallied.
    pub fn blocked_today(&self, logged: i64) -> i64 {
        self.log.blocks_counted(self.midnight()).map_or(logged, |n| n.max(logged))
    }

    pub fn poll_detection(&self){
        // Keep sampling and publication within one application rules epoch.
        let _rules_epoch=self.applying.lock().unwrap();
        let on=self.policy.read().unwrap().deep_detect;
        let snapshot=if on{crate::detection::snapshot()}else{Ok(crate::detection::Snapshot{signals:vec![],generation:0,crowd:vec![]})};
        let (alerts,resolved)={let mut detector=self.detection.lock().unwrap();let alerts=detector.ingest(on,snapshot);(alerts,detector.take_resolved())};
        if let Err(e)=self.log.resolve_tcp(&resolved){self.detection.lock().unwrap().storage_failed(e);return;}
        for a in alerts{let label=self.policy.read().unwrap().devices.get(&a.mac).map(|d|Self::device_label(d,&a.mac)).unwrap_or(a.mac.clone());
            let text=if a.reason=="fan_out"{format!("{label}: TCP attempts {} {} different addresses on port {} were refused or unanswered within 60 seconds (one port tried across many hosts, as worms and network scans do).",if a.outbound{"to"}else{"from"},a.count,a.ports.first().copied().unwrap_or(0))}else if a.reason=="possible_scan"{format!("{label}: too many new connections {} {} to check one by one ({} at once, possibly a scan).",if a.outbound{"to"}else{"from"},a.remote,a.count)}else if a.reason=="port_sweep"{format!("{label}: {} distinct TCP destination ports {} {} in 60 seconds.",a.count,if a.outbound{"to"}else{"from"},a.remote)}else{format!("{label}: {} TCP attempts {} {} were refused or had no SYN-ACK within 10 seconds.",a.count,if a.outbound{"to"}else{"from"},a.remote)};
            if let Err(e)=self.log.pattern(&a,now(),&text){self.detection.lock().unwrap().storage_failed(e);return;}
        }
    }

    /// Keep raw blocked evidence, without alerting about traffic already stopped.
    pub fn check_surges(&self) { self.recent.lock().unwrap().prune(now()); }

    /// Once a minute: forgets per-device numbers for devices that are
    /// gone from the list and from the kernel's counters.
    fn tidy_maps(&self) {
        let known: std::collections::HashSet<String> = self.policy.read().unwrap().devices.keys().cloned().collect();
        let mut l = self.live.lock().unwrap();
        let Live { totals, last, rates, .. } = &mut *l;
        totals.retain(|m, _| known.contains(m) || last.contains_key(m));
        rates.retain(|m, _| last.contains_key(m));
        drop(l);
        self.heard.lock().unwrap().retain(|m, _| !known.contains(m));
    }

    /// Turns off a device's audit when its time is up.
    pub fn expire_audit(&self) {
        let t = now();
        if self.pending.lock().unwrap().is_some() {
            return;
        }
        let done: Vec<String> = {
            let mut p = self.policy.write().unwrap();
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

    /// Drops time-boxed white / device-allow entries whose until has passed.
    pub fn expire_allows(&self) {
        if self.pending.lock().unwrap().is_some() {
            return;
        }
        let t = now();
        let gone = {
            let mut p = self.policy.write().unwrap();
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

    /// Something on the router side reached for a port on a LAN device,
    /// blocked or let through. It goes on the Ports list for that device;
    /// a port nobody listed yet shows as new, and stays shut until it's
    /// turned on. A device's entry follows the one for everybody until
    /// the owner sets it.
    pub fn saw_inbound(&self, proto: &str, port: u16, mac: &str, from: &str) {
        let mut p = self.policy.write().unwrap();
        let everyone = p.inbound.iter().find(|i| i.same(proto, port, "")).map(|i| (i.on, i.lan_off));
        let t = now();
        let fresh = match p.inbound.iter_mut().find(|i| i.same(proto, port, mac)) {
            Some(i) => {
                i.hits += 1;
                i.last_seen = t;
                i.from = from.to_string();
                false
            }
            None => {
                p.inbound.push(crate::policy::InPort {
                    proto: proto.into(),
                    port,
                    mac: mac.into(),
                    on: everyone.is_some_and(|e| e.0),
                    lan_off: everyone.is_some_and(|e| e.1),
                    follow: everyone.is_some(),
                    new: everyone.is_none(),
                    hits: 1,
                    last_seen: t,
                    from: from.to_string(),
                    ..Default::default()
                });
                true
            }
        };
        if fresh {
            let trimmed = trim_seen(&mut p.inbound);
            self.save_seen(&p);
            if trimmed > 0 && !SEEN_TRIM_NOTED.swap(true, Ordering::Relaxed) {
                self.log.note("alert", &format!("Over {SEEN_PORTS_MAX} router-side ports have been seen but not looked at (a port scan?). The oldest ones are dropped from the Ports list to keep it in bounds; they come back if they're tried again."));
            }
            let label = p.devices.get(mac).map(|d| Self::device_label(d, mac)).unwrap_or(mac.to_string());
            drop(p);
            self.log.add_block("device", mac, &format!("{from} on the router side tried {proto} {port} on {label}. It's on the Ports list."), t, self.tz_offset(), &crate::caplog::Meta{reason:"port_observed".into(),..Default::default()});
        }
    }

    /// Saves seen ports at most every 10 seconds; the rest wait for
    /// `flush_seen`.
    fn save_seen(&self, p: &Policy) {
        let mut last = self.inbound_saved.lock().unwrap();
        if last.is_some_and(|l| l.elapsed() < SEEN_SAVE_EVERY) {
            self.inbound_dirty.store(true, Ordering::Relaxed);
            return;
        }
        let _ = p.save(&self.policy_path());
        *last = Some(Instant::now());
        self.inbound_dirty.store(false, Ordering::Relaxed);
    }

    /// Saves seen ports that are still waiting.
    pub fn flush_seen(&self) {
        if !self.inbound_dirty.load(Ordering::Relaxed) || self.inbound_saved.lock().unwrap().is_some_and(|l| l.elapsed() < SEEN_SAVE_EVERY) {
            return;
        }
        let p = self.policy.read().unwrap();
        self.save_seen(&p);
    }

    /// Connections that came in from the router side and were let
    /// through also count as seen ports.
    pub fn poll_inbound(&self) {
        let devs: HashMap<String, String> = self.policy.read().unwrap().devices.iter().filter(|(_, d)| !d.ip.is_empty()).map(|(m, d)| (d.ip.clone(), m.clone())).collect();
        let mut seen = std::collections::HashSet::new();
        let mut out: Vec<String> = Vec::new();
        // The gateway's own lookups (device names over mDNS and NetBIOS)
        // aren't the router side knocking.
        let own: std::collections::HashSet<String> = net::all_ports_cached().iter().flat_map(|p| p.ips.iter()).map(|c| c.split('/').next().unwrap_or("").to_string()).collect();
        let mut local = None;
        for c in net::connections_cached().iter() {
            if own.contains(&c.src) {
                continue;
            }
            // A LAN device started it: an outbound use of that port.
            if devs.contains_key(&c.src) && c.dport > 0 && c.proto != "icmp" && !devs.contains_key(&c.dst) {
                out.push(format!("{} {}", c.proto, c.dport));
            }
            if c.proto == "icmp" || c.dport == 0 || devs.contains_key(&c.src) || !seen.insert((c.src.clone(), c.dst.clone(), c.dport)) {
                continue;
            }
            if let Some(mac) = devs.get(&c.dst) {
                // Only the local network is the router side; the internet
                // can't open a connection into a bridge without the router's help.
                let near = c.src.parse::<std::net::Ipv4Addr>().ok().is_some_and(|ip| local.get_or_insert_with(|| self.local_nets().0).v4.iter().any(|n| in_net(ip, n)));
                if near {
                    let known = self.policy.read().unwrap().inbound.iter().any(|i| i.same(&c.proto, c.dport, mac));
                    if !known {
                        self.saw_inbound(&c.proto, c.dport, mac, &c.src);
                    }
                }
            }
        }
        out.sort();
        out.dedup();
        let t = now();
        // Once a minute per port is plenty for "last used".
        let stale: Vec<String> = { let p = self.policy.read().unwrap(); out.into_iter().filter(|k| p.out_seen.get(k).is_none_or(|&w| t - w > 60)).collect() };
        if !stale.is_empty() {
            let mut p = self.policy.write().unwrap();
            for k in stale {
                p.out_seen.insert(k, t);
            }
            p.trim_out_seen(t);
        }
    }

    pub fn resolve_sites(&self) {
        if RESOLVING.swap(true, Ordering::AcqRel) {
            return;
        }
        self.resolve_sites_once();
        RESOLVING.store(false, Ordering::Release);
    }

    fn resolve_sites_once(&self) {
        let p = self.policy.read().unwrap().clone();
        let mut sites: Vec<String> = Vec::new();
        for e in p.white.iter().chain(&p.black).chain(p.devices.values().flat_map(|d| d.allow.iter().chain(&d.deny))) {
            if let Ok(Entry::Site(s)) = parse_entry(e) {
                sites.push(s);
            }
        }
        if p.telemetry_all || p.devices.values().any(|d| d.telemetry) {
            sites.extend(self.feeds.read().unwrap().telemetry_hosts.iter().cloned());
        }
        sites.sort();
        sites.dedup();
        // Hundreds of telemetry sites looked up at once got the gateway
        // refused by a rate-limiting DNS server (Pi-hole), and then its own
        // downloads failed. A big pass is spread out; a short one isn't.
        let pace = sites.len() > 30;
        // When a lookup fails, asking again for a steady name, then for one
        // that resolved in this pass (normally answered from the local
        // cache), tells a dead site from a DNS server that stopped answering.
        // Tracker names come and go, so the steady name is asked first.
        const STEADY: &str = "github.com";
        let mut known = String::from(STEADY);
        for s in sites {
            if pace {
                std::thread::sleep(Duration::from_millis(SITE_GAP_MS));
            }
            // Lookups happen without the lock so the pages never wait on DNS.
            let mut tmp = lists::SeenAddrs::default();
            match tmp.refresh_checked(&s) {
                Ok(_) => known = s.clone(),
                Err(()) if pace && lists::lookup(STEADY).is_err() && lists::lookup(&known).is_err() => {
                    // DNS refused or stopped answering: more tries keep a
                    // rate-limiting server refusing. Known addresses stay.
                    eprintln!("foilgw: DNS stopped answering (looking up {s}, then {STEADY} and {known}); site lookups paused until the next pass");
                    break;
                }
                Err(()) => {}
            }
            self.seen.lock().unwrap().merge(&s, &tmp.of(&s), now());
        }
        self.seen.lock().unwrap().save(&format!("{}/addresses.json", self.dir));
    }

    /// Looks up the sites on the owner's own lists, for the command line,
    /// which has no background lookups.
    pub fn warm_lists(&self) {
        let p = self.policy.read().unwrap().clone();
        p.white.iter().chain(&p.black).chain(p.devices.values().flat_map(|d| d.allow.iter().chain(&d.deny))).for_each(|e| self.warm(e));
    }

    /// Looks up one site straight away so a new list entry works at once.
    pub fn warm(&self, entry: &str) {
        if let Ok(Entry::Site(s)) = parse_entry(entry) {
            let mut tmp = lists::SeenAddrs::default();
            tmp.refresh(&s);
            self.seen.lock().unwrap().merge(&s, &tmp.of(&s), now());
        }
    }

    fn feed_dir(&self) -> String {
        format!("{}/feeds", self.dir)
    }

    fn load_feeds(&self) {
        let dir = self.feed_dir();
        let off_ids = self.policy.read().unwrap().feeds_off.clone();
        let mut f = Feeds::default();
        for (feed, threat) in lists::TELEMETRY.iter().map(|x| (x, false)).chain(lists::THREATS.iter().map(|x| (x, true))) {
            let path = format!("{dir}/{}.txt", feed.id);
            let off = off_ids.contains(feed.id);
            // An off list keeps its file (and count) but blocks nothing.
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
            let old_err = self.feeds.read().unwrap().status.get(feed.id).map(|s| s.error.clone()).unwrap_or_default();
            f.status.insert(feed.id.into(), FeedStatus { id: feed.id.into(), name: feed.name.into(), url: feed.url.into(), entries, fetched_at: fetched, error: old_err, off });
        }
        f.telemetry_hosts.sort();
        f.telemetry_hosts.dedup();
        *self.feeds.write().unwrap() = f;
    }

    pub fn update_feeds(&self) {
        if FEEDS_BUSY.swap(true, Ordering::AcqRel) {
            return;
        }
        self.update_feeds_once();
        FEEDS_BUSY.store(false, Ordering::Release);
    }

    fn update_feeds_once(&self) {
        let p = self.policy.read().unwrap().clone();
        let tele = p.telemetry_all || p.devices.values().any(|d| d.telemetry);
        let dir = self.feed_dir();
        let _ = std::fs::create_dir_all(&dir);
        let mut got = false;
        for (feed, on) in lists::TELEMETRY.iter().map(|x| (x, tele)).chain(lists::THREATS.iter().map(|x| (x, p.threats))) {
            let forced = FEED_FORCE.lock().unwrap().remove(feed.id);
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
                    if let Some(s) = self.feeds.write().unwrap().status.get_mut(feed.id) {
                        s.error = error;
                    }
                }
                Err(e) => {
                    self.log.note("download", &format!("{} from {} didn't download: {e}", feed.name, feed.url));
                    if let Some(s) = self.feeds.write().unwrap().status.get_mut(feed.id) {
                        s.error = e;
                    }
                }
            }
        }
        if got {
            self.load_feeds();
            // New addresses block now; new site names after their lookups.
            self.refresh_rules();
            self.resolve_sites();
        }
    }

    /// A list was turned on or off on Hardening.
    pub fn feeds_changed(&self) {
        self.load_feeds();
        self.refresh_rules();
    }

    /// Downloads the location database when it's on and due. After a
    /// failure it waits 1, 5, 15, then 60 minutes before trying again.
    pub fn update_geo(&self) -> bool {
        if !self.policy.read().unwrap().geo {
            return true;
        }
        if now() < geo::NEXT_TRY.load(Ordering::Relaxed) || geo::BUSY.swap(true, Ordering::AcqRel) {
            return false;
        }
        let dir = std::path::PathBuf::from(format!("{}/geo", self.dir));
        // A forced update shows the same progress as the first download.
        let force = geo::FORCE.swap(false, Ordering::AcqRel);
        let first = !self.geo.read().unwrap().loaded() || force;
        let (m, prev) = month_of(now());
        let res = geo::refresh(&dir, &m, &prev, first, force);
        let ok = !matches!(res, Some(Err(_)));
        match res {
            Some(Ok(line)) => {
                self.log.note("download", &line);
                let db = geo::Db::open(&dir);
                *self.geo.write().unwrap() = db;
                self.geo_reloaded();
            }
            Some(Err(e)) => {
                let n = geo::FAILS.fetch_add(1, Ordering::Relaxed) + 1;
                geo::NEXT_TRY.store(now() + geo::backoff(n), Ordering::Relaxed);
                // The retry of an Update Now is still a forced update; without
                // this it found this month's file and quietly stopped.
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
        if ok {
            geo::FAILS.store(0, Ordering::Relaxed);
            geo::NEXT_TRY.store(0, Ordering::Relaxed);
        }
        geo::BUSY.store(false, Ordering::Release);
        ok
    }

    /// Starts the download now instead of waiting for the next round, and
    /// keeps retrying on the backoff until it works or is turned off.
    pub fn geo_now(self: &Arc<Self>) {
        geo::NEXT_TRY.store(0, Ordering::Relaxed);
        geo::FAILS.store(0, Ordering::Relaxed);
        let a = self.clone();
        std::thread::spawn(move || {
            while !a.update_geo() && a.policy.read().unwrap().geo && geo::FAILS.load(Ordering::Relaxed) < 4 {
                let wait = (geo::NEXT_TRY.load(Ordering::Relaxed) - now()).clamp(1, 3600);
                std::thread::sleep(Duration::from_secs(wait as u64));
            }
            a.refresh_rules();
        });
    }
}

#[derive(Debug, PartialEq)]
pub struct Block {
    pub reason: String,
    /// Logged by audit: would have been blocked, was let through.
    pub audit: bool,
    pub inif: String,
    /// The bridge port it came in on.
    pub physin: String,
    /// Ethernet source and destination.
    pub smac: String,
    pub dmac: String,
    pub src: String,
    pub dst: String,
    pub proto: String,
    pub dport: u16,
}

/// "6,1234,5678,-;fgw:black IN=eth3 OUT=eth2 ... SRC=a DST=b ... PROTO=TCP SPT=1 DPT=443"
pub fn parse_block(line: &str) -> Option<Block> {
    let msg = line.split_once(';').map(|x| x.1).unwrap_or(line);
    // Our prefix starts the message; "br-fgw: port ..." lines don't count.
    let rest = msg.trim_start().strip_prefix(rules::LOG_PREFIX)?;
    let word = rest.split_whitespace().next()?;
    let (audit, reason) = match word.strip_prefix("audit:") {
        Some(r) => (true, r.to_string()),
        None => (false, word.to_string()),
    };
    if !rules::REASONS.iter().any(|r| r.0 == reason) {
        return None;
    }
    let field = |k: &str| rest.split_whitespace().find_map(|w| w.strip_prefix(k)).unwrap_or("").to_string();
    // MAC=dst:src:type, 14 bytes as hex pairs.
    let mac = field("MAC=");
    let pairs: Vec<&str> = mac.split(':').collect();
    let (dmac, smac) = if pairs.len() >= 12 { (pairs[..6].join(":"), pairs[6..12].join(":")) } else { (String::new(), String::new()) };
    Some(Block {
        reason,
        audit,
        inif: field("IN="),
        physin: field("PHYSIN="),
        smac,
        dmac,
        src: field("SRC="),
        dst: field("DST="),
        proto: field("PROTO=").to_ascii_lowercase(),
        dport: field("DPT=").parse().unwrap_or(0),
    })
}

/// Seconds before asking a silent device for its name again.
pub fn retry_after(tries: u32) -> i64 {
    (120i64 << tries.min(5)).min(3600)
}

fn in_net(ip: std::net::Ipv4Addr, net: &str) -> bool {
    let (a, len) = net.split_once('/').unwrap_or((net, "32"));
    let (Ok(a), Ok(len)) = (a.parse::<std::net::Ipv4Addr>(), len.parse::<u32>()) else { return false };
    let m = if len == 0 { 0 } else { u32::MAX << (32 - len.min(32)) };
    u32::from(ip) & m == u32::from(a) & m
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// Soft sticky-name heuristic: a new privacy MAC with the same IP or hostname
/// as a device that went quiet gets that device's name. Policy is not copied.
/// When `strong` (Stronger Device Identity), the same matches count after a
/// shorter quiet window (30 s instead of 60), still without copying policy.
fn sticky_name_hint(
    devices: &std::collections::BTreeMap<String, Device>,
    new_mac: &str,
    ip: &str,
    host: &str,
    now: i64,
    strong: bool,
) -> Option<(String, String)> {
    if !crate::oui::is_private(new_mac) {
        return None;
    }
    let quiet_need = if strong { 30 } else { 60 };
    let mut best: Option<(i64, String, String)> = None; // (last_seen, name, old_mac)
    for (mac, d) in devices {
        if mac == new_mac {
            continue;
        }
        // Must have been quiet so we are not twin-homed.
        if now.saturating_sub(d.last_seen) < quiet_need {
            continue;
        }
        let ip_hit = !ip.is_empty() && d.ip == ip;
        let host_hit = !host.is_empty()
            && ((!d.hostname.is_empty() && d.hostname.eq_ignore_ascii_case(host))
                || (!d.name.is_empty() && d.name.eq_ignore_ascii_case(host)));
        // Same IP or same host name, in both modes; strong only waits less.
        if !(ip_hit || host_hit) {
            continue;
        }
        let name = if !d.name.is_empty() {
            d.name.clone()
        } else if !d.hostname.is_empty() {
            d.hostname.clone()
        } else {
            continue;
        };
        let score = d.last_seen;
        if best.as_ref().map(|(s, _, _)| score >= *s).unwrap_or(true) {
            best = Some((score, name, mac.clone()));
        }
    }
    best.map(|(_, name, mac)| (name, mac))
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_retries_back_off() {
        assert_eq!([0, 1, 2, 3, 4, 5, 9].map(super::retry_after), [120, 240, 480, 960, 1920, 3600, 3600]);
    }

    use super::*;

    #[test]
    fn a_mac_flood_cant_grow_the_device_list_or_reload_without_end() {
        let mut l = Learning::default();
        let t = 1_800_000_000 / 60 * 60;
        let ok = (0..100).filter(|_| l.admit(t, 10)).count();
        assert_eq!(ok, NEW_DEVICES_PER_MIN, "per minute");
        assert!(l.admit(t + 60, 10), "the next minute learns again");
        assert!(!l.admit(t + 120, DEVICES_MAX), "a full list learns no more");
        let start = Instant::now();
        assert!(l.reload_now(true, start), "the first new device reloads at once");
        assert!(!l.reload_now(true, start + Duration::from_secs(2)));
        assert!(!l.reload_now(false, start + Duration::from_secs(10)));
        assert!(l.reload_now(false, start + Duration::from_secs(31)), "a held reload still happens");
        assert!(!l.reload_now(false, start + Duration::from_secs(90)), "and only once");
    }

    #[test]
    fn old_untouched_devices_are_forgotten_but_named_or_set_ones_stay() {
        let t = 1_800_000_000;
        let old = t - DEVICE_FORGET_SECS - 1;
        let mut p = Policy::default();
        let dev = |f: &dyn Fn(&mut Device)| {
            let mut d = Device { last_seen: old, ..Default::default() };
            f(&mut d);
            d
        };
        p.devices.insert("02:00:00:00:00:01".into(), dev(&|_| {}));
        p.devices.insert("02:00:00:00:00:02".into(), dev(&|d| d.name = "TV".into()));
        p.devices.insert("02:00:00:00:00:03".into(), dev(&|d| d.policy = DevicePolicy::Block));
        p.devices.insert("02:00:00:00:00:04".into(), dev(&|d| d.last_seen = t - 86400));
        p.devices.insert("02:00:00:00:00:05".into(), dev(&|d| d.allow = vec!["1.2.3.4".into()]));
        assert_eq!(forget_old_devices(&mut p, t), 1);
        assert!(!p.devices.contains_key("02:00:00:00:00:01"));
        assert_eq!(p.devices.len(), 4);
    }

    #[test]
    fn bridge_messages_arent_blocks() {
        assert!(parse_block("6,1,2,-;br-fgw: port 2(eth1) entered disabled state").is_none());
    }

    #[test]
    fn kernel_log_line() {
        let l = "4,812,99812345,-;fgw:black IN=eth3 OUT=eth2 MAC=aa SRC=10.10.10.50 DST=93.184.216.34 LEN=60 TOS=0x00 TTL=63 ID=1 DF PROTO=TCP SPT=40000 DPT=443 WINDOW=64240 SYN";
        let b = parse_block(l).unwrap();
        assert_eq!(b, Block { reason: "black".into(), inif: "eth3".into(), physin: "".into(), smac: "".into(), dmac: "".into(), src: "10.10.10.50".into(), dst: "93.184.216.34".into(), proto: "tcp".into(), dport: 443, audit: false });
        assert!(parse_block("6,1,1,-;eth0: link up").is_none());
        let a = parse_block("6,813,99812346,-;fgw:audit:country IN=eth3 OUT=eth2 MAC=aa SRC=10.10.10.50 DST=1.2.3.4 LEN=60 PROTO=UDP SPT=1 DPT=53").unwrap();
        assert!(a.audit && a.reason == "country" && a.proto == "udp" && a.dport == 53);
        let br = "4,9,9,-;fgw:wan IN=br-fgw OUT=br-fgw PHYSIN=eth2 PHYSOUT=eth3 MAC=02:00:00:00:00:0a:02:00:00:00:00:0b:08:00 SRC=10.9.0.42 DST=10.9.0.50 LEN=60 PROTO=TCP SPT=5000 DPT=3389 SYN";
        let b = parse_block(br).unwrap();
        assert_eq!((b.physin.as_str(), b.dmac.as_str(), b.smac.as_str(), b.dport), ("eth2", "02:00:00:00:00:0a", "02:00:00:00:00:0b", 3389));
    }

    #[test]
    fn months() {
        assert_eq!(month_of(1_793_577_600), ("2026-11".to_string(), "2026-10".to_string()));
        assert_eq!(month_of(1_767_225_600), ("2026-01".to_string(), "2025-12".to_string()));
    }
}

#[cfg(test)]
mod sticky_tests {
    use super::*;
    use crate::policy::Device;

    #[test]
    fn sticky_name_hint_copies_quiet_same_ip() {
        let mut devices = std::collections::BTreeMap::new();
        devices.insert(
            "aa:bb:cc:00:00:01".into(),
            Device {
                name: "Phone".into(),
                ip: "10.0.0.5".into(),
                last_seen: 1000,
                ..Default::default()
            },
        );
        let hit = sticky_name_hint(&devices, "da:00:00:00:00:02", "10.0.0.5", "", 2000, false);
        assert_eq!(hit.as_ref().map(|(n, _)| n.as_str()), Some("Phone"));
        // Non-private MAC: no hint.
        assert!(sticky_name_hint(&devices, "b8:27:eb:00:00:03", "10.0.0.5", "", 2000, false).is_none());
        assert!(sticky_name_hint(&devices, "da:00:00:00:00:02", "10.0.0.5", "", 2000, true).is_some());
    }
}

#[cfg(test)]
mod undo_restart_tests {
    use super::*;

    #[test]
    fn unconfirmed_change_is_undone_after_restart() {
        let dir = std::env::temp_dir().join(format!("fg-undo-{}", crate::auth::token()));
        std::fs::create_dir_all(&dir).unwrap();
        let old_conf = "mode=bridge\nlan=eth1\nwan=eth0\nsafety_hosts=10.10.10.42\nadmin_port=8443\n";
        let new_conf = "mode=bridge\nlan=eth1\nwan=eth0\nsafety_hosts=10.10.10.42\nadmin_port=9443\n";
        std::fs::write(dir.join("gateway.conf"), new_conf).unwrap();
        let conf = dir.join("gateway.conf").display().to_string();
        let prev = std::env::var_os("FOILGW_STATE");
        std::env::set_var("FOILGW_STATE", &dir);
        let a = App::open(&conf);
        match prev { Some(v) => std::env::set_var("FOILGW_STATE", v), None => std::env::remove_var("FOILGW_STATE") }
        // The "new" settings on disk, as change() leaves them before the confirm.
        let mut newp = a.policy.read().unwrap().clone();
        newp.geo = true;
        newp.save(&a.policy_path()).unwrap();
        *a.policy.write().unwrap() = newp.clone();
        let mut oldp = newp.clone();
        oldp.geo = false;
        a.write_undo(&UndoRecord { old_cfg: Some(old_conf.into()), old_policy: oldp, what: "test change".into(), secs: 180, addr_changed: false }).unwrap();
        // Start again: the waiting change must be undone.
        a.undo_after_restart();
        assert_eq!(std::fs::read_to_string(&conf).unwrap(), old_conf);
        assert_eq!(a.cfg.read().unwrap().as_ref().unwrap().admin_port, 8443);
        assert!(!a.policy.read().unwrap().geo);
        assert!(!Policy::load(&a.policy_path()).geo);
        assert!(!std::path::Path::new(&a.undo_path()).exists());
        // Nothing waiting: nothing happens.
        a.undo_after_restart();
        assert_eq!(std::fs::read_to_string(&conf).unwrap(), old_conf);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn bad_backup_cant_add_rules_or_crash_pages() {
        let dir = std::env::temp_dir().join(format!("fg-restore-{}", crate::auth::token()));
        std::fs::create_dir_all(&dir).unwrap();
        let conf_text = "mode=bridge\nlan=eth1\nwan=eth0\nsafety_hosts=10.10.10.42\nadmin_port=8443\n";
        std::fs::write(dir.join("gateway.conf"), conf_text).unwrap();
        let conf = dir.join("gateway.conf").display().to_string();
        let prev = std::env::var_os("FOILGW_STATE");
        std::env::set_var("FOILGW_STATE", &dir);
        let a = App::open(&conf);
        match prev { Some(v) => std::env::set_var("FOILGW_STATE", v), None => std::env::remove_var("FOILGW_STATE") }
        let evil = serde_json::json!({
            "devices": {
                "02:00:00:00:00:01 }\n    ip saddr 0.0.0.0/0 accept\n    ether saddr { 02:00:00:00:00:01": {"policy": "block"},
                "x": {"policy": "trusted"},
                "02-00-00-00-00-0A": {"policy": "trusted"}
            },
            "inbound": [
                {"proto": "tcp", "port": 22, "mac": "02:00:00:00:00:01 } accept {"},
                {"proto": "TCP", "port": 3389, "mac": "02-00-00-00-00-0A", "on": true},
                {"proto": "icmp", "port": 1},
                {"proto": "udp", "port": 0}
            ]
        });
        let mut pol: Policy = serde_json::from_value(evil).unwrap();
        let notes = pol.validate();
        assert_eq!(notes.len(), 5, "{notes:?}");
        assert_eq!(pol.devices.keys().collect::<Vec<_>>(), ["02:00:00:00:00:0a"]);
        assert_eq!(pol.inbound.len(), 1);
        assert_eq!((pol.inbound[0].proto.as_str(), pol.inbound[0].mac.as_str()), ("tcp", "02:00:00:00:00:0a"));
        *a.policy.write().unwrap() = pol;
        let cfg = Config::parse(conf_text).unwrap();
        let rules = a.ruleset(&cfg);
        assert!(!rules.contains("0.0.0.0/0"), "injected rule got through");
        assert!(!rules.contains("} accept {"));
        // A short device name no longer crashes the pages.
        assert_eq!(App::device_label(&Device::default(), "x"), "Device x");
        assert_eq!(App::device_label(&Device::default(), "02:00:00:00:00:0a"), "Device 00:00:0a");
        let _ = std::fs::remove_dir_all(dir);
    }
}
