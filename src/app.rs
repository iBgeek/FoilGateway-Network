use crate::caplog::{now, Log};
use crate::config::Config;
use crate::locks::{mutex, read_lock, write_lock};
use crate::policy::{parse_entry, Device, DevicePolicy, Entry, Policy};
use crate::rules::{self, DeviceRules, Match, Mode, Nets, Plan};
use crate::{auth::Auth, geo, lists, net};
use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, Seek};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

mod actor;
mod learning;
mod block;
mod open;
mod plan;
mod ticks;
mod change;
mod pending;
mod hold;
pub(crate) mod view;
mod setup_jobs;
mod jobs;
mod poll;
mod records;
mod inbound;
mod feeds;
pub use actor::*;
pub use learning::*;
pub use block::*;
pub use feeds::{geo_refresh_due, GeoUpdate};
#[cfg(test)]
pub(crate) use feeds::test_batched as feeds_test_batched;

impl Pending {
    pub fn may_keep(&self, user: &str, admin: bool) -> bool {
        admin || (!self.by.is_empty() && self.by == user)
    }
}

pub struct Pending {
    pub by: String,
    pub deadline: Instant,
    pub secs: u64,
    old_cfg: Option<String>,
    old_policy: Policy,
    pub what: String,
    pub new_port: Option<u16>,
    addr_changed: bool,
    old_router: Option<OldRouter>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
enum OldRouter {
    Absent,
    Text(String),
}

#[derive(serde::Serialize, serde::Deserialize)]
struct UndoRecord {
    old_cfg: Option<String>,
    old_policy: Policy,
    what: String,
    secs: u64,
    addr_changed: bool,
    #[serde(default)]
    old_router: Option<OldRouter>,
}

#[derive(Default, Clone, serde::Serialize)]
pub struct FeedStatus {
    pub id: String,
    pub name: String,
    pub url: String,
    pub entries: usize,
    pub fetched_at: i64,
    pub error: String,
    pub off: bool,
}

pub static FEED_FORCE: Mutex<std::collections::BTreeSet<String>> = Mutex::new(std::collections::BTreeSet::new());
pub static FEEDS_BUSY: AtomicBool = AtomicBool::new(false);
static RESOLVING: AtomicBool = AtomicBool::new(false);

struct Busy(&'static AtomicBool);

impl Busy {
    fn take(flag: &'static AtomicBool) -> Option<Busy> {
        (!flag.swap(true, Ordering::AcqRel)).then_some(Busy(flag))
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}
const SITE_GAP_MS: u64 = 1000;

#[derive(Default)]
pub struct Feeds {
    pub telemetry_hosts: Vec<String>,
    pub telemetry: Nets,
    pub threats: Nets,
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
    pub wan_bps: (f64, f64),
    pub lan_bps: (f64, f64),
    port_last: HashMap<String, (u64, u64)>,
    pub port_bps: HashMap<String, (f64, f64)>,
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
    pub storage: RwLock<crate::storage::StorageCfg>,
    pub storage_status: Mutex<crate::storage::Status>,
    pub seen: Mutex<lists::SeenAddrs>,
    pub l2: Mutex<crate::l2::Tracker>,
    pub feeds: RwLock<Feeds>,
    pub geo: RwLock<geo::Db>,
    pub geo_loading: Mutex<Option<std::thread::JoinHandle<geo::Db>>>,
    pub pending: Mutex<Option<Pending>>,
    pub live: Mutex<Live>,
    pub map_traffic: Mutex<crate::maptraffic::Tracker>,
    pub speed_test: Arc<crate::speedtest::SpeedTest>,
    pub detection: Mutex<crate::detection::Detector>,
    pub heard: Mutex<HashMap<String, String>>,
    pub asked: Mutex<HashMap<String, (i64, u32)>>,
    pub home: Mutex<(Option<geo::Place>, i64)>,
    pub started: Instant,
    pub wizard: Mutex<crate::wizard::Wizard>,
    pub anyport: Arc<crate::anyport::AnyPort>,
    pub setup_step: Mutex<()>,
    applying: Mutex<String>,
    inbound_dirty: AtomicBool,
    inbound_saved: Mutex<Option<Instant>>,
    learning: Mutex<Learning>,
    pub restart: AtomicBool,
    geo_cache: Mutex<(Vec<String>, u64, Arc<rules::Elems>)>,
    geo_gen: std::sync::atomic::AtomicU64,
    geo_dirty: AtomicBool,
    geo_running: AtomicBool,
    pub geo_job: Mutex<GeoJob>,
    pub recent: Mutex<crate::recent::Recent>,
    pub pdns: Mutex<crate::pdns::Pdns>,
    pub owners: crate::pdns::Owners,
    pub dns: Arc<crate::dnsmod::service::Dns>,
    pub held: AtomicBool,
    pub held_why: Mutex<String>,
    pub open_anyway: AtomicBool,
    held_retry: Mutex<Option<Instant>>,
}

#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct GeoJob {
    pub state: String,
    pub countries: usize,
    pub ranges: usize,
    pub ms: u64,
    pub error: String,
    pub at: i64,
}

pub const NEW_DEVICES_PER_MIN: usize = 20;
pub const DEVICES_MAX: usize = 1024;
pub const DEVICE_FORGET_SECS: i64 = 30 * 86400;
const NEW_DEVICE_RELOAD_EVERY: Duration = Duration::from_secs(30);

#[cfg(test)]
mod tests;

#[cfg(test)]
mod sticky_tests;

#[cfg(test)]
mod undo_restart_tests;

#[cfg(test)]
mod geo_update_tests;

#[cfg(test)]
mod detect_lock_tests;
