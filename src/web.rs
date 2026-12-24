use crate::app::App;
use crate::auth;
use crate::caplog::now;
use crate::config::Config;
use crate::locks::{mutex, read_lock, write_lock};
use crate::policy::{normal_mac, parse_entry, DevicePolicy, Entry, Policy};
use crate::rules::Mode;
use crate::{geo, net};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};

mod dnsapi;
pub(crate) mod routerapi;
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

mod conn;
mod redirect;
mod server;
mod route;
mod need;
mod guarded;
mod health;
mod storage;
mod build_cfg;
mod setup;
mod status;
mod device_json;
mod updates;
mod dashboard;
mod ports;
mod device_change;
mod firewall;
mod firewall_change;
mod coach;
mod users;
mod settings_change;
mod log_rows;
mod allow;
mod audit;
mod bind;
use conn::*;
use redirect::*;
use server::*;
use route::*;
use need::*;
use guarded::*;
use storage::*;
use build_cfg::*;
use setup::*;
use status::*;
use device_json::*;
use updates::*;
use dashboard::*;
use ports::*;
use device_change::*;
use firewall::*;
use firewall_change::*;
use coach::*;
use users::*;
use settings_change::*;
use log_rows::*;
use allow::*;
use audit::*;
use bind::*;
pub use allow::net_has;
pub use server::serve;

static OPEN: AtomicUsize = AtomicUsize::new(0);
const MAX_OPEN: usize = 64;
const MAX_PER_IP: usize = 8;
const SAFETY_RESERVE: usize = 4;
static PER_IP: Mutex<Option<HashMap<String, usize>>> = Mutex::new(None);
const HEAD_SECS: u64 = if cfg!(test) { 2 } else { 20 };

struct Slot(String);
impl Slot {
    fn take(ip: &str, safety: bool) -> Option<Slot> {
        let mut m = PER_IP.lock().unwrap_or_else(|e| e.into_inner());
        let n = m.get_or_insert_with(HashMap::new).entry(ip.to_string()).or_insert(0);
        if *n >= MAX_PER_IP {
            return None;
        }
        let cap = if safety { MAX_OPEN } else { MAX_OPEN - SAFETY_RESERVE };
        if OPEN.fetch_add(1, Ordering::Relaxed) >= cap {
            OPEN.fetch_sub(1, Ordering::Relaxed);
            return None;
        }
        *n += 1;
        Some(Slot(ip.to_string()))
    }
}
static SHED: Mutex<Option<HashMap<String, Instant>>> = Mutex::new(None);
const SHED_KEEP_SECS: u64 = 600;
static DEFERRED: AtomicUsize = AtomicUsize::new(0);
const MAX_DEFERRED: usize = 8;

static IDLE: Mutex<Option<HashMap<String, usize>>> = Mutex::new(None);

struct Idle(String);
impl Idle {
    fn start(ip: &str) -> Idle {
        *IDLE.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_with(HashMap::new).entry(ip.to_string()).or_insert(0) += 1;
        Idle(ip.to_string())
    }
}
impl Drop for Idle {
    fn drop(&mut self) {
        let mut g = IDLE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(m) = g.as_mut() {
            if let Some(n) = m.get_mut(&self.0) {
                *n -= 1;
                if *n == 0 {
                    m.remove(&self.0);
                }
            }
        }
    }
}

fn idle_from(ip: &str) -> usize {
    IDLE.lock().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(|m| m.get(ip).copied()).unwrap_or(0)
}

fn room_to_idle(ip: &str) -> bool {
    let n = PER_IP.lock().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(|m| m.get(ip).copied()).unwrap_or(0);
    n + 2 < MAX_PER_IP && OPEN.load(Ordering::Relaxed) + SAFETY_RESERVE + 8 < MAX_OPEN
}

fn shed(ip: &str) {
    let now = Instant::now();
    let mut g = SHED.lock().unwrap_or_else(|e| e.into_inner());
    let m = g.get_or_insert_with(HashMap::new);
    forget_old_sheds(m, now);
    m.insert(ip.to_string(), now);
}

fn forget_old_sheds(m: &mut HashMap<String, Instant>, now: Instant) {
    let keep = Duration::from_secs(SHED_KEEP_SECS);
    m.retain(|_, at| now.checked_duration_since(*at).is_none_or(|d| d < keep));
}

fn shed_since(ip: &str, t: Instant) -> bool {
    SHED.lock().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(|m| m.get(ip).copied()).is_some_and(|at| at >= t)
}

impl Drop for Slot {
    fn drop(&mut self) {
        OPEN.fetch_sub(1, Ordering::Relaxed);
        let mut m = PER_IP.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(m) = m.as_mut() {
            if let Some(n) = m.get_mut(&self.0) {
                *n -= 1;
                if *n == 0 {
                    m.remove(&self.0);
                }
            }
        }
    }
}

const CSS: &str = include_str!("../assets/style.css");
const JS: &str = include_str!(concat!(env!("OUT_DIR"), "/app.js"));
const ICON: &str = include_str!("../assets/icon.svg");
const LAND: &str = include_str!("../assets/land.js");
const PAGE: &str = include_str!("../assets/page.html");
const HELP_BUNDLE: &str = include_str!("../assets/help/bundle.json");
const MANUAL_HTML: &str = include_str!("../assets/manual.html");
const LICENSE_TXT: &str = include_str!("../assets/LICENSE");

pub struct Req {
    pub method: String,
    pub path: String,
    pub query: HashMap<String, String>,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    pub ip: String,
    pub local: String,
    pub local_port: u16,
}

pub struct Resp {
    status: u16,
    kind: &'static str,
    body: Vec<u8>,
    extra: Vec<String>,
}

fn resp(status: u16, kind: &'static str, body: impl Into<Vec<u8>>) -> Resp {
    Resp { status, kind, body: body.into(), extra: vec![] }
}

fn ok(v: Value) -> Resp {
    resp(200, "application/json", v.to_string())
}

pub(crate) fn sanitize_error(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "Something went wrong. Try again.".into();
    }
    let low = trimmed.to_ascii_lowercase();
    if low.contains("failed to lookup address information") || low.contains("dns error:") || low.contains("hickory_proto::") {
        return "Could not reach the remote server. Check your internet connection and DNS settings.".into();
    }
    if low.contains("transport error:") && (low.contains("http://") || low.contains("https://")) {
        return "Could not connect to the remote service right now. Try again in a moment.".into();
    }
    let mut out = String::with_capacity(trimmed.len());
    for word in trimmed.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        if word.starts_with("http://127.") || word.starts_with("http://localhost") || word.starts_with("https://127.") {
            out.push_str("the local service");
        } else {
            out.push_str(word);
        }
    }
    out
}

fn bad(msg: impl std::fmt::Display) -> Resp {
    let clean = sanitize_error(&msg.to_string());
    resp(400, "application/json", json!({ "error": clean }).to_string())
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod v3_tests;

#[cfg(test)]
mod handled_alert_regressions {
    use super::*;
    #[test]
    fn unknown_legacy_port_outcome_is_not_assumed_stopped() {
        let log=crate::caplog::Log::open(":memory:").unwrap();log.add("device","cam","8.8.8.8 on the router side tried tcp 80 on Cam. It's on the Ports list.",1,0);
        assert_eq!(true_alerts(log.rows("device","",0,10),&Default::default()).len(),1);
        assert_eq!(log.rows("look","",0,10).len(),1);
    }
    #[test]
    fn blocked_and_legacy_handled_alerts_stay_in_log_not_dashboard() {
        let log=crate::caplog::Log::open(":memory:").unwrap();
        log.add_block("alert","cam","Stopped by enforcement.",1,0,&crate::caplog::Meta{outcome:"dropped".into(),..Default::default()});
        log.add_block("alert","cam","Sudden blocked burst",2,0,&crate::caplog::Meta{reason:"surge".into(),..Default::default()});
        log.add("device","cam","8.8.8.8 on the router side tried tcp 80 on Cam. It's on the Ports list.",3,0);
        log.add("alert","cam","Cam reached to 8.8.8.8, which is on a threat list. Audit is on, so it was let through.",4,0);
        log.add("alert","","Bridged traffic is not filtered",5,0);
        log.handle_id(log.rows("device","",0,100)[0].id);
        let raw=log.rows("","",0,100);assert_eq!(raw.len(),5);
        let shown=true_alerts(raw,&Default::default());assert_eq!(shown.len(),2);assert!(shown.iter().any(|v|v["text"].as_str().unwrap().contains("Audit is on")));
        assert_eq!(log.rows("","",0,100).len(),5);
    }
}

#[cfg(test)]
mod real_api_tests;

#[cfg(test)]
mod permission_tests;

#[cfg(test)]
mod shed_tests {
    use super::*;

    #[test]
    fn shed_marks_older_than_any_idle_wait_are_forgotten_so_many_addresses_cannot_grow_memory() {
        let t = Instant::now();
        let mut m = HashMap::new();
        for i in 0..1000 {
            m.insert(format!("fd00::{i:x}"), t);
        }
        m.insert("10.0.0.9".to_string(), t + Duration::from_secs(SHED_KEEP_SECS));
        forget_old_sheds(&mut m, t + Duration::from_secs(SHED_KEEP_SECS + 1));
        assert_eq!(m.len(), 1);
        assert!(m.contains_key("10.0.0.9"));
        assert!(Duration::from_secs(SHED_KEEP_SECS) > Duration::from_secs(conn::IDLE_SECS), "a mark must outlive every idle wait that reads it");
    }
}

#[cfg(test)]
mod kept_backup_tests;
