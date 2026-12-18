use crate::locks::{mutex, read_lock};
use super::block;
use super::upstream::{self, Check, Mode, Proto, Upstream};
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, CNAME, PTR, SOA};
use hickory_proto::rr::{DNSClass, Name, RData, Record as Rr, RecordType};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Mutex, RwLock};
use std::time::Instant;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ListCfg {
    pub id: String,
    pub name: String,
    pub url: String,
    pub on: bool,
}

pub fn list_name_for(url: &str) -> String {
    if let Some(&(_, name, _)) = crate::dnsmod::service::STARTER.iter().find(|s| s.2 == url) {
        return name.to_string();
    }
    let rest = url.split_once("://").map(|x| x.1).unwrap_or(url);
    let mut parts = rest.split(['/', '?', '#']).filter(|x| !x.is_empty());
    let host = parts.next().unwrap_or("").to_ascii_lowercase();
    let host = host.split('@').last().unwrap_or("").split(':').next().unwrap_or("").to_string();
    let path: Vec<&str> = parts.collect();
    let code_host = matches!(host.as_str(), "raw.githubusercontent.com" | "github.com" | "gitlab.com" | "codeberg.org" | "bitbucket.org" | "cdn.jsdelivr.net");
    if code_host {
        let p: Vec<&str> = if host == "cdn.jsdelivr.net" { path.iter().skip(1).copied().collect() } else { path.clone() };
        if p.len() >= 2 {
            let repo = p[1].split('@').next().unwrap_or(p[1]);
            return format!("{} {}", p[0], repo).chars().take(80).collect();
        }
    }
    let h = host.strip_prefix("www.").unwrap_or(&host);
    if h.is_empty() { "Blocklist".to_string() } else { h.chars().take(80).collect() }
}

pub fn tidy_list_names(lists: &mut [ListCfg]) -> bool {
    let mut changed = false;
    for l in lists.iter_mut() {
        let rest = l.url.split_once("://").map(|x| x.1).unwrap_or(&l.url);
        let host = rest.split(['/', '?', '#']).next().unwrap_or("");
        if !host.is_empty() && l.name.eq_ignore_ascii_case(host) {
            let n = list_name_for(&l.url);
            if n != l.name {
                l.name = n;
                changed = true;
            }
        }
    }
    changed
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Record {
    pub id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub answer: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Forward {
    pub id: String,
    #[serde(rename = "match")]
    pub matches: String,
    pub to: String,
}

fn yes() -> bool { true }
fn d_cache() -> usize { 10000 }
fn d_rate() -> u32 { 1000 }
fn d_keep() -> u32 { 7 }
fn d_order() -> String { "spread".into() }
fn d_via() -> String { "caught".into() }

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Settings {
    #[serde(default)]
    pub upstreams: Vec<Upstream>,
    #[serde(default = "d_order")]
    pub order: String,
    #[serde(default = "yes")]
    pub dnssec: bool,
    #[serde(default)]
    pub encrypted_only: bool,
    #[serde(default = "yes")]
    pub cache_on: bool,
    #[serde(default = "d_cache")]
    pub cache_size: usize,
    #[serde(default = "yes")]
    pub rate_on: bool,
    #[serde(default = "d_rate")]
    pub rate_limit: u32,
    #[serde(default = "d_keep")]
    pub keep_days: u32,
    #[serde(default = "d_via")]
    pub via: String,
    #[serde(default)]
    pub lists: Vec<ListCfg>,
    #[serde(default)]
    pub records: Vec<Record>,
    #[serde(default = "yes")]
    pub local_names: bool,
    #[serde(default = "yes")]
    pub rebind_protect: bool,
    #[serde(default)]
    pub rebind_ok: Vec<String>,
    #[serde(default)]
    pub forwards: Vec<Forward>,
    #[serde(default)]
    pub device_lists: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub vlan_lists: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub paused_until: i64,
    #[serde(default)]
    pub device_paused: BTreeMap<String, i64>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            upstreams: upstream::from_provider("cloudflare", Proto::Dot).unwrap_or_default(),
            order: d_order(),
            dnssec: true,
            encrypted_only: false,
            cache_on: true,
            cache_size: d_cache(),
            rate_on: true,
            rate_limit: d_rate(),
            keep_days: d_keep(),
            via: d_via(),
            lists: vec![],
            records: vec![],
            local_names: true,
            rebind_protect: true,
            rebind_ok: vec![],
            forwards: vec![],
            device_lists: BTreeMap::new(),
            vlan_lists: BTreeMap::new(),
            paused_until: 0,
            device_paused: BTreeMap::new(),
        }
    }
}

pub fn paused(until: i64, now: i64) -> bool {
    until == -1 || until > now
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Allowed,
    Cached,
    Blocked,
    Local,
    Failed,
    Limited,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Done {
    pub reply: Vec<u8>,
    pub outcome: Outcome,
    pub why: String,
    pub ms: u32,
    pub check: Option<Check>,
}

#[derive(Default)]
pub struct Sets {
    pub lists: HashMap<String, HashSet<String>>,
    pub allow: HashSet<String>,
    pub deny: HashSet<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct UpState {
    pub ok: Option<bool>,
    pub ms: u32,
    pub since: i64,
    pub why: String,
}

struct Entry {
    msg: Message,
    check: Check,
    stored: Instant,
    ttl: u32,
    used: u64,
}

type Key = (String, RecordType, DNSClass, Mode);

pub struct Engine {
    pub settings: RwLock<Settings>,
    pub sets: RwLock<Sets>,
    cache: std::sync::Arc<Mutex<(HashMap<Key, Entry>, u64)>>,
    refreshing: std::sync::Arc<Mutex<HashSet<Key>>>,
    pub up: Mutex<HashMap<String, UpState>>,
    rate: Mutex<HashMap<IpAddr, Rate>>,
    pub limited: Mutex<Vec<IpAddr>>,
    pub vlans: RwLock<Vec<(u32, u32, String)>>,
    pub names: RwLock<HashMap<IpAddr, String>>,
    turn: std::sync::atomic::AtomicUsize,
}

#[derive(Default, Debug)]
struct Rate {
    minute: i64,
    cur: u32,
    prev: u32,
    flagged: Option<i64>,
}

impl Rate {
    fn take(&mut self, limit: u32, ms: i64) -> (bool, bool) {
        let minute = ms.div_euclid(60_000);
        if minute != self.minute {
            self.prev = if minute == self.minute + 1 { self.cur } else { 0 };
            self.cur = 0;
            self.minute = minute;
        }
        let left = 60_000 - ms.rem_euclid(60_000);
        let used = self.cur as u64 + (self.prev as u64 * left as u64).div_ceil(60_000);
        if used < limit as u64 {
            self.cur += 1;
            return (false, false);
        }
        let flag = self.flagged != Some(minute);
        self.flagged = Some(minute);
        (true, flag)
    }
}

pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

const BLOCK_TTL: u32 = 10;
const MAX_TTL: u32 = 86_400;
const STALE_SECS: u32 = 3600;
const LAST_RESORT_SECS: u32 = 86_400;
const STALE_TTL: u32 = 30;
const PREFETCH_MIN_TTL: u32 = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Freshness {
    Fresh,
    Ending,
    Stale,
    LastResort,
}

fn freshness(age: u32, ttl: u32) -> Option<Freshness> {
    if age >= ttl {
        if age < ttl.saturating_add(STALE_SECS) {
            return Some(Freshness::Stale);
        }
        return (age < ttl.saturating_add(LAST_RESORT_SECS)).then_some(Freshness::LastResort);
    }
    Some(if ttl >= PREFETCH_MIN_TTL && (ttl - age).saturating_mul(10) <= ttl { Freshness::Ending } else { Freshness::Fresh })
}

fn forward_upstream(f: &Forward) -> Upstream {
    Upstream { id: format!("fwd-{}", f.id), name: format!("Forward to {}", f.to), proto: Proto::Plain, ip: f.to.clone(), tls_name: String::new(), path: String::new(), on: true }
}

fn put(cache: &Mutex<(HashMap<Key, Entry>, u64)>, s: &Settings, key: Key, msg: &Message, check: Check) {
    let Some(ttl) = cache_ttl(msg) else { return };
    if ttl == 0 || s.cache_size == 0 {
        return;
    }
    let mut c = mutex(cache);
    if c.0.len() >= s.cache_size || c.1 % 1024 == 0 {
        drop_dead(&mut c.0);
    }
    if c.0.len() >= s.cache_size {
        let mut ages: Vec<u64> = c.0.values().map(|e| e.used).collect();
        ages.sort_unstable();
        let cut = ages[(ages.len() / 10).min(ages.len() - 1)];
        c.0.retain(|_, e| e.used > cut);
    }
    c.1 += 1;
    let used = c.1;
    c.0.insert(key, Entry { msg: msg.clone(), check, stored: Instant::now(), ttl, used });
}
static RATE_PRUNED: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(i64::MIN);
const RATE_SOURCES: usize = 4096;

fn rate_prune_due(sources: usize, minute: i64, last: i64) -> bool {
    sources > RATE_SOURCES && minute != last
}

fn drop_dead(map: &mut HashMap<Key, Entry>) {
    map.retain(|_, e| matches!(freshness(e.stored.elapsed().as_secs().min(u32::MAX as u64) as u32, e.ttl), Some(f) if f != Freshness::LastResort));
}
const MAX_NEG_TTL: u32 = 3_600;
const EDNS_SIZE: u16 = 1232;
pub const MAX_CNAME_CHASE: usize = 8;

impl Engine {
    pub fn cache_len(&self) -> usize {
        self.cache.lock().map(|c| c.0.len()).unwrap_or(0)
    }

    pub fn new(s: Settings) -> Self {
        Engine {
            settings: RwLock::new(s),
            sets: RwLock::new(Sets::default()),
            cache: Default::default(),
            refreshing: Default::default(),
            up: Mutex::new(HashMap::new()),
            rate: Mutex::new(HashMap::new()),
            limited: Mutex::new(vec![]),
            vlans: RwLock::new(vec![]),
            names: RwLock::new(HashMap::new()),
            turn: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    pub fn set_names(&self, m: HashMap<IpAddr, String>) {
        if *read_lock(&self.names) != m {
            *crate::locks::write_lock(&self.names) = m;
        }
    }

    pub fn flush(&self) {
        mutex(&self.cache).0.clear();
        upstream::reset();
    }
    pub fn cache_count(&self) -> usize {
        mutex(&self.cache).0.len()
    }

    fn local(&self, s: &Settings, name: &str, q: &Query) -> Option<Vec<Rr>> {
        let first: Vec<&Record> = s.records.iter().filter(|r| r.name.trim_end_matches('.').eq_ignore_ascii_case(name)).collect();
        if first.is_empty() {
            return None;
        }
        let t = q.query_type();
        let mut out = vec![];
        let mut owner = q.name().clone();
        let mut here = name.to_string();
        let mut seen = vec![here.clone()];
        let mut mine = first;
        for _ in 0..=MAX_CNAME_CHASE {
            let mut next = None;
            for r in &mine {
                let data = match r.kind.as_str() {
                    "A" if t == RecordType::A => r.answer.parse::<Ipv4Addr>().ok().map(|a| RData::A(A(a))),
                    "AAAA" if t == RecordType::AAAA => r.answer.parse::<Ipv6Addr>().ok().map(|a| RData::AAAA(AAAA(a))),
                    "CNAME" => Name::from_ascii(r.answer.trim_end_matches('.')).ok().map(|mut n| {
                        n.set_fqdn(true);
                        next = Some(n.clone());
                        RData::CNAME(CNAME(n))
                    }),
                    _ => None,
                };
                out.extend(data.map(|d| Rr::from_rdata(owner.clone(), 60, d)));
            }
            let Some(target) = next else { break };
            if t == RecordType::CNAME {
                break;
            }
            here = target.to_ascii().trim_end_matches('.').to_ascii_lowercase();
            if seen.contains(&here) {
                break;
            }
            seen.push(here.clone());
            owner = target;
            mine = s.records.iter().filter(|r| r.name.trim_end_matches('.').eq_ignore_ascii_case(&here)).collect();
            if mine.is_empty() {
                if s.local_names && matches!(t, RecordType::A | RecordType::AAAA) {
                    for a in device_ips(&read_lock(&self.names), &here) {
                        match (a, t) {
                            (IpAddr::V4(v), RecordType::A) => out.push(Rr::from_rdata(owner.clone(), 60, RData::A(A(v)))),
                            (IpAddr::V6(v), RecordType::AAAA) => out.push(Rr::from_rdata(owner.clone(), 60, RData::AAAA(AAAA(v)))),
                            _ => {}
                        }
                    }
                }
                break;
            }
        }
        Some(out)
    }

    pub fn vlan_of(&self, ip: IpAddr) -> Option<String> {
        let IpAddr::V4(a) = ip else { return None };
        let a = u32::from(a);
        read_lock(&self.vlans).iter().find(|(n, m, _)| a & m == *n).map(|(_, _, id)| id.clone())
    }

    pub fn blocked_by(&self, s: &Settings, mac: &str, vlan: Option<&str>, name: &str, t: i64) -> Option<String> {
        if paused(s.paused_until, t) || s.device_paused.get(mac).is_some_and(|&u| paused(u, t)) {
            return None;
        }
        let sets = read_lock(&self.sets);
        if block::covers(&sets.allow, name).is_some() {
            return None;
        }
        if let Some(d) = block::covers(&sets.deny, name) {
            return Some(format!("Blacklist ({d})"));
        }
        let chosen = s.device_lists.get(mac).or_else(|| vlan.and_then(|v| s.vlan_lists.get(v)));
        for l in s.lists.iter().filter(|l| l.on) {
            if chosen.is_some_and(|c| !c.contains(&l.id)) {
                continue;
            }
            if let Some(set) = sets.lists.get(&l.id) {
                if block::covers(set, name).is_some() {
                    return Some(l.name.clone());
                }
            }
        }
        None
    }

    fn over_limit(&self, s: &Settings, ip: IpAddr, ms: i64) -> bool {
        if !s.rate_on || s.rate_limit == 0 {
            return false;
        }
        let mut m = mutex(&self.rate);
        let minute = ms.div_euclid(60_000);
        if rate_prune_due(m.len(), minute, RATE_PRUNED.load(std::sync::atomic::Ordering::Relaxed)) {
            RATE_PRUNED.store(minute, std::sync::atomic::Ordering::Relaxed);
            m.retain(|_, r| r.minute >= minute - 1);
        }
        let (over, flag) = m.entry(ip).or_default().take(s.rate_limit, ms);
        if flag {
            mutex(&self.limited).push(ip);
        }
        over
    }

    fn cache_get(&self, key: &Key) -> Option<(Message, Check, u32, Freshness)> {
        let mut c = mutex(&self.cache);
        c.1 += 1;
        let tick = c.1;
        let e = c.0.get_mut(key)?;
        let age = e.stored.elapsed().as_secs().min(u32::MAX as u64) as u32;
        let Some(f) = freshness(age, e.ttl) else {
            c.0.remove(key);
            return None;
        };
        e.used = tick;
        Some((e.msg.clone(), e.check, age, f))
    }

    fn cache_put(&self, s: &Settings, key: Key, msg: &Message, check: Check) {
        put(&self.cache, s, key, msg, check);
    }

    fn refresh(&self, s: &Settings, key: Key, q: Query, fwd: Option<Forward>) {
        let Ok(rt) = tokio::runtime::Handle::try_current() else { return };
        if !mutex(&self.refreshing).insert(key.clone()) {
            return;
        }
        let targets = match &fwd {
            Some(f) => vec![forward_upstream(f)],
            None => self.order(s),
        };
        let (cache, refreshing, s, via_fwd) = (self.cache.clone(), self.refreshing.clone(), s.clone(), fwd.is_some());
        rt.spawn(async move {
            for u in &targets {
                if let Ok(a) = upstream::ask(u, &q, key.3).await {
                    if a.check != Check::Bogus && a.msg.metadata.response_code != ResponseCode::ServFail {
                        let mut m = a.msg;
                        if strip_rebind(&s, &key.0, via_fwd, &mut m) == 0 {
                            put(&cache, &s, key.clone(), &m, a.check);
                        } else {
                            mutex(&cache).0.remove(&key);
                        }
                        break;
                    }
                }
            }
            mutex(&refreshing).remove(&key);
        });
    }

    fn order(&self, s: &Settings) -> Vec<Upstream> {
        let mut v: Vec<Upstream> = s.upstreams.iter().filter(|u| u.on && !(s.encrypted_only && u.proto == Proto::Plain)).cloned().collect();
        if s.order == "spread" {
            let up = mutex(&self.up);
            let (mut good, down): (Vec<Upstream>, Vec<Upstream>) = v.into_iter().partition(|u| !matches!(up.get(&u.id), Some(UpState { ok: Some(false), .. })));
            if !good.is_empty() {
                let n = good.len();
                good.rotate_left(self.turn.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % n);
            }
            good.extend(down);
            return good;
        }
        if s.order == "fastest" {
            let up = mutex(&self.up);
            v.sort_by_key(|u| match up.get(&u.id) {
                Some(UpState { ok: Some(true), ms, .. }) => (0, *ms),
                Some(UpState { ok: None, .. }) | None => (1, 0),
                Some(UpState { ok: Some(false), .. }) => (2, 0),
            });
        }
        v
    }

    pub fn note(&self, u: &Upstream, r: &Result<u32, String>) {
        let mut up = mutex(&self.up);
        let e = up.entry(u.id.clone()).or_default();
        let ok = r.is_ok();
        let was_ok = e.ok == Some(true);
        if e.ok != Some(ok) {
            e.since = now();
        }
        e.ok = Some(ok);
        match r {
            Ok(ms) => {
                e.ms = if was_ok { ((e.ms as u64 * 3 + *ms as u64) / 4) as u32 } else { *ms };
                e.why.clear();
            }
            Err(w) => e.why = w.clone(),
        }
    }

    pub async fn resolve(&self, req: &[u8], ip: IpAddr, mac: &str, udp: bool) -> Option<Done> {
        let start = Instant::now();
        let ms = |s: Instant| s.elapsed().as_millis().min(u32::MAX as u128) as u32;
        let done = |c: &Message, rc: ResponseCode, outcome: Outcome, why: &str, at: Instant| {
            let mut r = blank(c);
            r.metadata.response_code = rc;
            Some(Done { reply: encode(r, c, udp), outcome, why: why.into(), ms: ms(at), check: None })
        };
        let c = match Message::from_vec(req) {
            Ok(m) => m,
            Err(_) => return formerr(req),
        };
        if c.metadata.message_type != MessageType::Query {
            return None;
        }
        let s = read_lock(&self.settings).clone();
        let t = now();
        let now_ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0);
        if self.over_limit(&s, ip, now_ms) {
            return done(&c, ResponseCode::Refused, Outcome::Limited, &format!("Over {} lookups a minute", s.rate_limit), start).map(|d| Done { ms: 0, ..d });
        }
        if c.metadata.op_code != OpCode::Query {
            return done(&c, ResponseCode::NotImp, Outcome::Failed, "Not a lookup", start);
        }
        if c.queries.len() != 1 {
            return done(&c, ResponseCode::FormErr, Outcome::Failed, "Not exactly one question", start);
        }
        if let Some(e) = &c.edns {
            if e.version() > 0 {
                let mut r = blank(&c);
                r.metadata.response_code = ResponseCode::BADVERS;
                return Some(Done { reply: encode(r, &c, udp), outcome: Outcome::Failed, why: "Unknown EDNS version".into(), ms: 0, check: None });
            }
        }
        let q = c.queries[0].clone();
        if q.query_class() != DNSClass::IN {
            return done(&c, ResponseCode::NotImp, Outcome::Failed, "Not an internet (IN) question", start);
        }
        let qt = q.query_type();
        if matches!(qt, RecordType::AXFR | RecordType::IXFR | RecordType::ANY) {
            return done(&c, ResponseCode::Refused, Outcome::Failed, "Zone transfers and ANY aren't answered", start);
        }
        let name = q.name().to_ascii().trim_end_matches('.').to_ascii_lowercase();
        if let Some(recs) = self.local(&s, &name, &q) {
            let mut r = blank(&c);
            r.metadata.authoritative = true;
            r.answers = recs;
            return Some(Done { reply: encode(r, &c, udp), outcome: Outcome::Local, why: "Local record".into(), ms: ms(start), check: None });
        }
        let vlan = self.vlan_of(ip);
        if let Some(why) = self.blocked_by(&s, mac, vlan.as_deref(), &name, t) {
            let mut r = blank(&c);
            let data = match qt {
                RecordType::A => Some(RData::A(A(Ipv4Addr::UNSPECIFIED))),
                RecordType::AAAA => Some(RData::AAAA(AAAA(Ipv6Addr::UNSPECIFIED))),
                _ => None,
            };
            r.answers.extend(data.map(|d| Rr::from_rdata(q.name().clone(), BLOCK_TTL, d)));
            return Some(Done { reply: encode(r, &c, udp), outcome: Outcome::Blocked, why, ms: ms(start), check: None });
        }
        let do_bit = c.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok);
        let fwd = s.forwards.iter().find(|f| {
            let m = f.matches.trim_end_matches('.').to_ascii_lowercase();
            name == m || name.ends_with(&format!(".{m}"))
        });
        if s.local_names && fwd.is_none() && matches!(qt, RecordType::A | RecordType::AAAA) {
            let ips = device_ips(&read_lock(&self.names), &name);
            if !ips.is_empty() {
                let mut r = blank(&c);
                r.metadata.authoritative = true;
                for a in ips {
                    match (a, qt) {
                        (IpAddr::V4(v), RecordType::A) => r.answers.push(Rr::from_rdata(q.name().clone(), 60, RData::A(A(v)))),
                        (IpAddr::V6(v), RecordType::AAAA) => r.answers.push(Rr::from_rdata(q.name().clone(), 60, RData::AAAA(AAAA(v)))),
                        _ => {}
                    }
                }
                return Some(Done { reply: encode(r, &c, udp), outcome: Outcome::Local, why: "Local device name".into(), ms: ms(start), check: None });
            }
        }
        if fwd.is_none() && private_reverse(&name) {
            let known = reverse_ip(&name).and_then(|a| read_lock(&self.names).get(&a).cloned());
            let Some(host) = known else {
                return done(&c, ResponseCode::NXDomain, Outcome::Local, "Private address: answered here, not sent out", start);
            };
            let mut r = blank(&c);
            r.metadata.authoritative = true;
            if qt == RecordType::PTR {
                if let Ok(mut n) = Name::from_ascii(&host) {
                    n.set_fqdn(true);
                    r.answers.push(Rr::from_rdata(q.name().clone(), 60, RData::PTR(PTR(n))));
                }
            }
            return Some(Done { reply: encode(r, &c, udp), outcome: Outcome::Local, why: "Local device name".into(), ms: ms(start), check: None });
        }
        if fwd.is_none() && (name == "localhost" || name.ends_with(".localhost")) {
            let mut r = blank(&c);
            r.metadata.authoritative = true;
            match qt {
                RecordType::A => r.answers.push(Rr::from_rdata(q.name().clone(), LOCAL_NEG_TTL, RData::A(A(Ipv4Addr::LOCALHOST)))),
                RecordType::AAAA => r.answers.push(Rr::from_rdata(q.name().clone(), LOCAL_NEG_TTL, RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)))),
                _ => r.authorities.extend(local_soa("localhost")),
            }
            return Some(Done { reply: encode(r, &c, udp), outcome: Outcome::Local, why: "Loopback name (RFC 6761): answered here".into(), ms: ms(start), check: None });
        }
        if fwd.is_none() {
            if let Some(zone) = local_only_zone(&name, qt) {
                let known = s.local_names && !device_ips(&read_lock(&self.names), &name).is_empty();
                let mut r = blank(&c);
                r.metadata.authoritative = true;
                r.metadata.response_code = if known { ResponseCode::NoError } else { ResponseCode::NXDomain };
                r.authorities.extend(local_soa(&zone));
                return Some(Done { reply: encode(r, &c, udp), outcome: Outcome::Local, why: "Local-only name: answered here, never sent out".into(), ms: ms(start), check: None });
            }
        }
        let mode = Mode { validate: s.dnssec && !c.metadata.checking_disabled && fwd.is_none(), cd: !s.dnssec || c.metadata.checking_disabled, dnssec_ok: do_bit };
        let key: Key = (name.clone(), qt, q.query_class(), mode);
        let mut spare = None;
        if s.cache_on {
            let hit = match self.cache_get(&key) {
                Some(x) if x.3 == Freshness::LastResort => {
                    spare = Some((x.0, x.1));
                    None
                }
                other => other,
            };
            if let Some((mut m, check, age, f)) = hit {
                let cut = strip_rebind(&s, &name, fwd.is_some(), &mut m);
                if cut > 0 {
                    mutex(&self.cache).0.remove(&key);
                    return Some(Done { reply: answer(&c, m, check, age, udp), outcome: Outcome::Blocked, why: rebind_why(cut), ms: ms(start), check: Some(check) });
                }
                if f != Freshness::Fresh {
                    self.refresh(&s, key.clone(), q.clone(), fwd.cloned());
                }
                let (age, why) = if f == Freshness::Stale {
                    for r in m.answers.iter_mut().chain(m.authorities.iter_mut()).chain(m.additionals.iter_mut()) {
                        r.ttl = STALE_TTL;
                    }
                    (0, "Expired answer given while a fresh one is fetched".to_string())
                } else if f != Freshness::Fresh {
                    (age, "Answered from cache, refreshing it in the background".to_string())
                } else {
                    (age, String::new())
                };
                return Some(Done { reply: answer(&c, m, check, age, udp), outcome: Outcome::Cached, why, ms: ms(start), check: Some(check) });
            }
        }
        let targets: Vec<Upstream> = match fwd {
            Some(f) => vec![forward_upstream(f)],
            None => self.order(&s),
        };
        if targets.is_empty() {
            let why = if s.encrypted_only { "No encrypted upstream is on" } else { "No upstream is on" };
            return done(&c, ResponseCode::ServFail, Outcome::Failed, why, start);
        }
        let mut last = String::new();
        let mut bogus = 0;
        let first: Vec<(Upstream, Result<upstream::Answer, String>, u32)> = if targets.len() >= 2 && fwd.is_none() {
            hedged(&targets[0], &targets[1], &q, mode).await
        } else {
            vec![]
        };
        let first_len = first.len();
        let asked = first.len().max(if targets.len() >= 2 && fwd.is_none() { 2 } else { 0 });
        let mut results = first.into_iter().map(Ok).chain(targets.iter().skip(asked).map(Err));
        let mut left = first_len + targets.len().saturating_sub(asked);
        while let Some(next) = results.next() {
            left = left.saturating_sub(1);
            let (u, r, took) = match next {
                Ok(x) => x,
                Err(u) => {
                    let t0 = Instant::now();
                    let r = upstream::ask(u, &q, mode).await;
                    (u.clone(), r, ms(t0))
                }
            };
            let u = &u;
            match r {
                Ok(a) => {
                    if fwd.is_none() {
                        self.note(u, &Ok(took));
                    }
                    if a.check == Check::Bogus {
                        bogus += 1;
                        last = format!("DNSSEC check failed ({})", u.name);
                        continue;
                    }
                    if a.msg.metadata.response_code == ResponseCode::ServFail && fwd.is_none() && left > 0 {
                        last = format!("{} couldn't answer", u.name);
                        continue;
                    }
                    let mut msg = a.msg;
                    let cut = strip_rebind(&s, &name, fwd.is_some(), &mut msg);
                    if s.cache_on && cut == 0 && msg.metadata.response_code != ResponseCode::ServFail {
                        self.cache_put(&s, key.clone(), &msg, a.check);
                    }
                    upstream::note_question(true, now());
                    if cut > 0 {
                        return Some(Done { reply: answer(&c, msg, a.check, 0, udp), outcome: Outcome::Blocked, why: rebind_why(cut), ms: ms(start), check: Some(a.check) });
                    }
                    let why = if msg.metadata.response_code == ResponseCode::ServFail { format!("{} couldn't answer", u.name) } else { u.name.clone() };
                    let outcome = if msg.metadata.response_code == ResponseCode::ServFail { Outcome::Failed } else { Outcome::Allowed };
                    return Some(Done { reply: answer(&c, msg, a.check, 0, udp), outcome, why, ms: ms(start), check: Some(a.check) });
                }
                Err(e) => {
                    if fwd.is_none() {
                        self.note(u, &Err(e.clone()));
                    }
                    last = e;
                }
            }
        }
        if bogus == 0 && fwd.is_none() {
            upstream::note_question(false, now());
        }
        if bogus == 0 {
            if let Some((mut m, check)) = spare {
                if strip_rebind(&s, &name, fwd.is_some(), &mut m) == 0 {
                    for r in m.answers.iter_mut().chain(m.authorities.iter_mut()).chain(m.additionals.iter_mut()) {
                        r.ttl = STALE_TTL;
                    }
                    let why = format!("Upstreams failed ({last}), last known answer given");
                    return Some(Done { reply: answer(&c, m, check, 0, udp), outcome: Outcome::Cached, why, ms: ms(start), check: Some(check) });
                }
            }
        }
        let why = if bogus > 0 && bogus == targets.len() { "DNSSEC check failed".to_string() } else { last };
        let mut d = done(&c, ResponseCode::ServFail, Outcome::Failed, &why, start)?;
        if bogus > 0 {
            d.check = Some(Check::Bogus);
        }
        Some(d)
    }
}

const HEDGE: std::time::Duration = std::time::Duration::from_millis(400);

fn usable(r: &Result<upstream::Answer, String>) -> bool {
    matches!(r, Ok(x) if x.check != Check::Bogus && x.msg.metadata.response_code != ResponseCode::ServFail)
}

async fn hedged(a: &Upstream, b: &Upstream, q: &Query, mode: Mode) -> Vec<(Upstream, Result<upstream::Answer, String>, u32)> {
    let good = usable;
    let t0 = Instant::now();
    let took = |t: Instant| t.elapsed().as_millis().min(u32::MAX as u128) as u32;
    let fa = upstream::ask(a, q, mode);
    tokio::pin!(fa);
    tokio::select! {
        r = &mut fa => {
            if good(&r) {
                return vec![(a.clone(), r, took(t0))];
            }
            let t1 = Instant::now();
            let rb = upstream::ask(b, q, mode).await;
            return vec![(a.clone(), r, took(t0)), (b.clone(), rb, took(t1))];
        }
        _ = tokio::time::sleep(HEDGE) => {}
    }
    let t1 = Instant::now();
    let fb = upstream::ask(b, q, mode);
    tokio::pin!(fb);
    tokio::select! {
        r = &mut fa => {
            let ta = took(t0);
            if good(&r) {
                return vec![(a.clone(), r, ta)];
            }
            let rb = fb.await;
            vec![(a.clone(), r, ta), (b.clone(), rb, took(t1))]
        }
        r = &mut fb => {
            let tb = took(t1);
            if good(&r) {
                return vec![(b.clone(), r, tb)];
            }
            let ra = fa.await;
            vec![(b.clone(), r, tb), (a.clone(), ra, took(t0))]
        }
    }
}

fn blank(c: &Message) -> Message {
    let mut r = Message::response(c.metadata.id, c.metadata.op_code);
    r.metadata.recursion_desired = c.metadata.recursion_desired;
    r.metadata.recursion_available = true;
    r.metadata.checking_disabled = c.metadata.checking_disabled;
    r.queries = c.queries.clone();
    r
}

fn formerr(req: &[u8]) -> Option<Done> {
    if req.len() < 12 || req[2] & 0x80 != 0 {
        return None;
    }
    let mut r = req[..12].to_vec();
    r[2] = (r[2] & 0x79) | 0x80;
    r[3] = 0x80 | 1;
    r[4..12].fill(0);
    Some(Done { reply: r, outcome: Outcome::Failed, why: "Malformed question".into(), ms: 0, check: None })
}

fn answer(c: &Message, up: Message, check: Check, age: u32, udp: bool) -> Vec<u8> {
    let do_bit = c.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok);
    let up = up.maybe_strip_dnssec_records(do_bit);
    let mut r = blank(c);
    r.metadata.response_code = up.metadata.response_code;
    r.metadata.authentic_data = check == Check::Secure && (do_bit || c.metadata.authentic_data);
    let fix = |mut x: Rr| {
        x.ttl = x.ttl.saturating_sub(age);
        x
    };
    r.answers = up.answers.into_iter().map(fix).collect();
    r.authorities = up.authorities.into_iter().map(fix).collect();
    r.additionals = up.additionals.into_iter().filter(|x| x.record_type() != RecordType::OPT).map(fix).collect();
    encode(r, c, udp)
}

fn encode(mut r: Message, c: &Message, udp: bool) -> Vec<u8> {
    if let Some(ce) = &c.edns {
        let mut e = Edns::new();
        e.set_max_payload(EDNS_SIZE);
        e.set_dnssec_ok(ce.flags().dnssec_ok);
        r.edns = Some(e);
    }
    let limit = match &c.edns {
        Some(e) => e.max_payload().clamp(512, EDNS_SIZE) as usize,
        None => 512,
    };
    let Ok(b) = r.to_vec() else {
        let mut f = blank(c);
        f.metadata.response_code = ResponseCode::ServFail;
        return f.to_vec().unwrap_or_default();
    };
    if udp && b.len() > limit {
        return r.truncate().to_vec().unwrap_or_default();
    }
    b
}

fn cache_ttl(m: &Message) -> Option<u32> {
    let rc = m.metadata.response_code;
    if rc != ResponseCode::NoError && rc != ResponseCode::NXDomain {
        return None;
    }
    if m.metadata.truncation {
        return None;
    }
    if !m.answers.is_empty() && rc == ResponseCode::NoError {
        return m.answers.iter().map(|r| r.ttl).min().map(|t| t.min(MAX_TTL));
    }
    m.authorities.iter().find_map(|r| match &r.data {
        RData::SOA(soa) => Some(r.ttl.min(soa.minimum).min(MAX_NEG_TTL)),
        _ => None,
    })
}

pub fn reverse_ip(name: &str) -> Option<IpAddr> {
    if let Some(v4) = name.strip_suffix(".in-addr.arpa") {
        let o: Vec<u8> = v4.split('.').map(|x| x.parse::<u8>().ok()).collect::<Option<_>>()?;
        return (o.len() == 4).then(|| IpAddr::V4(Ipv4Addr::new(o[3], o[2], o[1], o[0])));
    }
    let v6 = name.strip_suffix(".ip6.arpa")?;
    let n: Vec<u8> = v6.split('.').map(|x| (x.len() == 1).then(|| u8::from_str_radix(x, 16).ok()).flatten()).collect::<Option<_>>()?;
    if n.len() != 32 {
        return None;
    }
    let mut b = [0u8; 16];
    for (i, pair) in n.rchunks(2).enumerate() {
        b[i] = pair[1] << 4 | pair[0];
    }
    Some(IpAddr::V6(Ipv6Addr::from(b)))
}

pub fn host_label(s: &str) -> Option<String> {
    let mut out = String::new();
    for ch in s.trim().to_ascii_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    let out: String = out.trim_end_matches('-').chars().take(63).collect();
    let out = out.trim_end_matches('-').to_string();
    (!out.is_empty()).then_some(out)
}

const LOCAL_NEG_TTL: u32 = 60;

pub fn local_only_zone(name: &str, qt: RecordType) -> Option<String> {
    let n = name.trim_end_matches('.').to_ascii_lowercase();
    if n.is_empty() {
        return None;
    }
    if n == "local" || n.ends_with(".local") {
        return Some("local".into());
    }
    if !n.contains('.') && !matches!(qt, RecordType::DS | RecordType::DNSKEY | RecordType::NS | RecordType::SOA) {
        return Some(n);
    }
    None
}

fn local_soa(zone: &str) -> Option<Rr> {
    let mut z = Name::from_ascii(zone).ok()?;
    z.set_fqdn(true);
    let mname = Name::from_ascii("localhost.").ok()?;
    let rname = Name::from_ascii("hostmaster.invalid.").ok()?;
    Some(Rr::from_rdata(z, LOCAL_NEG_TTL, RData::SOA(SOA::new(mname, rname, 1, 3600, 600, 86400, LOCAL_NEG_TTL))))
}

fn v4_rebind_unsafe(v: Ipv4Addr) -> bool {
    let o = v.octets();
    o[0] == 0 || v.is_private() || v.is_loopback() || v.is_link_local() || v.is_broadcast() || (o[0] == 100 && (o[1] & 0xc0) == 64)
}

pub fn rebind_unsafe(a: IpAddr) -> bool {
    let v = match a {
        IpAddr::V4(v) => return v4_rebind_unsafe(v),
        IpAddr::V6(v) => v,
    };
    let g = v.segments();
    let tail = Ipv4Addr::new((g[6] >> 8) as u8, g[6] as u8, (g[7] >> 8) as u8, g[7] as u8);
    if let Some(m) = v.to_ipv4_mapped() {
        return v4_rebind_unsafe(m);
    }
    if g[..6].iter().all(|x| *x == 0) {
        return v4_rebind_unsafe(tail);
    }
    if g[0] == 0x64 && g[1] == 0xff9b && g[2..6].iter().all(|x| *x == 0) {
        return v4_rebind_unsafe(tail);
    }
    (g[0] & 0xfe00) == 0xfc00 || (g[0] & 0xffc0) == 0xfe80 || (g[0] & 0xffc0) == 0xfec0
}

const NEVER_PUBLIC: [&str; 5] = ["test", "invalid", "local", "home.arpa", "internal"];

pub fn rebind_allowed(s: &Settings, name: &str, via_fwd: bool) -> bool {
    if via_fwd {
        return true;
    }
    let n = name.trim_end_matches('.').to_ascii_lowercase();
    if NEVER_PUBLIC.iter().any(|d| n == *d || n.ends_with(&format!(".{d}"))) {
        return true;
    }
    s.rebind_ok.iter().any(|d| {
        let d = d.trim().trim_start_matches("*.").trim_matches('.').to_ascii_lowercase();
        !d.is_empty() && d.contains(|ch: char| ch.is_ascii_alphanumeric()) && (n == d || n.ends_with(&format!(".{d}")))
    })
}

pub fn strip_rebind(s: &Settings, name: &str, via_fwd: bool, m: &mut Message) -> usize {
    if !s.rebind_protect || rebind_allowed(s, name, via_fwd) {
        return 0;
    }
    let bad = |r: &Rr| match &r.data {
        RData::A(a) => rebind_unsafe(IpAddr::V4(a.0)),
        RData::AAAA(a) => rebind_unsafe(IpAddr::V6(a.0)),
        _ => false,
    };
    let before = m.answers.len() + m.additionals.len();
    m.answers.retain(|r| !bad(r));
    m.additionals.retain(|r| !bad(r));
    before - (m.answers.len() + m.additionals.len())
}

fn rebind_why(cut: usize) -> String {
    format!("DNS rebinding protection: {cut} private address(es) from a public name removed")
}

pub fn device_ips(names: &HashMap<IpAddr, String>, name: &str) -> Vec<IpAddr> {
    let host = ["lan", "home.arpa", "local", "localdomain", "home", "internal"].iter().find_map(|d| name.strip_suffix(&format!(".{d}"))).unwrap_or(name);
    if host.is_empty() || host.contains('.') {
        return vec![];
    }
    let mut v: Vec<IpAddr> = names.iter().filter(|(_, n)| n.trim_end_matches('.').eq_ignore_ascii_case(host)).map(|(a, _)| *a).collect();
    v.sort();
    v
}

pub fn private_reverse(name: &str) -> bool {
    let n = name.trim_end_matches('.');
    let under = |z: &str| n == z || n.ends_with(&format!(".{z}"));
    if ["10.in-addr.arpa", "168.192.in-addr.arpa", "254.169.in-addr.arpa", "127.in-addr.arpa", "0.in-addr.arpa", "c.f.ip6.arpa", "d.f.ip6.arpa", "8.e.f.ip6.arpa", "9.e.f.ip6.arpa", "a.e.f.ip6.arpa", "b.e.f.ip6.arpa"].iter().any(|z| under(z)) {
        return true;
    }
    if (16..=31).any(|o| under(&format!("{o}.172.in-addr.arpa"))) || (64..=127).any(|o| under(&format!("{o}.100.in-addr.arpa"))) {
        return true;
    }
    under(&format!("1.{}ip6.arpa", "0.".repeat(31)))
}

#[cfg(test)]
mod failover_tests {
    use super::*;

    fn reply(code: ResponseCode, check: Check) -> Result<upstream::Answer, String> {
        let mut m = Message::response(1, OpCode::Query);
        m.metadata.response_code = code;
        Ok(upstream::Answer { msg: m, check })
    }

    #[test]
    fn servfail_timeout_and_bogus_answers_send_the_question_to_the_next_upstream() {
        assert!(usable(&reply(ResponseCode::NoError, Check::Insecure)));
        assert!(usable(&reply(ResponseCode::NXDomain, Check::Insecure)));
        assert!(!usable(&reply(ResponseCode::ServFail, Check::Insecure)));
        assert!(!usable(&reply(ResponseCode::NoError, Check::Bogus)));
        assert!(!usable(&Err("timed out".into())));
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn readable_list_names() {
        assert_eq!(list_name_for("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/pro.txt"), "hagezi dns-blocklists");
        assert_eq!(list_name_for("https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/pro.txt"), "hagezi dns-blocklists");
        assert_eq!(list_name_for("https://www.example.org/list.txt"), "example.org");
        assert_eq!(list_name_for("https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"), "StevenBlack Unified Hosts");
        assert_eq!(list_name_for("http://"), "Blocklist");
        let mut l = vec![
            ListCfg { id: "a".into(), name: "raw.githubusercontent.com".into(), url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/x.txt".into(), on: true },
            ListCfg { id: "b".into(), name: "My list".into(), url: "https://raw.githubusercontent.com/x/y/main/z".into(), on: true },
        ];
        assert!(tidy_list_names(&mut l));
        assert_eq!((l[0].name.as_str(), l[1].name.as_str()), ("hagezi dns-blocklists", "My list"));
        assert!(!tidy_list_names(&mut l), "second pass changes nothing");
    }
    use super::*;
    use crate::dnsmod::wire::{self, Rdata};
    use crate::locks::write_lock;
    use std::net::UdpSocket;

    fn fake_upstream() -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = s.local_addr().unwrap().to_string();
        let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let n2 = n.clone();
        std::thread::spawn(move || {
            let mut b = [0u8; 4096];
            loop {
                let Ok((len, from)) = s.recv_from(&mut b) else { return };
                n2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let q = wire::parse_query(&b[..len]).unwrap();
                let r = wire::answer(&b[..len], &q, wire::NOERROR, &[Rdata::A(Ipv4Addr::new(192, 0, 2, 7))], 300);
                s.send_to(&r, from).unwrap();
            }
        });
        (addr, n)
    }

    fn engine(addr: &str) -> Engine {
        let mut s = Settings::default();
        s.upstreams = vec![Upstream { id: "t".into(), name: "Test".into(), proto: Proto::Plain, ip: addr.into(), tls_name: String::new(), path: String::new(), on: true }];
        s.lists = vec![ListCfg { id: "l1".into(), name: "Ads".into(), url: String::new(), on: true }];
        let e = Engine::new(s);
        write_lock(&e.sets).lists.insert("l1".into(), ["ads.example".to_string()].into());
        e
    }

    fn run(e: &Engine, q: &[u8]) -> Option<Done> {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(e.resolve(q, IP, "aa", true))
    }

    const IP: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));

    #[test]
    fn answers_caches_and_blocks() {
        let (addr, n) = fake_upstream();
        let e = engine(&addr);
        let q = wire::make_query(9, "www.example.org", wire::T_A);
        let d = run(&e, &q).unwrap();
        assert_eq!((d.outcome, d.why.as_str(), d.check), (Outcome::Failed, "DNSSEC check failed", Some(Check::Bogus)));
        assert_eq!(wire::rcode(&d.reply), Some(wire::SERVFAIL));
        let m0 = n.load(std::sync::atomic::Ordering::SeqCst);
        write_lock(&e.settings).dnssec = false;
        let d = run(&e, &q).unwrap();
        assert_eq!((d.outcome, wire::answer_addrs(&d.reply)), (Outcome::Allowed, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))]));
        let d = run(&e, &wire::make_query(10, "www.example.org", wire::T_A)).unwrap();
        assert_eq!(d.outcome, Outcome::Cached);
        assert_eq!(&d.reply[..2], &10u16.to_be_bytes());
        assert!(n.load(std::sync::atomic::Ordering::SeqCst) > m0, "the normal lookup was sent upstream");
        let d = run(&e, &wire::make_query(11, "x.ads.example", wire::T_A)).unwrap();
        assert_eq!((d.outcome, d.why.as_str()), (Outcome::Blocked, "Ads"));
        assert_eq!(wire::answer_addrs(&d.reply), vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)]);
        let d = run(&e, &wire::make_query(12, "ads.example", wire::T_AAAA)).unwrap();
        assert_eq!(wire::answer_addrs(&d.reply), vec![IpAddr::V6(Ipv6Addr::UNSPECIFIED)]);
        assert!(n.load(std::sync::atomic::Ordering::SeqCst) > m0, "the normal lookup was sent upstream");
    }

    #[test]
    fn vlan_lists_apply_unless_the_device_chose() {
        let mut s = Settings::default();
        s.lists.push(ListCfg { id: "l1".into(), name: "Ads".into(), url: String::new(), on: true });
        s.lists.push(ListCfg { id: "l2".into(), name: "Adult".into(), url: String::new(), on: true });
        let e = Engine::new(s.clone());
        write_lock(&e.sets).lists.insert("l1".into(), ["ads.example".to_string()].into_iter().collect());
        write_lock(&e.sets).lists.insert("l2".into(), ["adult.example".to_string()].into_iter().collect());
        *write_lock(&e.vlans) = vec![(u32::from(Ipv4Addr::new(192, 168, 20, 0)), 0xffff_ff00, "2".into())];
        assert_eq!(e.vlan_of("192.168.20.7".parse().unwrap()).as_deref(), Some("2"));
        assert_eq!(e.vlan_of("192.168.21.7".parse().unwrap()), None);
        let t = 1000;
        assert!(e.blocked_by(&s, "aa", Some("2"), "ads.example", t).is_some());
        s.vlan_lists.insert("2".into(), vec!["l2".into()]);
        assert!(e.blocked_by(&s, "aa", Some("2"), "ads.example", t).is_none(), "VLAN 2 picked only l2");
        assert!(e.blocked_by(&s, "aa", Some("2"), "adult.example", t).is_some());
        assert!(e.blocked_by(&s, "aa", Some("3"), "ads.example", t).is_some(), "another VLAN keeps every list");
        s.lists[1].on = false;
        assert!(e.blocked_by(&s, "aa", Some("2"), "adult.example", t).is_none());
        s.lists[1].on = true;
        s.device_lists.insert("aa".into(), vec!["l1".into()]);
        assert!(e.blocked_by(&s, "aa", Some("2"), "ads.example", t).is_some());
        assert!(e.blocked_by(&s, "aa", Some("2"), "adult.example", t).is_none());
    }

    #[test]
    fn allow_pause_and_device_lists() {
        let (addr, _) = fake_upstream();
        let e = engine(&addr);
        let t = now();
        let s = read_lock(&e.settings).clone();
        assert!(e.blocked_by(&s, "aa", None, "ads.example", t).is_some());
        let mut s2 = s.clone();
        s2.device_lists.insert("aa".into(), vec![]);
        assert!(e.blocked_by(&s2, "aa", None, "ads.example", t).is_none());
        assert!(e.blocked_by(&s2, "bb", None, "ads.example", t).is_some());
        let mut s3 = s.clone();
        s3.paused_until = -1;
        assert!(e.blocked_by(&s3, "aa", None, "ads.example", t).is_none());
        let mut s4 = s.clone();
        s4.device_paused.insert("aa".into(), t + 60);
        assert!(e.blocked_by(&s4, "aa", None, "ads.example", t).is_none());
        assert!(e.blocked_by(&s4, "aa", None, "ads.example", t + 61).is_some());
        write_lock(&e.sets).allow.insert("ads.example".into());
        write_lock(&e.sets).deny.insert("bad.example".into());
        assert!(e.blocked_by(&s, "aa", None, "ads.example", t).is_none());
        assert_eq!(e.blocked_by(&s, "aa", None, "a.bad.example", t).as_deref(), Some("Blacklist (bad.example)"));
    }

    #[test]
    fn rate_limit_is_a_sliding_minute() {
        let mut r = Rate::default();
        let base = 1_000 * 60_000;
        for i in 0..10 {
            assert_eq!(r.take(10, base + 59_000 + i), (false, false), "lookup {i}");
        }
        assert_eq!(r.take(10, base + 59_500), (true, true));
        assert_eq!(r.take(10, base + 60_100), (true, true), "no fresh 10 at :00");
        assert_eq!(r.take(10, base + 60_200), (true, false), "reported once a minute");
        let mut ok = 0;
        for i in 0..10 {
            if !r.take(10, base + 90_000 + i).0 { ok += 1; }
        }
        assert_eq!(ok, 5);
        for i in 0..10 {
            assert!(!r.take(10, base + 240_000 + i).0);
        }
        assert!(r.take(10, base + 240_100).0);
    }

    #[test]
    fn rate_limit_keeps_answering_a_device_that_keeps_asking() {
        let mut r = Rate::default();
        let base = 2_000 * 60_000;
        let mut answered = vec![0u32; 3];
        for k in 0..18_000i64 {
            let t = base + k * 10;
            if !r.take(600, t).0 { answered[(k * 10 / 60_000) as usize] += 1; }
        }
        assert_eq!(answered[0], 600);
        for (m, n) in answered.iter().enumerate().skip(1) {
            assert!((590..=610).contains(n), "minute {m}: {n}");
        }
    }

    #[test]
    fn records_forwards_limits_and_failures() {
        let (addr, n) = fake_upstream();
        let e = engine("127.0.0.1:9");
        {
            let mut s = write_lock(&e.settings);
            s.records.push(Record { id: "r".into(), name: "nas.home".into(), kind: "A".into(), answer: "192.168.1.20".into() });
            s.forwards.push(Forward { id: "f".into(), matches: "corp.example".into(), to: addr.clone() });
            s.rate_limit = 3;
        }
        let d = run(&e, &wire::make_query(1, "NAS.home", wire::T_A)).unwrap();
        assert_eq!((d.outcome, wire::answer_addrs(&d.reply)), (Outcome::Local, vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20))]));
        let d = run(&e, &wire::make_query(2, "x.corp.example", wire::T_A)).unwrap();
        assert_eq!(d.outcome, Outcome::Allowed);
        assert_eq!(n.load(std::sync::atomic::Ordering::SeqCst), 1);
        let d = run(&e, &wire::make_query(3, "dead.example", wire::T_A)).unwrap();
        assert_eq!((d.outcome, wire::rcode(&d.reply)), (Outcome::Failed, Some(wire::SERVFAIL)));
        assert_eq!(mutex(&e.up).get("t").unwrap().ok, Some(false));
        let d = run(&e, &wire::make_query(4, "nas.home", wire::T_A)).unwrap();
        assert_eq!(d.outcome, Outcome::Limited);
        run(&e, &wire::make_query(5, "nas.home", wire::T_A)).unwrap();
        assert_eq!(mutex(&e.limited).len(), 1);
        let e2 = engine(&addr);
        write_lock(&e2.settings).encrypted_only = true;
        let d = run(&e2, &wire::make_query(6, "www.example.org", wire::T_A)).unwrap();
        assert_eq!((d.outcome, d.why.as_str()), (Outcome::Failed, "No encrypted upstream is on"));
    }

    #[test]
    fn freshness_follows_the_record_lifetime() {
        assert_eq!(freshness(10, 100), Some(Freshness::Fresh));
        assert_eq!(freshness(89, 100), Some(Freshness::Fresh));
        assert_eq!(freshness(90, 100), Some(Freshness::Ending));
        assert_eq!(freshness(99, 100), Some(Freshness::Ending));
        assert_eq!(freshness(100, 100), Some(Freshness::Stale));
        assert_eq!(freshness(100 + STALE_SECS - 1, 100), Some(Freshness::Stale));
        assert_eq!(freshness(100 + STALE_SECS, 100), Some(Freshness::LastResort), "kept only for when every upstream fails");
        assert_eq!(freshness(100 + LAST_RESORT_SECS - 1, 100), Some(Freshness::LastResort));
        assert_eq!(freshness(100 + LAST_RESORT_SECS, 100), None);
        assert_eq!(freshness(4, 5), Some(Freshness::Fresh), "very short lifetimes are not fetched early");
    }

    #[test]
    fn an_old_answer_is_used_only_when_every_upstream_fails() {
        let (addr, _n) = fake_upstream();
        let e = engine(&addr);
        {
            let mut st = write_lock(&e.settings);
            st.dnssec = false;
            st.cache_on = true;
            st.rate_on = false;
        }
        let age_all = |e: &Engine| {
            let mut c = mutex(&e.cache);
            for v in c.0.values_mut() {
                v.stored = Instant::now() - std::time::Duration::from_secs(v.ttl as u64 + STALE_SECS as u64 + 5);
            }
        };
        let want = vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))];
        assert_eq!(run(&e, &wire::make_query(21, "www.example.org", wire::T_A)).unwrap().outcome, Outcome::Allowed);
        age_all(&e);
        let d = run(&e, &wire::make_query(22, "www.example.org", wire::T_A)).unwrap();
        assert_eq!(d.outcome, Outcome::Allowed, "with a working upstream an old answer is fetched fresh, not served");
        age_all(&e);
        let dead = UdpSocket::bind("127.0.0.1:0").unwrap();
        write_lock(&e.settings).upstreams[0].ip = dead.local_addr().unwrap().to_string();
        let d = run(&e, &wire::make_query(23, "www.example.org", wire::T_A)).unwrap();
        assert_eq!(d.outcome, Outcome::Cached, "{}", d.why);
        assert!(d.why.contains("last known answer"), "{}", d.why);
        assert_eq!(wire::answer_addrs(&d.reply), want);
        let d = run(&e, &wire::make_query(24, "other.example.org", wire::T_A)).unwrap();
        assert_eq!(d.outcome, Outcome::Failed, "nothing old to give, so it still fails");
        drop(dead);
    }

    #[test]
    fn cache_drops_unusable_answers_before_live_ones() {
        let (addr, _n) = fake_upstream();
        let e = engine(&addr);
        {
            let mut st = write_lock(&e.settings);
            st.dnssec = false;
            st.cache_on = true;
            st.rate_on = false;
            st.cache_size = 10;
        }
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
        rt.block_on(e.resolve(&wire::make_query(1, "www.example.org", wire::T_A), IP, "aa", true)).unwrap();
        let (key, msg, check, ttl) = {
            let c = mutex(&e.cache);
            let (k, v) = c.0.iter().next().unwrap();
            (k.clone(), v.msg.clone(), v.check.clone(), v.ttl)
        };
        {
            let mut c = mutex(&e.cache);
            c.0.clear();
            for i in 0..10u64 {
                let mut k = key.clone();
                k.0 = format!("n{i}.example.org.");
                let dead = i < 6;
                let stored = if dead { Instant::now() - std::time::Duration::from_secs(ttl as u64 + STALE_SECS as u64 + 5) } else { Instant::now() };
                c.0.insert(k, Entry { msg: msg.clone(), check: check.clone(), stored, ttl, used: 100 + i });
            }
            c.1 = 500;
        }
        let s = read_lock(&e.settings).clone();
        let mut k = key.clone();
        k.0 = "new.example.org.".into();
        put(&e.cache, &s, k, &msg, check.clone());
        let c = mutex(&e.cache);
        assert_eq!(c.0.len(), 5, "6 dead dropped, 4 live kept, 1 added");
        for i in 6..10 {
            assert!(c.0.keys().any(|k| k.0 == format!("n{i}.example.org.")), "live answer n{i} kept");
        }
    }

    #[test]
    fn popular_names_are_refreshed_in_the_background_and_old_answers_bridge_the_gap() {
        let (addr, n) = fake_upstream();
        let e = engine(&addr);
        {
            let mut st = write_lock(&e.settings);
            st.dnssec = false;
            st.cache_on = true;
            st.rate_on = false;
        }
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
        let ask = |id: u16| rt.block_on(e.resolve(&wire::make_query(id, "www.example.org", wire::T_A), IP, "aa", true)).unwrap();
        let count = || n.load(std::sync::atomic::Ordering::SeqCst);
        let settle = |want: usize| {
            for _ in 0..200 {
                if count() >= want && mutex(&e.refreshing).is_empty() {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        };
        let first = ask(1);
        assert_eq!(first.outcome, Outcome::Allowed);
        let up = count();
        let age_entry = |secs: u64| {
            let mut c = mutex(&e.cache);
            let ent = c.0.values_mut().next().unwrap();
            ent.stored = Instant::now() - std::time::Duration::from_secs(secs);
        };
        let ttl_of = |d: &Done| Message::from_vec(&d.reply).unwrap().answers[0].ttl;

        age_entry(100);
        let d = ask(2);
        assert_eq!((d.outcome, count()), (Outcome::Cached, up), "fresh: from the cache, nothing sent");
        assert_eq!(ttl_of(&d), 200);

        age_entry(280);
        let d = ask(3);
        assert_eq!(d.outcome, Outcome::Cached, "ending: still answered from the cache at once");
        assert_eq!(ttl_of(&d), 20);
        settle(up + 1);
        assert_eq!(count(), up + 1, "and fetched again in the background");
        let d = ask(4);
        assert!(ttl_of(&d) >= 299, "the refreshed answer replaced the old one: {}", ttl_of(&d));
        let up = count();

        age_entry(600);
        let d = ask(5);
        let d2 = ask(6);
        assert_eq!((d.outcome, d2.outcome), (Outcome::Cached, Outcome::Cached), "expired: the old answer is given at once");
        assert_eq!((ttl_of(&d), d.why.as_str()), (STALE_TTL, "Expired answer given while a fresh one is fetched"));
        settle(up + 1);
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert_eq!(count(), up + 1, "two asks while stale send only one refresh");
        assert!(ttl_of(&ask(7)) >= 299);
        let up = count();

        age_entry(300 + STALE_SECS as u64 + 5);
        let d = ask(8);
        assert_eq!(d.outcome, Outcome::Allowed, "too old to give out: asked upstream while the device waits");
        assert_eq!(count(), up + 1);
    }

    #[test]
    fn private_reverse_lookups_are_answered_here() {
        let (addr, n) = fake_upstream();
        let e = engine(&addr);
        let m0 = n.load(std::sync::atomic::Ordering::SeqCst);
        for (i, q) in ["55.10.10.10.in-addr.arpa", "1.1.168.192.in-addr.arpa", "9.0.20.172.in-addr.arpa", "8.e.f.ip6.arpa", "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa"].iter().enumerate() {
            let d = run(&e, &wire::make_query(i as u16 + 1, q, wire::T_PTR)).unwrap();
            assert_eq!((d.outcome, wire::rcode(&d.reply)), (Outcome::Local, Some(3)), "{q}");
        }
        assert_eq!(n.load(std::sync::atomic::Ordering::SeqCst), m0, "nothing private went upstream");
        assert!(!private_reverse("8.8.8.8.in-addr.arpa") && !private_reverse("1.32.172.in-addr.arpa") && !private_reverse("10.in-addr.arpa.example.com"));
        write_lock(&e.settings).forwards.push(Forward { id: "f".into(), matches: "10.in-addr.arpa".into(), to: addr.clone() });
        let d = run(&e, &wire::make_query(9, "55.10.10.10.in-addr.arpa", wire::T_PTR)).unwrap();
        assert_ne!(d.outcome, Outcome::Local, "a forward set for the zone still wins");
    }

    #[test]
    fn an_hourly_reverse_sweep_never_reaches_the_upstream() {
        let (addr, n) = fake_upstream();
        let e = engine(&addr);
        write_lock(&e.settings).rate_limit = 0;
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let m0 = n.load(std::sync::atomic::Ordering::SeqCst);
        let t = Instant::now();
        let mut local = 0;
        for i in 0..1000u32 {
            let q = format!("{}.{}.10.10.in-addr.arpa", i % 250 + 1, i / 250);
            let d = rt.block_on(e.resolve(&wire::make_query(i as u16, &q, wire::T_PTR), IP, "aa", true)).unwrap();
            if d.outcome == Outcome::Local && wire::rcode(&d.reply) == Some(3) { local += 1; }
        }
        let sweep = t.elapsed();
        assert_eq!(local, 1000);
        assert_eq!(n.load(std::sync::atomic::Ordering::SeqCst), m0, "no private lookup went upstream");
        let d = rt.block_on(e.resolve(&wire::make_query(2000, "www.example.org", wire::T_A), IP, "aa", true)).unwrap();
        assert_ne!(d.outcome, Outcome::Local, "normal lookups still go out right after the sweep");
        assert!(n.load(std::sync::atomic::Ordering::SeqCst) > m0, "the normal lookup was sent upstream");
        println!("SUMMARY sweep of 1000 private reverse lookups: {} ms total, 0 upstream", sweep.as_millis());
        assert!(sweep < std::time::Duration::from_secs(2), "{sweep:?}");
    }

    #[test]
    fn a_leased_device_name_answers_with_its_addresses_here() {
        let (addr, n) = fake_upstream();
        let e = engine(&addr);
        write_lock(&e.settings).rate_limit = 0;
        write_lock(&e.settings).local_names = true;
        let mut names = HashMap::new();
        names.insert("10.10.10.3".parse().unwrap(), "tony-carbon".to_string());
        names.insert("10.10.10.57".parse().unwrap(), "Tony-Carbon".to_string());
        names.insert("fd00::3".parse().unwrap(), "tony-carbon".to_string());
        names.insert("10.10.10.20".parse().unwrap(), "nas".to_string());
        e.set_names(names);
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let ask = |id: u16, q: &str, t: u16| rt.block_on(e.resolve(&wire::make_query(id, q, t), IP, "aa", true)).unwrap();
        let addrs = |reply: &[u8]| -> Vec<String> {
            Message::from_vec(reply).unwrap().answers.iter().filter_map(|r| match &r.data {
                RData::A(a) => Some(a.0.to_string()),
                RData::AAAA(a) => Some(a.0.to_string()),
                _ => None,
            }).collect()
        };
        let m0 = n.load(std::sync::atomic::Ordering::SeqCst);
        let d = ask(1, "tony-carbon", wire::T_A);
        assert_eq!((d.outcome, wire::rcode(&d.reply), addrs(&d.reply)), (Outcome::Local, Some(0), vec!["10.10.10.3".to_string(), "10.10.10.57".to_string()]));
        assert_eq!(addrs(&ask(2, "TONY-CARBON.lan", wire::T_A).reply), vec!["10.10.10.3".to_string(), "10.10.10.57".to_string()]);
        assert_eq!(addrs(&ask(3, "tony-carbon.home.arpa", wire::T_AAAA).reply), vec!["fd00::3".to_string()]);
        let d = ask(4, "nas", wire::T_AAAA);
        assert_eq!((d.outcome, wire::rcode(&d.reply), addrs(&d.reply).len()), (Outcome::Local, Some(0), 0), "a known name with no address of that family is NODATA");
        assert_eq!(n.load(std::sync::atomic::Ordering::SeqCst), m0, "device names were not sent upstream");
        let d = ask(5, "tony-carbon.example.com", wire::T_A);
        assert_ne!(d.outcome, Outcome::Local, "other domains still go out");
    }

    fn ptr_of(reply: &[u8]) -> Option<String> {
        Message::from_vec(reply).ok()?.answers.iter().find_map(|r| match &r.data {
            RData::PTR(p) => Some(p.0.to_ascii()),
            _ => None,
        })
    }

    #[test]
    fn reverse_names_and_labels_parse() {
        assert_eq!(reverse_ip("20.10.10.10.in-addr.arpa"), Some("10.10.10.20".parse().unwrap()));
        assert_eq!(reverse_ip("10.10.10.in-addr.arpa"), None);
        assert_eq!(reverse_ip("300.10.10.10.in-addr.arpa"), None);
        let v6: Ipv6Addr = "fd00::1:2".parse().unwrap();
        let name: String = v6.octets().iter().rev().flat_map(|b| [format!("{:x}", b & 15), format!("{:x}", b >> 4)]).collect::<Vec<_>>().join(".") + ".ip6.arpa";
        assert_eq!(reverse_ip(&name), Some(IpAddr::V6(v6)));
        assert_eq!(host_label("Tony's iPad (2)").as_deref(), Some("tony-s-ipad-2"));
        assert_eq!(host_label("  --  "), None);
        assert_eq!(host_label(&"x".repeat(80)).map(|l| l.len()), Some(63));
    }

    #[test]
    fn a_home_assistant_reverse_sweep_gets_device_names_locally() {
        let (addr, n) = fake_upstream();
        let e = engine(&addr);
        write_lock(&e.settings).rate_limit = 0;
        let mut names = HashMap::new();
        names.insert("10.10.10.20".parse().unwrap(), "homeassistant".to_string());
        names.insert("10.10.10.31".parse().unwrap(), "nas".to_string());
        names.insert("fd00::1:2".parse().unwrap(), "printer".to_string());
        e.set_names(names);
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let ask = |id: u16, q: &str, t: u16| rt.block_on(e.resolve(&wire::make_query(id, q, t), IP, "aa", true)).unwrap();
        let m0 = n.load(std::sync::atomic::Ordering::SeqCst);
        let d = ask(1, "20.10.10.10.in-addr.arpa", wire::T_PTR);
        assert_eq!((d.outcome, wire::rcode(&d.reply), ptr_of(&d.reply).as_deref()), (Outcome::Local, Some(0), Some("homeassistant.")));
        let v6: Ipv6Addr = "fd00::1:2".parse().unwrap();
        let q6: String = v6.octets().iter().rev().flat_map(|b| [format!("{:x}", b & 15), format!("{:x}", b >> 4)]).collect::<Vec<_>>().join(".") + ".ip6.arpa";
        let d = ask(2, &q6, wire::T_PTR);
        assert_eq!(ptr_of(&d.reply).as_deref(), Some("printer."));
        let d = ask(3, "77.10.10.10.in-addr.arpa", wire::T_PTR);
        assert_eq!((d.outcome, wire::rcode(&d.reply), ptr_of(&d.reply)), (Outcome::Local, Some(3), None));
        let d = ask(4, "20.10.10.10.in-addr.arpa", wire::T_A);
        assert_eq!((d.outcome, wire::rcode(&d.reply), ptr_of(&d.reply)), (Outcome::Local, Some(0), None), "a known name with another type is NODATA, not NXDOMAIN");
        assert_eq!(n.load(std::sync::atomic::Ordering::SeqCst), m0, "nothing private went upstream");
        let mut took = vec![];
        let (mut named, mut nx) = (0, 0);
        for round in 0..3u16 {
            for host in 0..=255u16 {
                let t = Instant::now();
                let d = ask(round * 256 + host, &format!("{host}.10.10.10.in-addr.arpa"), wire::T_PTR);
                took.push(t.elapsed());
                assert_eq!(d.outcome, Outcome::Local);
                match ptr_of(&d.reply) {
                    Some(_) => named += 1,
                    None if wire::rcode(&d.reply) == Some(3) => nx += 1,
                    None => panic!("{host}: no answer and not NXDOMAIN"),
                }
            }
        }
        assert_eq!((named, nx), (6, 762));
        assert_eq!(n.load(std::sync::atomic::Ordering::SeqCst), m0, "the 256 x 3 sweep never went upstream");
        took.sort();
        let p99 = took[took.len() * 99 / 100];
        println!("SUMMARY HA sweep 256 x 3 = {} lookups, all local, 0 upstream, p50 {:?} p99 {:?} max {:?}", took.len(), took[took.len() / 2], p99, took[took.len() - 1]);
        assert!(p99 < std::time::Duration::from_millis(5), "{p99:?}");
        let d = ask(900, "8.8.8.8.in-addr.arpa", wire::T_PTR);
        assert_ne!(d.outcome, Outcome::Local, "public reverse lookups still go upstream");
        assert!(n.load(std::sync::atomic::Ordering::SeqCst) > m0, "the public lookup was sent upstream");
        write_lock(&e.settings).forwards.push(Forward { id: "f".into(), matches: "10.10.10.in-addr.arpa".into(), to: addr.clone() });
        let d = ask(901, "20.10.10.10.in-addr.arpa", wire::T_PTR);
        assert_ne!(d.outcome, Outcome::Local, "a forward rule for the zone still wins over device names");
    }

    fn client(name: &str, t: RecordType, edns: Option<(u16, bool)>, ad: bool) -> Message {
        let mut m = Message::query();
        m.metadata.id = 77;
        m.metadata.recursion_desired = true;
        m.metadata.authentic_data = ad;
        m.add_query(Query::query(Name::from_ascii(name).unwrap(), t));
        if let Some((size, d)) = edns {
            let mut e = Edns::new();
            e.set_max_payload(size);
            e.set_dnssec_ok(d);
            m.edns = Some(e);
        }
        m
    }

    #[test]
    fn replies_follow_the_client() {
        use hickory_proto::dnssec::rdata::{DNSSECRData, SigInput, RRSIG};
        use hickory_proto::dnssec::Algorithm;
        let name = Name::from_ascii("example.com.").unwrap();
        let mut up = Message::query().into_response();
        up.add_query(Query::query(name.clone(), RecordType::A));
        up.answers.push(Rr::from_rdata(name.clone(), 300, RData::A(A(Ipv4Addr::new(192, 0, 2, 1)))));
        let sig = RRSIG::from_sig(SigInput { type_covered: RecordType::A, algorithm: Algorithm::ED25519, num_labels: 2, original_ttl: 300, sig_expiration: 0.into(), sig_inception: 0.into(), key_tag: 1, signer_name: name.clone() }, vec![1; 64]);
        up.answers.push(Rr::from_rdata(name.clone(), 300, RData::DNSSEC(DNSSECRData::RRSIG(sig))));
        let r = Message::from_vec(&answer(&client("example.com.", RecordType::A, None, false), up.clone(), Check::Secure, 100, true)).unwrap();
        assert_eq!((r.metadata.id, r.answers.len(), r.metadata.authentic_data, r.edns.is_some()), (77, 1, false, false));
        assert_eq!(r.answers[0].ttl, 200);
        let r = Message::from_vec(&answer(&client("example.com.", RecordType::A, None, true), up.clone(), Check::Secure, 0, true)).unwrap();
        assert!(r.metadata.authentic_data);
        let r = Message::from_vec(&answer(&client("example.com.", RecordType::A, None, true), up.clone(), Check::Insecure, 0, true)).unwrap();
        assert!(!r.metadata.authentic_data);
        let r = Message::from_vec(&answer(&client("example.com.", RecordType::A, Some((4096, true)), false), up.clone(), Check::Secure, 0, true)).unwrap();
        assert_eq!((r.answers.len(), r.metadata.authentic_data), (2, true));
        assert_eq!(r.edns.as_ref().map(|e| (e.max_payload(), e.flags().dnssec_ok)), Some((EDNS_SIZE, true)));
        let mut big = up.clone();
        for i in 0..40 {
            big.answers.push(Rr::from_rdata(name.clone(), 300, RData::A(A(Ipv4Addr::new(192, 0, 2, i)))));
        }
        let c = client("example.com.", RecordType::A, None, false);
        let b = answer(&c, big.clone(), Check::Insecure, 0, true);
        let r = Message::from_vec(&b).unwrap();
        assert!(b.len() <= 512 && r.metadata.truncation && r.answers.is_empty());
        let r = Message::from_vec(&answer(&c, big, Check::Insecure, 0, false)).unwrap();
        assert_eq!((r.metadata.truncation, r.answers.len()), (false, 41));
    }

    #[test]
    fn odd_questions() {
        let e = engine("127.0.0.1:9");
        let d = run(&e, &[0, 9, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xff]).unwrap();
        assert_eq!((d.reply[1], d.reply[3] & 0x0f), (9, 1));
        assert!(run(&e, &[1, 2, 3]).is_none());
        let d = run(&e, &client("x.example.", RecordType::ANY, None, false).to_vec().unwrap()).unwrap();
        assert_eq!(Message::from_vec(&d.reply).unwrap().metadata.response_code, ResponseCode::Refused);
        let mut c = client("x.example.", RecordType::A, Some((1232, false)), false);
        c.edns.as_mut().unwrap().set_version(1);
        let d = run(&e, &c.to_vec().unwrap()).unwrap();
        assert_eq!(u16::from(Message::from_vec(&d.reply).unwrap().metadata.response_code), 16);
    }

    #[test]
    fn fastest_goes_by_typical_speed() {
        let up = |id: &str| Upstream { id: id.into(), name: id.into(), proto: Proto::Plain, ip: "192.0.2.1".into(), tls_name: String::new(), path: String::new(), on: true };
        let mut s = Settings::default();
        s.upstreams = vec![up("b"), up("a")];
        s.order = "fastest".into();
        let e = Engine::new(s.clone());
        let first = |e: &Engine| e.order(&s)[0].id.clone();
        e.note(&up("a"), &Ok(20));
        e.note(&up("b"), &Ok(40));
        assert_eq!(first(&e), "a");
        e.note(&up("a"), &Ok(60));
        assert_eq!(first(&e), "a", "one slow answer doesn't reorder");
        assert_eq!(mutex(&e.up)["a"].ms, 30);
        for _ in 0..4 {
            e.note(&up("a"), &Ok(200));
        }
        assert_eq!(first(&e), "b", "steadily slower does");
        e.note(&up("a"), &Err("down".into()));
        assert_eq!(e.order(&s)[1].id, "a", "down goes last");
        e.note(&up("a"), &Ok(10));
        assert_eq!(mutex(&e.up)["a"].ms, 10, "back up: the new time as it is");
        assert_eq!(first(&e), "a");
    }

    #[test]
    fn device_names_are_answered_by_default_and_go_upstream_when_turned_off() {
        let (addr, n) = fake_upstream();
        let e = engine(&addr);
        write_lock(&e.settings).rate_limit = 0;
        assert!(Settings::default().local_names);
        assert!(serde_json::from_str::<Settings>("{}").unwrap().local_names);
        assert!(!serde_json::from_str::<Settings>("{\"local_names\":false}").unwrap().local_names);
        let mut names = HashMap::new();
        names.insert("10.10.10.66".parse().unwrap(), "tony-carbon".to_string());
        e.set_names(names);
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let d = rt.block_on(e.resolve(&wire::make_query(7, "tony-carbon", wire::T_A), IP, "aa", true)).unwrap();
        assert_eq!(d.outcome, Outcome::Local);
        assert_eq!(wire::answer_addrs(&d.reply), vec![IpAddr::V4(Ipv4Addr::new(10, 10, 10, 66))], "exactly one A record");
        write_lock(&e.settings).local_names = false;
        let before = n.load(std::sync::atomic::Ordering::SeqCst);
        let d = rt.block_on(e.resolve(&wire::make_query(8, "tony-carbon", wire::T_A), IP, "aa", true)).unwrap();
        assert_eq!((d.outcome, wire::rcode(&d.reply)), (Outcome::Local, Some(3)), "turned off, the device is not answered, but the plain name still never leaves the LAN");
        assert!(wire::answer_addrs(&d.reply).is_empty());
        assert_eq!(n.load(std::sync::atomic::Ordering::SeqCst), before, "single-label names are never sent upstream");
        let d = rt.block_on(e.resolve(&wire::make_query(9, "tony-carbon.example.com", wire::T_A), IP, "aa", true)).unwrap();
        assert_ne!(d.outcome, Outcome::Local);
        assert!(n.load(std::sync::atomic::Ordering::SeqCst) > before, "a dotted public name still goes to the upstream");
    }

    fn mapped_upstream(table: fn(&str, u16) -> Vec<Rdata>) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = s.local_addr().unwrap().to_string();
        let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let n2 = n.clone();
        std::thread::spawn(move || {
            let mut b = [0u8; 4096];
            loop {
                let Ok((len, from)) = s.recv_from(&mut b) else { return };
                n2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let q = wire::parse_query(&b[..len]).unwrap();
                let r = wire::answer(&b[..len], &q, wire::NOERROR, &table(&q.name.trim_end_matches('.').to_ascii_lowercase(), q.qtype), 300);
                s.send_to(&r, from).unwrap();
            }
        });
        (addr, n)
    }

    fn rebind_table(name: &str, t: u16) -> Vec<Rdata> {
        let v4 = |s: &str| Rdata::A(s.parse().unwrap());
        let v6 = |s: &str| Rdata::Aaaa(s.parse().unwrap());
        match (name, t) {
            ("evil.example", wire::T_A) => vec![v4("10.0.0.1")],
            ("loop.example", wire::T_A) => vec![v4("127.0.0.1")],
            ("meta.example", wire::T_A) => vec![v4("169.254.169.254")],
            ("cgnat.example", wire::T_A) => vec![v4("100.64.0.9")],
            ("zero.example", wire::T_A) => vec![v4("0.0.0.0")],
            ("mixed.example", wire::T_A) => vec![v4("93.184.216.34"), v4("192.168.1.1"), v4("172.20.0.1")],
            ("chain.example", wire::T_A) => vec![Rdata::Cname("inside.attacker.example".into()), v4("192.168.0.10")],
            ("ula.example", wire::T_AAAA) => vec![v6("fd00::1")],
            ("ll.example", wire::T_AAAA) => vec![v6("fe80::1")],
            ("lo6.example", wire::T_AAAA) => vec![v6("::1")],
            ("mapped.example", wire::T_AAAA) => vec![v6("::ffff:10.1.2.3")],
            ("nat64.example", wire::T_AAAA) => vec![v6("64:ff9b::c0a8:101")],
            ("pub6.example", wire::T_AAAA) => vec![v6("2606:4700::1111"), v6("64:ff9b::808:808")],
            ("nas.corp.example", wire::T_A) => vec![v4("192.168.1.5")],
            ("evilcorp.example", wire::T_A) => vec![v4("192.168.1.6")],
            (_, wire::T_A) => vec![v4("192.0.2.7")],
            _ => vec![],
        }
    }

    fn open_engine(addr: &str) -> Engine {
        let e = engine(addr);
        let mut s = write_lock(&e.settings);
        s.dnssec = false;
        s.rate_limit = 0;
        drop(s);
        e
    }

    fn all_addrs(reply: &[u8]) -> Vec<IpAddr> {
        let m = Message::from_vec(reply).unwrap();
        m.answers.iter().chain(m.additionals.iter()).filter_map(|r| match &r.data {
            RData::A(a) => Some(IpAddr::V4(a.0)),
            RData::AAAA(a) => Some(IpAddr::V6(a.0)),
            _ => None,
        }).collect()
    }

    #[test]
    fn rebind_address_classes_are_exact() {
        for a in ["10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1", "127.0.0.1", "127.255.255.254", "0.0.0.0", "0.1.2.3", "169.254.169.254", "100.64.0.1", "100.127.255.255", "255.255.255.255",
            "::", "::1", "fc00::1", "fd12:3456::1", "fe80::1", "febf:ffff::1", "fec0::1", "::ffff:10.0.0.1", "::ffff:127.0.0.1", "::ffff:192.168.0.1", "::ffff:169.254.1.1", "::10.0.0.1", "64:ff9b::a00:1", "64:ff9b::7f00:1"] {
            assert!(rebind_unsafe(a.parse().unwrap()), "{a} must be treated as private");
        }
        for a in ["172.15.255.255", "172.32.0.0", "100.63.255.255", "100.128.0.0", "8.8.8.8", "1.1.1.1", "192.0.2.7", "11.0.0.1", "192.169.0.1", "169.255.0.1", "126.255.255.255", "128.0.0.1",
            "2001:4860:4860::8888", "2606:4700::1111", "::ffff:8.8.8.8", "64:ff9b::808:808", "fe00::1", "fbff::1", "ff02::1", "2001:db8::1"] {
            assert!(!rebind_unsafe(a.parse().unwrap()), "{a} is public");
        }
    }

    #[test]
    fn rebind_allow_list_matches_whole_labels_only() {
        let mut s = Settings::default();
        assert!(s.rebind_protect, "on by default");
        assert!(serde_json::from_str::<Settings>("{}").unwrap().rebind_protect, "old settings files turn it on");
        assert!(serde_json::from_str::<Settings>("{}").unwrap().rebind_ok.is_empty());
        s.rebind_ok = vec!["".into(), ".".into(), "*.".into(), "  ".into(), "..".into(), "*".into(), "-".into()];
        for n in ["evil.example", "a.b", "x"] {
            assert!(!rebind_allowed(&s, n, false), "an empty or wildcard-only entry never allows {n}");
        }
        s.rebind_ok = vec![" Corp.Example. ".into(), "*.nas.example".into()];
        for n in ["corp.example", "a.corp.example", "A.CORP.EXAMPLE.", "nas.example", "x.nas.example"] {
            assert!(rebind_allowed(&s, n, false), "{n}");
        }
        for n in ["evilcorp.example", "corp.example.evil.com", "corpXexample", "example", "xnas.example"] {
            assert!(!rebind_allowed(&s, n, false), "{n}");
        }
        assert!(rebind_allowed(&Settings::default(), "anything.example", true), "a zone the owner forwards to their own server is trusted");
    }

    #[test]
    fn names_that_can_never_be_public_may_point_inside_the_home() {
        let s = Settings::default();
        for n in ["router.test", "ROUTER.TEST.", "printer.home.arpa", "nas.local", "x.internal", "a.invalid", "home.arpa"] {
            assert!(rebind_allowed(&s, n, false), "{n} cannot be registered in public DNS");
        }
        for n in ["test.example.com", "evil-test", "routertest", "home.arpa.evil.com", "local.example", "internal.example.org", "fritz.box", "router.lan"] {
            assert!(!rebind_allowed(&s, n, false), "{n} is a public name");
        }
        let mut m = Message::query().into_response();
        m.answers.push(Rr::from_rdata(hickory_proto::rr::Name::from_ascii("router.test.").unwrap(), 60, RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(10, 10, 10, 1)))));
        assert_eq!(strip_rebind(&s, "router.test", false, &mut m), 0);
        assert_eq!(m.answers.len(), 1);
    }

    #[test]
    fn public_names_never_hand_out_private_addresses() {
        let (addr, n) = mapped_upstream(rebind_table);
        let e = open_engine(&addr);
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let ask = |id: u16, q: &str, t: u16| rt.block_on(e.resolve(&wire::make_query(id, q, t), IP, "aa", true)).unwrap();
        let count = || n.load(std::sync::atomic::Ordering::SeqCst);
        let mut id = 0u16;
        for (q, t) in [("evil.example", wire::T_A), ("loop.example", wire::T_A), ("meta.example", wire::T_A), ("cgnat.example", wire::T_A), ("zero.example", wire::T_A), ("chain.example", wire::T_A),
            ("ula.example", wire::T_AAAA), ("ll.example", wire::T_AAAA), ("lo6.example", wire::T_AAAA), ("mapped.example", wire::T_AAAA), ("nat64.example", wire::T_AAAA)] {
            for round in 0..2 {
                id += 1;
                let m0 = count();
                let d = ask(id, q, t);
                assert_eq!(d.outcome, Outcome::Blocked, "{q} round {round}");
                assert!(d.why.starts_with("DNS rebinding protection"), "{q}: {}", d.why);
                assert_eq!(all_addrs(&d.reply), Vec::<IpAddr>::new(), "{q} round {round}: no private address reaches the device");
                assert_eq!(wire::rcode(&d.reply), Some(0));
                assert_eq!(count(), m0 + 1, "{q} round {round}: a stripped answer is never cached");
            }
        }
        let d = ask(100, "chain.example", wire::T_A);
        let m = Message::from_vec(&d.reply).unwrap();
        assert!(m.answers.iter().any(|r| matches!(r.data, RData::CNAME(_))), "the alias stays, only the private address goes");
        let d = ask(101, "mixed.example", wire::T_A);
        assert_eq!((d.outcome, all_addrs(&d.reply)), (Outcome::Blocked, vec!["93.184.216.34".parse::<IpAddr>().unwrap()]), "public addresses in the same answer survive");
        let d = ask(102, "pub6.example", wire::T_AAAA);
        assert_eq!(d.outcome, Outcome::Allowed);
        assert_eq!(all_addrs(&d.reply).len(), 2);
        let d = ask(103, "www.example.org", wire::T_A);
        assert_eq!((d.outcome, all_addrs(&d.reply)), (Outcome::Allowed, vec!["192.0.2.7".parse::<IpAddr>().unwrap()]));
        assert_eq!(ask(104, "www.example.org", wire::T_A).outcome, Outcome::Cached);
        assert_eq!(ask(105, "evilcorp.example", wire::T_A).outcome, Outcome::Blocked);
    }

    #[test]
    fn rebind_allow_list_forwards_and_switch_are_honoured() {
        let (addr, _n) = mapped_upstream(rebind_table);
        let e = open_engine(&addr);
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let ask = |id: u16, q: &str, t: u16| rt.block_on(e.resolve(&wire::make_query(id, q, t), IP, "aa", true)).unwrap();
        assert_eq!(ask(1, "nas.corp.example", wire::T_A).outcome, Outcome::Blocked);
        write_lock(&e.settings).rebind_ok = vec!["corp.example".into()];
        let d = ask(2, "nas.corp.example", wire::T_A);
        assert_eq!((d.outcome, all_addrs(&d.reply)), (Outcome::Allowed, vec!["192.168.1.5".parse::<IpAddr>().unwrap()]));
        assert_eq!(ask(3, "nas.corp.example", wire::T_A).outcome, Outcome::Cached);
        assert_eq!(ask(4, "evilcorp.example", wire::T_A).outcome, Outcome::Blocked, "a look-alike domain is not on the list");
        write_lock(&e.settings).rebind_ok.clear();
        let d = ask(5, "nas.corp.example", wire::T_A);
        assert_eq!((d.outcome, all_addrs(&d.reply)), (Outcome::Blocked, vec![]), "taking a name off the list also stops the cached private answer");
        write_lock(&e.settings).forwards.push(Forward { id: "f".into(), matches: "corp.example".into(), to: addr.clone() });
        let d = ask(6, "nas.corp.example", wire::T_A);
        assert_eq!(all_addrs(&d.reply), vec!["192.168.1.5".parse::<IpAddr>().unwrap()], "the owner's own forward zone is trusted");
        write_lock(&e.settings).forwards.clear();
        write_lock(&e.settings).rebind_protect = false;
        let d = ask(7, "evil.example", wire::T_A);
        assert_eq!((d.outcome, all_addrs(&d.reply)), (Outcome::Allowed, vec!["10.0.0.1".parse::<IpAddr>().unwrap()]));
        assert_eq!(ask(8, "evil.example", wire::T_A).outcome, Outcome::Cached);
        write_lock(&e.settings).rebind_protect = true;
        let d = ask(9, "evil.example", wire::T_A);
        assert_eq!((d.outcome, all_addrs(&d.reply)), (Outcome::Blocked, vec![]), "turning protection back on also covers answers cached while it was off");
    }

    #[test]
    fn local_only_names_are_answered_here_and_never_forwarded() {
        let (addr, n) = fake_upstream();
        let e = open_engine(&addr);
        let mut names = HashMap::new();
        names.insert("10.10.10.3".parse().unwrap(), "tony-carbon".to_string());
        e.set_names(names);
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let ask = |id: u16, q: &str, t: u16| rt.block_on(e.resolve(&wire::make_query(id, q, t), IP, "aa", true)).unwrap();
        let count = || n.load(std::sync::atomic::Ordering::SeqCst);
        let m0 = count();
        let mut id = 0u16;
        for q in ["foilgateway.local", "FOILGATEWAY.LOCAL", "a.b.c.local", "local", "wpad", "printer", "isatap", "x-y_z"] {
            for t in [wire::T_A, wire::T_AAAA, 16, 33, 65, wire::T_PTR, wire::T_CNAME] {
                id += 1;
                let d = ask(id, q, t);
                assert_eq!((d.outcome, wire::rcode(&d.reply)), (Outcome::Local, Some(3)), "{q} type {t}");
                let m = Message::from_vec(&d.reply).unwrap();
                assert!(m.metadata.authoritative, "{q}");
                let soa = m.authorities.iter().find_map(|r| match &r.data { RData::SOA(s) => Some((r.ttl, s.minimum)), _ => None });
                assert_eq!(soa, Some((60, 60)), "{q} type {t}: the negative answer carries a SOA so the device caches it");
            }
        }
        assert_eq!(count(), m0, "not one local-only name reached the upstream");
        for (q, t, want) in [("localhost", wire::T_A, vec!["127.0.0.1"]), ("LocalHost.", wire::T_AAAA, vec!["::1"]), ("app.localhost", wire::T_A, vec!["127.0.0.1"]), ("localhost", 16, vec![])] {
            id += 1;
            let d = ask(id, q, t);
            let want: Vec<IpAddr> = want.iter().map(|x| x.parse().unwrap()).collect();
            assert_eq!((d.outcome, wire::rcode(&d.reply), all_addrs(&d.reply)), (Outcome::Local, Some(0), want), "{q} type {t}");
        }
        assert_eq!(count(), m0, "localhost is answered here (RFC 6761), never sent out");
        let d = ask(900, "tony-carbon", 65);
        assert_eq!((d.outcome, wire::rcode(&d.reply), all_addrs(&d.reply)), (Outcome::Local, Some(0), vec![]), "a known device asked for another type is NODATA, not NXDOMAIN");
        let d = ask(901, "tony-carbon.local", wire::T_A);
        assert_eq!(all_addrs(&d.reply), vec!["10.10.10.3".parse::<IpAddr>().unwrap()], "device.local still answers the device");
        assert_eq!(count(), m0);
        for t in [43u16, 48, 2, wire::T_SOA] {
            id += 1;
            ask(id, "com", t);
        }
        assert_eq!(count(), m0 + 4, "top-level DS, DNSKEY, NS and SOA questions still go out for DNSSEC");
        let d = ask(950, "www.example.org", wire::T_A);
        assert_eq!(d.outcome, Outcome::Allowed);
        write_lock(&e.settings).forwards.push(Forward { id: "f".into(), matches: "corp".into(), to: addr.clone() });
        let before = count();
        let d = ask(951, "corp", wire::T_A);
        assert_ne!(d.outcome, Outcome::Local, "an explicit forward for a plain name wins");
        assert_eq!(count(), before + 1);
        assert_eq!(local_only_zone(".", RecordType::NS), None);
        assert_eq!(local_only_zone("", RecordType::A), None);
        assert_eq!(local_only_zone("notlocal", RecordType::A), Some("notlocal".into()));
        assert_eq!(local_only_zone("x.notlocal", RecordType::A), None);
        assert_eq!(local_only_zone("x.local.example", RecordType::A), None, "only the .local suffix, not a middle label");
        assert_eq!(local_only_zone("Printer.Local.", RecordType::TXT), Some("local".into()));
    }

    #[test]
    fn many_busy_sources_are_pruned_once_a_minute_not_on_every_query() {
        assert!(!rate_prune_due(4096, 10, i64::MIN));
        assert!(rate_prune_due(4097, 10, i64::MIN));
        assert!(!rate_prune_due(50_000, 10, 10), "the same minute must not scan the whole table again for each query");
        assert!(rate_prune_due(50_000, 11, 10));
    }

    fn rec(id: &str, name: &str, kind: &str, answer: &str) -> Record {
        Record { id: id.into(), name: name.into(), kind: kind.into(), answer: answer.into() }
    }

    #[test]
    fn a_local_cname_to_a_local_name_answers_with_the_address_too() {
        let e = engine("127.0.0.1:9");
        {
            let mut s = write_lock(&e.settings);
            s.records.push(rec("r1", "files.home", "CNAME", "nas.home"));
            s.records.push(rec("r2", "nas.home", "A", "192.168.1.20"));
            s.records.push(rec("r3", "nas.home", "AAAA", "fd00::20"));
            s.records.push(rec("r4", "media.home", "CNAME", "files.home"));
            s.records.push(rec("r5", "printer.home", "CNAME", "laserjet.lan"));
            s.records.push(rec("r6", "away.home", "CNAME", "www.example.org"));
            s.local_names = true;
        }
        e.set_names(HashMap::from([(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 31)), "laserjet".to_string())]));
        let d = run(&e, &wire::make_query(1, "files.home", wire::T_A)).unwrap();
        assert_eq!((d.outcome, wire::answer_addrs(&d.reply)), (Outcome::Local, vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20))]));
        let d = run(&e, &wire::make_query(2, "media.home", wire::T_AAAA)).unwrap();
        assert_eq!(wire::answer_addrs(&d.reply), vec!["fd00::20".parse::<IpAddr>().unwrap()], "two hops are followed");
        let m = Message::from_vec(&d.reply).unwrap();
        assert_eq!(m.answers.iter().filter(|r| matches!(r.data, RData::CNAME(_))).count(), 2);
        let d = run(&e, &wire::make_query(3, "printer.home", wire::T_A)).unwrap();
        assert_eq!(wire::answer_addrs(&d.reply), vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 31))], "a leased device name is a local target too");
        let d = run(&e, &wire::make_query(4, "away.home", wire::T_A)).unwrap();
        assert_eq!((d.outcome, wire::answer_addrs(&d.reply)), (Outcome::Local, vec![]), "an outside target is left to the client");
        let d = run(&e, &wire::make_query(5, "files.home", wire::T_CNAME)).unwrap();
        let m = Message::from_vec(&d.reply).unwrap();
        assert_eq!(m.answers.len(), 1, "a CNAME question gets only the CNAME");
    }

    #[test]
    fn a_stored_cname_loop_or_long_chain_still_answers_and_stops() {
        let e = engine("127.0.0.1:9");
        {
            let mut s = write_lock(&e.settings);
            s.records.push(rec("r1", "a.home", "CNAME", "b.home"));
            s.records.push(rec("r2", "b.home", "CNAME", "a.home"));
            s.records.push(rec("r3", "self.home", "CNAME", "self.home"));
            for i in 0..20 {
                s.records.push(rec(&format!("c{i}"), &format!("c{i}.home"), "CNAME", &format!("c{}.home", i + 1)));
            }
        }
        for (i, n) in ["a.home", "self.home", "c0.home"].iter().enumerate() {
            let d = run(&e, &wire::make_query(i as u16 + 1, n, wire::T_A)).unwrap();
            let m = Message::from_vec(&d.reply).unwrap();
            assert!(m.answers.len() <= MAX_CNAME_CHASE + 1, "{n}: {}", m.answers.len());
            assert_eq!(d.outcome, Outcome::Local);
        }
    }
}
