use crate::locks::mutex;
use futures_util::StreamExt;
use hickory_proto::dnssec::Proof;
use hickory_proto::op::{DnsRequest, DnsRequestOptions, Message, Query, ResponseCode};
use hickory_proto::rr::RecordType;
use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ProtocolConfig, ResolverOpts};
use hickory_resolver::net::dnssec::DnssecDnsHandle;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::xfer::DnsHandle;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::{NameServerPool, PoolContext, TlsConfig};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Plain,
    Dot,
    Doh,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Upstream {
    pub id: String,
    pub name: String,
    pub proto: Proto,
    pub ip: String,
    #[serde(default)]
    pub tls_name: String,
    #[serde(default)]
    pub path: String,
    pub on: bool,
}

impl Upstream {
    pub fn addr(&self) -> Result<SocketAddr, String> {
        let port = match self.proto { Proto::Plain => 53, Proto::Dot => 853, Proto::Doh => 443 };
        if let Ok(a) = self.ip.parse::<SocketAddr>() {
            return Ok(a);
        }
        self.ip.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, port)).map_err(|_| format!("{} is not an IP address.", self.ip))
    }
    pub fn shown(&self) -> String {
        match self.proto {
            Proto::Plain => self.ip.clone(),
            Proto::Dot => format!("{} ({})", self.tls_name, self.ip),
            Proto::Doh => format!("https://{}{} ({})", self.tls_name, if self.path.is_empty() { "/dns-query" } else { &self.path }, self.ip),
        }
    }
    fn key(&self) -> String {
        format!("{:?}|{}|{}|{}", self.proto, self.ip, self.tls_name, self.path)
    }
}

pub fn providers() -> Vec<(&'static str, &'static str, [&'static str; 2], &'static str)> {
    vec![
        ("cloudflare", "Cloudflare", ["1.1.1.1", "1.0.0.1"], "cloudflare-dns.com"),
        ("quad9", "Quad9", ["9.9.9.9", "149.112.112.112"], "dns.quad9.net"),
        ("google", "Google", ["8.8.8.8", "8.8.4.4"], "dns.google"),
    ]
}

pub fn from_provider(id: &str, proto: Proto) -> Option<Vec<Upstream>> {
    let (pid, name, ips, host) = providers().into_iter().find(|p| p.0 == id)?;
    Some(ips.iter().enumerate().map(|(i, ip)| Upstream {
        id: format!("{pid}-{}-{}", match proto { Proto::Plain => "plain", Proto::Dot => "dot", Proto::Doh => "doh" }, i + 1),
        name: name.to_string(),
        proto,
        ip: ip.to_string(),
        tls_name: if proto == Proto::Plain { String::new() } else { host.to_string() },
        path: if proto == Proto::Doh { "/dns-query".into() } else { String::new() },
        on: true,
    }).collect())
}

pub fn custom(ip: &str, proto: Proto, tls_name: &str) -> Result<Upstream, String> {
    let ip = ip.trim();
    let tls_name = tls_name.trim().trim_end_matches('.').to_ascii_lowercase();
    let mut u = Upstream {
        id: String::new(),
        name: String::new(),
        proto,
        ip: ip.to_string(),
        tls_name: if proto == Proto::Plain { String::new() } else { tls_name.clone() },
        path: if proto == Proto::Doh { "/dns-query".into() } else { String::new() },
        on: true,
    };
    let a = u.addr().map_err(|_| "Type an IP address, like 192.168.1.53, or address:port.".to_string())?;
    if a.ip().is_unspecified() || a.ip().is_multicast() || a.ip().is_loopback() {
        return Err("That address can't be a DNS server.".into());
    }
    if proto != Proto::Plain {
        let ok = !tls_name.is_empty() && tls_name.len() <= 253 && tls_name.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));
        if !ok {
            return Err("Encrypted DNS needs the server's name as on its certificate, like dns.example.com.".into());
        }
    }
    let p = match proto { Proto::Plain => "plain", Proto::Dot => "dot", Proto::Doh => "doh" };
    u.id = format!("custom-{p}-{}", a.to_string().replace(|c: char| !c.is_ascii_alphanumeric(), "-"));
    u.name = if proto == Proto::Plain { a.ip().to_string() } else { tls_name };
    Ok(u)
}

pub fn not_self(ups: &[Upstream], own: &[std::net::IpAddr], fallback: &[std::net::Ipv4Addr]) -> Vec<Upstream> {
    let is_self = |u: &Upstream| u.addr().is_ok_and(|a| own.contains(&a.ip()));
    let kept: Vec<Upstream> = ups.iter().filter(|u| !is_self(u)).cloned().collect();
    if ups.iter().any(|u| u.on && is_self(u)) && !kept.iter().any(|u| u.on) {
        let mut add: Vec<Upstream> = fallback.iter().filter_map(|ip| custom(&ip.to_string(), Proto::Plain, "").ok()).collect();
        for u in &mut add {
            u.name = format!("Internet provider ({})", u.ip);
        }
        return kept.into_iter().chain(add).collect();
    }
    kept
}

type Pool = NameServerPool<TokioRuntimeProvider>;

#[derive(Clone)]
struct Client {
    plain: Pool,
    checked: DnssecDnsHandle<KeyCache>,
    encrypted: bool,
    asked: Arc<AtomicU64>,
    sent: Arc<AtomicU64>,
}

#[derive(Clone)]
pub struct KeyCache {
    pool: Pool,
    cache: Arc<Mutex<HashMap<KeyCacheKey, KeyEntry>>>,
    inflight: Arc<Mutex<HashMap<KeyCacheKey, KeyFetch>>>,
}

type KeyResult = Result<hickory_proto::op::DnsResponse, NetError>;
type KeyFetch = futures_util::future::Shared<futures_util::future::BoxFuture<'static, KeyResult>>;

type KeyEntry = (std::time::Instant, u32, Result<hickory_proto::op::DnsResponse, NetError>);

type KeyCacheKey = (String, RecordType, bool, bool);
const KEY_CACHE_MAX: usize = 4096;
const KEY_TTL_MIN: u32 = 30;
const KEY_TTL_MAX: u32 = 3600;

fn key_cached_type(t: RecordType) -> bool {
    matches!(t, RecordType::DNSKEY | RecordType::DS | RecordType::NS)
}

fn key_ttl(m: &Message) -> Option<u32> {
    let rc = m.metadata.response_code;
    if (rc != ResponseCode::NoError && rc != ResponseCode::NXDomain) || m.metadata.truncation {
        return None;
    }
    let ttl = m.answers.iter().chain(m.authorities.iter()).map(|r| r.ttl).min()?;
    Some(ttl.clamp(KEY_TTL_MIN, KEY_TTL_MAX))
}

fn key_entry_ttl(r: &Result<hickory_proto::op::DnsResponse, NetError>) -> Option<u32> {
    match r {
        Ok(resp) => key_ttl(resp),
        Err(NetError::Dns(DnsError::NoRecordsFound(n))) if n.soa.is_some() => {
            matches!(n.response_code, ResponseCode::NoError | ResponseCode::NXDomain).then(|| n.negative_ttl.unwrap_or(KEY_TTL_MIN).clamp(KEY_TTL_MIN, KEY_TTL_MAX))
        }
        Err(_) => None,
    }
}

fn remember(cache: &Mutex<HashMap<KeyCacheKey, KeyEntry>>, key: KeyCacheKey, r: &KeyResult) {
    let Some(ttl) = key_entry_ttl(r) else { return };
    let mut c = mutex(cache);
    if c.len() >= KEY_CACHE_MAX {
        let now = std::time::Instant::now();
        c.retain(|_, (at, t, _)| now.duration_since(*at).as_secs() < *t as u64);
        if c.len() >= KEY_CACHE_MAX {
            let soonest = c.iter().min_by_key(|(_, (at, t, _))| *at + std::time::Duration::from_secs(*t as u64)).map(|(k, _)| k.clone());
            if let Some(k) = soonest {
                c.remove(&k);
            }
        }
    }
    c.insert(key, (std::time::Instant::now(), ttl, r.clone()));
}

fn chain_names(name: &str) -> Vec<(String, RecordType)> {
    let n = name.trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = n.split('.').filter(|l| !l.is_empty()).collect();
    let start = labels.len().saturating_sub(CHAIN_DEPTH);
    let mut v = vec![];
    for i in start..labels.len() {
        let z = format!("{}.", labels[i..].join("."));
        v.push((z.clone(), RecordType::NS));
        v.push((z.clone(), RecordType::DS));
        if i > 0 {
            v.push((z, RecordType::DNSKEY));
        }
    }
    v.push((".".to_string(), RecordType::DNSKEY));
    v
}

const CHAIN_DEPTH: usize = 8;

impl KeyCache {
    fn cached(&self, key: &KeyCacheKey) -> Option<KeyResult> {
        let mut c = mutex(&self.cache);
        let (at, ttl, r) = c.get(key)?;
        if at.elapsed().as_secs() < *ttl as u64 {
            return Some(r.clone());
        }
        c.remove(key);
        None
    }

    fn fetch(&self, key: KeyCacheKey, request: DnsRequest) -> KeyFetch {
        use futures_util::FutureExt;
        let mut f = mutex(&self.inflight);
        if let Some(running) = f.get(&key) {
            return running.clone();
        }
        let (cache, inflight, k) = (self.cache.clone(), self.inflight.clone(), key.clone());
        let fetch = self
            .pool
            .send(request)
            .into_future()
            .map(move |(first, _)| {
                let r = first.unwrap_or_else(|| Err(NetError::from("closed without an answer")));
                remember(&cache, k.clone(), &r);
                mutex(&inflight).remove(&k);
                r
            })
            .boxed()
            .shared();
        f.insert(key, fetch.clone());
        fetch
    }

    fn prefetch(&self, names: impl Iterator<Item = String>) {
        let Ok(rt) = tokio::runtime::Handle::try_current() else { return };
        let mut seen = std::collections::HashSet::new();
        for owner in names {
            for (n, t) in chain_names(&owner) {
                let key: KeyCacheKey = (n.clone(), t, false, true);
                if !seen.insert(key.clone()) || self.cached(&key).is_some() || mutex(&self.inflight).contains_key(&key) {
                    continue;
                }
                let Ok(name) = hickory_proto::rr::Name::from_ascii(&n) else { continue };
                let mut o = DnsRequestOptions::default();
                o.use_edns = true;
                o.edns_set_dnssec_ok = true;
                rt.spawn(self.fetch(key, DnsRequest::from_query(Query::query(name, t), o)));
            }
        }
    }
}

impl KeyCache {
    fn new(pool: Pool) -> Self {
        static SHARED: OnceLock<Arc<Mutex<HashMap<KeyCacheKey, KeyEntry>>>> = OnceLock::new();
        static INFLIGHT: OnceLock<Arc<Mutex<HashMap<KeyCacheKey, KeyFetch>>>> = OnceLock::new();
        KeyCache { pool, cache: SHARED.get_or_init(Default::default).clone(), inflight: INFLIGHT.get_or_init(Default::default).clone() }
    }
}

impl DnsHandle for KeyCache {
    type Response = std::pin::Pin<Box<dyn futures_util::Stream<Item = Result<hickory_proto::op::DnsResponse, NetError>> + Send + Unpin>>;
    type Runtime = TokioRuntimeProvider;

    fn send(&self, request: DnsRequest) -> Self::Response {
        let key = match request.queries.first() {
            Some(q) if request.queries.len() == 1 && key_cached_type(q.query_type()) => Some((
                q.name().to_ascii().to_ascii_lowercase(),
                q.query_type(),
                request.metadata.checking_disabled,
                request.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok),
            )),
            _ => None,
        };
        let Some(key) = key else {
            let wants_proof = request.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok) && !request.metadata.checking_disabled;
            if !wants_proof {
                return Box::pin(self.pool.send(request));
            }
            self.prefetch(request.queries.iter().map(|q| q.name().to_ascii()));
            let me = self.clone();
            return Box::pin(self.pool.send(request).map(move |r| {
                if let Ok(resp) = &r {
                    me.prefetch(resp.answers.iter().flat_map(|rr| {
                        let target = match &rr.data {
                            hickory_proto::rr::RData::CNAME(c) => Some(c.0.to_ascii()),
                            _ => None,
                        };
                        std::iter::once(rr.name.to_ascii()).chain(target)
                    }));
                }
                r
            }));
        };
        if let Some(r) = self.cached(&key) {
            let r = r.map(|mut r| {
                r.metadata.id = request.metadata.id;
                r
            });
            return Box::pin(futures_util::stream::once(futures_util::future::ready(r)));
        }
        use futures_util::FutureExt;
        let id = request.metadata.id;
        let fetch = self.fetch(key, request);
        Box::pin(futures_util::stream::once(fetch.map(move |r| {
            r.map(|mut x| {
                x.metadata.id = id;
                x
            })
        })))
    }
}

fn clients() -> &'static Mutex<HashMap<String, Client>> {
    static C: OnceLock<Mutex<HashMap<String, Client>>> = OnceLock::new();
    C.get_or_init(Default::default)
}

fn clock() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64 + 1
}

fn runtime() -> Option<&'static tokio::runtime::Runtime> {
    static RT: OnceLock<Option<tokio::runtime::Runtime>> = OnceLock::new();
    RT.get_or_init(|| {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).thread_name("dns-up").enable_all().build();
        match rt {
            Ok(rt) => {
                rt.spawn(keep_warm());
                Some(rt)
            }
            Err(e) => {
                eprintln!("foilgw: couldn't start the DNS upstream runtime ({e}); each caller asks on its own");
                None
            }
        }
    })
    .as_ref()
}

const WARM_EVERY: u64 = 6_000;
const WARM_FOR: u64 = 300_000;

fn warm_due(now: u64, asked: u64, sent: u64) -> bool {
    asked != 0 && now.saturating_sub(asked) < WARM_FOR && now.saturating_sub(sent) >= WARM_EVERY
}

async fn keep_warm() {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tick.tick().await;
        let now = clock();
        let due: Vec<Client> = mutex(clients())
            .values()
            .filter(|c| c.encrypted && warm_due(now, c.asked.load(Ordering::Relaxed), c.sent.load(Ordering::Relaxed)))
            .cloned()
            .collect();
        for c in due {
            c.sent.store(now, Ordering::Relaxed);
            tokio::spawn(async move {
                let req = DnsRequest::from_query(Query::query(hickory_proto::rr::Name::root(), RecordType::SOA), DnsRequestOptions::default());
                let _ = tokio::time::timeout(TIMEOUT, c.plain.send(req).next()).await;
            });
        }
    }
}

fn config(u: &Upstream) -> Result<NameServerConfig, String> {
    let addr = u.addr()?;
    let name: Arc<str> = u.tls_name.as_str().into();
    if u.proto != Proto::Plain && u.tls_name.is_empty() {
        return Err(format!("{} needs a server name for its certificate.", u.name));
    }
    let path: Arc<str> = if u.path.is_empty() { "/dns-query".into() } else { u.path.as_str().into() };
    let conn = |protocol| {
        let mut c = ConnectionConfig::new(protocol);
        c.port = addr.port();
        c
    };
    let connections = match u.proto {
        Proto::Plain => vec![conn(ProtocolConfig::Udp), conn(ProtocolConfig::Tcp)],
        Proto::Dot => vec![conn(ProtocolConfig::Tls { server_name: name })],
        Proto::Doh => vec![conn(ProtocolConfig::Https { server_name: name, path })],
    };
    Ok(NameServerConfig::new(addr.ip(), true, connections))
}

fn client(u: &Upstream) -> Result<Client, String> {
    let key = u.key();
    if let Some(c) = mutex(clients()).get(&key) {
        return Ok(c.clone());
    }
    let mut o = ResolverOpts::default();
    o.timeout = TIMEOUT;
    o.attempts = 1;
    o.edns0 = true;
    let tls = TlsConfig::new().map_err(|e| format!("Can't set up secure DNS: {e}"))?;
    let cx = Arc::new(PoolContext::new(o, tls));
    let pool = NameServerPool::from_config([config(u)?], cx, TokioRuntimeProvider::default());
    let c = Client {
        checked: DnssecDnsHandle::new(KeyCache::new(pool.clone())),
        plain: pool,
        encrypted: u.proto != Proto::Plain,
        asked: Arc::default(),
        sent: Arc::default(),
    };
    Ok(mutex(clients()).entry(key).or_insert(c).clone())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    Secure,
    Insecure,
    Bogus,
    Off,
}

#[derive(Debug)]
pub struct Answer {
    pub msg: Message,
    pub check: Check,
}

fn verdict(m: &Message) -> Check {
    let mut any = false;
    let mut all_secure = true;
    for r in m.answers.iter().chain(m.authorities.iter()) {
        any = true;
        match r.proof {
            Proof::Secure => {}
            Proof::Insecure => all_secure = false,
            Proof::Bogus | Proof::Indeterminate => return Check::Bogus,
        }
    }
    if any && all_secure { Check::Secure } else { Check::Insecure }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Mode {
    pub validate: bool,
    pub cd: bool,
    pub dnssec_ok: bool,
}

pub async fn ask(u: &Upstream, q: &Query, mode: Mode) -> Result<Answer, String> {
    on_runtime(u, q, mode, true).await
}

pub async fn check(u: &Upstream, q: &Query, mode: Mode) -> Result<Answer, String> {
    on_runtime(u, q, mode, false).await
}

struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn on_runtime(u: &Upstream, q: &Query, mode: Mode, device: bool) -> Result<Answer, String> {
    let Some(rt) = runtime() else { return ask_here(u, q, mode, device).await };
    let (u2, q2) = (u.clone(), q.clone());
    let mut task = AbortOnDrop(rt.spawn(async move { ask_here(&u2, &q2, mode, device).await }));
    match (&mut task.0).await {
        Ok(r) => r,
        Err(e) => Err(format!("{}: {e}", u.name)),
    }
}

async fn ask_here(u: &Upstream, q: &Query, mode: Mode, device: bool) -> Result<Answer, String> {
    let first = ask_once(u, q, mode, device).await;
    let disputed = match &first {
        Ok(a) => a.check == Check::Bogus,
        Err(e) => e.contains("DNSSEC") && e.contains("Bogus"),
    };
    if !mode.validate || !disputed || u.proto == Proto::Plain {
        return first;
    }
    let second = Mode { validate: false, cd: false, dnssec_ok: mode.dnssec_ok };
    match ask_once(u, q, second, device).await {
        Ok(a) if a.msg.metadata.response_code != ResponseCode::ServFail => {
            Ok(Answer { msg: a.msg, check: Check::Insecure })
        }
        _ => match first {
            Ok(a) => Ok(a),
            Err(_) => {
                let mut msg = Message::query();
                msg.add_query(q.clone());
                msg.metadata.response_code = ResponseCode::ServFail;
                Ok(Answer { msg: msg.into_response(), check: Check::Bogus })
            }
        },
    }
}

async fn ask_once(u: &Upstream, q: &Query, mode: Mode, device: bool) -> Result<Answer, String> {
    let validate = mode.validate;
    let c = client(u)?;
    let t = clock();
    c.sent.store(t, Ordering::Relaxed);
    if device {
        c.asked.store(t, Ordering::Relaxed);
    }
    let mut o = DnsRequestOptions::default();
    o.edns_payload_len = 1232;
    o.edns_set_dnssec_ok = mode.dnssec_ok || validate;
    o.case_randomization = u.proto == Proto::Plain;
    let req = DnsRequest::from_query(q.clone(), o);
    let original = req.original_query().cloned();
    let (mut m, o) = req.into_parts();
    m.metadata.checking_disabled = !validate && mode.cd;
    let req = DnsRequest::new(m, o).with_original_query(original);
    let fut = async {
        if validate { c.checked.send(req).next().await } else { c.plain.send(req).next().await }
    };
    let r = match tokio::time::timeout(TIMEOUT * 3, fut).await {
        Ok(Some(r)) => r,
        Ok(None) => return Err(format!("{} closed without an answer.", u.name)),
        Err(_) => return Err(format!("{} didn't answer.", u.name)),
    };
    let check = |m: &Message| if validate { verdict(m) } else { Check::Off };
    match r {
        Ok(resp) => {
            let msg = resp.into_message();
            let c = check(&msg);
            Ok(Answer { msg, check: c })
        }
        Err(NetError::Dns(DnsError::NoRecordsFound(nr))) => {
            let mut msg = Message::query();
            msg.add_query(q.clone());
            msg.metadata.response_code = nr.response_code;
            if let Some(a) = nr.authorities {
                for r in a.iter() {
                    msg.add_authority(r.clone());
                }
            }
            if let Some(soa) = nr.soa {
                let soa = soa.into_record_of_rdata();
                if !msg.authorities.iter().any(|r| r == &soa) {
                    msg.add_authority(soa);
                }
            }
            let msg = msg.into_response();
            let c = check(&msg);
            Ok(Answer { msg, check: c })
        }
        Err(NetError::Dns(DnsError::ResponseCode(rc))) if rc != ResponseCode::Refused => {
            let mut msg = Message::query();
            msg.add_query(q.clone());
            msg.metadata.response_code = rc;
            Ok(Answer { msg: msg.into_response(), check: if validate { Check::Insecure } else { Check::Off } })
        }
        Err(e) => Err(format!("{}: {}", u.name, short(&e.to_string()))),
    }
}

fn short(s: &str) -> String {
    let s = s.trim();
    if s.chars().count() > 160 { format!("{}…", s.chars().take(160).collect::<String>()) } else { s.to_string() }
}

pub fn reset() {
    mutex(clients()).clear();
}

static FAILED_IN_A_ROW: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
static LAST_AUTO_RESET: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);
const DEAD_AFTER: u32 = 4;
const RESET_EVERY: i64 = 20;

fn dead_pool(streak: u32, now: i64, last_reset: i64) -> bool {
    streak >= DEAD_AFTER && now - last_reset >= RESET_EVERY
}

pub fn note_question(answered: bool, now: i64) {
    use std::sync::atomic::Ordering::Relaxed;
    if answered {
        FAILED_IN_A_ROW.store(0, Relaxed);
        return;
    }
    let streak = FAILED_IN_A_ROW.fetch_add(1, Relaxed) + 1;
    if dead_pool(streak, now, LAST_AUTO_RESET.load(Relaxed)) {
        LAST_AUTO_RESET.store(now, Relaxed);
        FAILED_IN_A_ROW.store(0, Relaxed);
        reset();
        eprintln!("foilgw: DNS upstreams stopped answering, so their open connections were dropped and will be opened again");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_keys_are_remembered_like_found_ones() {
        use hickory_proto::rr::rdata::SOA;
        use hickory_proto::rr::{Name, Record};
        let q = Query::query(Name::from_ascii("fastly.net.").unwrap(), RecordType::DS);
        let soa = |min: u32| Record::from_rdata(Name::from_ascii("net.").unwrap(), 900, SOA::new(Name::root(), Name::root(), 1, 1, 1, 1, min));
        let neg = |rc: ResponseCode, ttl: Option<u32>, with_soa: bool| {
            let mut n = hickory_resolver::net::NoRecords::new(q.clone(), rc);
            n.negative_ttl = ttl;
            if with_soa {
                n.soa = Some(Box::new(soa(ttl.unwrap_or(0))));
            }
            Err(NetError::from(n))
        };
        assert_eq!(key_entry_ttl(&neg(ResponseCode::NoError, Some(900), true)), Some(900));
        assert_eq!(key_entry_ttl(&neg(ResponseCode::NXDomain, Some(86400), true)), Some(KEY_TTL_MAX));
        assert_eq!(key_entry_ttl(&neg(ResponseCode::NoError, Some(5), true)), Some(KEY_TTL_MIN));
        assert_eq!(key_entry_ttl(&neg(ResponseCode::NoError, None, false)), None, "no SOA: not a real negative answer");
        assert_eq!(key_entry_ttl(&neg(ResponseCode::ServFail, Some(900), true)), None);
        assert_eq!(key_entry_ttl(&Err(NetError::Timeout)), None, "network trouble is never remembered");
    }

    #[test]
    fn two_lookups_needing_the_same_key_send_one_query() {
        use crate::dnsmod::wire::{self, Rdata};
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        let seen = Arc::new(AtomicU64::new(0));
        let seen2 = seen.clone();
        std::thread::spawn(move || {
            let mut b = [0u8; 4096];
            while let Ok((len, from)) = sock.recv_from(&mut b) {
                seen2.fetch_add(1, Ordering::SeqCst);
                let q = wire::parse_query(&b[..len]).unwrap();
                let r = wire::answer(&b[..len], &q, wire::NOERROR, &[Rdata::A(std::net::Ipv4Addr::new(192, 0, 2, 9))], 300);
                std::thread::sleep(Duration::from_millis(300));
                let _ = sock.send_to(&r, from);
            }
        });
        let u = Upstream { id: "dedupe".into(), name: "Dedupe".into(), proto: Proto::Plain, ip: addr.to_string(), tls_name: String::new(), path: String::new(), on: true };
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let kc = rt.block_on(async { KeyCache::new(client(&u).unwrap().plain.clone()) });
        let name = format!("dedupe-{}.example.", std::process::id());
        let req = |id: u16| {
            let mut r = DnsRequest::from_query(Query::query(hickory_proto::rr::Name::from_ascii(&name).unwrap(), RecordType::DNSKEY), DnsRequestOptions::default());
            let (mut m, o) = r.into_parts();
            m.metadata.id = id;
            r = DnsRequest::new(m, o);
            r
        };
        let (a, b) = rt.block_on(async {
            let (mut s1, mut s2) = (kc.send(req(111)), kc.send(req(222)));
            let (a, b) = futures_util::join!(s1.next(), s2.next());
            (a.unwrap().unwrap(), b.unwrap().unwrap())
        });
        assert_eq!(seen.load(Ordering::SeqCst), 1, "the second lookup waited for the first one's query");
        assert_eq!((a.metadata.id, b.metadata.id), (111, 222), "each caller gets its own id back");
        let c = rt.block_on(async { kc.send(req(333)).next().await.unwrap().unwrap() });
        assert_eq!((seen.load(Ordering::SeqCst), c.metadata.id), (1, 333), "and then it comes from the cache");
        assert!(mutex(&kc.inflight).keys().all(|k| k.0 != name.to_ascii_lowercase()), "nothing left waiting");
    }

    #[test]
    fn the_key_chain_of_a_name_covers_every_zone_above_it() {
        let v = chain_names("WWW.bbc.co.uk.");
        for want in [("www.bbc.co.uk.", RecordType::NS), ("www.bbc.co.uk.", RecordType::DS), ("bbc.co.uk.", RecordType::NS), ("bbc.co.uk.", RecordType::DS), ("bbc.co.uk.", RecordType::DNSKEY), ("co.uk.", RecordType::DNSKEY), ("uk.", RecordType::DS), ("uk.", RecordType::DNSKEY), (".", RecordType::DNSKEY)] {
            assert!(v.contains(&(want.0.to_string(), want.1)), "missing {want:?} in {v:?}");
        }
        assert!(!v.contains(&("www.bbc.co.uk.".to_string(), RecordType::DNSKEY)), "the name itself is not asked for keys");
        assert_eq!(chain_names("."), vec![(".".to_string(), RecordType::DNSKEY)]);
        let deep = chain_names("a.b.c.d.e.f.g.h.i.j.k.l.example.");
        assert!(deep.len() <= CHAIN_DEPTH * 3 + 1, "a very long name can't make a flood of key questions: {}", deep.len());
    }

    #[test]
    fn a_checked_lookup_asks_for_the_whole_key_chain_at_once() {
        use crate::dnsmod::wire::{self, Rdata};
        const RTT: Duration = Duration::from_millis(100);
        let sock = Arc::new(std::net::UdpSocket::bind("127.0.0.1:0").unwrap());
        let addr = sock.local_addr().unwrap();
        let zone = format!("chain{}.test", std::process::id());
        let cdn = format!("cdn{}.test", std::process::id());
        let asked = Arc::new(AtomicU64::new(0));
        let (s2, z2, c2, a2) = (sock.clone(), zone.clone(), cdn.clone(), asked.clone());
        std::thread::spawn(move || {
            let mut b = [0u8; 4096];
            while let Ok((len, from)) = s2.recv_from(&mut b) {
                a2.fetch_add(1, Ordering::SeqCst);
                let (pkt, s3, z3, c3) = (b[..len].to_vec(), s2.clone(), z2.clone(), c2.clone());
                std::thread::spawn(move || {
                    let q = wire::parse_query(&pkt).unwrap();
                    let n = q.name.trim_end_matches('.').to_ascii_lowercase();
                    let data = if q.qtype == wire::T_A && n == format!("www.a.{z3}") {
                        vec![Rdata::Cname(format!("edge.{c3}")), Rdata::A(std::net::Ipv4Addr::new(192, 0, 2, 10))]
                    } else {
                        vec![Rdata::A(std::net::Ipv4Addr::new(192, 0, 2, 9))]
                    };
                    let r = wire::answer(&pkt, &q, wire::NOERROR, &data, 300);
                    std::thread::sleep(RTT);
                    let _ = s3.send_to(&r, from);
                });
            }
        });
        let u = Upstream { id: "chain".into(), name: "Chain".into(), proto: Proto::Plain, ip: addr.to_string(), tls_name: String::new(), path: String::new(), on: true };
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let kc = rt.block_on(async { KeyCache::new(client(&u).unwrap().plain.clone()) });
        let req = |n: &str, t: RecordType| {
            let mut o = DnsRequestOptions::default();
            o.use_edns = true;
            o.edns_set_dnssec_ok = true;
            DnsRequest::from_query(Query::query(hickory_proto::rr::Name::from_ascii(n).unwrap(), t), o)
        };
        let walk: Vec<(String, RecordType)> = vec![
            (format!("www.a.{zone}."), RecordType::NS),
            (format!("a.{zone}."), RecordType::NS),
            (format!("a.{zone}."), RecordType::DS),
            (format!("{zone}."), RecordType::NS),
            (format!("{zone}."), RecordType::DS),
            (format!("{zone}."), RecordType::DNSKEY),
            ("test.".to_string(), RecordType::DNSKEY),
            ("test.".to_string(), RecordType::DS),
            (".".to_string(), RecordType::DNSKEY),
            (format!("edge.{cdn}."), RecordType::NS),
            (format!("{cdn}."), RecordType::NS),
            (format!("{cdn}."), RecordType::DS),
            (format!("{cdn}."), RecordType::DNSKEY),
        ];
        let (first, rest) = rt.block_on(async {
            let t0 = Instant::now();
            let a = kc.send(req(&format!("www.a.{zone}."), RecordType::A)).next().await.unwrap().unwrap();
            assert_eq!(a.answers.len(), 2);
            let first = t0.elapsed();
            let t1 = Instant::now();
            for (n, t) in &walk {
                kc.send(req(n, *t)).next().await.unwrap().unwrap();
            }
            (first, t1.elapsed())
        });
        let serial = RTT * walk.len() as u32;
        assert!(rest < RTT * 3, "the {} key questions after the answer took {rest:?} (one at a time would be {serial:?}; first answer {first:?})", walk.len());
        assert!(asked.load(Ordering::SeqCst) <= 1 + 3 * 8 + 1 + 3 * 3, "each key question went out once: {}", asked.load(Ordering::SeqCst));
    }

    #[test]
    fn every_upstream_shares_one_key_cache() {
        let ups: Vec<Upstream> = ["cloudflare", "quad9"].iter().flat_map(|p| from_provider(p, Proto::Dot).unwrap()).collect();
        let caches: Vec<KeyCache> = ups.iter().map(|u| KeyCache::new(client(u).unwrap().plain.clone())).collect();
        assert!(caches.len() >= 2);
        assert!(caches.windows(2).all(|w| Arc::ptr_eq(&w[0].cache, &w[1].cache)));
    }

    #[test]
    fn a_streak_of_failures_drops_the_pool_but_not_too_often() {
        assert!(!dead_pool(DEAD_AFTER - 1, 1000, 0));
        assert!(dead_pool(DEAD_AFTER, 1000, 0));
        assert!(!dead_pool(DEAD_AFTER + 10, 1000, 990), "waits between resets");
        assert!(dead_pool(DEAD_AFTER, 1000, 1000 - RESET_EVERY));
    }
    use hickory_proto::rr::{Name, RecordType};

    const M: Mode = Mode { validate: true, cd: false, dnssec_ok: false };

    fn q(n: &str, t: RecordType) -> Query {
        Query::query(Name::from_ascii(n).unwrap(), t)
    }

    #[test]
    #[ignore]
    fn upstream_live() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            for p in ["cloudflare", "quad9", "google"] {
                for proto in [Proto::Plain, Proto::Dot, Proto::Doh] {
                    let u = &from_provider(p, proto).unwrap()[0];
                    let a = match ask(u, &q("example.com.", RecordType::A), M).await {
                        Ok(a) => a,
                        Err(e) if proto == Proto::Plain => {
                            eprintln!("{p} plain skipped: {e}");
                            continue;
                        }
                        Err(e) => panic!("{p} {proto:?}: {e}"),
                    };
                    if proto == Proto::Plain {
                        eprintln!("{p} plain: {:?}", a.check);
                        continue;
                    }
                    assert_eq!(a.msg.metadata.response_code, ResponseCode::NoError);
                    assert!(!a.msg.answers.is_empty());
                    assert_eq!(a.check, Check::Secure, "{p} {proto:?} example.com must prove Secure");
                    let n = ask(u, &q("zq9-nxd-test-7781.com.", RecordType::A), M).await.unwrap();
                    assert_eq!((n.msg.metadata.response_code, n.check), (ResponseCode::NXDomain, Check::Secure), "{p} {proto:?} proven NXDOMAIN");
                    let g = ask(u, &q("github.com.", RecordType::A), M).await.unwrap();
                    assert_eq!(g.check, Check::Insecure, "{p} {proto:?} github.com is unsigned");
                    let bad = ask(u, &q("dnssec-failed.org.", RecordType::A), M).await.unwrap();
                    assert!(bad.msg.metadata.response_code == ResponseCode::ServFail || bad.check == Check::Bogus, "{p} {proto:?} must refuse broken DNSSEC");
                }
            }
        });
    }

    #[test]
    #[ignore]
    fn upstream_probe() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let u = &from_provider("cloudflare", Proto::Dot).unwrap()[0];
            for (n, t) in [("188.2.251.142.in-addr.arpa.", RecordType::PTR), ("12.46.1.72.in-addr.arpa.", RecordType::PTR), ("roaming.officeapps.live.com.", RecordType::HTTPS), ("roaming.officeapps.live.com.", RecordType::A)] {
                match ask(u, &q(n, t), M).await {
                    Ok(a) => {
                        eprintln!("{n} {t}: rc={:?} check={:?}", a.msg.metadata.response_code, a.check);
                        for r in a.msg.answers.iter().chain(a.msg.authorities.iter()) { eprintln!("   {} {} {:?}", r.name, r.record_type(), r.proof); }
                    }
                    Err(e) => eprintln!("{n} {t}: ERR {e}"),
                }
            }
            let bad = ask(u, &q("dnssec-failed.org.", RecordType::A), M).await.unwrap();
            eprintln!("dnssec-failed.org: rc={:?} check={:?}", bad.msg.metadata.response_code, bad.check);
            assert!(bad.msg.metadata.response_code == ResponseCode::ServFail || bad.check == Check::Bogus);
            for (n, t) in [("188.2.251.142.in-addr.arpa.", RecordType::PTR), ("roaming.officeapps.live.com.", RecordType::HTTPS)] {
                let a = ask(u, &q(n, t), M).await.unwrap();
                assert_eq!(a.check, Check::Insecure, "{n} must not be called forged");
                assert_ne!(a.msg.metadata.response_code, ResponseCode::ServFail);
            }
        });
    }

    #[test]
    fn not_self_skips_the_gateways_own_address() {
        let up = |ip: &str| custom(ip, Proto::Plain, "").unwrap();
        let own: Vec<std::net::IpAddr> = vec!["10.10.10.1".parse().unwrap()];
        let isp: Vec<std::net::Ipv4Addr> = vec!["192.168.100.1".parse().unwrap()];
        let ips = |v: Vec<Upstream>| v.into_iter().map(|u| u.ip).collect::<Vec<_>>();
        assert_eq!(ips(not_self(&[up("10.10.10.1")], &own, &isp)), ["192.168.100.1"], "only upstream is itself: the provider's stands in");
        assert_eq!(ips(not_self(&[up("10.10.10.1"), up("9.9.9.9")], &own, &isp)), ["9.9.9.9"], "another one is left: use it");
        assert_eq!(ips(not_self(&[up("9.9.9.9")], &own, &isp)), ["9.9.9.9"], "nothing points here: unchanged");
        assert!(not_self(&[up("10.10.10.1")], &own, &[]).is_empty(), "no provider servers known: none, not a loop");
    }

    #[test]
    fn keeps_warm_only_what_devices_use() {
        assert!(!warm_due(100_000, 0, 0), "never asked by a device");
        assert!(!warm_due(10_000, 9_000, 9_000), "just used");
        assert!(warm_due(10_000, 2_000, 2_000), "quiet for WARM_EVERY");
        assert!(!warm_due(10_000, 2_000, 5_000), "a check or keep-warm question went since");
        assert!(!warm_due(WARM_FOR + 10_000, 9_000, 9_000), "no device asked for WARM_FOR");
    }

    fn local_upstream() -> Upstream {
        use crate::dnsmod::wire;
        let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let ip = s.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            let mut b = [0u8; 4096];
            while let Ok((n, from)) = s.recv_from(&mut b) {
                let q = wire::parse_query(&b[..n]).unwrap();
                let r = wire::answer(&b[..n], &q, wire::NOERROR, &[wire::Rdata::A(std::net::Ipv4Addr::new(192, 0, 2, 9))], 60);
                let _ = s.send_to(&r, from);
            }
        });
        Upstream { id: "local".into(), name: "Local".into(), proto: Proto::Plain, ip, tls_name: String::new(), path: String::new(), on: true }
    }

    #[test]
    fn questions_outlive_the_runtime_that_asked() {
        let u = local_upstream();
        let off = Mode { validate: false, cd: true, dnssec_ok: false };
        for _ in 0..3 {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            let t = std::time::Instant::now();
            let a = rt.block_on(check(&u, &q("x.example.", RecordType::A), off)).unwrap();
            assert_eq!(a.msg.answers.len(), 1);
            assert!(t.elapsed() < Duration::from_secs(1), "took {:?}", t.elapsed());
        }
    }
}
