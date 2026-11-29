//! Sends gateway events to webhook addresses as short signed JSON messages.
//! One worker thread, a bounded queue, and retries for 10 minutes.

use ring::hmac;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Event ids, their titles, and what the Notifications page says about them.
pub const EVENTS: &[(&str, &str)] = &[
    ("new_device", "New device"),
    ("look", "Needs a look"),
    ("blocked", "Blocked connection"),
    ("audit", "Audit"),
    ("settings", "Settings changed"),
    ("update", "Update available"),
    ("started", "Gateway started"),
    ("signins", "Sign-ins"),
];

const QUEUE_MAX: usize = 200;
const RECENT_MAX: usize = 50;
const RETRY_FOR: u64 = 600;
const SAME_WINDOW: i64 = 60;
/// Needs-a-look, new-device and blocked messages: the first one for a device
/// goes out at once, the rest in the next 5 minutes go as one message with a count.
const GROUP_WINDOW: i64 = 300;
const GROUPED: [&str; 3] = ["look", "new_device", "blocked"];
const MAX_DESTS: usize = 10;

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Dest {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub secret: String,
    #[serde(default)]
    pub secret_made: i64,
    #[serde(default)]
    pub events: Vec<String>,
    #[serde(default)]
    pub last_sent: i64,
    #[serde(default)]
    pub last_result: String,
    /// SHA-256 fingerprint of the receiver's certificate, as colon hex, or
    /// empty. When set, only that certificate is accepted, in place of the
    /// public certificate authorities, so a receiver with its own
    /// self-signed certificate can be used.
    #[serde(default)]
    pub pin: String,
    /// The owner ticked "send to an address on this gateway or link-local".
    #[serde(default)]
    pub local_ok: bool,
}

#[derive(Serialize, Deserialize, Default)]
struct Saved {
    #[serde(default)]
    dests: Vec<Dest>,
    /// The last version an "update available" message went out for.
    #[serde(default)]
    update_sent: String,
}

#[derive(Serialize, Clone)]
struct Sent {
    seq: u64,
    at: i64,
    to: String,
    what: String,
    /// delivered, retrying, failed or dropped
    result: String,
    tries: u32,
    done_at: i64,
    error: String,
}

struct Job {
    seq: u64,
    dest: String,
    body: String,
    event: String,
    started: Instant,
    due: Instant,
    tries: u32,
}

struct Hub {
    path: String,
    saved: Mutex<Saved>,
    queue: Mutex<VecDeque<Job>>,
    wake: Condvar,
    recent: Mutex<VecDeque<Sent>>,
    seen: Mutex<HashMap<String, i64>>,
    groups: Mutex<HashMap<String, Group>>,
    seq: Mutex<u64>,
}

/// One device's grouped messages in the current window.
#[derive(Default)]
struct Group {
    start: i64,
    more: u32,
    last: String,
}

static HUB: OnceLock<Hub> = OnceLock::new();

fn hub() -> Option<&'static Hub> {
    HUB.get()
}

/// Loads notify.json and starts the sender. Safe to call once at startup.
pub fn start(dir: &str) {
    let path = format!("{dir}/notify.json");
    let saved = std::fs::read_to_string(&path).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
    let h = Hub {
        path,
        saved: Mutex::new(saved),
        queue: Mutex::new(VecDeque::new()),
        wake: Condvar::new(),
        recent: Mutex::new(VecDeque::new()),
        seen: Mutex::new(HashMap::new()),
        groups: Mutex::new(HashMap::new()),
        seq: Mutex::new(0),
    };
    if HUB.set(h).is_ok() {
        std::thread::Builder::new().name("notify".into()).spawn(worker).ok();
        // Sends each group's count once its window is over.
        std::thread::Builder::new().name("notify-groups".into()).spawn(|| loop {
            std::thread::sleep(Duration::from_secs(15));
            let Some(h) = hub() else { return };
            let due = group_flush(&mut lock(&h.groups), now());
            for (ev, device, text) in due {
                send_event(h, &ev, &device, &text, now(), None);
            }
        }).ok();
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn now() -> i64 {
    crate::caplog::now()
}

/// Which event a Capture Log line is, if any.
pub fn classify(kind: &str, text: &str) -> Option<&'static str> {
    match kind {
        "device" if text.starts_with("New device") => Some("new_device"),
        "device" | "alert" => Some("look"),
        "block" => Some("blocked"),
        "audit" => Some("audit"),
        "setting" if text.starts_with("FoilGateway ") && text.contains(" started,") => Some("started"),
        // Sign-ins are their own event, off unless a destination ticks it.
        "setting" if text.contains(" signed in from ") => Some("signins"),
        "setting" => Some("settings"),
        _ => None,
    }
}

/// Called for every new Capture Log line. Never blocks on the network.
#[allow(dead_code)]
pub fn event(kind: &str, device: &str, text: &str) {
    event_at(kind, device, text, None);
}

/// Same as `event`, and when `id` is set the message includes that log line
/// and a link to it.
pub fn event_at(kind: &str, device: &str, text: &str, id: Option<i64>) {
    let Some(h) = hub() else { return };
    let Some(ev) = classify(kind, text) else { return };
    let at = now();
    if GROUPED.contains(&ev) {
        let out = group_step(&mut lock(&h.groups), ev, device, text, at);
        for (ev, device, text) in out {
            let item = if text.contains(" more like this in ") { None } else { id };
            send_event(h, &ev, &device, &text, at, item);
        }
        return;
    }
    {
        let mut seen = lock(&h.seen);
        let key = format!("{ev}|{device}|{text}");
        if seen.get(&key).is_some_and(|t| at - t < SAME_WINDOW) {
            return;
        }
        if seen.len() > 2000 {
            seen.retain(|_, t| at - *t < SAME_WINDOW);
        }
        seen.insert(key, at);
    }
    send_event(h, ev, device, text, at, id);
}

/// Called after an update check finds a newer version. One message per version.
pub fn update_available(version: &str) {
    let Some(h) = hub() else { return };
    {
        let mut s = lock(&h.saved);
        if s.update_sent == version {
            return;
        }
        s.update_sent = version.to_string();
        let _ = save(&h.path, &s);
    }
    send_event(h, "update", "", &format!("FoilGateway {version} is available."), now(), None);
}

fn title(ev: &str) -> &'static str {
    EVENTS.iter().find(|(id, _)| *id == ev).map(|(_, t)| *t).unwrap_or("Test message")
}

type Msg = (String, String, String);

fn group_key(ev: &str, device: &str) -> String {
    format!("{ev}|{device}")
}

fn group_summary(ev: &str, device: &str, g: &Group) -> Msg {
    let n = g.more;
    let text = format!("{n} more like this in 5 minutes. Latest: {}", g.last);
    (ev.to_string(), device.to_string(), text)
}

/// What to send now for one grouped event: the event itself when it opens a
/// window (after the last window's count, if any), else nothing.
fn group_step(groups: &mut HashMap<String, Group>, ev: &str, device: &str, text: &str, at: i64) -> Vec<Msg> {
    let mut out = Vec::new();
    let g = groups.entry(group_key(ev, device)).or_default();
    if g.start > 0 && at - g.start < GROUP_WINDOW {
        g.more += 1;
        g.last = text.to_string();
        return out;
    }
    if g.more > 0 {
        out.push(group_summary(ev, device, g));
    }
    *g = Group { start: at, more: 0, last: String::new() };
    out.push((ev.to_string(), device.to_string(), text.to_string()));
    out
}

/// Counts for windows that are over; quiet groups are forgotten.
fn group_flush(groups: &mut HashMap<String, Group>, at: i64) -> Vec<Msg> {
    let mut out = Vec::new();
    groups.retain(|k, g| {
        if at - g.start < GROUP_WINDOW {
            return true;
        }
        if g.more > 0 {
            let (ev, device) = k.split_once('|').unwrap_or((k.as_str(), ""));
            out.push(group_summary(ev, device, g));
        }
        false
    });
    out
}

fn send_event(h: &Hub, ev: &str, device: &str, text: &str, at: i64, id: Option<i64>) {
    let targets: Vec<(String, String)> = lock(&h.saved).dests.iter().filter(|d| d.events.iter().any(|e| e == ev)).map(|d| (d.id.clone(), d.name.clone())).collect();
    for (dest, name) in targets {
        queue(h, &dest, &name, ev, device, text, at, id);
    }
}

/// A same-site path for the webhook: the log line when we have its id,
/// otherwise the Capture Log filtered to that device and kind.
fn event_link(ev: &str, device: &str, id: Option<i64>) -> String {
    if let Some(id) = id.filter(|n| *n > 0) {
        return format!("/?alert={id}");
    }
    if ev == "update" {
        return "/settings/updates".into();
    }
    let kind = match ev {
        "new_device" => "device",
        "look" => "look",
        "blocked" => "block",
        "audit" => "audit",
        "settings" | "started" | "signins" => "setting",
        _ => "",
    };
    let mut q = Vec::new();
    if !kind.is_empty() {
        q.push(format!("kind={kind}"));
    }
    if !device.is_empty() {
        q.push(format!("q={}", link_query(device)));
    }
    if q.is_empty() {
        "/log".into()
    } else {
        format!("/log?{}", q.join("&"))
    }
}

fn link_query(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn queue(h: &Hub, dest: &str, name: &str, ev: &str, device: &str, text: &str, at: i64, id: Option<i64>) -> u64 {
    let mut body = json!({
        "gateway": "FoilGateway Network",
        "version": env!("CARGO_PKG_VERSION"),
        "event": ev,
        "title": title(ev),
        "text": text,
        "device": device,
        "at": at,
        "link": event_link(ev, device, id),
    });
    if let Some(id) = id.filter(|n| *n > 0) {
        body["id"] = json!(id);
    }
    let body = body.to_string();
    let seq = {
        let mut s = lock(&h.seq);
        *s += 1;
        *s
    };
    let what = if text.is_empty() { title(ev).to_string() } else { format!("{}: {}", title(ev), text) };
    record(h, Sent { seq, at, to: name.into(), what, result: "retrying".into(), tries: 0, done_at: 0, error: String::new() });
    let mut q = lock(&h.queue);
    if q.len() >= QUEUE_MAX {
        if let Some(old) = q.pop_front() {
            finish(h, old.seq, "dropped", old.tries, "Too many messages waiting.");
        }
    }
    let t = Instant::now();
    q.push_back(Job { seq, dest: dest.into(), body, event: ev.into(), started: t, due: t, tries: 0 });
    drop(q);
    h.wake.notify_one();
    seq
}

fn record(h: &Hub, s: Sent) {
    let mut r = lock(&h.recent);
    r.push_front(s);
    r.truncate(RECENT_MAX);
}

fn finish(h: &Hub, seq: u64, result: &str, tries: u32, error: &str) {
    let mut r = lock(&h.recent);
    if let Some(s) = r.iter_mut().find(|s| s.seq == seq) {
        s.result = result.into();
        s.tries = tries;
        s.error = error.chars().take(200).collect();
        if result != "retrying" {
            s.done_at = now();
        }
    }
}

/// The value of the signature header: HMAC-SHA256 of "timestamp.body".
pub fn sign(secret: &str, ts: i64, body: &str) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let tag = hmac::sign(&key, format!("{ts}.{body}").as_bytes());
    format!("sha256={}", tag.as_ref().iter().map(|b| format!("{b:02x}")).collect::<String>())
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .redirects(0)
        .user_agent(concat!("FoilGateway/", env!("CARGO_PKG_VERSION")))
        .build()
}

/// A certificate fingerprint as uppercase colon hex. Accepts hex with or
/// without colons or spaces; empty stays empty.
pub fn norm_pin(pin: &str) -> Result<String, String> {
    let hex: String = pin.chars().filter(|c| !matches!(c, ':' | ' ' | '-')).collect();
    if hex.is_empty() {
        return Ok(String::new());
    }
    if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("A certificate fingerprint is 64 hex characters (SHA-256), with or without colons.".into());
    }
    let up = hex.to_ascii_uppercase();
    Ok(up.as_bytes().chunks(2).map(|c| std::str::from_utf8(c).unwrap_or("")).collect::<Vec<_>>().join(":"))
}

/// The pin to save for an address: refused on an http:// address.
pub fn check_pin(url: &str, pin: &str) -> Result<String, String> {
    let pin = norm_pin(pin)?;
    if !pin.is_empty() && !url.starts_with("https://") {
        return Err("A certificate fingerprint needs an https:// address.".into());
    }
    Ok(pin)
}

fn pin_bytes(pin: &str) -> Vec<u8> {
    pin.split(':').filter_map(|b| u8::from_str_radix(b, 16).ok()).collect()
}

/// Accepts only the certificate whose SHA-256 matches the pin. The
/// handshake signature is still checked with that certificate's key.
#[derive(Debug)]
struct PinVerifier {
    pin: Vec<u8>,
    provider: std::sync::Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::client::danger::ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let got = ring::digest::digest(&ring::digest::SHA256, end_entity.as_ref());
        if !self.pin.is_empty() && got.as_ref() == self.pin.as_slice() {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("certificate fingerprint doesn't match".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// An agent that trusts only the certificate with this fingerprint.
fn pinned_agent(pin: &str) -> Result<ureq::Agent, String> {
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let verifier = PinVerifier { pin: pin_bytes(pin), provider: provider.clone() };
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| "The secure connection couldn't be set up.".to_string())?
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(verifier))
        .with_no_client_auth();
    Ok(ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .redirects(0)
        .user_agent(concat!("FoilGateway/", env!("CARGO_PKG_VERSION")))
        .tls_config(std::sync::Arc::new(cfg))
        .build())
}

fn post(agent: &ureq::Agent, d: &Dest, ev: &str, body: &str) -> Result<(), String> {
    let pinned;
    let agent = if d.pin.is_empty() {
        agent
    } else {
        pinned = pinned_agent(&d.pin)?;
        &pinned
    };
    let ts = now();
    let r = agent
        .post(&d.url)
        .set("Content-Type", "application/json")
        .set("X-FoilGateway-Event", ev)
        .set("X-FoilGateway-Timestamp", &ts.to_string())
        .set("X-FoilGateway-Signature", &sign(&d.secret, ts, body))
        .send_string(body);
    match r {
        Ok(_) => Ok(()),
        Err(ureq::Error::Status(code, _)) => Err(format!("The address answered {code}.")),
        Err(e) if !d.pin.is_empty() && e.to_string().contains("fingerprint") => Err("The address's certificate doesn't match the fingerprint.".into()),
        Err(e) => Err(match e.kind() {
            ureq::ErrorKind::Dns => "The address name couldn't be found.".into(),
            ureq::ErrorKind::ConnectionFailed => "Couldn't connect to the address.".into(),
            ureq::ErrorKind::Io => "The connection failed or timed out.".into(),
            _ => "The message couldn't be sent.".into(),
        }),
    }
}

fn worker() {
    let Some(h) = hub() else { return };
    let agent = agent();
    // Addresses that just failed, and when to try them next. Their other
    // messages wait until then, so one unreachable address costs one
    // connect timeout per retry instead of one per waiting message, and
    // doesn't hold up the others.
    let mut held: HashMap<String, Instant> = HashMap::new();
    loop {
        let job = {
            let mut q = lock(&h.queue);
            loop {
                let t = Instant::now();
                for j in q.iter_mut() {
                    if let Some(&until) = held.get(&j.dest) {
                        j.due = j.due.max(until);
                    }
                }
                if let Some(i) = q.iter().position(|j| j.due <= t) {
                    break q.remove(i);
                }
                let wait = q.iter().map(|j| j.due.saturating_duration_since(t)).min().unwrap_or(Duration::from_secs(3600));
                q = h.wake.wait_timeout(q, wait).map(|(g, _)| g).unwrap_or_else(|e| e.into_inner().0);
            }
        };
        let Some(mut job) = job else { continue };
        let dest = lock(&h.saved).dests.iter().find(|d| d.id == job.dest).cloned();
        let Some(dest) = dest else {
            held.remove(&job.dest);
            finish(h, job.seq, "dropped", job.tries, "The destination was removed.");
            continue;
        };
        job.tries += 1;
        let result = post(&agent, &dest, &job.event, &job.body);
        let ok = result.is_ok();
        let err = result.err().unwrap_or_default();
        let gave_up = !ok && job.started.elapsed().as_secs() >= RETRY_FOR;
        let state = if ok { "delivered" } else if gave_up { "failed" } else { "retrying" };
        finish(h, job.seq, state, job.tries, &err);
        {
            let mut s = lock(&h.saved);
            if let Some(d) = s.dests.iter_mut().find(|d| d.id == job.dest) {
                d.last_sent = now();
                d.last_result = if ok { "delivered".into() } else { state.into() };
            }
        }
        if ok {
            held.remove(&job.dest);
            continue;
        }
        // 5 s, 10 s, 20 s ... up to 2 minutes between tries.
        let wait = (5u64 << job.tries.min(6).saturating_sub(1)).min(120);
        let next = Instant::now() + Duration::from_secs(if gave_up { 5 } else { wait });
        held.insert(job.dest.clone(), next);
        let mut q = lock(&h.queue);
        // The address is down now, so its messages past 10 minutes stop here.
        q.retain(|j| {
            let old = j.dest == job.dest && j.started.elapsed().as_secs() >= RETRY_FOR;
            if old {
                finish(h, j.seq, "failed", j.tries, &err);
            }
            !old
        });
        if !gave_up {
            job.due = next;
            q.push_back(job);
        }
    }
}

fn save(path: &str, s: &Saved) -> Result<(), String> {
    use std::io::Write;
    let tmp = format!("{path}.new");
    let text = serde_json::to_string_pretty(s).map_err(|e| e.to_string())?;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(&tmp).map_err(|e| e.to_string())?;
    f.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
    drop(f);
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())
}

fn random_hex(n: usize) -> Result<String, String> {
    let mut raw = vec![0u8; n];
    getrandom::getrandom(&mut raw).map_err(|e| e.to_string())?;
    Ok(raw.iter().map(|b| format!("{b:02x}")).collect())
}

pub fn check_url(url: &str, local_ok: bool) -> Result<(), String> {
    let rest = url.strip_prefix("http://").or_else(|| url.strip_prefix("https://")).ok_or("The address must start with http:// or https://.")?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host.is_empty() || host.contains('@') || url.len() > 300 || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("That address isn't valid.".into());
    }
    if !local_ok && is_local_only(host) {
        return Err("That address is on the gateway itself or only works on one cable (link-local). Tick \"Send to an address on this gateway\" if you mean it.".into());
    }
    Ok(())
}

/// The gateway itself (localhost, 127.x, ::1, 0.0.0.0) or link-local
/// (169.254.x, fe80::). `host` may carry a port and IPv6 brackets.
fn is_local_only(host: &str) -> bool {
    let name = if let Some(r) = host.strip_prefix('[') { r.split(']').next().unwrap_or("") } else { host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host) };
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    if name == "localhost" || name.ends_with(".localhost") {
        return true;
    }
    match name.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(a)) => a.is_loopback() || a.is_link_local() || a.is_unspecified(),
        Ok(std::net::IpAddr::V6(a)) => {
            a.is_loopback() || a.is_unspecified() || (a.segments()[0] & 0xffc0) == 0xfe80 || a.to_ipv4_mapped().is_some_and(|m| m.is_loopback() || m.is_link_local())
        }
        Err(_) => false,
    }
}

fn check_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.chars().count() > 40 || name.chars().any(|c| c.is_control()) {
        return Err("Give the destination a name of 1 to 40 characters.".into());
    }
    Ok(())
}

/// What the Notifications page shows. Secrets never leave the gateway
/// except once, when they're made.
pub fn view() -> Value {
    let Some(h) = hub() else { return json!({"dests": [], "recent": [], "events": events_json()}) };
    let dests: Vec<Value> = lock(&h.saved)
        .dests
        .iter()
        .map(|d| json!({"id": d.id, "name": d.name, "url": d.url, "events": d.events, "secret_made": d.secret_made, "last_sent": d.last_sent, "last_result": d.last_result, "pin": d.pin, "local_ok": d.local_ok}))
        .collect();
    let recent: Vec<Sent> = lock(&h.recent).iter().cloned().collect();
    json!({"dests": dests, "recent": recent, "events": events_json()})
}

fn events_json() -> Vec<Value> {
    EVENTS.iter().map(|(id, t)| json!({"id": id, "title": t})).collect()
}

/// Changes from the Notifications page. Returns the new view, plus the
/// secret once when one is made, and a log line.
pub fn change(b: &Value) -> Result<(Value, String), String> {
    let h = hub().ok_or("Notifications aren't running.")?;
    let s = |k: &str| b[k].as_str().unwrap_or("").trim().to_string();
    let id = s("id");
    let mut secret = None;
    let line;
    match s("action").as_str() {
        "save" => {
            let name = s("name");
            let url = s("url");
            check_name(&name)?;
            // An address saved before this check came in keeps working when
            // edited without changing it.
            let unchanged = !id.is_empty() && lock(&h.saved).dests.iter().any(|d| d.id == id && d.url == url);
            let local_ok = b["local_ok"].as_bool().unwrap_or(false) || (unchanged && is_local_only(url.split("://").nth(1).unwrap_or("").split(['/', '?', '#']).next().unwrap_or("")));
            check_url(&url, local_ok)?;
            let pin = check_pin(&url, &s("pin"))?;
            let mut events: Vec<String> = Vec::new();
            for e in b["events"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
                let e = e.as_str().unwrap_or("");
                if !EVENTS.iter().any(|(id, _)| *id == e) {
                    return Err("Unknown event.".into());
                }
                if !events.iter().any(|x| x == e) {
                    events.push(e.into());
                }
            }
            let mut st = lock(&h.saved);
            if st.dests.iter().any(|d| d.name.eq_ignore_ascii_case(&name) && d.id != id) {
                return Err(format!("{name} already exists."));
            }
            if id.is_empty() {
                if st.dests.len() >= MAX_DESTS {
                    return Err(format!("You can have up to {MAX_DESTS} destinations."));
                }
                let new_secret = random_hex(32)?;
                st.dests.push(Dest { id: random_hex(8)?, name: name.clone(), url, secret: new_secret.clone(), secret_made: now(), events, pin, local_ok, ..Default::default() });
                secret = Some(new_secret);
                line = format!("added notification destination {name}");
            } else {
                let d = st.dests.iter_mut().find(|d| d.id == id).ok_or("No such destination.")?;
                (d.name, d.url, d.events, d.pin, d.local_ok) = (name.clone(), url, events, pin, local_ok);
                line = format!("changed notification destination {name}");
            }
            save(&h.path, &st)?;
        }
        "remove" => {
            let mut st = lock(&h.saved);
            let name = st.dests.iter().find(|d| d.id == id).map(|d| d.name.clone()).ok_or("No such destination.")?;
            st.dests.retain(|d| d.id != id);
            save(&h.path, &st)?;
            line = format!("removed notification destination {name}");
        }
        "new_secret" => {
            let mut st = lock(&h.saved);
            let d = st.dests.iter_mut().find(|d| d.id == id).ok_or("No such destination.")?;
            let new_secret = random_hex(32)?;
            d.secret = new_secret.clone();
            d.secret_made = now();
            line = format!("made a new signing secret for {}", d.name);
            save(&h.path, &st)?;
            secret = Some(new_secret);
        }
        "test" => {
            let name = lock(&h.saved).dests.iter().find(|d| d.id == id).map(|d| d.name.clone()).ok_or("No such destination.")?;
            queue(h, &id, &name, "test", "", "This is a test message from FoilGateway.", now(), None);
            line = format!("sent a test notification to {name}");
        }
        _ => return Err("Unknown action.".into()),
    }
    let mut v = view();
    if let Some(sec) = secret {
        v["secret"] = json!(sec);
    }
    Ok((v, line))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_matches_known_hmac() {
        // HMAC-SHA256 of "1.{}" with key "key", worked out with openssl.
        let sig = sign("key", 1, "{}");
        assert_eq!(sig, "sha256=1ba6b8171186efc613e8bcc0cbdab2748f24984d7c5a84faa2637afa0e40d224");
        assert_ne!(sig, sign("key", 2, "{}"));
        assert_ne!(sig, sign("other", 1, "{}"));
    }

    #[test]
    fn repeats_for_a_device_go_as_one_message_with_a_count() {
        let mut g = HashMap::new();
        let t = 1_000_000;
        // The first goes at once; the next ones in 5 minutes are only counted.
        assert_eq!(group_step(&mut g, "look", "aa", "port 1", t).len(), 1);
        for i in 2..=5 {
            assert!(group_step(&mut g, "look", "aa", &format!("port {i}"), t + i).is_empty());
        }
        // Another device has its own window.
        assert_eq!(group_step(&mut g, "look", "bb", "port 9", t + 10).len(), 1);
        assert!(group_flush(&mut g, t + 100).is_empty(), "window still open");
        let due = group_flush(&mut g, t + GROUP_WINDOW);
        assert_eq!(due, vec![("look".to_string(), "aa".to_string(), "4 more like this in 5 minutes. Latest: port 5".to_string())]);
        // A new event after the window sends at once again.
        assert_eq!(group_step(&mut g, "look", "aa", "port 6", t + GROUP_WINDOW + 1).len(), 1);
        // If it comes before the flush ran, the count goes first.
        assert!(group_step(&mut g, "look", "aa", "port 7", t + GROUP_WINDOW + 2).is_empty());
        let out = group_step(&mut g, "look", "aa", "port 8", t + 2 * GROUP_WINDOW + 5);
        assert_eq!(out.len(), 2);
        assert!(out[0].2.starts_with("1 more like this") && out[1].2 == "port 8");
    }

    #[test]
    fn sign_ins_are_their_own_event() {
        assert_eq!(classify("setting", "admin signed in from 10.0.0.2."), Some("signins"));
        assert_eq!(classify("setting", "Changed: added 1.2.3.4 to the Black list."), Some("settings"));
    }

    #[test]
    fn events_are_sorted_into_the_right_kind() {
        assert_eq!(classify("device", "New device Pixel at 1.2.3.4"), Some("new_device"));
        assert_eq!(classify("device", "tried tcp 80"), Some("look"));
        assert_eq!(classify("alert", "x"), Some("look"));
        assert_eq!(classify("block", "x"), Some("blocked"));
        assert_eq!(classify("audit", "x"), Some("audit"));
        assert_eq!(classify("setting", "FoilGateway 1.2.0 started, settings page on port 8443."), Some("started"));
        assert_eq!(classify("setting", "tony changed X."), Some("settings"));
        assert_eq!(classify("dhcp", "x"), None);
        assert_eq!(classify("download", "x"), None);
    }

    #[test]
    fn only_web_addresses_are_accepted() {
        assert!(check_url("http://192.168.1.40:8797/foilgateway", false).is_ok());
        assert!(check_url("https://example.com/hook", false).is_ok());
        assert!(check_url("file:///etc/passwd", false).is_err());
        assert!(check_url("http://", false).is_err());
        assert!(check_url("http://user@host/", false).is_err());
        assert!(check_url("http://a b/", false).is_err());
        // The gateway itself and link-local only when ticked (A-30).
        for u in ["http://127.0.0.1:8080/x", "http://localhost/x", "http://[::1]:9/x", "http://169.254.1.1/x", "https://[fe80::1]/x", "http://0.0.0.0/"] {
            assert!(check_url(u, false).is_err(), "{u}");
            assert!(check_url(u, true).is_ok(), "{u}");
        }
        assert!(check_url("http://[2001:db8::1]:8080/x", false).is_ok());
    }

    /// Reads one HTTP request from a listener and answers 200.
    fn take(l: &std::net::TcpListener) -> (HashMap<String, String>, String) {
        use std::io::{BufRead, BufReader, Read, Write};
        let (mut c, _) = l.accept().unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut r = BufReader::new(c.try_clone().unwrap());
        let mut heads = HashMap::new();
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        loop {
            line.clear();
            r.read_line(&mut line).unwrap();
            if line.trim().is_empty() {
                break;
            }
            let (k, v) = line.split_once(':').unwrap();
            heads.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
        let n: usize = heads["content-length"].parse().unwrap();
        let mut body = vec![0; n];
        r.read_exact(&mut body).unwrap();
        c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
        (heads, String::from_utf8(body).unwrap())
    }

    /// Other tests in this run also write log lines, so skip their messages.
    fn take_for(l: &std::net::TcpListener, text: &str) -> (HashMap<String, String>, String) {
        loop {
            let (h, b) = take(l);
            if b.contains(text) {
                return (h, b);
            }
        }
    }

    #[test]
    fn signed_messages_arrive_and_failed_sends_are_retried() {
        let dir = std::env::temp_dir().join(format!("foilgw-notify-{}", crate::auth::token()));
        std::fs::create_dir_all(&dir).unwrap();
        start(dir.to_str().unwrap());
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let (v, _) = change(&json!({"action": "save", "name": "Jarvis", "url": format!("http://127.0.0.1:{port}/hook"), "local_ok": true, "events": ["new_device", "settings"]})).unwrap();
        let secret = v["secret"].as_str().unwrap().to_string();
        assert_eq!(secret.len(), 64);
        let id = v["dests"][0]["id"].as_str().unwrap().to_string();
        assert!(v["dests"][0].get("secret").is_none(), "the secret is only returned once");
        // Editing without changing a local address keeps it; a new local one needs the tick.
        assert!(change(&json!({"action": "save", "id": id, "name": "Jarvis", "url": format!("http://127.0.0.1:{port}/hook"), "events": ["new_device", "settings"]})).is_ok());
        assert!(change(&json!({"action": "save", "id": id, "name": "Jarvis", "url": "http://127.0.0.1:1/other", "events": ["new_device", "settings"]})).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(dir.join("notify.json")).unwrap().permissions().mode() & 0o777, 0o600);
        }
        // Not subscribed: nothing goes out. Subscribed: one signed message.
        event("block", "aa", "stopped");
        event("device", "aa", "New device Pixel at 192.168.1.9.");
        let (h, body) = take_for(&l, "Pixel at 192.168.1.9");
        assert_eq!(h["x-foilgateway-event"], "new_device");
        let ts: i64 = h["x-foilgateway-timestamp"].parse().unwrap();
        assert_eq!(h["x-foilgateway-signature"], sign(&secret, ts, &body));
        let b: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(b["text"], "New device Pixel at 192.168.1.9.");
        // The same event again within a minute is not sent twice.
        event("device", "aa", "New device Pixel at 192.168.1.9.");
        // A failed send is retried: stop listening, send, then listen again.
        let addr = l.local_addr().unwrap();
        drop(l);
        event("setting", "", "tony changed the block list.");
        let end = Instant::now() + Duration::from_secs(5);
        while !view()["recent"].as_array().unwrap().iter().any(|r| r["result"] == "retrying" && r["tries"].as_u64() >= Some(1)) {
            assert!(Instant::now() < end, "first try never failed");
            std::thread::sleep(Duration::from_millis(50));
        }
        let l = std::net::TcpListener::bind(addr).unwrap();
        let (h, _) = take_for(&l, "tony changed the block list.");
        assert_eq!(h["x-foilgateway-event"], "settings");
        let end = Instant::now() + Duration::from_secs(5);
        loop {
            let r = view()["recent"].as_array().unwrap().iter().find(|r| r["what"].as_str().unwrap().contains("tony changed the block list.")).cloned().unwrap();
            if r["result"] == "delivered" {
                assert!(r["tries"].as_u64().unwrap() >= 2);
                break;
            }
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(50));
        }
        // Send Test, a new secret, then remove.
        change(&json!({"action": "test", "id": id})).unwrap();
        let (h, _) = take_for(&l, "This is a test message");
        assert_eq!(h["x-foilgateway-event"], "test");
        let (v, _) = change(&json!({"action": "new_secret", "id": id})).unwrap();
        assert_ne!(v["secret"].as_str().unwrap(), secret);
        assert!(change(&json!({"action": "save", "name": "x", "url": "ftp://a/", "events": []})).is_err());
        change(&json!({"action": "remove", "id": id})).unwrap();
        assert!(view()["dests"].as_array().unwrap().is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A TLS receiver with a fresh self-signed certificate. Returns its
    /// port, the certificate's fingerprint, and the requests it took.
    fn tls_receiver() -> (u16, String, std::sync::Arc<Mutex<Vec<String>>>) {
        use std::io::{Read, Write};
        let c = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let fp = ring::digest::digest(&ring::digest::SHA256, c.cert.der().as_ref());
        let fp: String = fp.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(c.key_pair.serialize_der().into());
        let cfg = std::sync::Arc::new(
            rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions().unwrap().with_no_client_auth()
                .with_single_cert(vec![c.cert.der().clone()], key).unwrap(),
        );
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let got = std::sync::Arc::new(Mutex::new(Vec::new()));
        let g = got.clone();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let (g, cfg) = (g.clone(), cfg.clone());
                std::thread::spawn(move || {
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut t = rustls::StreamOwned::new(rustls::ServerConnection::new(cfg).unwrap(), s);
                    let mut req = Vec::new();
                    let mut b = [0u8; 1];
                    while !req.ends_with(b"\r\n\r\n") {
                        if t.read_exact(&mut b).is_err() { return; }
                        req.push(b[0]);
                    }
                    let head = String::from_utf8_lossy(&req).to_string();
                    let len = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0))).unwrap_or(0);
                    let mut body = vec![0u8; len];
                    if t.read_exact(&mut body).is_err() { return; }
                    lock(&g).push(head + &String::from_utf8_lossy(&body));
                    let _ = t.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    let _ = t.flush();
                    t.conn.send_close_notify();
                    let _ = t.flush();
                });
            }
        });
        (port, fp, got)
    }

    fn dest(port: u16, pin: &str) -> Dest {
        Dest { id: "d1".into(), name: "Jarvis".into(), url: format!("https://127.0.0.1:{port}/foilgateway/hook"), secret: "s".repeat(64), pin: pin.into(), ..Default::default() }
    }

    #[test]
    fn a_pinned_self_signed_receiver_gets_the_signed_message() {
        let (port, fp, got) = tls_receiver();
        let pin = norm_pin(&fp).unwrap();
        post(&agent(), &dest(port, &pin), "test", r#"{"event":"test"}"#).unwrap();
        let req = lock(&got).join("\n");
        assert!(req.starts_with("POST /foilgateway/hook "));
        assert!(req.contains("X-FoilGateway-Event: test"));
        assert!(req.contains("X-FoilGateway-Signature: sha256="));
        assert!(req.ends_with(r#"{"event":"test"}"#));
    }

    #[test]
    fn a_wrong_pin_is_refused_and_nothing_is_sent() {
        let (port, fp, got) = tls_receiver();
        let mut wrong = fp.into_bytes();
        wrong[0] = if wrong[0] == b'0' { b'1' } else { b'0' };
        let pin = norm_pin(std::str::from_utf8(&wrong).unwrap()).unwrap();
        let e = post(&agent(), &dest(port, &pin), "test", "{}").unwrap_err();
        assert_eq!(e, "The address's certificate doesn't match the fingerprint.");
        assert!(lock(&got).is_empty());
    }

    #[test]
    fn without_a_pin_a_self_signed_receiver_is_refused() {
        let (port, _, got) = tls_receiver();
        assert!(post(&agent(), &dest(port, ""), "test", "{}").is_err());
        assert!(lock(&got).is_empty());
    }

    #[test]
    fn pins_are_normalized_and_need_https() {
        let hex = "ab".repeat(32);
        let want = vec!["AB"; 32].join(":");
        assert_eq!(norm_pin(&hex).unwrap(), want);
        assert_eq!(norm_pin(&want.to_lowercase()).unwrap(), want);
        assert_eq!(norm_pin(" ").unwrap(), "");
        assert!(norm_pin("abc").is_err());
        assert!(norm_pin(&"zz".repeat(32)).is_err());
        assert_eq!(check_pin("https://192.168.1.20:8798/foilgateway/hook", &hex).unwrap(), want);
        assert!(check_pin("http://192.168.1.20:8797/foilgateway/hook", &hex).is_err());
        assert_eq!(check_pin("http://192.168.1.20:8797/x", "").unwrap(), "");
    }

    #[test]
    fn a_1_2_0_notify_file_still_loads() {
        let old = r#"{"dests":[{"id":"a1","name":"Jarvis","url":"http://192.168.1.20:8797/foilgateway/hook","secret":"x","secret_made":1,"events":["look"],"last_sent":0,"last_result":""}],"update_sent":""}"#;
        let s: Saved = serde_json::from_str(old).unwrap();
        assert_eq!(s.dests[0].pin, "");
        assert_eq!(s.dests[0].events, vec!["look".to_string()]);
    }

    /// Sends one signed test message with this build's notify code to a
    /// real receiver. Run by hand: FG_E2E_URL, FG_E2E_PIN and
    /// FG_E2E_SECRET_FILE (the secret is read from the file, never printed).
    #[test]
    #[ignore]
    fn e2e_send_test_message() {
        let url = std::env::var("FG_E2E_URL").unwrap();
        let pin = check_pin(&url, &std::env::var("FG_E2E_PIN").unwrap()).unwrap();
        let secret = std::fs::read_to_string(std::env::var("FG_E2E_SECRET_FILE").unwrap()).unwrap().trim().to_string();
        let d = Dest { id: "e2e".into(), name: "Jarvis".into(), url, secret, pin, ..Default::default() };
        let body = json!({"gateway": "FoilGateway", "version": env!("CARGO_PKG_VERSION"), "event": "test", "title": "Test", "text": "This is a test message from FoilGateway.", "device": "", "at": now()}).to_string();
        let r = post(&agent(), &d, "test", &body);
        println!("e2e delivery: {r:?}");
        r.unwrap();
    }
}
