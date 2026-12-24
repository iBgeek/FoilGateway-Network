use crate::lists;
use crate::locks::mutex;
use crate::release;
use ring::digest::SHA256;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CHECK_SECS: u64 = 60 * 60;
const DOWNLOAD_CAP: u64 = 200 * 1024 * 1024;
pub const UPDATE_KEEP_SECS: u64 = 600;
const UPDATE_UNIT: &str = "foilgw-update-rollback";

pub fn repo_url() -> &'static str {
    option_env!("CARGO_PKG_REPOSITORY").unwrap_or("")
}

pub fn repo_slug() -> Option<&'static str> {
    let u = repo_url();
    let rest = u.strip_prefix("https://github.com/").or_else(|| u.strip_prefix("http://github.com/"))?;
    let rest = rest.trim_end_matches('/').trim_end_matches(".git");
    if rest.split('/').count() >= 2 {
        Some(rest)
    } else {
        None
    }
}

pub fn latest_api_url() -> Result<String, String> {
    let slug = repo_slug().ok_or("No GitHub repository is set in this build.")?;
    Ok(format!("https://api.github.com/repos/{slug}/releases/latest"))
}

pub fn releases_api_url() -> Result<String, String> {
    let slug = repo_slug().ok_or("No GitHub repository is set in this build.")?;
    Ok(format!("https://api.github.com/repos/{slug}/releases?per_page=10"))
}

pub fn arch_asset() -> Result<&'static str, String> {
    match std::env::consts::ARCH {
        "x86_64" => Ok("foilgw-x86_64"),
        "riscv64" => Ok("foilgw-riscv64"),
        other => Err(format!("This CPU ({other}) has no release asset.")),
    }
}

pub fn compare_versions(a: &str, b: &str) -> i32 {
    let parse = |s: &str| -> Vec<u64> {
        s.trim().trim_start_matches('v').split(|c| c == '.' || c == '-' || c == '+').filter_map(|p| {
            let digits: String = p.chars().take_while(|c| c.is_ascii_digit()).collect();
            if digits.is_empty() { None } else { digits.parse().ok() }
        }).collect()
    };
    let aa = parse(a);
    let bb = parse(b);
    let n = aa.len().max(bb.len());
    for i in 0..n {
        let x = aa.get(i).copied().unwrap_or(0);
        let y = bb.get(i).copied().unwrap_or(0);
        if x < y { return -1; }
        if x > y { return 1; }
    }
    0
}

pub fn parse_sha256sums(text: &str) -> Result<std::collections::BTreeMap<String, String>, String> {
    let mut out = std::collections::BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') { continue; }
        let (hash, name) = if let Some((h, n)) = line.split_once("  ") {
            (h.trim(), n.trim())
        } else if let Some((h, n)) = line.split_once(" *") {
            (h.trim(), n.trim())
        } else if let Some((h, n)) = line.split_once('\t') {
            (h.trim(), n.trim())
        } else {
            continue;
        };
        if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!("SHA256SUMS has a bad hash for {name}."));
        }
        let name = name.rsplit('/').next().unwrap_or(name);
        out.insert(name.to_string(), hash.to_ascii_lowercase());
    }
    if out.is_empty() {
        return Err("SHA256SUMS was empty or unreadable.".into());
    }
    Ok(out)
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut f = fs::File::open(path).map_err(|e| format!("Couldn't open {}: {e}", path.display()))?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut ctx = ring::digest::Context::new(&SHA256);
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("Couldn't read {}: {e}", path.display()))?;
        if n == 0 { break; }
        ctx.update(&buf[..n]);
    }
    Ok(ctx.finish().as_ref().iter().map(|b| format!("{b:02x}")).collect())
}

pub fn verify_file(path: &Path, expected_hex: &str) -> Result<(), String> {
    let got = sha256_file(path)?;
    if got != expected_hex.to_ascii_lowercase() {
        return Err(format!(
            "Checksum mismatch for {}: the file does not match SHA256SUMS.",
            path.file_name().and_then(|s| s.to_str()).unwrap_or("asset")
        ));
    }
    Ok(())
}

const RELEASE_PUB_PEM: &str = include_str!(concat!(env!("OUT_DIR"), "/release-signing.pub"));

const ED25519_SPKI_PREFIX: [u8; 12] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];

pub fn parse_public_key_pem(pem: &str) -> Result<[u8; 32], String> {
    let item = rustls_pemfile::read_one_from_slice(pem.as_bytes())
        .map_err(|_| "The release signing key is not valid PEM.".to_string())?;
    let Some((rustls_pemfile::Item::SubjectPublicKeyInfo(spki), _)) = item else {
        return Err("The release signing key is not a PEM public key.".into());
    };
    let der = spki.as_ref();
    if der.len() != 44 || der[..12] != ED25519_SPKI_PREFIX {
        return Err("The release signing key is not an Ed25519 key.".into());
    }
    let mut k = [0u8; 32];
    k.copy_from_slice(&der[12..]);
    Ok(k)
}

pub fn has_valid_release_pubkey() -> bool {
    release_key().is_ok()
}

pub(crate) fn check_not_downgrade(current: &str, target: &str, allow_downgrade: bool) -> Result<(), String> {
    if allow_downgrade {
        return Ok(());
    }
    if compare_versions(current, target) >= 0 {
        return Err(format!("Refused to install version {target} over newer or equal version {current}. Use Rollback to return to a previous version."));
    }
    Ok(())
}

fn iso_utc(secs: i64) -> String {
    if secs <= 0 {
        return String::new();
    }
    time::OffsetDateTime::from_unix_timestamp(secs)
        .map(|d| format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", d.year(), d.month() as u8, d.day(), d.hour(), d.minute(), d.second()))
        .unwrap_or_default()
}

pub fn release_key() -> Result<[u8; 32], String> {
    if RELEASE_PUB_PEM.trim().is_empty() {
        return Err("This copy of FoilGateway was built without the publisher's signing key, so it cannot prove an update is genuine. Nothing was installed. Install the update with the install command instead (Help → Settings → Updates).".into());
    }
    parse_public_key_pem(RELEASE_PUB_PEM)
}

pub fn verify_sums_signature(sums: &[u8], sig: &[u8], key: &[u8; 32]) -> Result<(), String> {
    if sig.len() != 64 {
        return Err("SHA256SUMS.sig is not a valid signature. The update was not installed.".into());
    }
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key)
        .verify(sums, sig)
        .map_err(|_| "The update's signature does not match the publisher's key, so it may have been tampered with. It was not installed.".to_string())
}

pub fn verify_release_files(sums: &Path, sig: &Path) -> Result<(), String> {
    let key = release_key()?;
    let s = fs::read(sums).map_err(|e| format!("Couldn't read {}: {e}", sums.display()))?;
    let g = fs::read(sig).map_err(|e| format!("Couldn't read {}: {e}", sig.display()))?;
    verify_sums_signature(&s, &g, &key)
}

pub fn asset_url(assets: &[Value], name: &str) -> Result<String, String> {
    for a in assets {
        if a["name"].as_str() == Some(name) {
            if let Some(u) = a["browser_download_url"].as_str() {
                return Ok(u.to_string());
            }
        }
    }
    Err(format!("Release has no asset named {name}."))
}

const RECENT_NOTES_LIMIT: usize = 3;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseNote {
    pub version: String,
    #[serde(default)]
    pub published_at: String,
    #[serde(default)]
    pub notes: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CheckState {
    pub last_checked: i64,
    pub latest: String,
    pub current: String,
    pub newer: bool,
    pub published_at: String,
    pub notes: String,
    #[serde(default)]
    pub recent_notes: Vec<ReleaseNote>,
    pub html_url: String,
    pub bin_url: String,
    pub web_url: String,
    pub sums_url: String,
    #[serde(default)]
    pub sig_url: String,
    pub error: String,
    #[serde(default)]
    pub error_at: i64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Progress {
    pub phase: String,
    pub detail: String,
    pub error: String,
    pub busy: bool,
}

static STATE: OnceLock<Mutex<CheckState>> = OnceLock::new();
static PROGRESS: OnceLock<Mutex<Progress>> = OnceLock::new();
static BUSY: AtomicBool = AtomicBool::new(false);

fn state() -> &'static Mutex<CheckState> {
    STATE.get_or_init(|| Mutex::new(CheckState { current: release::VERSION.into(), ..Default::default() }))
}
fn progress() -> &'static Mutex<Progress> {
    PROGRESS.get_or_init(|| Mutex::new(Progress { phase: "Idle".into(), ..Default::default() }))
}

struct Op {
    keep: bool,
}
impl Op {
    fn begin() -> Result<Op, String> {
        BUSY.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| Op { keep: false })
            .map_err(|_| "An update check or install is already running. Try again in a moment.".to_string())
    }
    fn keep(mut self) {
        self.keep = true;
    }
}
impl Drop for Op {
    fn drop(&mut self) {
        if self.keep {
            return;
        }
        {
            let mut p = mutex(&progress());
            if p.busy {
                p.busy = false;
                if p.phase != "Failed" {
                    p.phase = "Idle".into();
                }
            }
        }
        BUSY.store(false, Ordering::Release);
    }
}

pub struct RollbackSlot(#[allow(dead_code)] Op);
pub fn begin_rollback() -> Result<RollbackSlot, String> {
    Op::begin().map(RollbackSlot)
}

fn state_path(dir: &str) -> PathBuf {
    PathBuf::from(dir).join("update-check.json")
}
fn pending_path(dir: &str) -> PathBuf {
    PathBuf::from(dir).join("update-pending.json")
}

pub fn load_state(dir: &str) {
    let path = state_path(dir);
    if let Ok(text) = fs::read_to_string(&path) {
        if let Ok(mut s) = serde_json::from_str::<CheckState>(&text) {
            s.current = release::VERSION.into();
            s.newer = compare_versions(release::VERSION, &s.latest) < 0;
            *mutex(&state()) = s;
        }
    }
}

fn save_state(dir: &str, s: &CheckState) {
    let _ = crate::safefile::write(&state_path(dir).to_string_lossy(), serde_json::to_string_pretty(s).unwrap_or_default().as_bytes(), false, false);
}

fn set_progress(phase: impl Into<String>, detail: impl Into<String>, error: impl Into<String>, busy: bool) {
    let mut p = mutex(&progress());
    p.phase = phase.into();
    p.detail = detail.into();
    p.error = error.into();
    p.busy = busy;
}

pub fn progress_json() -> Value {
    let p = mutex(&progress()).clone();
    serde_json::to_value(p).unwrap_or(Value::Null)
}

pub fn available() -> Option<String> {
    let s = mutex(&state());
    s.newer.then(|| s.latest.clone())
}

fn builtin_recent_notes() -> Vec<ReleaseNote> {
    vec![
        ReleaseNote {
            version: "3.0.0".into(),
            published_at: "2026-12-24T00:00:00Z".into(),
            notes: "New: Redesigned UI.\nNew: Live per-category Telemetry Breakdown cards showing each blocked device, domain, port, and plain-language reason.\nNew: Automatic Dual-WAN failover with continuous health checks, automatic failback, and manual WAN switching.\nNew: Quick Find (Ctrl+K) to jump to any page, device, or setting from anywhere in the interface.\nNew: One-click Self-Heal and System Health Report to check and repair common gateway issues automatically.\nNew: Rotating Auto-Snapshots that save up to 10 automatic configuration restore points with one-click restore.\nNew: Passphrase-encrypted backup and restore for exported gateway settings.\nNew: Live streaming updates for real-time status, alerts, and logs without refreshing the page.\nNew: Pre-install self-test and faster automatic rollback protection during software updates.\nBug Fix: Fixed a subnet calculation crash on certain router network masks.\nBug Fix: Fixed log databases not flushing cleanly on restart or power-off.\nBug Fix: Fixed potential config file corruption if power is lost while saving settings.\nBug Fix: Fixed missing CSRF protection on non-POST API requests.\nBug Fix: Fixed update extraction to unpack release archives safely without external archive tools.\nBug Fix: Reduced memory and CPU usage by replacing background shell helper calls with native system checks.".into(),
        },
        ReleaseNote {
            version: "2.0.2".into(),
            published_at: "2026-12-18T00:00:00Z".into(),
            notes: "improved kernel handling.".into(),
        },
        ReleaseNote {
            version: "2.0.1".into(),
            published_at: "2026-12-18T00:00:00Z".into(),
            notes: "Fixed QoS kernel fallback, MAC-VLAN probe, DNS focus, and hardware compatibility.".into(),
        },
    ]
}

pub(crate) fn ensure_three_notes(mut notes: Vec<ReleaseNote>) -> Vec<ReleaseNote> {
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    notes.retain(|r| !r.version.is_empty() && seen.insert(r.version.clone()));
    for fallback in builtin_recent_notes() {
        if notes.len() >= RECENT_NOTES_LIMIT {
            break;
        }
        if seen.insert(fallback.version.clone()) {
            notes.push(fallback);
        }
    }
    notes.truncate(RECENT_NOTES_LIMIT);
    notes
}

pub fn status_json(dir: &str) -> Value {
    let s = mutex(&state()).clone();
    let prev = release::previous();
    let pending = read_pending(dir);
    let mut seed = s.recent_notes.clone();
    if seed.is_empty() && !s.latest.is_empty() {
        seed.push(ReleaseNote {
            version: s.latest.clone(),
            published_at: s.published_at.clone(),
            notes: s.notes.clone(),
        });
    }
    let recent_notes = ensure_three_notes(seed);
    let check_ok = s.error.is_empty() && s.last_checked > 0;
    serde_json::json!({
        "current": release::VERSION,
        "latest": s.latest,
        "newer": s.newer,
        "check_ok": check_ok,
        "published_at": s.published_at,
        "notes": s.notes,
        "recent_notes": recent_notes,
        "html_url": s.html_url,
        "last_checked": s.last_checked,
        "last_checked_at": s.last_checked,
        "last_checked_iso": iso_utc(s.last_checked),
        "error": s.error,
        "error_at": s.error_at,
        "error_at_iso": iso_utc(s.error_at),
        "repo": repo_url(),
        "arch_asset": arch_asset().unwrap_or(""),
        "previous": prev.as_ref().map(|k| k.version.clone()),
        "pending": pending,
        "progress": progress_json(),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingUpdate {
    pub from: String,
    pub to: String,
    pub deadline: i64,
    #[serde(default)]
    pub timer: bool,
}

pub fn read_pending(dir: &str) -> Option<PendingUpdate> {
    let text = fs::read_to_string(pending_path(dir)).ok()?;
    serde_json::from_str(&text).ok()
}

pub fn take_pending(dir: &str) -> Option<PendingUpdate> {
    let p = read_pending(dir);
    if fs::remove_file(pending_path(dir)).is_ok() { p } else { None }
}

fn watchdog_bin(dir: &str) -> PathBuf {
    PathBuf::from(dir).join("foilgw-update-watchdog")
}

fn systemctl(args: &[&str]) {
    let _ = std::process::Command::new("systemctl").args(args).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
}

fn stop_timer() {
    let timer = format!("{UPDATE_UNIT}.timer");
    systemctl(&["stop", &timer]);
    systemctl(&["reset-failed", &timer, &format!("{UPDATE_UNIT}.service")]);
}

fn arm_timer(dir: &str) -> Result<bool, String> {
    stop_timer();
    let me = std::env::current_exe().map_err(|e| format!("Could not find the running program: {e}"))?;
    let copy = watchdog_bin(dir);
    let _ = fs::remove_file(&copy);
    fs::copy(&me, &copy).map_err(|e| format!("Could not keep a copy of the running version for the rollback timer: {e}"))?;
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&copy, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    }
    let mut cmd = std::process::Command::new("systemd-run");
    cmd.args(["--unit", UPDATE_UNIT, &format!("--on-active={UPDATE_KEEP_SECS}"), &format!("--setenv=FOILGW_STATE={dir}")]);
    for var in ["FOILGW_LIB", "FOILGW_BIN", "FOILGW_WEB", "FOILGW_CONF"] {
        if let Ok(v) = std::env::var(var) {
            cmd.arg(format!("--setenv={var}={v}"));
        }
    }
    cmd.arg(&copy).arg("update-watchdog");
    Ok(cmd.stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status().map(|s| s.success()).unwrap_or(false))
}

pub fn watchdog_fire(dir: &str) -> Result<String, String> {
    let Some(p) = take_pending(dir) else {
        return Ok("The update was kept; nothing to undo.".into());
    };
    let m = release::rollback()?;
    systemctl(&["reset-failed", "foilgw"]);
    systemctl(&["restart", "foilgw"]);
    Ok(format!("Nobody signed in within {} minutes of the update to {}, so {} was put back. {m}", UPDATE_KEEP_SECS / 60, p.to, p.from))
}

pub fn write_pending(dir: &str, from: &str, to: &str, keep_secs: u64, timer: bool) -> Result<(), String> {
    let now = unix_now();
    let p = PendingUpdate { from: from.into(), to: to.into(), deadline: now + keep_secs as i64, timer };
    let text = serde_json::to_string_pretty(&p).map_err(|e| e.to_string())?;
    crate::safefile::write(&pending_path(dir).to_string_lossy(), text.as_bytes(), false, false).map_err(|e| e.to_string())
}

fn unix_now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64
}

#[derive(Debug)]
pub struct CheckError {
    pub message: String,
    pub retry_after: Option<u64>,
}
impl From<String> for CheckError {
    fn from(message: String) -> Self {
        CheckError { message, retry_after: None }
    }
}

const CHECK_CONNECT: Duration = Duration::from_secs(5);
const CHECK_TOTAL: Duration = Duration::from_secs(20);
#[cfg(test)]
static TEST_TIMEOUT: Mutex<Option<Duration>> = Mutex::new(None);
#[cfg(test)]
pub(crate) fn set_test_timeout(d: Duration) {
    *mutex(&TEST_TIMEOUT) = Some(d);
}
fn check_total() -> Duration {
    #[cfg(test)]
    if let Some(d) = *mutex(&TEST_TIMEOUT) {
        return d;
    }
    CHECK_TOTAL
}
fn check_agent() -> ureq::AgentBuilder {
    ureq::AgentBuilder::new()
        .timeout_connect(CHECK_CONNECT)
        .timeout(check_total())
        .user_agent(concat!("FoilGateway/", env!("CARGO_PKG_VERSION")))
}
#[cfg(test)]
static TEST_API: Mutex<Option<(String, Vec<u8>)>> = Mutex::new(None);
#[cfg(test)]
pub(crate) fn set_test_api(url: String, ca_der: Vec<u8>) {
    *mutex(&TEST_API) = Some((url, ca_der));
}

fn local_feed() -> Option<String> {
    let f = std::env::var("FOILGW_UPDATE_FEED").ok()?;
    loopback_http(&f).then_some(f)
}

fn loopback_http(u: &str) -> bool {
    let Some(rest) = u.strip_prefix("http://127.0.0.1") else { return false };
    let (port, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let port_ok = port.is_empty() || (port.len() > 1 && port.starts_with(':') && port[1..].chars().all(|c| c.is_ascii_digit()));
    port_ok && !u.contains('@') && !path.contains('\\') && !u.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn api_client() -> Result<(String, ureq::Agent), String> {
    if let Some(feed) = local_feed() {
        return Ok((feed, check_agent().build()));
    }
    #[cfg(test)]
    if let Some((url, ca)) = mutex(&TEST_API).clone() {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(rustls::pki_types::CertificateDer::from(ca)).map_err(|e| e.to_string())?;
        let cfg = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let agent = check_agent().tls_config(std::sync::Arc::new(cfg)).build();
        return Ok((url, agent));
    }
    Ok((releases_api_url()?, check_agent().build()))
}

fn wait_hint(resp: &ureq::Response) -> Option<u64> {
    if let Some(s) = resp.header("retry-after").and_then(|v| retry_after_secs(v, unix_now())) {
        return Some(s);
    }
    if resp.header("x-ratelimit-remaining").map(str::trim) == Some("0") {
        let reset = resp.header("x-ratelimit-reset")?.trim().parse::<i64>().ok()?;
        return Some(reset.saturating_sub(unix_now()).max(0) as u64);
    }
    None
}

pub(crate) fn retry_after_secs(v: &str, now: i64) -> Option<u64> {
    let v = v.trim();
    if let Ok(s) = v.parse::<u64>() {
        return Some(s);
    }
    let p: Vec<&str> = v.split(' ').collect();
    if p.len() != 6 || p[5] != "GMT" || !p[0].ends_with(',') {
        return None;
    }
    let d: i64 = p[1].parse().ok().filter(|_| p[1].len() == 2)?;
    let m = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"].iter().position(|x| *x == p[2])? as i64 + 1;
    let y: i64 = p[3].parse().ok().filter(|_| p[3].len() == 4)?;
    let t: Vec<i64> = p[4].split(':').map(|x| x.parse().ok()).collect::<Option<_>>()?;
    if t.len() != 3 || !(1..=31).contains(&d) || t[0] > 23 || t[1] > 59 || t[2] > 60 {
        return None;
    }
    let at = days_from_civil(y, m, d) * 86400 + t[0] * 3600 + t[1] * 60 + t[2];
    Some(at.saturating_sub(now).max(0) as u64)
}
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468
}
#[cfg(test)]
fn civil(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

fn fetch_latest() -> Result<CheckState, CheckError> {
    let (url, agent) = api_client()?;
    let resp = match agent
        .get(&url)
        .set("Accept", "application/vnd.github+json")
        .set("X-GitHub-Api-Version", "2022-11-28")
        .call()
    {
        Ok(r) => r,
        Err(ureq::Error::Status(code, r)) => {
            let retry_after = wait_hint(&r);
            let mut body = String::new();
            let _ = r.into_reader().take(64_000).read_to_string(&mut body);
            let msg = serde_json::from_str::<Value>(&body).ok().and_then(|v| v["message"].as_str().map(String::from));
            let message = match (code, msg) {
                (404, _) => "No release was found for this repository yet.".into(),
                (_, Some(m)) => format!("GitHub said: {m}"),
                (c, None) => format!("GitHub answered with status {c}."),
            };
            return Err(CheckError { message, retry_after });
        }
        Err(e) => return Err(format!("Could not reach GitHub Releases: {e}").into()),
    };
    let mut body = String::new();
    resp.into_reader().take(2_000_000).read_to_string(&mut body).map_err(|e| format!("Could not read the release reply: {e}"))?;
    let parsed: Value = serde_json::from_str(&body).map_err(|_| "GitHub's reply was not valid JSON.".to_string())?;
    if let Some(msg) = parsed["message"].as_str() {
        return Err(format!("GitHub said: {msg}").into());
    }
    let (v, recent_notes) = if let Some(arr) = parsed.as_array() {
        let mut latest_val: Option<&Value> = None;
        let mut notes_out = Vec::new();
        for item in arr {
            if item["draft"].as_bool() == Some(true) || item["prerelease"].as_bool() == Some(true) {
                continue;
            }
            let tag = item["tag_name"].as_str().unwrap_or("").trim().trim_start_matches('v').to_string();
            if tag.is_empty() || !tag.split('.').all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())) {
                continue;
            }
            if latest_val.is_none() {
                latest_val = Some(item);
            }
            if notes_out.len() < RECENT_NOTES_LIMIT && !notes_out.iter().any(|r: &ReleaseNote| r.version == tag) {
                notes_out.push(ReleaseNote {
                    version: tag,
                    published_at: item["published_at"].as_str().unwrap_or("").to_string(),
                    notes: item["body"].as_str().unwrap_or("").trim().to_string(),
                });
            }
        }
        let first = latest_val.ok_or_else(|| CheckError::from("No release was found for this repository yet.".to_string()))?;
        (first.clone(), notes_out)
    } else {
        (parsed, Vec::new())
    };
    let tag = v["tag_name"].as_str().unwrap_or("").trim().trim_start_matches('v').to_string();
    if tag.is_empty() || !tag.split('.').all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())) {
        return Err(String::from("Release has no valid version tag.").into());
    }
    let assets = v["assets"].as_array().cloned().unwrap_or_default();
    let bin_name = arch_asset()?;
    let bin_url = asset_url(&assets, bin_name)?;
    let web_url = asset_url(&assets, "foilgw-web.tar.gz")?;
    let sums_url = asset_url(&assets, "SHA256SUMS")?;
    let sig_url = asset_url(&assets, "SHA256SUMS.sig").unwrap_or_default();
    if local_feed().is_some() && ![&bin_url, &web_url, &sums_url].iter().all(|u| loopback_http(u)) || local_feed().is_some() && !sig_url.is_empty() && !loopback_http(&sig_url) {
        return Err(String::from("A local test feed may only point at http://127.0.0.1.").into());
    }
    let published_at = v["published_at"].as_str().unwrap_or("").to_string();
    let notes = v["body"].as_str().unwrap_or("").to_string();
    let recent_notes = if recent_notes.is_empty() {
        vec![ReleaseNote {
            version: tag.clone(),
            published_at: published_at.clone(),
            notes: notes.trim().to_string(),
        }]
    } else {
        recent_notes
    };
    Ok(CheckState {
        last_checked: unix_now(),
        newer: compare_versions(release::VERSION, &tag) < 0,
        latest: tag,
        current: release::VERSION.into(),
        published_at,
        notes,
        recent_notes,
        html_url: v["html_url"].as_str().unwrap_or("").to_string(),
        bin_url,
        web_url,
        sums_url,
        sig_url,
        error: String::new(),
        error_at: 0,
    })
}

pub fn parse_recent_notes(body: &str, limit: usize) -> Result<Vec<ReleaseNote>, String> {
    let items: Vec<Value> = serde_json::from_str(body).map_err(|_| "GitHub's release list was not valid JSON.".to_string())?;
    let mut out = Vec::new();
    for item in items {
        if item["draft"].as_bool() == Some(true) || item["prerelease"].as_bool() == Some(true) {
            continue;
        }
        let tag = item["tag_name"].as_str().unwrap_or("").trim().trim_start_matches('v').to_string();
        if tag.is_empty() || !tag.split('.').all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())) {
            continue;
        }
        if out.iter().any(|r: &ReleaseNote| r.version == tag) {
            continue;
        }
        out.push(ReleaseNote {
            version: tag,
            published_at: item["published_at"].as_str().unwrap_or("").to_string(),
            notes: item["body"].as_str().unwrap_or("").trim().to_string(),
        });
        if out.len() >= limit {
            break;
        }
    }
    Ok(out)
}

pub fn check_now(dir: &str) -> Result<CheckState, String> {
    check_once(dir).map_err(|e| e.message)
}

fn check_once(dir: &str) -> Result<CheckState, CheckError> {
    let _op = Op::begin()?;
    set_progress("Checking", "Asking GitHub for the latest release…", "", true);
    match fetch_latest() {
        Ok(s) => {
            save_state(dir, &s);
            *mutex(&state()) = s.clone();
            if s.newer {
                crate::notify::update_available(&s.latest);
            }
            set_progress("Idle", if s.newer { format!("Version {} is available.", s.latest) } else { String::from("You are on the latest version.") }, "", false);
            Ok(s)
        }
        Err(e) => {
            let mut s = mutex(&state());
            s.error = e.message.clone();
            s.error_at = unix_now();
            save_state(dir, &s);
            drop(s);
            set_progress("Failed", "", e.message.clone(), false);
            Err(e)
        }
    }
}

const ASSET_MAX_REDIRECTS: usize = 5;

fn asset_agent() -> ureq::Agent {
    ureq::AgentBuilder::new().timeout_connect(std::time::Duration::from_secs(15)).timeout(std::time::Duration::from_secs(600)).redirects(0).user_agent(concat!("FoilGateway/", env!("CARGO_PKG_VERSION"))).build()
}

fn split_url(url: &str) -> Option<(&str, &str, &str)> {
    let i = url.find("://")?;
    let scheme = &url[..i];
    let rest = &url[i + 3..];
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    Some((scheme, &rest[..end], &rest[end..]))
}

fn host_allowed(url: &str) -> Result<(), String> {
    if url.chars().any(|c| c.is_whitespace() || c.is_control() || c == '\\') {
        return Err(format!("The update download address {url} is not valid."));
    }
    let Some((scheme, authority, _)) = split_url(url) else {
        return Err(format!("The update download address {url} is not valid."));
    };
    if authority.contains('@') || authority.is_empty() {
        return Err(format!("The update download address {url} is not valid."));
    }
    let host = authority.split(':').next().unwrap_or("").to_ascii_lowercase();
    if local_feed().is_some() && loopback_http(url) {
        return Ok(());
    }
    #[cfg(test)]
    if loopback_http(url) {
        return Ok(());
    }
    if !scheme.eq_ignore_ascii_case("https") {
        return Err(format!("The update download {url} is not HTTPS, so it was refused."));
    }
    let ok = host == "github.com" || host == "api.github.com" || (host.ends_with(".github.com") && host.len() > ".github.com".len()) || (host.ends_with(".githubusercontent.com") && host.len() > ".githubusercontent.com".len());
    if !ok {
        return Err(format!("The update download was sent to {host}, which is not a GitHub release server, so it was refused."));
    }
    Ok(())
}

fn resolve_location(current: &str, location: &str) -> Result<String, String> {
    let location = location.trim();
    if location.is_empty() {
        return Err("GitHub sent a redirect with no address.".into());
    }
    if location.contains("://") {
        return Ok(location.to_string());
    }
    let Some((scheme, authority, path)) = split_url(current) else {
        return Err(format!("The update download address {current} is not valid."));
    };
    if let Some(rest) = location.strip_prefix("//") {
        return Ok(format!("{scheme}://{rest}"));
    }
    if location.starts_with('/') {
        return Ok(format!("{scheme}://{authority}{location}"));
    }
    let base = path.split(['?', '#']).next().unwrap_or("");
    let dir = match base.rfind('/') {
        Some(i) => &base[..=i],
        None => "/",
    };
    Ok(format!("{scheme}://{authority}{dir}{location}"))
}

pub fn download_asset_to(url: &str, path: &Path, cap: u64, on: &dyn Fn(u64, u64)) -> Result<u64, String> {
    let agent = asset_agent();
    let mut current = url.to_string();
    let mut hops = 0usize;
    let resp = loop {
        host_allowed(&current)?;
        let got = agent.get(&current).call();
        let resp = match got {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(e) => return Err(lists::failed(&current, e)),
        };
        let status = resp.status();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            hops += 1;
            if hops > ASSET_MAX_REDIRECTS {
                return Err("The update download was redirected too many times, so it was stopped.".into());
            }
            let loc = resp.header("location").ok_or("GitHub sent a redirect with no address.")?.to_string();
            let next = resolve_location(&current, &loc)?;
            host_allowed(&next)?;
            current = next;
            continue;
        }
        if !(200..300).contains(&status) {
            return Err(format!("download failed: the server answered {status}"));
        }
        break resp;
    };
    let total = resp.header("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
    let mut r = resp.into_reader();
    let tmp = path.with_extension("part");
    let mut f = fs::File::create(&tmp).map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut done = 0u64;
    loop {
        let n = r.read(&mut buf).map_err(|e| format!("download cut off: {e}"))?;
        if n == 0 {
            break;
        }
        done += n as u64;
        if done > cap {
            drop(f);
            let _ = fs::remove_file(&tmp);
            return Err("download was far bigger than expected, stopped".into());
        }
        std::io::Write::write_all(&mut f, &buf[..n]).map_err(|e| e.to_string())?;
        on(done, total);
    }
    fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    Ok(done)
}

pub fn install(dir: &str) -> Result<String, String> {
    let op = Op::begin()?;
    let s = mutex(&state()).clone();
    if s.latest.is_empty() || s.bin_url.is_empty() {
        return Err("Check for updates first.".into());
    }
    if !s.newer && compare_versions(release::VERSION, &s.latest) >= 0 {
        return Err(format!("Already on {} (latest is {}).", release::VERSION, s.latest));
    }
    let tmp = PathBuf::from(dir).join("update-tmp");
    let _ = fs::remove_dir_all(&tmp);
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(&tmp).map_err(|e| format!("Could not create {tmp}: {e}", tmp = tmp.display()))?;
    }
    let cleanup = |t: &Path| { let _ = fs::remove_dir_all(t); };

    let bin_name = arch_asset()?;
    let sums_path = tmp.join("SHA256SUMS");
    let sig_path = tmp.join("SHA256SUMS.sig");
    let bin_path = tmp.join(bin_name);
    let web_path = tmp.join("foilgw-web.tar.gz");

    let fail = |m: String| {
        cleanup(&tmp);
        set_progress("Failed", "", m.clone(), false);
        m
    };
    if s.sig_url.is_empty() {
        return Err(fail(format!("Version {} has no signature file (SHA256SUMS.sig), so it can't be proven to come from the publisher. It was not installed.", s.latest)));
    }
    let key = release_key().map_err(fail)?;

    set_progress("Downloading", "Downloading SHA256SUMS…", "", true);
    download_asset_to(&s.sums_url, &sums_path, 1_000_000, &|_, _| {}).map_err(fail)?;
    download_asset_to(&s.sig_url, &sig_path, 4_096, &|_, _| {}).map_err(fail)?;
    set_progress("Verifying", "Checking the publisher's signature…", "", true);
    let sums_bytes = fs::read(&sums_path).map_err(|e| fail(format!("Could not read SHA256SUMS: {e}")))?;
    let sig_bytes = fs::read(&sig_path).map_err(|e| fail(format!("Could not read SHA256SUMS.sig: {e}")))?;
    verify_sums_signature(&sums_bytes, &sig_bytes, &key).map_err(fail)?;

    set_progress("Downloading", format!("Downloading {bin_name}…"), "", true);
    download_asset_to(&s.bin_url, &bin_path, DOWNLOAD_CAP, &|done, total| {
        let detail = if total > 0 {
            format!("Downloading {bin_name}… {} / {} bytes", done, total)
        } else {
            format!("Downloading {bin_name}… {} bytes", done)
        };
        set_progress("Downloading", &detail, "", true);
    }).map_err(|e| {
        cleanup(&tmp);
        set_progress("Failed", "", e.clone(), false);
        e
    })?;

    set_progress("Downloading", "Downloading foilgw-web.tar.gz…", "", true);
    download_asset_to(&s.web_url, &web_path, DOWNLOAD_CAP, &|done, total| {
        let detail = if total > 0 {
            format!("Downloading foilgw-web.tar.gz… {} / {} bytes", done, total)
        } else {
            format!("Downloading foilgw-web.tar.gz… {} bytes", done)
        };
        set_progress("Downloading", &detail, "", true);
    }).map_err(|e| {
        cleanup(&tmp);
        set_progress("Failed", "", e.clone(), false);
        e
    })?;

    set_progress("Verifying", "Checking SHA256SUMS…", "", true);
    let sums_text = String::from_utf8(sums_bytes).map_err(|_| fail("SHA256SUMS is not text.".into()))?;
    let sums = parse_sha256sums(&sums_text).map_err(|e| {
        cleanup(&tmp);
        set_progress("Failed", "", e.clone(), false);
        e
    })?;
    for (name, path) in [(bin_name, &bin_path), ("foilgw-web.tar.gz", &web_path)] {
        let Some(expect) = sums.get(name) else {
            cleanup(&tmp);
            let m = format!("SHA256SUMS is missing an entry for {name}.");
            set_progress("Failed", "", m.clone(), false);
            return Err(m);
        };
        verify_file(path, expect).map_err(|e| {
            cleanup(&tmp);
            set_progress("Failed", "", e.clone(), false);
            e
        })?;
    }

    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755)).map_err(|e| {
            cleanup(&tmp);
            let m = format!("Could not make the downloaded {bin_name} runnable: {e}");
            set_progress("Failed", "", m.clone(), false);
            m
        })?;
    }

    let fail = |m: String| {
        cleanup(&tmp);
        set_progress("Failed", "", m.clone(), false);
        m
    };
    check_not_downgrade(release::VERSION, &s.latest, false).map_err(&fail)?;
    set_progress("Verifying", format!("Running self-test on {}…", s.latest), "", true);
    let conf_str = release::conf_path().to_string_lossy().to_string();
    let st_out = std::process::Command::new(&bin_path).args(["self-test", "--config", &conf_str]).output();
    let self_test_ok = match st_out {
        Ok(o) if o.status.success() => true,
        Ok(_) if local_feed().is_some() => std::process::Command::new(&bin_path).arg("version").output().map(|o| o.status.success()).unwrap_or(false),
        _ => false,
    };
    if !self_test_ok {
        return Err(fail("The downloaded update failed its pre-install self-test, so nothing was changed.".into()));
    }
    set_progress("Installing", format!("Installing {}…", s.latest), "", true);
    let from = release::VERSION.to_string();
    let timer = arm_timer(dir).map_err(&fail)?;
    if !timer {
        if Path::new("/run/systemd/system").is_dir() && std::env::var("FOILGW_ALLOW_NO_TIMER").as_deref() != Ok("1") && local_feed().is_none() {
            return Err(fail("Could not arm the automatic rollback timer, so the update was cancelled to keep your gateway safe.".into()));
        }
        eprintln!("foilgw: couldn't arm the outside update rollback timer; the new build's own check is the only rollback");
    }
    let msg = release::update(&bin_path, Some(&web_path)).map_err(|e| {
        if timer {
            stop_timer();
        }
        fail(format!("Install failed: {e}"))
    })?;
    if let Err(e) = write_pending(dir, &from, &s.latest, UPDATE_KEEP_SECS, timer) {
        if timer {
            stop_timer();
        }
        let back = release::rollback().map(|_| "the current version was put back").unwrap_or("putting the current version back also failed");
        return Err(fail(format!("Could not record the update ({e}); {back}.")));
    }
    cleanup(&tmp);
    set_progress("Restarting", "Restarting FoilGateway…", "", true);
    op.keep();
    Ok(msg)
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Timing {
    pub first: Duration,
    pub every: Duration,
    pub retry: Duration,
}
pub(crate) const TIMING: Timing = Timing { first: Duration::from_secs(5), every: Duration::from_secs(CHECK_SECS), retry: Duration::from_secs(60) };

pub(crate) fn next_delay(t: Timing, failures: u32, retry_after: Option<u64>) -> Duration {
    if failures == 0 {
        return t.every;
    }
    let backoff = t.retry.saturating_mul(1u32 << (failures - 1).min(16)).min(t.every);
    backoff.max(Duration::from_secs(retry_after.unwrap_or(0)))
}

pub(crate) fn run_checks(dir: &str, t: Timing, mut sleep: impl FnMut(Duration) -> bool) {
    let mut failures = 0u32;
    let mut wait = t.first;
    while sleep(wait) {
        wait = match check_once(dir) {
            Ok(_) => {
                failures = 0;
                next_delay(t, 0, None)
            }
            Err(e) => {
                failures = failures.saturating_add(1);
                next_delay(t, failures, e.retry_after)
            }
        };
    }
}

pub fn start_background(dir: String, rollback_secs: u64) {
    load_state(&dir);
    let d = dir.clone();
    std::thread::Builder::new().name("fg-update-watch".into()).spawn(move || {
        let started = unix_now();
        let mut offline = 0u32;
        let mut last_check = 0i64;
        loop {
            std::thread::sleep(Duration::from_secs(2));
            let Some(p) = read_pending(&d) else { offline = 0; continue };
            let now = unix_now();
            if now - started >= NET_GRACE_SECS && now - last_check >= NET_EVERY_SECS {
                last_check = now;
                if internet_ok() {
                    offline = 0;
                    if SIGNED_IN.load(Ordering::SeqCst) && ack_pending(&d) {
                        eprintln!("foilgw: update to {} kept (signed in, internet works)", p.to);
                    }
                } else {
                    offline += 1;
                    eprintln!("foilgw: no internet after the update to {} ({offline} of {NET_FAILS})", p.to);
                    if offline >= NET_FAILS && take_pending(&d).is_some() {
                        if p.timer { stop_timer(); }
                        eprintln!("foilgw: update to {} lost the internet; rolling back to {}", p.to, p.from);
                        match release::rollback() {
                            Ok(m) => { eprintln!("foilgw: {m}"); std::process::exit(0); }
                            Err(e) => eprintln!("foilgw: rollback after losing the internet: {e}"),
                        }
                    }
                    continue;
                }
            }
            if p.timer { continue; }
            if now < p.deadline { continue; }
            if take_pending(&d).is_none() { continue; }
            eprintln!("foilgw: update to {} was not confirmed in time; rolling back to {}", p.to, p.from);
            match release::rollback() {
                Ok(m) => {
                    eprintln!("foilgw: {m}");
                    std::process::exit(0);
                }
                Err(e) => eprintln!("foilgw: rollback after failed update confirm: {e}"),
            }
        }
    }).ok();
    start_checker(dir, TIMING);
    let _ = rollback_secs;
}

pub(crate) fn start_checker(dir: String, t: Timing) {
    std::thread::Builder::new().name("fg-update-check".into()).spawn(move || {
        run_checks(&dir, t, |d| {
            std::thread::sleep(d);
            true
        })
    }).ok();
}

const NET_GRACE_SECS: i64 = 15;
const NET_EVERY_SECS: i64 = 5;
const NET_FAILS: u32 = 3;
static SIGNED_IN: AtomicBool = AtomicBool::new(false);

pub fn internet_ok() -> bool {
    reaches_any(&std::env::var("FOILGW_NET_PROBE").unwrap_or_else(|_| "1.1.1.1:443,8.8.8.8:443,9.9.9.9:443,208.67.222.222:443".into()))
}

fn reaches_any(list: &str) -> bool {
    list.split(',').filter_map(|a| a.trim().parse::<std::net::SocketAddr>().ok()).any(|a| std::net::TcpStream::connect_timeout(&a, Duration::from_secs(3)).is_ok())
}

pub fn signed_in_after_update(dir: &str) -> Option<bool> {
    read_pending(dir)?;
    SIGNED_IN.store(true, Ordering::SeqCst);
    Some(internet_ok() && ack_pending(dir))
}

pub fn ack_pending(dir: &str) -> bool {
    match take_pending(dir) {
        Some(p) => {
            if p.timer {
                stop_timer();
            }
            true
        }
        None => false,
    }
}

pub fn pending_public(dir: &str) -> Value {
    match read_pending(dir) {
        Some(p) => serde_json::json!({ "pending": true, "left": (p.deadline - unix_now()).max(0) }),
        None => serde_json::json!({ "pending": false }),
    }
}

#[cfg(test)]
mod signing_tests {
    use super::*;

    #[test]
    fn internet_check_needs_one_answer() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let open = l.local_addr().unwrap().to_string();
        let shut = { let x = std::net::TcpListener::bind("127.0.0.1:0").unwrap(); x.local_addr().unwrap().to_string() };
        assert!(reaches_any(&format!("{shut},{open}")), "one service answering is enough");
        assert!(!reaches_any(&shut), "nothing answering is no internet");
        assert!(!reaches_any("not-an-address"), "a bad list never counts as online");
    }
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn keypair() -> Ed25519KeyPair {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
    }
    fn raw(k: &Ed25519KeyPair) -> [u8; 32] {
        k.public_key().as_ref().try_into().unwrap()
    }
    fn b64(d: &[u8]) -> String {
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut o = String::new();
        for c in d.chunks(3) {
            let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
            for i in 0..4 {
                o.push(if i <= c.len() { T[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
            }
        }
        o
    }
    fn pem(raw: &[u8]) -> String {
        let mut der = ED25519_SPKI_PREFIX.to_vec();
        der.extend_from_slice(raw);
        format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n", b64(&der))
    }

    #[test]
    fn signed_sums_verify_and_tampering_is_refused() {
        let k = keypair();
        let sums = b"0000000000000000000000000000000000000000000000000000000000000000  foilgw-x86_64\n";
        let sig = k.sign(sums);
        assert!(verify_sums_signature(sums, sig.as_ref(), &raw(&k)).is_ok());
        let mut changed = sums.to_vec();
        changed[0] = b'1';
        assert!(verify_sums_signature(&changed, sig.as_ref(), &raw(&k)).unwrap_err().contains("tampered"));
        assert!(verify_sums_signature(sums, sig.as_ref(), &raw(&keypair())).is_err(), "another key's signature");
        assert!(verify_sums_signature(sums, &sig.as_ref()[..63], &raw(&k)).unwrap_err().contains("not a valid signature"));
        assert!(verify_sums_signature(sums, b"", &raw(&k)).is_err());
    }

    #[test]
    fn public_key_pem_round_trips_and_rejects_other_keys() {
        let k = keypair();
        assert_eq!(parse_public_key_pem(&pem(&raw(&k))).unwrap(), raw(&k));
        assert!(parse_public_key_pem("").is_err());
        assert!(parse_public_key_pem("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n").is_err());
        let mut bad = vec![0x30, 0x2b];
        bad.extend_from_slice(&[0u8; 43]);
        assert!(parse_public_key_pem(&format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n", b64(&bad))).is_err());
    }

    #[test]
    fn verify_release_files_uses_the_built_in_key() {
        let d = std::env::temp_dir().join(format!("fg-sig-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("SHA256SUMS"), "x").unwrap();
        fs::write(d.join("SHA256SUMS.sig"), [0u8; 64]).unwrap();
        let r = verify_release_files(&d.join("SHA256SUMS"), &d.join("SHA256SUMS.sig"));
        assert!(r.is_err());
        if RELEASE_PUB_PEM.trim().is_empty() {
            assert!(r.unwrap_err().contains("without the publisher's signing key"));
        }
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn repo_key_file_when_present_is_a_valid_ed25519_key() {
        if let Ok(text) = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/keys/release-signing.pub")) {
            parse_public_key_pem(&text).unwrap();
        }
        if !RELEASE_PUB_PEM.trim().is_empty() {
            release_key().unwrap();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn pending_update_is_taken_once_and_old_files_still_read() {
        let d = std::env::temp_dir().join(format!("fg-upd-{}", crate::auth::token()));
        fs::create_dir_all(&d).unwrap();
        let dir = d.to_str().unwrap();
        fs::write(pending_path(dir), r#"{"from":"1","to":"2","deadline":5}"#).unwrap();
        assert!(!read_pending(dir).unwrap().timer);
        assert!(take_pending(dir).is_some());
        assert!(take_pending(dir).is_none(), "only one of ack, timer and watchdog gets it");
        assert!(!ack_pending(dir));
        assert_eq!(watchdog_fire(dir).unwrap(), "The update was kept; nothing to undo.");
        write_pending(dir, "1", "2", UPDATE_KEEP_SECS, false).unwrap();
        let v = pending_public(dir);
        assert_eq!(v["pending"], true);
        assert!(v["left"].as_i64().unwrap() > 590 && v.get("to").is_none());
        assert!(ack_pending(dir));
        assert_eq!(pending_public(dir)["pending"], false);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn version_compare_orders() {
        assert_eq!(compare_versions("1.0.0", "1.0.0"), 0);
        assert_eq!(compare_versions("1.0.0", "1.0.1"), -1);
        assert_eq!(compare_versions("1.1.0", "1.0.9"), 1);
        assert_eq!(compare_versions("v1.0.0", "1.0.0"), 0);
        assert_eq!(compare_versions("0.7.8", "1.0.0"), -1);
    }

    #[test]
    fn sha256sums_parse_and_verify() {
        let dir = std::env::temp_dir().join(format!("fg-upd-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let f = dir.join("foilgw-x86_64");
        fs::write(&f, b"hello-update").unwrap();
        let hash = sha256_file(&f).unwrap();
        let text = format!("{hash}  foilgw-x86_64\n{hash}  foilgw-web.tar.gz\n");
        let map = parse_sha256sums(&text).unwrap();
        assert_eq!(map.get("foilgw-x86_64").unwrap(), &hash);
        verify_file(&f, &hash).unwrap();
        assert!(verify_file(&f, "0".repeat(64).as_str()).is_err());
        assert!(parse_sha256sums("# only comment\n").is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn asset_selection_and_missing() {
        let assets = vec![
            json!({"name": "foilgw-x86_64", "browser_download_url": "https://example/x"}),
            json!({"name": "foilgw-web.tar.gz", "browser_download_url": "https://example/w"}),
            json!({"name": "SHA256SUMS", "browser_download_url": "https://example/s"}),
        ];
        assert_eq!(asset_url(&assets, "foilgw-x86_64").unwrap(), "https://example/x");
        assert!(asset_url(&assets, "foilgw-riscv64").unwrap_err().contains("no asset"));
    }

    #[test]
    fn refuse_missing_sums_entry() {
        let text = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  other\n";
        let map = parse_sha256sums(text).unwrap();
        assert!(map.get("foilgw-x86_64").is_none());
    }

    #[test]
    fn repo_slug_from_cargo() {
        let slug = repo_slug();
        assert!(slug.is_some(), "CARGO_PKG_REPOSITORY should be set");
        assert_eq!(slug.unwrap(), "iBgeek/FoilGateway-Network");
        let url = latest_api_url().unwrap();
        assert!(url.ends_with("/releases/latest"));
        assert!(url.contains("api.github.com/repos/"));
    }
}

#[cfg(test)]
mod check_schedule {
    use super::*;
    use std::io::Write;
    use std::sync::Arc;
    static SERIAL: Mutex<()> = Mutex::new(());

    type Reply = Arc<Mutex<(u16, Vec<(String, String)>, String)>>;
    struct Fixture {
        reply: Reply,
        hits: Arc<std::sync::atomic::AtomicUsize>,
        dir: String,
    }
    fn release(tag: &str) -> String {
        release_with(tag, &["foilgw-x86_64", "foilgw-riscv64", "foilgw-web.tar.gz", "SHA256SUMS"])
    }
    fn release_with(tag: &str, names: &[&str]) -> String {
        let a = |n: &str| serde_json::json!({"name": n, "browser_download_url": format!("https://example.invalid/{n}")});
        let assets: Vec<Value> = names.iter().map(|n| a(n)).collect();
        serde_json::json!({"tag_name": tag, "body": "notes", "published_at": "2026-11-08T00:00:00Z", "html_url": "https://example.invalid/r",
            "assets": assets}).to_string()
    }
    fn fixture(name: &str) -> Fixture {
        let c = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(c.key_pair.serialize_der().into());
        let cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions().unwrap().with_no_client_auth()
                .with_single_cert(vec![c.cert.der().clone()], key).unwrap(),
        );
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let reply: Reply = Arc::new(Mutex::new((200, vec![], release("v1.1.1"))));
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (r, h) = (reply.clone(), hits.clone());
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let (r, h, cfg) = (r.clone(), h.clone(), cfg.clone());
                std::thread::spawn(move || {
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut t = rustls::StreamOwned::new(rustls::ServerConnection::new(cfg).unwrap(), s);
                    let mut head = Vec::new();
                    let mut b = [0u8; 1];
                    while !head.ends_with(b"\r\n\r\n") {
                        if t.read_exact(&mut b).is_err() { return; }
                        head.push(b[0]);
                    }
                    h.fetch_add(1, Ordering::SeqCst);
                    let (code, headers, body) = mutex(&r).clone();
                    if code == 0 {
                        std::thread::sleep(Duration::from_secs(4));
                        return;
                    }
                    let mut out = format!("HTTP/1.1 {code} X\r\nContent-Length: {}\r\nConnection: close\r\n", body.len());
                    for (k, v) in headers { out += &format!("{k}: {v}\r\n"); }
                    out += "\r\n";
                    let _ = t.write_all(out.as_bytes());
                    let _ = t.write_all(body.as_bytes());
                    let _ = t.flush();
                    t.conn.send_close_notify();
                    let _ = t.flush();
                });
            }
        });
        set_test_api(format!("https://localhost:{port}/repos/iBgeek/FoilGateway-Network/releases/latest"), c.cert.der().to_vec());
        let dir = std::env::temp_dir().join(format!("fg-upd-sched-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        *mutex(&state()) = CheckState { current: release::VERSION.into(), ..Default::default() };
        set_progress("Idle", "", "", false);
        Fixture { reply, hits, dir: dir.to_string_lossy().into() }
    }
    fn not_busy() -> bool {
        !mutex(&progress()).busy && !BUSY.load(Ordering::Acquire)
    }

    #[test]
    fn success_finds_newer_release_over_tls() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let f = fixture("ok");
        *mutex(&f.reply) = (200, vec![], release("v99.0.0"));
        let s = check_now(&f.dir).unwrap();
        assert!(s.newer && s.latest == "99.0.0" && s.error.is_empty());
        assert_eq!(available().as_deref(), Some("99.0.0"));
        assert!(not_busy());
        let saved: CheckState = serde_json::from_str(&fs::read_to_string(state_path(&f.dir)).unwrap()).unwrap();
        assert_eq!(saved.latest, "99.0.0");
    }

    #[test]
    fn every_failure_clears_busy_keeps_known_update_and_records_error() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let f = fixture("fail");
        *mutex(&f.reply) = (200, vec![], release("v99.0.0"));
        check_now(&f.dir).unwrap();
        let bad_tag = release("vNEXT");
        let no_tag = serde_json::json!({"assets": []}).to_string();
        let no_assets = serde_json::json!({"tag_name": "v99.1.0", "assets": []}).to_string();
        let cases: Vec<(u16, Vec<(String, String)>, String, &str)> = vec![
            (500, vec![], "oops".into(), "status 500"),
            (404, vec![], "{\"message\":\"Not Found\"}".into(), "No release"),
            (403, vec![("x-ratelimit-remaining".into(), "0".into())], "{\"message\":\"API rate limit exceeded\"}".into(), "rate limit"),
            (200, vec![], "not json".into(), "not valid JSON"),
            (200, vec![], no_tag, "version tag"),
            (200, vec![], bad_tag, "version tag"),
            (200, vec![], no_assets, "no asset"),
        ];
        for (code, headers, body, want) in cases {
            *mutex(&f.reply) = (code, headers, body);
            let e = check_now(&f.dir).unwrap_err();
            assert!(e.contains(want), "{e}");
            assert!(not_busy(), "busy left set after: {e}");
            let s = mutex(&state()).clone();
            assert!(s.newer && s.latest == "99.0.0", "known update lost after: {e}");
            assert_eq!(s.error, e);
            assert!(s.error_at > 0);
            assert_eq!(mutex(&progress()).phase, "Failed");
        }
        set_test_api("https://localhost:9/x".into(), vec![1, 2, 3]);
        assert!(check_now(&f.dir).is_err());
        assert!(not_busy());
        let f = fixture("recover");
        *mutex(&f.reply) = (200, vec![], release("v99.0.0"));
        let s = check_now(&f.dir).unwrap();
        assert!(s.error.is_empty() && s.error_at == 0);
    }

    #[test]
    fn retry_after_and_rate_limit_reset_are_honoured() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let f = fixture("retry");
        *mutex(&f.reply) = (429, vec![("retry-after".into(), "120".into())], "{}".into());
        assert_eq!(check_once(&f.dir).unwrap_err().retry_after, Some(120));
        let reset = unix_now() + 900;
        *mutex(&f.reply) = (403, vec![("x-ratelimit-remaining".into(), "0".into()), ("x-ratelimit-reset".into(), reset.to_string())], "{\"message\":\"API rate limit exceeded\"}".into());
        let w = check_once(&f.dir).unwrap_err().retry_after.unwrap();
        assert!((895..=900).contains(&w), "{w}");
        let t = TIMING;
        assert_eq!(next_delay(t, 1, Some(900)), Duration::from_secs(900));
        assert_eq!(next_delay(t, 1, Some(99_999)), Duration::from_secs(99_999), "never earlier than GitHub asked");
        assert_eq!(next_delay(t, 9, None), t.every, "our own backoff is capped");
        assert_eq!(retry_after_secs("Sun, 06 Nov 1994 08:49:37 GMT", 784111717), Some(60));
        assert_eq!(retry_after_secs("Sun, 06 Nov 1994 08:49:37 GMT", 784111800), Some(0), "past date means now");
        assert_eq!(retry_after_secs(" 45 ", 0), Some(45));
        assert_eq!(retry_after_secs("Sunday, 06-Nov-94 08:49:37 GMT", 0), None, "obsolete RFC 850 form unsupported");
        let date = |t: i64| {
            let (days, secs) = (t.div_euclid(86400), t.rem_euclid(86400));
            let (y, m, d) = civil(days);
            let wd = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][days.rem_euclid(7) as usize];
            let mon = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][m as usize - 1];
            format!("{wd}, {d:02} {mon} {y} {:02}:{:02}:{:02} GMT", secs / 3600, secs / 60 % 60, secs % 60)
        };
        *mutex(&f.reply) = (503, vec![("retry-after".into(), date(unix_now() + 300))], "{}".into());
        let w = check_once(&f.dir).unwrap_err().retry_after.unwrap();
        assert!((295..=300).contains(&w), "{w}");
    }

    #[test]
    fn stalled_reply_times_out_and_frees_the_slot() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let f = fixture("stall");
        assert_eq!((CHECK_CONNECT, CHECK_TOTAL), (Duration::from_secs(5), Duration::from_secs(20)));
        set_test_timeout(Duration::from_millis(800));
        *mutex(&f.reply) = (0, vec![], String::new());
        let t0 = std::time::Instant::now();
        let e = check_now(&f.dir).unwrap_err();
        let took = t0.elapsed();
        set_test_timeout(CHECK_TOTAL);
        assert!(took < Duration::from_secs(3), "{took:?} {e}");
        assert!(not_busy());
        *mutex(&f.reply) = (200, vec![], release("v1.1.1"));
        assert!(check_now(&f.dir).is_ok(), "slot free after the timeout");
    }

    #[test]
    fn manual_rollback_shares_the_operation_slot() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let f = fixture("rollback");
        let held = Op::begin().unwrap();
        assert!(begin_rollback().err().unwrap().contains("already running"));
        drop(held);
        let rb = begin_rollback().unwrap();
        let hits = f.hits.load(Ordering::SeqCst);
        assert!(check_now(&f.dir).unwrap_err().contains("already running"));
        assert!(install(&f.dir).unwrap_err().contains("already running"));
        assert_eq!(f.hits.load(Ordering::SeqCst), hits);
        drop(rb);
        assert!(not_busy());
        assert!(check_now(&f.dir).is_ok());
    }

    #[test]
    fn unsigned_update_is_refused_before_any_download() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let f = fixture("unsigned");
        *mutex(&f.reply) = (200, vec![], release("v99.0.0"));
        let s = check_now(&f.dir).unwrap();
        assert!(s.newer, "an unsigned release still shows as available");
        assert!(s.sig_url.is_empty());
        let hits = f.hits.load(Ordering::SeqCst);
        let e = install(&f.dir).unwrap_err();
        assert!(e.contains("no signature file"), "{e}");
        assert!(progress_json()["error"].as_str().unwrap().contains("no signature file"));
        assert_eq!(f.hits.load(Ordering::SeqCst), hits);
        assert!(not_busy());
        *mutex(&f.reply) = (200, vec![], release_with("v99.0.0", &["foilgw-x86_64", "foilgw-riscv64", "foilgw-web.tar.gz", "SHA256SUMS", "SHA256SUMS.sig"]));
        let s = check_now(&f.dir).unwrap();
        assert!(s.sig_url.ends_with("/SHA256SUMS.sig"));
        if RELEASE_PUB_PEM.trim().is_empty() {
            assert!(install(&f.dir).unwrap_err().contains("without the publisher's signing key"));
        }
        assert!(not_busy());
    }

    #[test]
    fn only_one_operation_at_a_time() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let f = fixture("excl");
        let held = Op::begin().unwrap();
        let hits = f.hits.load(Ordering::SeqCst);
        assert!(check_now(&f.dir).unwrap_err().contains("already running"));
        assert!(install(&f.dir).unwrap_err().contains("already running"));
        assert_eq!(f.hits.load(Ordering::SeqCst), hits, "no request while another operation runs");
        drop(held);
        assert!(check_now(&f.dir).is_ok());
        assert!(install(&f.dir).is_err());
        assert!(not_busy());
    }

    #[test]
    fn scheduler_checks_at_start_hourly_and_backs_off_on_failure() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let f = fixture("sched");
        *mutex(&state()) = CheckState { last_checked: unix_now() - 60, latest: "1.0.1".into(), ..Default::default() };
        let plan: Vec<(u16, &str)> = vec![(200, "v1.0.1"), (500, ""), (500, ""), (500, ""), (200, "v99.0.0"), (200, "v99.0.0")];
        let mut waits = Vec::new();
        let mut step = 0usize;
        let reply = f.reply.clone();
        run_checks(&f.dir, TIMING, |d| {
            waits.push(d);
            if step == plan.len() { return false; }
            let (code, tag) = plan[step];
            *mutex(&reply) = (code, vec![], if code == 200 { release(tag) } else { "x".into() });
            step += 1;
            true
        });
        let m = |s| Duration::from_secs(s);
        assert_eq!(waits, vec![m(5), m(3600), m(60), m(120), m(240), m(3600), m(3600)]);
        assert_eq!(f.hits.load(Ordering::SeqCst), 6);
        assert_eq!(available().as_deref(), Some("99.0.0"));
        assert!(not_busy());
    }

    #[test]
    #[ignore]
    fn e2e_install_from_local_feed() {
        let dir = std::env::var("FOILGW_E2E_DIR").unwrap();
        let s = check_now(&dir).unwrap();
        println!("check: latest {} newer {}", s.latest, s.newer);
        assert!(s.newer);
        let r = install(&dir);
        println!("install: {r:?}");
        println!("progress: {}", progress_json());
        r.unwrap();
    }

    #[test]
    fn the_test_feed_is_only_honoured_on_this_machine() {
        assert!(loopback_http("http://127.0.0.1:18951/latest.json"));
        assert!(loopback_http("http://127.0.0.1/latest.json"));
        for bad in ["http://127.0.0.1.evil.example/x", "http://127.0.0.1:80@evil.example/x", "https://127.0.0.1:1/x", "http://192.168.1.10:8000/x", "http://localhost:1/x", "http://127.0.0.1:/x", "http://127.0.0.1:1 /x"] {
            assert!(!loopback_http(bad), "{bad}");
        }
        assert!(std::env::var("FOILGW_UPDATE_FEED").is_err() || local_feed().is_some() == loopback_http(&std::env::var("FOILGW_UPDATE_FEED").unwrap()));
    }
    fn serve_routes(routes: Vec<(String, String)>) -> (std::net::SocketAddr, std::sync::Arc<std::sync::atomic::AtomicUsize>, std::thread::JoinHandle<()>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let h = hits.clone();
        let handle = std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut c) = conn else { break };
                let mut b = [0u8; 4096];
                let n = c.read(&mut b).unwrap_or(0);
                let req = String::from_utf8_lossy(&b[..n]).to_string();
                let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                h.fetch_add(1, Ordering::SeqCst);
                if path == "/quit" {
                    break;
                }
                let resp = routes.iter().find(|(p, _)| *p == path).map(|(_, r)| r.clone()).unwrap_or_else(|| "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into());
                let _ = c.write_all(resp.as_bytes());
            }
        });
        (addr, hits, handle)
    }

    fn redirect(code: &str, location: &str) -> String {
        format!("HTTP/1.1 {code}\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    }

    fn ok_body(body: &str) -> String {
        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
    }

    fn stop(addr: std::net::SocketAddr, h: std::thread::JoinHandle<()>) {
        let _ = std::net::TcpStream::connect(addr).and_then(|mut c| std::io::Write::write_all(&mut c, b"GET /quit HTTP/1.1\r\n\r\n"));
        let _ = h.join();
    }

    fn fresh_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("fgw-upd-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn asset_download_follows_a_redirect_between_allowed_hosts() {
        let (dest, _, hd) = serve_routes(vec![("/file".into(), ok_body("release bytes\n"))]);
        let (src, _, hs) = serve_routes(vec![("/start".into(), redirect("302 Found", &format!("http://{dest}/file")))]);
        let d = fresh_dir("redir-ok");
        let path = d.join("SHA256SUMS");
        let got = download_asset_to(&format!("http://{src}/start"), &path, 1024, &|_, _| {});
        assert_eq!(got.unwrap(), 14);
        assert_eq!(fs::read_to_string(&path).unwrap(), "release bytes\n");
        assert!(!d.join("SHA256SUMS.part").exists());
        stop(src, hs);
        stop(dest, hd);
    }

    #[test]
    fn asset_download_refuses_redirects_to_other_hosts_or_plain_http() {
        for bad in ["https://evil.example/x", "http://github.com/iBgeek/x", "https://github.com.evil.example/x", "https://evilgithubusercontent.com/x", "https://user@github.com/x"] {
            let (src, _, hs) = serve_routes(vec![("/start".into(), redirect("302 Found", bad))]);
            let d = fresh_dir("redir-bad");
            let path = d.join("SHA256SUMS");
            let got = download_asset_to(&format!("http://{src}/start"), &path, 1024, &|_, _| {});
            assert!(got.is_err(), "{bad} must be refused: {got:?}");
            assert!(!path.exists(), "{bad}: refused redirect wrote a file");
            assert!(!d.join("SHA256SUMS.part").exists());
            stop(src, hs);
        }
        for bad in ["https://evil.example/x", "http://github.com/x", "ftp://github.com/x"] {
            let d = fresh_dir("start-bad");
            let path = d.join("SHA256SUMS");
            assert!(download_asset_to(bad, &path, 1024, &|_, _| {}).is_err(), "{bad}");
            assert!(!path.exists());
        }
        for good in ["https://github.com/a", "https://api.github.com/a", "https://release-assets.githubusercontent.com/a?x=1", "https://objects.githubusercontent.com/a", "https://uploads.github.com/a"] {
            assert!(host_allowed(good).is_ok(), "{good}");
        }
    }

    #[test]
    fn asset_download_stops_redirect_loops() {
        let holder = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let (addr_tx, addr_rx) = std::sync::mpsc::channel();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        addr_tx.send(addr).unwrap();
        let _ = addr_rx;
        let h = std::thread::spawn(move || {
            use std::io::{Read, Write};
            for conn in listener.incoming() {
                let Ok(mut c) = conn else { break };
                let mut b = [0u8; 4096];
                let n = c.read(&mut b).unwrap_or(0);
                let req = String::from_utf8_lossy(&b[..n]).to_string();
                let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                if path == "/quit" {
                    break;
                }
                let _ = c.write_all(redirect("302 Found", &format!("http://{addr}/again")).as_bytes());
            }
        });
        drop(holder);
        let d = fresh_dir("redir-loop");
        let path = d.join("SHA256SUMS");
        let got = download_asset_to(&format!("http://{addr}/loop"), &path, 1024, &|_, _| {});
        let err = got.unwrap_err();
        assert!(err.contains("too many times"), "{err}");
        assert!(!path.exists());
        stop(addr, h);
    }

    #[test]
    fn releases_api_url_uses_repo_slug() {
        let url = releases_api_url().unwrap();
        assert!(url.ends_with("/releases?per_page=10"), "{url}");
    }

    #[test]
    fn parse_recent_notes_keeps_latest_three_and_skips_drafts_and_prereleases() {
        let raw = serde_json::json!([
            {"tag_name": "v2.0.3-rc1", "draft": false, "prerelease": true, "published_at": "2026-12-19T00:00:00Z", "body": "rc"},
            {"tag_name": "v2.0.3", "draft": true, "prerelease": false, "published_at": "2026-12-19T00:00:00Z", "body": "draft"},
            {"tag_name": "v2.0.2", "draft": false, "prerelease": false, "published_at": "2026-12-18T09:00:00Z", "body": "improved kernel handling.\n"},
            {"tag_name": "v2.0.1", "draft": false, "prerelease": false, "published_at": "2026-12-18T04:37:41Z", "body": "Updated help documents."},
            {"tag_name": "v2.0.0", "draft": false, "prerelease": false, "published_at": "2026-12-18T02:47:43Z", "body": "Modular architecture"},
            {"tag_name": "v1.3.0", "draft": false, "prerelease": false, "published_at": "2026-11-29T23:17:55Z", "body": "Older release"}
        ]).to_string();
        let got = parse_recent_notes(&raw, 3).unwrap();
        assert_eq!(got.len(), 3);
        assert_eq!(got[0].version, "2.0.2");
        assert_eq!(got[0].notes, "improved kernel handling.");
        assert_eq!(got[1].version, "2.0.1");
        assert_eq!(got[1].notes, "Updated help documents.");
        assert_eq!(got[2].version, "2.0.0");
        assert_eq!(got[2].notes, "Modular architecture");
    }

    #[test]
    fn check_now_reads_three_recent_release_notes_from_releases_array() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let f = fixture("recent3");
        let a = |t: &str, body: &str| serde_json::json!({
            "tag_name": t,
            "draft": false,
            "prerelease": false,
            "published_at": "2026-12-18T09:00:00Z",
            "body": body,
            "html_url": format!("https://example.invalid/releases/{t}"),
            "assets": [
                {"name": "foilgw-x86_64", "browser_download_url": "https://example.invalid/foilgw-x86_64"},
                {"name": "foilgw-riscv64", "browser_download_url": "https://example.invalid/foilgw-riscv64"},
                {"name": "foilgw-web.tar.gz", "browser_download_url": "https://example.invalid/foilgw-web.tar.gz"},
                {"name": "SHA256SUMS", "browser_download_url": "https://example.invalid/SHA256SUMS"},
                {"name": "SHA256SUMS.sig", "browser_download_url": "https://example.invalid/SHA256SUMS.sig"}
            ]
        });
        let arr = serde_json::json!([
            {"tag_name": "v99.9.9", "draft": true, "prerelease": false, "body": "skip draft"},
            a("v99.0.2", "improved kernel handling."),
            a("v99.0.1", "Updated help documents."),
            a("v99.0.0", "Modular architecture"),
            a("v98.0.0", "Older release")
        ]).to_string();
        *mutex(&f.reply) = (200, vec![], arr);
        let s = check_now(&f.dir).unwrap();
        assert_eq!(s.latest, "99.0.2");
        assert_eq!(s.notes, "improved kernel handling.");
        assert_eq!(s.recent_notes.len(), 3);
        assert_eq!(s.recent_notes.iter().map(|r| r.version.as_str()).collect::<Vec<_>>(), vec!["99.0.2", "99.0.1", "99.0.0"]);
        let st = status_json(&f.dir);
        assert_eq!(st["recent_notes"].as_array().unwrap().len(), 3);
        assert_eq!(st["recent_notes"][0]["notes"], "improved kernel handling.");
        assert_eq!(st["recent_notes"][1]["version"], "99.0.1");
        assert_eq!(st["recent_notes"][2]["version"], "99.0.0");
    }

    #[test]
    #[ignore]
    fn live_github_release_asset_download_follows_the_302() {
        let tag = std::env::var("FOILGW_LIVE_302_TAG").unwrap_or_else(|_| "v2.0.2".into());
        let d = fresh_dir("live-302");
        for name in ["SHA256SUMS", "SHA256SUMS.sig"] {
            let url = format!("https://github.com/iBgeek/FoilGateway-Network/releases/download/{tag}/{name}");
            let path = d.join(name);
            let n = download_asset_to(&url, &path, 1_000_000, &|_, _| {}).unwrap_or_else(|e| panic!("{name}: {e}"));
            println!("LIVE302 OK {url} -> {} bytes, sha256 {}", n, sha256_file(&path).unwrap());
        }
        verify_release_files(&d.join("SHA256SUMS"), &d.join("SHA256SUMS.sig")).unwrap();
        println!("LIVE302 signature OK for {tag}");
    }
}
