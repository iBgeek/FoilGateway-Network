use super::cfg::mask;
use crate::locks::mutex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::Mutex;

pub const IFACE: &str = "fgw-wg";
const TABLE: &str = "foilgw_vpn";
const KEYS: &str = "vpn-keys.json";
const MARK_LAN: &str = "0x00466720";
pub const MAX_PEERS: usize = 250;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Allowed {
    All,
    Trusted,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Peer {
    pub id: u32,
    pub name: String,
    pub ip: Ipv4Addr,
    pub allowed: Allowed,
    pub public: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Vpn {
    pub on: bool,
    pub port: u16,
    pub subnet: Ipv4Addr,
    pub prefix_len: u8,
    pub peers: Vec<Peer>,
}

impl Default for Vpn {
    fn default() -> Self {
        Vpn { on: false, port: 51820, subnet: Ipv4Addr::new(10, 99, 0, 0), prefix_len: 24, peers: vec![] }
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct PeerKeys {
    key: String,
    psk: String,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Keys {
    server: String,
    #[serde(default)]
    peers: BTreeMap<u32, PeerKeys>,
}

impl Vpn {
    pub fn net(&self) -> u32 {
        u32::from(self.subnet) & mask(self.prefix_len)
    }
    pub fn gateway_ip(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.net() + 1)
    }
    pub fn subnet_text(&self) -> String {
        format!("{}/{}", Ipv4Addr::from(self.net()), self.prefix_len)
    }
    pub fn free_ip(&self) -> Option<Ipv4Addr> {
        let last = self.net() | !mask(self.prefix_len);
        (self.net() + 2..last).map(Ipv4Addr::from).find(|ip| !self.peers.iter().any(|p| p.ip == *ip))
    }
}

pub fn b64(d: &[u8]) -> String {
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

pub fn unb64(s: &str) -> Option<Vec<u8>> {
    let v = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let s = s.trim().trim_end_matches('=').as_bytes();
    let mut out = vec![];
    for c in s.chunks(4) {
        let mut n = 0u32;
        for (i, b) in c.iter().enumerate() {
            n |= v(*b)? << (18 - 6 * i);
        }
        for i in 0..c.len().saturating_sub(1) {
            out.push((n >> (16 - 8 * i)) as u8);
        }
    }
    Some(out)
}

fn key32(s: &str) -> Option<[u8; 32]> {
    unb64(s)?.try_into().ok()
}

fn random32() -> Result<[u8; 32], String> {
    let mut k = [0u8; 32];
    getrandom::getrandom(&mut k).map_err(|e| format!("no random numbers: {e}"))?;
    Ok(k)
}

pub fn keypair() -> Result<([u8; 32], [u8; 32]), String> {
    let mut k = random32()?;
    k[0] &= 248;
    k[31] = (k[31] & 127) | 64;
    let s = x25519_dalek::StaticSecret::from(k);
    let p = x25519_dalek::PublicKey::from(&s);
    Ok((s.to_bytes(), p.to_bytes()))
}

pub fn public_of(private: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*private)).to_bytes()
}

fn keys_path(dir: &str) -> String {
    format!("{dir}/{KEYS}")
}

enum KeysFile {
    Missing,
    Parsed(Keys),
}

fn keys_file_name(path: &str) -> String {
    std::path::Path::new(path).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| path.to_string())
}

fn keep_damaged_copy(path: &str) {
    if !std::path::Path::new(path).exists() {
        return;
    }
    let bad = crate::safefile::bad_name(path);
    if std::fs::copy(path, &bad).is_ok() {
        eprintln!("foilgw: vpn-keys.json: the damaged file was copied to {}", keys_file_name(&bad));
    }
}

fn read_keys(dir: &str) -> Result<KeysFile, String> {
    let p = keys_path(dir);
    let why = match std::fs::read_to_string(&p) {
        Ok(t) => {
            if let Ok(k) = serde_json::from_str(&t) {
                return Ok(KeysFile::Parsed(k));
            }
            "vpn-keys.json does not parse".to_string()
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(KeysFile::Missing),
        Err(e) => format!("vpn-keys.json can't be read ({e})"),
    };
    let prev = format!("{p}.prev");
    if let Ok(t) = std::fs::read_to_string(&prev) {
        if let Ok(k) = serde_json::from_str::<Keys>(&t) {
            if std::path::Path::new(&p).exists() {
                let bad = crate::safefile::bad_name(&p);
                if std::fs::rename(&p, &bad).is_ok() {
                    eprintln!("foilgw: vpn-keys.json: {why}; the damaged file was kept as {}", keys_file_name(&bad));
                }
            }
            if let Err(e) = std::fs::copy(&prev, &p) {
                eprintln!("foilgw: vpn-keys.json: couldn't put the last good copy back ({e})");
            } else {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
                }
                eprintln!("foilgw: vpn-keys.json: the VPN keys were restored from the last good copy (vpn-keys.json.prev); changes made since that copy was saved may be missing");
            }
            return Ok(KeysFile::Parsed(k));
        }
    }
    keep_damaged_copy(&p);
    Err(format!("{why}. A new server key was not made. The damaged file is kept."))
}

fn load_keys(dir: &str) -> Result<Keys, String> {
    match read_keys(dir)? {
        KeysFile::Missing => Ok(Keys::default()),
        KeysFile::Parsed(k) => Ok(k),
    }
}

fn save_keys(dir: &str, k: &Keys) -> Result<(), String> {
    let t = serde_json::to_vec(&serde_json::json!({ "server": k.server, "peers": k.peers.iter().map(|(i, p)| (i.to_string(), serde_json::json!({ "key": p.key, "psk": p.psk }))).collect::<serde_json::Map<_, _>>() })).map_err(|e| e.to_string())?;
    crate::safefile::write(&keys_path(dir), &t, true, true).map_err(|e| format!("can't save the VPN keys: {e}"))
}

fn server_key(dir: &str) -> Result<[u8; 32], String> {
    let mut k = match read_keys(dir)? {
        KeysFile::Missing => Keys::default(),
        KeysFile::Parsed(k) => k,
    };
    if let Some(s) = key32(&k.server) {
        return Ok(s);
    }
    let (s, _) = keypair()?;
    k.server = b64(&s);
    save_keys(dir, &k)?;
    Ok(s)
}

pub fn server_public(dir: &str) -> Result<String, String> {
    Ok(b64(&public_of(&server_key(dir)?)))
}

pub fn new_peer_keys(dir: &str, id: u32) -> Result<String, String> {
    server_key(dir)?;
    let (private, public) = keypair()?;
    let mut k = load_keys(dir)?;
    k.peers.insert(id, PeerKeys { key: b64(&private), psk: b64(&random32()?) });
    save_keys(dir, &k)?;
    Ok(b64(&public))
}

pub fn forget_peer_keys(dir: &str, id: u32) -> Result<(), String> {
    let mut k = load_keys(dir)?;
    if k.peers.remove(&id).is_some() {
        save_keys(dir, &k)?;
    }
    Ok(())
}

pub fn peer_conf(dir: &str, v: &Vpn, p: &Peer, endpoint: &str, main: (Ipv4Addr, u8), dns: &[Ipv4Addr]) -> Result<String, String> {
    let k = load_keys(dir)?;
    let pk = k.peers.get(&p.id).ok_or("This peer's keys are missing. Remove it and add it again.")?;
    let server = server_public(dir)?;
    let allowed = match p.allowed {
        Allowed::All => "0.0.0.0/0, ::/0".to_string(),
        Allowed::Trusted => format!("{}/{}, {}/32", Ipv4Addr::from(u32::from(main.0) & mask(main.1)), main.1, v.gateway_ip()),
    };
    let mut t = format!("[Interface]\nPrivateKey = {}\nAddress = {}/32\n", pk.key, p.ip);
    if !dns.is_empty() {
        t += &format!("DNS = {}\n", dns.iter().map(|d| d.to_string()).collect::<Vec<_>>().join(", "));
    }
    t += &format!("\n[Peer]\nPublicKey = {server}\nPresharedKey = {}\nEndpoint = {endpoint}\nAllowedIPs = {allowed}\nPersistentKeepalive = 25\n", pk.psk);
    Ok(t)
}

pub fn peer_dns(v: &Vpn, p: &Peer, lan_dns: &[Ipv4Addr], dns_module: bool, main: (Ipv4Addr, u8)) -> Vec<Ipv4Addr> {
    if dns_module {
        return vec![v.gateway_ip()];
    }
    let m = mask(main.1);
    lan_dns.iter().copied().filter(|d| p.allowed == Allowed::All || u32::from(*d) & m == u32::from(main.0) & m).collect()
}

pub fn qr_png(text: &str) -> Result<String, String> {
    let code = qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::L).map_err(|e| format!("can't make the QR code: {e}"))?;
    let w = code.width();
    let colors = code.to_colors();
    let (scale, quiet) = (6usize, 4usize);
    let side = (w + 2 * quiet) * scale;
    let mut raw = Vec::with_capacity(side * (side + 1));
    for y in 0..side {
        raw.push(0u8);
        for x in 0..side {
            let (mx, my) = ((x / scale) as isize - quiet as isize, (y / scale) as isize - quiet as isize);
            let dark = mx >= 0 && my >= 0 && (mx as usize) < w && (my as usize) < w && colors[my as usize * w + mx as usize] == qrcode::Color::Dark;
            raw.push(if dark { 0 } else { 255 });
        }
    }
    Ok(format!("data:image/png;base64,{}", b64(&png_gray(side as u32, side as u32, &raw)?)))
}

fn png_gray(w: u32, h: u32, raw: &[u8]) -> Result<Vec<u8>, String> {
    use std::io::Write;
    let mut z = flate2::write::ZlibEncoder::new(vec![], flate2::Compression::default());
    z.write_all(raw).map_err(|e| e.to_string())?;
    let idat = z.finish().map_err(|e| e.to_string())?;
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let chunk = |out: &mut Vec<u8>, t: &[u8], d: &[u8]| {
        out.extend_from_slice(&(d.len() as u32).to_be_bytes());
        let mut c = flate2::Crc::new();
        c.update(t);
        c.update(d);
        out.extend_from_slice(t);
        out.extend_from_slice(d);
        out.extend_from_slice(&c.sum().to_be_bytes());
    };
    let mut ihdr = w.to_be_bytes().to_vec();
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 0, 0, 0, 0]);
    chunk(&mut out, b"IHDR", &ihdr);
    chunk(&mut out, b"IDAT", &idat);
    chunk(&mut out, b"IEND", &[]);
    Ok(out)
}

pub fn nft(v: &Vpn, lan_if: &str) -> String {
    let trusted: Vec<String> = v.peers.iter().filter(|p| p.allowed == Allowed::Trusted).map(|p| p.ip.to_string()).collect();
    let mut fwd = String::new();
    if !trusted.is_empty() {
        fwd += &format!("\t\tiifname \"{IFACE}\" ip saddr {{ {} }} oifname != \"{lan_if}\" ct state != {{ established, related }} drop\n", trusted.join(", "));
    }
    fwd += &format!("\t\tiifname \"{IFACE}\" ip saddr != {} drop\n", v.subnet_text());
    format!(
        "table inet {TABLE} {{\n\tchain prerouting {{\n\t\ttype filter hook prerouting priority -300; policy accept;\n\t\tiifname \"{IFACE}\" meta mark set {MARK_LAN}\n\t}}\n\tchain forward {{\n\t\ttype filter hook forward priority filter - 7; policy accept;\n{fwd}\t}}\n}}\n"
    )
}

fn peer_sets(dir: &str, v: &Vpn) -> Vec<super::wgnl::PeerSet> {
    let k = match load_keys(dir) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("foilgw: vpn-keys.json: {e}");
            return Vec::new();
        }
    };
    v.peers
        .iter()
        .filter_map(|p| {
            let pk = k.peers.get(&p.id)?;
            Some(super::wgnl::PeerSet { public: key32(&p.public)?, psk: key32(&pk.psk)?, allowed: vec![(std::net::IpAddr::V4(p.ip), 32)] })
        })
        .collect()
}

fn ip(args: &[&str]) -> Result<(), String> {
    let o = std::process::Command::new("ip").args(args).output().map_err(|e| format!("ip: {e}"))?;
    if o.status.success() { Ok(()) } else { Err(String::from_utf8_lossy(&o.stderr).trim().to_string()) }
}

fn link_exists() -> bool {
    std::path::Path::new(&format!("/sys/class/net/{IFACE}")).exists()
}

static APPLIED: Mutex<Option<(String, u64)>> = Mutex::new(None);
static FAILED: Mutex<Option<String>> = Mutex::new(None);
static SYNC: Mutex<()> = Mutex::new(());
static RETRY: Mutex<Option<(u64, std::time::Instant, std::time::Duration)>> = Mutex::new(None);
const RETRY_FIRST: std::time::Duration = std::time::Duration::from_secs(2);
const RETRY_MAX: std::time::Duration = std::time::Duration::from_secs(300);

fn next_wait(prev: Option<std::time::Duration>) -> std::time::Duration {
    prev.map_or(RETRY_FIRST, |w| (w * 2).min(RETRY_MAX))
}

fn too_soon(retry: Option<(u64, std::time::Instant, std::time::Duration)>, key: u64, now: std::time::Instant) -> bool {
    retry.is_some_and(|(k, at, wait)| k == key && now.checked_duration_since(at).is_some_and(|d| d < wait))
}

pub fn failed() -> Option<String> {
    mutex(&FAILED).clone()
}

fn digest(dir: &str, v: &Vpn, lan_if: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    serde_json::to_string(v).unwrap_or_default().hash(&mut h);
    std::fs::read(keys_path(dir)).unwrap_or_default().hash(&mut h);
    lan_if.hash(&mut h);
    h.finish()
}

pub fn sync(dir: &str, v: &Vpn, lan_if: &str, want: bool) {
    let _one = mutex(&SYNC);
    let on = want && v.on;
    let d = digest(dir, v, lan_if);
    let last = mutex(&APPLIED).clone();
    let same = match &last {
        Some((state, h)) => *state == "on" && on && *h == d && link_exists(),
        None => false,
    } || (!on && last.as_ref().map(|(s, _)| s == "off").unwrap_or(false) && !link_exists());
    if same && mutex(&FAILED).is_none() {
        return;
    }
    let key = d ^ u64::from(on);
    let now = std::time::Instant::now();
    if mutex(&FAILED).is_some() && too_soon(*mutex(&RETRY), key, now) {
        return;
    }
    let res = if on { bring_up(dir, v, lan_if) } else { take_down() };
    {
        let mut r = mutex(&RETRY);
        *r = match &res {
            Ok(()) => None,
            Err(_) => Some((key, now, next_wait(r.filter(|x| x.0 == key).map(|x| x.2)))),
        };
    }
    let applied = res.is_ok().then(|| (if on { "on" } else { "off" }.to_string(), d));
    *mutex(&APPLIED) = applied;
    let mut f = mutex(&FAILED);
    match res {
        Ok(()) => *f = None,
        Err(e) => {
            if f.as_deref() != Some(e.as_str()) {
                eprintln!("vpn: {e}");
            }
            *f = Some(e);
        }
    }
}

fn bring_up(dir: &str, v: &Vpn, lan_if: &str) -> Result<(), String> {
    let key = server_key(dir)?;
    if !link_exists() {
        ip(&["link", "add", IFACE, "type", "wireguard"]).map_err(|e| format!("can't make the WireGuard link (does this kernel have WireGuard?): {e}"))?;
    }
    super::wgnl::set(IFACE, &key, v.port, &peer_sets(dir, v)).map_err(|e| format!("can't load the WireGuard settings: {e}"))?;
    ip(&["addr", "replace", &format!("{}/{}", v.gateway_ip(), v.prefix_len), "dev", IFACE])?;
    let _ = flush_other_addrs(v);
    ip(&["link", "set", IFACE, "mtu", "1420", "up"])?;
    crate::nft(&["-f", "-"], Some(&format!("table inet {TABLE}\ndelete table inet {TABLE}\n{}", nft(v, lan_if)))).map(|_| ())
}

fn flush_other_addrs(v: &Vpn) -> Result<(), String> {
    let o = std::process::Command::new("ip").args(["-4", "-o", "addr", "show", "dev", IFACE]).output().map_err(|e| e.to_string())?;
    let want = format!("{}/{}", v.gateway_ip(), v.prefix_len);
    for l in String::from_utf8_lossy(&o.stdout).lines() {
        if let Some(a) = l.split_whitespace().skip_while(|w| *w != "inet").nth(1) {
            if a != want {
                let _ = ip(&["addr", "del", a, "dev", IFACE]);
            }
        }
    }
    Ok(())
}

fn take_down() -> Result<(), String> {
    if link_exists() {
        ip(&["link", "del", IFACE])?;
    }
    crate::nft(&["-f", "-"], Some(&format!("table inet {TABLE}\ndelete table inet {TABLE}\n"))).map(|_| ())
}

pub fn changed() {
    *mutex(&APPLIED) = None;
}

pub fn stats() -> BTreeMap<String, super::wgnl::PeerStat> {
    if !link_exists() {
        return BTreeMap::new();
    }
    super::wgnl::stats(IFACE).unwrap_or_default().into_iter().map(|s| (b64(&s.public), s)).collect()
}

pub fn connected(last_handshake: i64, now: i64) -> bool {
    last_handshake > 0 && now - last_handshake < 180
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlapping_syncs_never_hang() {
        let dir = std::env::temp_dir().join(format!("fgw-vpn-sync-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let dir = dir.to_string_lossy().to_string();
        let v = Vpn::default();
        let d = digest(&dir, &v, "x");
        let (tx, rx) = std::sync::mpsc::channel();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut hs = vec![];
        {
            let stop = stop.clone();
            hs.push(std::thread::spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    *mutex(&APPLIED) = Some(("off".into(), d));
                    *mutex(&FAILED) = None;
                    std::thread::yield_now();
                }
            }));
        }
        for _ in 0..4 {
            let (dir, v, tx) = (dir.clone(), v.clone(), tx.clone());
            hs.push(std::thread::spawn(move || {
                for _ in 0..300 {
                    sync(&dir, &v, "x", false);
                }
                let _ = tx.send(());
            }));
        }
        for _ in 0..4 {
            rx.recv_timeout(std::time::Duration::from_secs(60)).expect("vpn::sync calls hung (lock order)");
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for h in hs {
            let _ = h.join();
        }
    }

    #[test]
    #[ignore]
    fn live_sync_in_vm() {
        let d = std::env::temp_dir().join("fgw-vpn-live");
        let _ = std::fs::create_dir_all(&d);
        let dir = d.to_str().unwrap();
        let mut v = Vpn::default();
        v.on = true;
        sync(dir, &v, "lo", true);
        assert_eq!(failed(), None);
        let (_, pk) = new_peer_keys(dir, 1).map(|k| ((), k)).unwrap();
        v.peers.push(Peer { id: 1, name: "a".into(), ip: "10.99.0.2".parse().unwrap(), allowed: Allowed::Trusted, public: pk });
        changed();
        sync(dir, &v, "lo", true);
        assert_eq!(failed(), None);
    }

    fn peer(id: u32, ip: &str, a: Allowed) -> Peer {
        Peer { id, name: format!("p{id}"), ip: ip.parse().unwrap(), allowed: a, public: b64(&[id as u8; 32]) }
    }

    #[test]
    fn base64_round_trips_and_matches_wireguard_keys() {
        for n in 0..40 {
            let d: Vec<u8> = (0..n as u8).collect();
            assert_eq!(unb64(&b64(&d)).unwrap(), d);
        }
        assert_eq!(b64(&[0; 32]).len(), 44);
        assert!(unb64("not*base64").is_none());
    }

    #[test]
    fn keys_are_clamped_and_public_matches() {
        let (s, p) = keypair().unwrap();
        assert_eq!(s[0] & 7, 0);
        assert_eq!(s[31] & 0x80, 0);
        assert_eq!(s[31] & 0x40, 0x40);
        assert_eq!(public_of(&s), p);
        let a: [u8; 32] = [0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a];
        assert_eq!(public_of(&a)[..4], [0x85, 0x20, 0xf0, 0x09]);
    }

    #[test]
    fn addresses_skip_gateway_and_used_ones() {
        let mut v = Vpn::default();
        assert_eq!(v.gateway_ip(), "10.99.0.1".parse::<Ipv4Addr>().unwrap());
        assert_eq!(v.free_ip(), Some("10.99.0.2".parse().unwrap()));
        v.peers.push(peer(1, "10.99.0.2", Allowed::All));
        assert_eq!(v.free_ip(), Some("10.99.0.3".parse().unwrap()));
        v.prefix_len = 30;
        assert_eq!(v.free_ip(), None);
    }

    #[test]
    fn peer_config_and_dns_follow_access() {
        let dir = std::env::temp_dir().join(format!("fgw-vpn-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let d = dir.to_str().unwrap();
        let mut v = Vpn::default();
        let pubk = new_peer_keys(d, 1).unwrap();
        let p = Peer { public: pubk, ..peer(1, "10.99.0.2", Allowed::Trusted) };
        v.peers.push(p.clone());
        let main = ("192.168.50.1".parse().unwrap(), 24);
        let t = peer_conf(d, &v, &p, "203.0.113.5:51820", main, &peer_dns(&v, &p, &["9.9.9.9".parse().unwrap(), "192.168.50.1".parse().unwrap()], false, main)).unwrap();
        assert!(t.contains("AllowedIPs = 192.168.50.0/24, 10.99.0.1/32"));
        assert!(t.contains("DNS = 192.168.50.1\n"));
        assert!(t.contains("Endpoint = 203.0.113.5:51820"));
        assert!(t.contains("PresharedKey = "));
        let all = Peer { allowed: Allowed::All, ..p.clone() };
        assert!(peer_conf(d, &v, &all, "x:1", main, &[]).unwrap().contains("AllowedIPs = 0.0.0.0/0, ::/0"));
        assert_eq!(peer_dns(&v, &p, &[], true, main), vec![v.gateway_ip()]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(keys_path(d)).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert!(!serde_json::to_string(&v).unwrap().contains(&load_keys(d).unwrap().peers[&1].key));
        forget_peer_keys(d, 1).unwrap();
        assert!(peer_conf(d, &v, &p, "x:1", main, &[]).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn qr_is_a_png() {
        let q = qr_png("[Interface]\nPrivateKey = abc\n").unwrap();
        let png = unb64(q.strip_prefix("data:image/png;base64,").unwrap()).unwrap();
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
    }

    #[test]
    fn table_marks_tunnel_as_lan_and_fences_trusted_peers() {
        let mut v = Vpn::default();
        v.peers = vec![peer(1, "10.99.0.2", Allowed::Trusted), peer(2, "10.99.0.3", Allowed::All)];
        let t = nft(&v, "br-fgw");
        assert!(t.contains(&format!("iifname \"fgw-wg\" meta mark set {MARK_LAN}")));
        assert!(t.contains("ip saddr { 10.99.0.2 } oifname != \"br-fgw\""));
        assert!(!t.contains("10.99.0.3"));
        assert!(t.contains("ip saddr != 10.99.0.0/24 drop"));
    }

    #[test]
    fn connected_means_a_recent_handshake() {
        assert!(!connected(0, 1000));
        assert!(connected(900, 1000));
        assert!(!connected(700, 1000));
    }

    #[test]
    fn vpn_keys_load_and_save_after_h5_piece_2() {
        let dir = std::env::temp_dir().join(format!("fgw-h5-vpn-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let d = dir.to_str().unwrap();
        let first = server_key(d).unwrap();
        let peer_pub = new_peer_keys(d, 1).unwrap();
        let _ = new_peer_keys(d, 2).unwrap();
        assert_eq!(server_key(d).unwrap(), first, "a good file keeps the server key");
        assert_eq!(load_keys(d).unwrap().peers[&1].key.is_empty(), false);
        let prev = format!("{d}/{KEYS}.prev");
        assert!(std::path::Path::new(&prev).exists(), "save_keys keeps .prev");
        let prev_k: Keys = serde_json::from_str(&std::fs::read_to_string(&prev).unwrap()).unwrap();
        assert_eq!(key32(&prev_k.server).unwrap(), first);
        assert!(prev_k.peers.contains_key(&1), "the last good copy has peer 1 from the previous save");
        assert!(!prev_k.peers.contains_key(&2), "peer 2 is only in the current file");
        let _ = peer_pub;
        let peer_key = prev_k.peers[&1].key.clone();

        std::fs::write(keys_path(d), "not json {{{").unwrap();
        assert_eq!(server_key(d).unwrap(), first, "a damaged file with a good .prev must keep the server key");
        let k = load_keys(d).unwrap();
        assert_eq!(key32(&k.server).unwrap(), first);
        assert_eq!(k.peers[&1].key, peer_key, "peer keys in .prev must not be dropped");
        assert!(!k.peers.contains_key(&2), "peer 2 was only in the damaged file, so .prev cannot keep it");
        let names: Vec<String> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        let bad = names.iter().find(|n| n.starts_with(&format!("{KEYS}.bad-"))).expect(&format!("damaged file kept as .bad-: {names:?}"));
        assert_eq!(std::fs::read_to_string(dir.join(bad)).unwrap(), "not json {{{");
        assert_eq!(server_key(d).unwrap(), first, "the recovered .prev was put back");
        let _ = std::fs::remove_dir_all(&dir);

        let dir2 = std::env::temp_dir().join(format!("fgw-h5-vpn-noprev-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir2);
        std::fs::create_dir_all(&dir2).unwrap();
        let d2 = dir2.to_str().unwrap();
        std::fs::write(keys_path(d2), "not json {{{").unwrap();
        let err = server_key(d2).unwrap_err();
        assert!(err.contains("was not made"), "{err}");
        assert_eq!(std::fs::read_to_string(keys_path(d2)).unwrap(), "not json {{{", "the damaged file is left in place so this is not a first run");
        let names: Vec<String> = std::fs::read_dir(&dir2).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert!(names.iter().any(|n| n.starts_with(&format!("{KEYS}.bad-"))), "a copy is kept as .bad-: {names:?}");
        assert!(load_keys(d2).is_err());
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn a_vpn_that_cannot_come_up_is_retried_with_a_growing_wait_and_at_once_after_a_change() {
        let t = std::time::Instant::now();
        let s = std::time::Duration::from_secs;
        assert_eq!(next_wait(None), s(2));
        assert_eq!(next_wait(Some(s(2))), s(4));
        assert_eq!(next_wait(Some(s(256))), s(300));
        assert_eq!(next_wait(Some(s(300))), s(300));
        assert!(too_soon(Some((7, t, s(4))), 7, t + s(3)));
        assert!(!too_soon(Some((7, t, s(4))), 7, t + s(4)));
        assert!(!too_soon(Some((7, t, s(4))), 8, t + s(1)), "a settings change tries again at once");
        assert!(!too_soon(None, 7, t));
    }
}

