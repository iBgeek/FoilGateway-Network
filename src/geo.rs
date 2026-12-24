use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicU8, Ordering};

pub const SIZE_NOTE: &str = "about 86 MB";
pub const SOURCE: &str = "download.db-ip.com";

pub static PHASE: AtomicU8 = AtomicU8::new(0);
pub static DONE: AtomicU64 = AtomicU64::new(0);
pub static TOTAL: AtomicU64 = AtomicU64::new(0);
pub static NEXT_TRY: AtomicI64 = AtomicI64::new(0);
pub static FAILS: AtomicU32 = AtomicU32::new(0);
pub static BUSY: AtomicBool = AtomicBool::new(false);
pub static FORCE: AtomicBool = AtomicBool::new(false);

pub fn backoff(fails: u32) -> i64 {
    [60, 300, 900, 3600][(fails.max(1) as usize - 1).min(3)]
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Span {
    start: u128,
    end: u128,
    cc: [u8; 2],
    lat: i16,
    lon: i16,
}

const REC: usize = 38;
const STRIDE: usize = 64;
const CHUNK: usize = 4096;

fn decode(c: &[u8]) -> Span {
    Span {
        start: u128::from_le_bytes(c[0..16].try_into().unwrap_or([0; 16])),
        end: u128::from_le_bytes(c[16..32].try_into().unwrap_or([0; 16])),
        cc: [c[32], c[33]],
        lat: i16::from_le_bytes([c[34], c[35]]),
        lon: i16::from_le_bytes([c[36], c[37]]),
    }
}

fn encode(s: &Span, out: &mut Vec<u8>) {
    out.extend_from_slice(&s.start.to_le_bytes());
    out.extend_from_slice(&s.end.to_le_bytes());
    out.extend_from_slice(&s.cc);
    out.extend_from_slice(&s.lat.to_le_bytes());
    out.extend_from_slice(&s.lon.to_le_bytes());
}

#[derive(Default)]
struct Table {
    file: Option<std::fs::File>,
    n: usize,
    index: Vec<u128>,
}

impl Table {
    fn open(path: &Path) -> Table {
        let Ok(file) = std::fs::File::open(path) else { return Table::default() };
        let n = file.metadata().map(|m| m.len() as usize / REC).unwrap_or(0);
        let mut t = Table { file: Some(file), n, index: Vec::new() };
        let mut index = Vec::with_capacity(n.div_ceil(STRIDE));
        let mut last = None;
        let mut sorted = true;
        let read = t.scan(|i, s| {
            sorted &= last.is_none_or(|l| l <= s.start);
            last = Some(s.start);
            if i % STRIDE == 0 {
                index.push(s.start);
            }
        });
        t.n = if sorted { read } else { 0 };
        index.truncate(t.n.div_ceil(STRIDE));
        index.shrink_to_fit();
        t.index = index;
        t
    }

    fn read(&self, from: usize, buf: &mut [u8]) -> bool {
        use std::os::unix::fs::FileExt;
        self.file.as_ref().is_some_and(|f| f.read_exact_at(buf, (from * REC) as u64).is_ok())
    }

    fn scan(&self, mut each: impl FnMut(usize, Span)) -> usize {
        let mut buf = vec![0u8; CHUNK * REC];
        let mut i = 0;
        while i < self.n {
            let k = CHUNK.min(self.n - i);
            if !self.read(i, &mut buf[..k * REC]) {
                return i;
            }
            for (j, c) in buf[..k * REC].chunks_exact(REC).enumerate() {
                each(i + j, decode(c));
            }
            i += k;
        }
        i
    }

    fn find(&self, k: u128) -> Option<Span> {
        let from = self.index.partition_point(|s| *s <= k).checked_sub(1)? * STRIDE;
        let count = STRIDE.min(self.n.checked_sub(from)?);
        let mut buf = [0u8; STRIDE * REC];
        if !self.read(from, &mut buf[..count * REC]) {
            return None;
        }
        let s = buf[..count * REC].chunks_exact(REC).map(decode).take_while(|s| s.start <= k).last()?;
        (k <= s.end).then_some(s)
    }
}

#[derive(Default)]
pub struct Db {
    v4: Table,
    v6: Table,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct Place {
    pub country: String,
    pub lat: f64,
    pub lon: f64,
}

fn key(ip: IpAddr) -> (bool, u128) {
    match ip {
        IpAddr::V4(v) => (true, u32::from(v) as u128),
        IpAddr::V6(v) => (false, u128::from(v)),
    }
}

fn place(cc: [u8; 2], lat: i16, lon: i16) -> Option<Place> {
    (&cc != b"ZZ").then(|| Place { country: String::from_utf8_lossy(&cc).into(), lat: lat as f64 / 10.0, lon: lon as f64 / 10.0 })
}

fn slot(cc: [u8; 2]) -> Option<usize> {
    let (a, b) = (cc[0].wrapping_sub(b'A') as usize, cc[1].wrapping_sub(b'A') as usize);
    (a < 26 && b < 26).then_some(a * 26 + b)
}

fn merge_into(out: &mut Vec<(u128, u128)>, a: u128, b: u128) {
    match out.last_mut() {
        Some(l) if a <= l.1.saturating_add(1) => l.1 = l.1.max(b),
        _ => out.push((a, b)),
    }
}

fn write_ranges(list: &[(u128, u128)], four: bool) -> String {
    let ip = |x: u128| if four { std::net::Ipv4Addr::from(x as u32).to_string() } else { std::net::Ipv6Addr::from(x).to_string() };
    let mut out = String::with_capacity(list.len() * if four { 32 } else { 48 });
    for (i, &(a, b)) in list.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str(&ip(a));
        if b != a {
            out.push('-');
            out.push_str(&ip(b));
        }
    }
    out
}

impl Db {
    pub fn loaded(&self) -> bool {
        self.v4.n > 0 || self.v6.n > 0
    }

    pub fn locate(&self, ip: IpAddr) -> Option<Place> {
        if !crate::maptraffic::public_ip(ip) { return None; }
        let (four, k) = key(ip);
        let s = if four { self.v4.find(k) } else { self.v6.find(k) }?;
        place(s.cc, s.lat, s.lon)
    }

    pub fn block_ranges(&self, codes: &[String]) -> crate::rules::Elems {
        let mut on = [false; 676];
        for c in codes {
            if let Some(i) = c.as_bytes().get(..2).and_then(|b| slot([b[0], b[1]])) {
                on[i] = true;
            }
        }
        let pick = |cc: [u8; 2]| slot(cc).is_some_and(|i| on[i]);
        let (mut r4, mut r6) = (Vec::new(), Vec::new());
        if on.contains(&true) {
            self.v4.scan(|_, s| if pick(s.cc) { merge_into(&mut r4, s.start & u32::MAX as u128, s.end & u32::MAX as u128) });
            self.v6.scan(|_, s| if pick(s.cc) { merge_into(&mut r6, s.start, s.end) });
        }
        crate::rules::Elems { v4: write_ranges(&r4, true), v6: write_ranges(&r6, false), n4: r4.len(), n6: r6.len(), hidden: false }
    }

    pub fn open(dir: &Path) -> Db {
        Db { v4: Table::open(&dir.join("geo4.bin")), v6: Table::open(&dir.join("geo6.bin")) }
    }

    #[cfg(test)]
    fn from_spans(v4: &[Span], v6: &[Span]) -> Db {
        let dir = std::env::temp_dir().join(format!("fgw-geo-spans-{}", crate::auth::token()));
        std::fs::create_dir_all(&dir).unwrap();
        for (name, list) in [("geo4.bin", v4), ("geo6.bin", v6)] {
            let mut out = Vec::new();
            list.iter().for_each(|s| encode(s, &mut out));
            std::fs::write(dir.join(name), out).unwrap();
        }
        let db = Db::open(&dir);
        let _ = std::fs::remove_dir_all(dir);
        db
    }
}

pub fn build(csv: impl Read, dir: &Path) -> Result<usize, String> {
    let mut v4: Vec<Span> = Vec::new();
    let mut v6: Vec<Span> = Vec::new();
    let mut rows = 0usize;
    for line in BufReader::new(csv).lines() {
        let line = line.map_err(|e| format!("location file unreadable: {e}"))?;
        let f = split_csv(&line);
        if f.len() < 8 {
            continue;
        }
        let (Ok(a), Ok(b)) = (f[0].parse::<IpAddr>(), f[1].parse::<IpAddr>()) else { continue };
        let cc = f[3].as_bytes();
        if cc.len() != 2 {
            continue;
        }
        rows += 1;
        let deg = |s: &str| (s.parse::<f64>().unwrap_or(0.0) * 10.0).round() as i16;
        let (four, start) = key(a);
        let span = Span { start, end: key(b).1, cc: [cc[0], cc[1]], lat: deg(&f[6]), lon: deg(&f[7]) };
        let list = if four { &mut v4 } else { &mut v6 };
        match list.last_mut() {
            Some(l) if l.cc == span.cc && l.end.saturating_add(1) == span.start && (l.lat - span.lat).abs() <= 10 && (l.lon - span.lon).abs() <= 10 => l.end = span.end,
            _ => list.push(span),
        }
    }
    if rows < 1000 {
        return Err("the location file looked wrong, kept the old one".into());
    }
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    for (name, list) in [("geo4.bin", &v4), ("geo6.bin", &v6)] {
        let mut out = Vec::with_capacity(list.len() * 38);
        list.iter().for_each(|s| encode(s, &mut out));
        let tmp = dir.join(format!("{name}.new"));
        std::fs::File::create(&tmp).and_then(|mut f| f.write_all(&out).and_then(|_| f.sync_all())).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, dir.join(name)).map_err(|e| e.to_string())?;
    }
    sync_dir(dir);
    Ok(v4.len() + v6.len())
}

fn sync_dir(dir: &Path) {
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
}

fn save_meta(dir: &Path, m: &Meta) {
    let tmp = dir.join("geo.json.new");
    let text = serde_json::to_string(m).unwrap_or_default();
    if std::fs::File::create(&tmp).and_then(|mut f| f.write_all(text.as_bytes()).and_then(|_| f.sync_all())).is_ok() && std::fs::rename(&tmp, dir.join("geo.json")).is_ok() {
        sync_dir(dir);
    }
}

fn file_len(dir: &Path, name: &str) -> Option<u64> {
    std::fs::metadata(dir.join(name)).ok().map(|m| m.len())
}

pub fn files_ok(dir: &Path, m: &Meta) -> bool {
    let (Some(a), Some(b)) = (file_len(dir, "geo4.bin"), file_len(dir, "geo6.bin")) else { return false };
    if a == 0 || a % 38 != 0 || b % 38 != 0 {
        return false;
    }
    m.sizes.len() != 2 || m.sizes == [a, b]
}

fn split_csv(line: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut quoted = false;
    for c in line.chars() {
        match c {
            '"' => quoted = !quoted,
            ',' if !quoted => out.push(String::new()),
            _ => if let Some(last) = out.last_mut() { last.push(c); },
        }
    }
    out
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
pub struct Meta {
    pub month: String,
    pub fetched_at: i64,
    pub url: String,
    pub bytes: u64,
    pub error: String,
    #[serde(default)]
    pub sizes: Vec<u64>,
}

pub fn meta(dir: &Path) -> Meta {
    std::fs::read_to_string(dir.join("geo.json")).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

pub fn refresh(dir: &Path, month: &str, prev: &str, first: bool, force: bool) -> Option<Result<String, String>> {
    let base = std::env::var("FOILGW_GEO_URL").unwrap_or_else(|_| format!("https://{SOURCE}"));
    refresh_from(dir, month, prev, first, force, &base)
}

pub fn refresh_from(dir: &Path, month: &str, prev: &str, first: bool, force: bool, base: &str) -> Option<Result<String, String>> {
    let mut old = meta(dir);
    if !old.month.is_empty() && !files_ok(dir, &old) {
        eprintln!("foilgw: location database files on disk are damaged or missing; downloading again");
        old.month.clear();
    }
    if force {
        old.month.clear();
    }
    if old.month == month {
        return None;
    }
    if let Err(e) = std::fs::create_dir_all(dir) {
        let err = format!("Location database can't be saved in {}: {e}", dir.display());
        eprintln!("foilgw: {err}");
        PHASE.store(if first { 3 } else { 0 }, Ordering::Relaxed);
        return Some(Err(err));
    }
    let mut err = String::new();
    for m in [month, prev] {
        if m == old.month && !force {
            return None;
        }
        let url = format!("{base}/free/dbip-city-lite-{m}.csv.gz");
        if first {
            PHASE.store(1, Ordering::Relaxed);
        }
        DONE.store(0, Ordering::Relaxed);
        TOTAL.store(0, Ordering::Relaxed);
        let gz = dir.join("dbip.csv.gz");
        eprintln!("foilgw: location database download starting: {url} -> {}", gz.display());
        let step = std::sync::atomic::AtomicU64::new(0);
        let got = crate::lists::download_to(&url, &gz, 400_000_000, &|d, t| {
            DONE.store(d, Ordering::Relaxed);
            TOTAL.store(t, Ordering::Relaxed);
            let s = (d * 10).checked_div(t).unwrap_or(d / 10_000_000);
            if s > step.load(Ordering::Relaxed) {
                step.store(s, Ordering::Relaxed);
                eprintln!("foilgw: location database {:.1} of {} MB", d as f64 / 1e6, if t > 0 { format!("{:.1}", t as f64 / 1e6) } else { "?".into() });
            }
        });
        if let Ok(b) = &got {
            eprintln!("foilgw: location database downloaded, {:.1} MB, building lookups", *b as f64 / 1e6);
        }
        let res = got.and_then(|bytes| {
            PHASE.store(if first { 2 } else { 0 }, Ordering::Relaxed);
            let f = std::fs::File::open(&gz).map_err(|e| e.to_string())?;
            build(flate2::read::GzDecoder::new(f), dir).map(|_| bytes)
        });
        let _ = std::fs::remove_file(&gz);
        match res {
            Ok(bytes) => {
                let sizes = vec![file_len(dir, "geo4.bin").unwrap_or(0), file_len(dir, "geo6.bin").unwrap_or(0)];
                let m = Meta { month: m.into(), fetched_at: crate::caplog::now(), url: url.clone(), bytes, error: String::new(), sizes };
                save_meta(dir, &m);
                PHASE.store(0, Ordering::Relaxed);
                eprintln!("foilgw: location database ready ({})", m.month);
                return Some(Ok(format!("Location database downloaded from {url}, {:.1} MB.", bytes as f64 / 1e6)));
            }
            Err(e) => {
                err = format!("Location database download from {url} failed: {e}");
                eprintln!("foilgw: {err}");
            }
        }
    }
    PHASE.store(if first { 3 } else { 0 }, Ordering::Relaxed);
    save_meta(dir, &Meta { error: err.clone(), ..meta(dir) });
    Some(Err(err))
}

pub fn countries() -> &'static BTreeMap<&'static str, &'static str> {
    static MAP: std::sync::OnceLock<BTreeMap<&'static str, &'static str>> = std::sync::OnceLock::new();
    MAP.get_or_init(|| include_str!("../assets/countries.txt").lines().filter_map(|l| l.split_once('\t')).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_locate_and_cidrs() {
        let mut csv = String::new();
        for i in 0..1200u32 {
            let a = std::net::Ipv4Addr::from(0x0100_0000 + i * 256);
            let b = std::net::Ipv4Addr::from(0x0100_0000 + i * 256 + 255);
            let cc = if i < 600 { "AU" } else { "CN" };
            let lon = if i < 600 { "151.2" } else { "116.4" };
            csv += &format!("{a},{b},OC,{cc},\"Some, Region\",City,-33.8,{lon}\n");
        }
        csv += "2001:4860::,2001:4860::ffff,EU,DE,x,y,52.5,13.4\n";
        let dir = std::env::temp_dir().join(format!("fgw-geo-{}", crate::auth::token()));
        assert_eq!(build(csv.as_bytes(), &dir).unwrap(), 3);
        let db = Db::open(&dir);
        assert_eq!(db.locate("1.0.1.5".parse().unwrap()).unwrap().country, "AU");
        assert_eq!(db.locate("1.2.100.1".parse().unwrap()).unwrap().country, "CN");
        assert!(db.locate("9.9.9.9".parse().unwrap()).is_none());
        assert_eq!(db.locate("2001:4860::5".parse().unwrap()).unwrap().country, "DE");
        let au = db.block_ranges(&["AU".into()]);
        assert_eq!((au.v4.as_str(), au.n4, au.n6), ("1.0.0.0-1.2.87.255", 1, 0));
        let both = db.block_ranges(&["AU".into(), "CN".into(), "DE".into()]);
        assert_eq!((both.v4.as_str(), both.v6.as_str()), ("1.0.0.0-1.4.175.255", "2001:4860::-2001:4860::ffff"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn damaged_lookup_files_are_downloaded_again() {
        let dir = std::env::temp_dir().join(format!("fgw-geo-dmg-{}", crate::auth::token()));
        let mut csv = String::new();
        for i in 0..1200u32 {
            let a = std::net::Ipv4Addr::from(0x0100_0000 + i * 512);
            let b = std::net::Ipv4Addr::from(0x0100_0000 + i * 512 + 255);
            csv += &format!("{a},{b},OC,AU,r,c,{}.0,151.2\n", i % 80);
        }
        build(csv.as_bytes(), &dir).unwrap();
        let sizes = vec![file_len(&dir, "geo4.bin").unwrap(), file_len(&dir, "geo6.bin").unwrap()];
        save_meta(&dir, &Meta { month: "2026-11".into(), sizes, ..Default::default() });
        assert!(files_ok(&dir, &meta(&dir)));
        assert!(refresh_from(&dir, "2026-11", "2026-10", false, false, "http://127.0.0.1:9").is_none());
        let f = std::fs::OpenOptions::new().write(true).open(dir.join("geo4.bin")).unwrap();
        f.set_len(38 * 10).unwrap();
        assert!(!files_ok(&dir, &meta(&dir)));
        let r = refresh_from(&dir, "2026-11", "2026-10", false, false, "http://127.0.0.1:9");
        assert!(r.unwrap().is_err(), "a download is tried again");
        save_meta(&dir, &Meta { month: "2026-11".into(), ..Default::default() });
        assert!(files_ok(&dir, &meta(&dir)));
        std::fs::write(dir.join("geo4.bin"), [0u8; 50]).unwrap();
        assert!(!files_ok(&dir, &meta(&dir)));
        std::fs::write(dir.join("geo4.bin"), []).unwrap();
        assert!(!files_ok(&dir, &meta(&dir)));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn update_now_downloads_again_and_keeps_the_old_copy_if_it_fails() {
        let dir = std::env::temp_dir().join(format!("fgw-geo-force-{}", crate::auth::token()));
        let mut csv = String::new();
        for i in 0..1200u32 {
            let a = std::net::Ipv4Addr::from(0x0100_0000 + i * 512);
            let b = std::net::Ipv4Addr::from(0x0100_0000 + i * 512 + 255);
            csv += &format!("{a},{b},OC,AU,r,c,1.0,151.2\n");
        }
        build(csv.as_bytes(), &dir).unwrap();
        let sizes = vec![file_len(&dir, "geo4.bin").unwrap(), file_len(&dir, "geo6.bin").unwrap()];
        save_meta(&dir, &Meta { month: "2026-11".into(), sizes, ..Default::default() });
        assert!(refresh_from(&dir, "2026-11", "2026-10", false, false, "http://127.0.0.1:9").is_none(), "current copy, no forced update: nothing fetched");
        let r = refresh_from(&dir, "2026-11", "2026-10", false, true, "http://127.0.0.1:9");
        assert!(r.unwrap().is_err(), "Update Now tries a download even though this month's copy is on disk");
        assert!(files_ok(&dir, &meta(&dir)), "a failed update leaves the old database working");
        assert_eq!(meta(&dir).month, "2026-11");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn backoff_grows_then_stays() {
        assert_eq!([1, 2, 3, 4, 9].map(backoff), [60, 300, 900, 3600, 3600]);
    }

    #[test]
    #[ignore]
    fn real_download() {
        let dir = std::env::temp_dir().join("fg-geo-real").join("geo");
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
        let (m, prev) = crate::app::month_of(crate::caplog::now());
        let t = std::time::Instant::now();
        let watch = std::thread::spawn(|| for _ in 0..600 {
            std::thread::sleep(std::time::Duration::from_secs(2));
            let (p, d, t) = (PHASE.load(Ordering::Relaxed), DONE.load(Ordering::Relaxed), TOTAL.load(Ordering::Relaxed));
            eprintln!("phase {p} {d} of {t}");
            if p == 0 || p == 3 { break; }
        });
        let r = refresh(&dir, &m, &prev, true, false).unwrap();
        eprintln!("{r:?} in {:?}", t.elapsed());
        let _ = watch.join();
        let db = Db::open(&dir);
        assert!(db.loaded());
        assert_eq!(db.locate("8.8.8.8".parse().unwrap()).unwrap().country, "US");
    }

    #[test]
    fn refresh_makes_its_folder() {
        let dir = std::env::temp_dir().join(format!("fg-geo-{}", std::process::id())).join("geo");
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
        let r = refresh_from(&dir, "2026-11", "2026-10", true, false, "http://127.0.0.1:9");
        assert!(dir.is_dir());
        let e = r.unwrap().unwrap_err();
        assert!(e.contains("127.0.0.1:9"), "{e}");
        assert!(!meta(&dir).error.is_empty());
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }
}

#[cfg(test)]
mod non_public_regressions {
    use super::*;
    #[test]
    fn link_local_and_multicast_are_never_foreign_countries() {
        let db = Db::from_spans(&[Span { start: 0, end: u32::MAX as u128, cc: *b"ZA", lat: 0, lon: 0 }], &[Span { start: 0, end: u128::MAX, cc: *b"ZA", lat: 0, lon: 0 }]);
        for ip in ["fe80::1", "ff02::fb", "ff02::1:3", "::", "::1", "fc00::1", "192.168.1.1", "224.0.0.251", "127.0.0.1", "0.0.0.0"] {
            assert!(db.locate(ip.parse().unwrap()).is_none(), "{ip}");
        }
        assert_eq!(db.locate("8.8.8.8".parse().unwrap()).unwrap().country, "ZA");
    }
}

#[cfg(test)]
mod all_country_coverage {
    use super::*;
    #[test]
    fn every_supported_code_builds_both_family_ranges_and_looks_up() {
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        for (i, code) in countries().keys().enumerate() {
            let c = code.as_bytes();
            let cc = [c[0], c[1]];
            let start = 0x01000000 + (i as u32) * 256;
            v4.push(Span { start: start as u128, end: start as u128 + 255, cc, lat: 0, lon: 0 });
            let start = u128::from("2600::".parse::<std::net::Ipv6Addr>().unwrap()) + ((i as u128) << 64);
            v6.push(Span { start, end: start + 65535, cc, lat: 0, lon: 0 });
        }
        let db = Db::from_spans(&v4, &v6);
        for (i, code) in countries().keys().enumerate() {
            let ip = std::net::Ipv4Addr::from(0x01000001 + (i as u32) * 256);
            let ip6 = std::net::Ipv6Addr::from(u128::from("2600::".parse::<std::net::Ipv6Addr>().unwrap()) + ((i as u128) << 64) + 1);
            assert_eq!(db.locate(ip.into()).unwrap().country, *code);
            assert_eq!(db.locate(ip6.into()).unwrap().country, *code);
            let e = db.block_ranges(&[code.to_string()]);
            assert_eq!((e.n4, e.n6), (1, 1), "{code}");
            assert_eq!(e.v4, format!("{}-{}", std::net::Ipv4Addr::from(u32::from(ip) - 1), std::net::Ipv4Addr::from(u32::from(ip) + 254)));
            assert_eq!(e.v6, format!("{}-{}", std::net::Ipv6Addr::from(u128::from(ip6) - 1), std::net::Ipv6Addr::from(u128::from(ip6) + 65534)));
        }
        let all: Vec<_> = countries().keys().map(|s| s.to_string()).collect();
        let ranges = db.block_ranges(&all);
        assert_eq!(ranges.n4, 1);
        assert_eq!(ranges.n6, all.len());
        let alternating: Vec<_> = all.iter().step_by(2).cloned().collect();
        let ranges = db.block_ranges(&alternating);
        assert_eq!((ranges.n4, ranges.n6), (alternating.len(), alternating.len()));
        let unknown = db.block_ranges(&["not-a-country".into()]);
        assert!(unknown.v4.is_empty() && unknown.v6.is_empty());
    }
}

#[cfg(test)]
mod file_backed_lookups {
    use super::*;

    fn spans(n: usize, gap: u128, width: u128, base: u128) -> Vec<Span> {
        (0..n as u128).map(|i| {
            let start = base + i * (width + gap);
            let cc = [b'A' + (i % 26) as u8, b'A' + ((i / 26) % 26) as u8];
            Span { start, end: start + width - 1, cc, lat: (i % 900) as i16, lon: -((i % 1800) as i16) }
        }).collect()
    }

    fn linear(list: &[Span], k: u128) -> Option<Span> {
        list.iter().rev().find(|s| s.start <= k).filter(|s| k <= s.end).copied()
    }

    #[test]
    fn lookups_match_a_linear_search_at_every_block_edge_and_gap() {
        for n in [1, STRIDE - 1, STRIDE, STRIDE + 1, 3 * STRIDE, 3 * STRIDE + 7, CHUNK + 3] {
            let v4 = spans(n, 3, 5, 0x0100_0000);
            let v6 = spans(n, 1 << 70, 1 << 64, 0x2600_u128 << 112);
            let db = Db::from_spans(&v4, &v6);
            assert!(db.loaded());
            for (list, four) in [(&v4, true), (&v6, false)] {
                let last = list.last().unwrap().end;
                let mut probes = vec![list[0].start.saturating_sub(1), last, last + 1];
                for s in list.iter() {
                    probes.extend([s.start, s.end, s.end + 1, s.start + (s.end - s.start) / 2]);
                }
                for k in probes {
                    let ip = if four { IpAddr::from(std::net::Ipv4Addr::from(k as u32)) } else { IpAddr::from(std::net::Ipv6Addr::from(k)) };
                    if !crate::maptraffic::public_ip(ip) {
                        continue;
                    }
                    let want = linear(list, k).and_then(|s| place(s.cc, s.lat, s.lon));
                    assert_eq!(db.locate(ip), want, "n={n} four={four} k={k:#x}");
                }
            }
        }
    }

    #[test]
    fn a_file_cut_short_after_opening_fails_closed_without_panicking() {
        let dir = std::env::temp_dir().join(format!("fgw-geo-cut-{}", crate::auth::token()));
        std::fs::create_dir_all(&dir).unwrap();
        let v4 = spans(5 * STRIDE, 0, 256, 0x0100_0000);
        let mut out = Vec::new();
        v4.iter().for_each(|s| encode(s, &mut out));
        std::fs::write(dir.join("geo4.bin"), &out).unwrap();
        let db = Db::open(&dir);
        let late: IpAddr = std::net::Ipv4Addr::from(v4.last().unwrap().start as u32).into();
        assert!(db.locate(late).is_some());
        std::fs::OpenOptions::new().write(true).open(dir.join("geo4.bin")).unwrap().set_len((REC * 10) as u64).unwrap();
        assert_eq!(db.locate(late), None);
        let e = db.block_ranges(&["AA".into(), "BA".into()]);
        assert!(e.n4 <= 10);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn unsorted_or_partial_files_are_not_trusted() {
        let mut v4 = spans(STRIDE + 5, 0, 256, 0x0100_0000);
        v4.swap(3, 40);
        let db = Db::from_spans(&v4, &[]);
        assert!(!db.loaded());
        assert_eq!(db.locate("1.0.0.1".parse().unwrap()), None);
        let dir = std::env::temp_dir().join(format!("fgw-geo-part-{}", crate::auth::token()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut out = Vec::new();
        spans(3, 0, 256, 0x0100_0000).iter().for_each(|s| encode(s, &mut out));
        out.extend_from_slice(&[7u8; 20]);
        std::fs::write(dir.join("geo4.bin"), &out).unwrap();
        let db = Db::open(&dir);
        assert!(db.loaded());
        assert!(db.locate("1.0.2.9".parse().unwrap()).is_some());
        assert_eq!(db.locate("1.0.3.9".parse().unwrap()), None);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_database_stays_on_disk_not_in_memory() {
        let v4 = spans(20 * CHUNK, 0, 256, 0x0100_0000);
        let db = Db::from_spans(&v4, &[]);
        assert_eq!(db.v4.n, v4.len());
        assert_eq!(db.v4.index.len(), v4.len().div_ceil(STRIDE));
        assert!(db.v4.index.capacity() * 16 <= v4.len() * REC / STRIDE * 2);
    }
}
