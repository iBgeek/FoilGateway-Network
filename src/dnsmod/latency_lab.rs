use super::listen;
use super::qlog::Row;
use super::server::Done;
use super::service::Dns;
use super::upstream::{self, Proto};
use super::wire;
use crate::locks::write_lock;
use std::collections::HashSet;
use std::net::UdpSocket;
use std::sync::Arc;
use std::time::{Duration, Instant};

const NAMES: &[&str] = &[
    "google.com", "youtube.com", "facebook.com", "wikipedia.org", "amazon.com", "apple.com", "microsoft.com", "netflix.com",
    "github.com", "cloudflare.com", "reddit.com", "x.com", "instagram.com", "linkedin.com", "bing.com", "yahoo.com",
    "office.com", "live.com", "zoom.us", "twitch.tv", "ebay.com", "paypal.com", "adobe.com", "dropbox.com", "spotify.com",
    "whatsapp.com", "tiktok.com", "pinterest.com", "imdb.com", "nytimes.com", "cnn.com", "bbc.co.uk", "debian.org",
    "mozilla.org", "rust-lang.org", "stackoverflow.com", "salesforce.com", "openai.com", "fedex.com", "ups.com",
];

fn env(k: &str, d: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| d.to_string())
}

fn conns(port: u16) -> HashSet<String> {
    let me = format!("pid={},", std::process::id());
    let out = std::process::Command::new("ss").args(["-Htnp", "state", "established", &format!("( dport = :{port} )")]).output().unwrap();
    String::from_utf8_lossy(&out.stdout).lines().filter(|l| l.contains(&me)).filter_map(|l| l.split_whitespace().nth(2).map(str::to_string)).collect()
}

fn pct(v: &mut [u128], p: f64) -> u128 {
    v.sort();
    v[((v.len() - 1) as f64 * p).round() as usize]
}

#[test]
#[ignore]
fn latency_lab() {
    let proto = match env("FGW_LAT_PROTO", "dot").as_str() { "doh" => Proto::Doh, "plain" => Proto::Plain, _ => Proto::Dot };
    let port = match proto { Proto::Dot => 853, Proto::Doh => 443, Proto::Plain => 53 };
    let gaps: Vec<u64> = env("FGW_LAT_GAPS", "0,5,15,60").split(',').map(|g| g.trim().parse().unwrap()).collect();
    let n: usize = env("FGW_LAT_N", "6").parse().unwrap();
    let rows: i64 = env("FGW_LAT_ROWS", "0").parse().unwrap();
    let dir = std::env::temp_dir().join(format!("fgw-latlab-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let dns = Arc::new(Dns::new(dir.to_str().unwrap()));
    let mut s = super::server::Settings::default();
    s.upstreams = ["cloudflare", "quad9"].iter().flat_map(|p| upstream::from_provider(p, proto).unwrap()).collect();
    s.order = env("FGW_LAT_ORDER", "order");
    s.dnssec = env("FGW_LAT_DNSSEC", "1") == "1";
    s.cache_on = false;
    s.rate_on = false;
    *write_lock(&dns.engine.settings) = s.clone();
    if rows > 0 {
        let t0 = super::server::now() - 7 * 86400;
        for i in 0..rows {
            dns.qlog.add(&Row { t: t0 + i * 7 * 86400 / rows, ip: format!("10.10.10.{}", 2 + i % 40), mac: String::new(), domain: format!("host{}.example{}.com", i % 5000, i % 300), qtype: "A".into(), result: "allowed".into(), why: "Cloudflare".into(), ms: 30 });
        }
        eprintln!("query log filled with {rows} rows");
        let d = dns.clone();
        std::thread::spawn(move || loop {
            let t = Instant::now();
            let _ = d.qlog.rows("", "", "", 200);
            let _ = d.qlog.ips();
            let _ = d.qlog.count_since(super::server::now() - 3600);
            eprintln!("  logs page read took {} ms", t.elapsed().as_millis());
            std::thread::sleep(Duration::from_secs(2));
        });
    }
    let free = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let d = dns.clone();
    let on_done: Arc<listen::OnDone> = Arc::new(move |ip, req: &[u8], done: &Done| d.log(ip, "", req, done));
    let l = listen::start(dns.engine.clone(), free, Arc::new(|_| true), Arc::new(|_| String::new()), on_done).unwrap();
    let d = dns.clone();
    let s2 = s.clone();
    std::thread::spawn(move || loop {
        d.tick(true, &s2, 0);
        std::thread::sleep(Duration::from_secs(60));
    });
    let c = UdpSocket::bind("127.0.0.1:0").unwrap();
    c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    c.connect(("127.0.0.1", free)).unwrap();
    let names: Vec<String> = match std::env::var("FGW_LAT_NAMES") {
        Ok(v) => v.split(',').map(|n| n.trim().to_string()).filter(|n| !n.is_empty()).collect(),
        Err(_) => NAMES.iter().map(|n| n.to_string()).collect(),
    };
    let mut next = 0usize;
    let mut ask = |label: &str| -> (u128, usize) {
        let name = names[next % names.len()].as_str();
        let qt = if (next / names.len()) % 2 == 0 { wire::T_A } else { wire::T_AAAA };
        next += 1;
        let before = conns(port);
        let t = Instant::now();
        c.send(&wire::make_query(next as u16, name, qt)).unwrap();
        let mut b = [0u8; 4096];
        let ok = c.recv(&mut b).is_ok();
        let ms = t.elapsed().as_millis();
        let new = if port == 53 { 0 } else { conns(port).difference(&before).count() };
        eprintln!("  {label} {name} {ms} ms{}{}", if new > 0 { format!(", {new} new connection(s)") } else { String::new() }, if ok { "" } else { " NO ANSWER" });
        (if ok { ms } else { 20_000 }, new)
    };
    ask("warm-up");
    let mut summary = vec![];
    for g in &gaps {
        let mut v = vec![];
        let mut opened = 0;
        for _ in 0..n {
            std::thread::sleep(Duration::from_secs(*g).max(Duration::from_millis(50)));
            let (ms, new) = ask(&format!("gap {g}s"));
            v.push(ms);
            opened += new;
        }
        let line = format!("gap {:>2}s: n={n} p50 {} ms, max {} ms, new connections {opened}", g, pct(&mut v, 0.5), pct(&mut v, 1.0));
        eprintln!("{line}");
        summary.push(line);
    }
    let up = crate::locks::mutex(&dns.engine.up).clone();
    let mut probe: Vec<String> = up.iter().map(|(k, v)| format!("{k}={}ms/{:?}", v.ms, v.ok)).collect();
    probe.sort();
    println!("SUMMARY proto={:?} dnssec={} order={} rows={rows}", proto, s.dnssec, s.order);
    for line in summary {
        println!("SUMMARY {line}");
    }
    println!("SUMMARY upstreams page: {}", probe.join(" "));
    l.stop();
}

#[test]
#[ignore]
fn reuse_after_idle() {
    let u = upstream::from_provider("cloudflare", Proto::Dot).unwrap().remove(0);
    let mode = upstream::Mode { validate: false, cd: true, dnssec_ok: false };
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    for (i, g) in std::iter::once(0).chain(env("FGW_LAT_GAPS", "15,30,45,60,90").split(',').map(|g| g.trim().parse::<u64>().unwrap())).enumerate() {
        std::thread::sleep(Duration::from_secs(g));
        let name = hickory_proto::rr::Name::from_ascii(format!("{}.", NAMES[i])).unwrap();
        let t = Instant::now();
        let r = rt.block_on(upstream::check(&u, &hickory_proto::op::Query::query(name, hickory_proto::rr::RecordType::A), mode));
        println!("SUMMARY after {g:>3}s idle: {} ms {}", t.elapsed().as_millis(), r.err().unwrap_or_default());
    }
}
