use std::os::unix::net::UnixDatagram;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

static STARTED: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
static HEARTBEATS: AtomicU64 = AtomicU64::new(0);
static WATCHDOG_ENABLED: AtomicBool = AtomicBool::new(false);

pub fn mark_started() {
    let _ = STARTED.set(Instant::now());
}

pub fn uptime_secs() -> u64 {
    STARTED.get().map(|t| t.elapsed().as_secs()).unwrap_or(0)
}

pub fn heartbeats() -> u64 {
    HEARTBEATS.load(Ordering::Relaxed)
}

pub fn watchdog_active() -> bool {
    WATCHDOG_ENABLED.load(Ordering::Relaxed)
}

pub fn notify(state: &str) -> bool {
    let Ok(addr) = std::env::var("NOTIFY_SOCKET") else {
        return false;
    };
    if addr.is_empty() {
        return false;
    }
    let Ok(sock) = UnixDatagram::unbound() else {
        return false;
    };
    if let Some(rest) = addr.strip_prefix('@') {
        let mut raw = Vec::with_capacity(rest.len() + 1);
        raw.push(0u8);
        raw.extend_from_slice(rest.as_bytes());
        #[cfg(target_os = "linux")]
        {
            use std::os::linux::net::SocketAddrExt;
            if let Ok(sa) = std::os::unix::net::SocketAddr::from_abstract_name(rest.as_bytes()) {
                return sock.send_to_addr(state.as_bytes(), &sa).is_ok();
            }
        }
        let _ = raw;
        return false;
    }
    sock.send_to(state.as_bytes(), &addr).is_ok()
}

pub fn ready() -> bool {
    notify("READY=1")
}

pub fn stopping() -> bool {
    notify("STOPPING=1")
}

pub fn watchdog() -> bool {
    let ok = notify("WATCHDOG=1");
    HEARTBEATS.fetch_add(1, Ordering::Relaxed);
    ok
}

pub fn watchdog_interval() -> Option<Duration> {
    let usec: u64 = std::env::var("WATCHDOG_USEC").ok()?.trim().parse().ok()?;
    if usec < 100_000 {
        return None;
    }
    let half = (usec / 2).clamp(1_000_000, 15_000_000);
    Some(Duration::from_micros(half))
}

pub fn start_watchdog(stop: Arc<AtomicBool>) {
    mark_started();
    let Some(interval) = watchdog_interval() else {
        return;
    };
    WATCHDOG_ENABLED.store(true, Ordering::Relaxed);
    let _ = std::thread::Builder::new()
        .name("sd-watchdog".into())
        .spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                if notify("WATCHDOG=1") {
                    HEARTBEATS.fetch_add(1, Ordering::Relaxed);
                }
                let mut left = interval;
                while left > Duration::ZERO && !stop.load(Ordering::Relaxed) {
                    let step = left.min(Duration::from_millis(250));
                    std::thread::sleep(step);
                    left = left.saturating_sub(step);
                }
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notify_sends_datagram_to_unix_socket() {
        let dir = std::env::temp_dir().join(format!("fg-sdn-{}", crate::auth::token()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("notify.sock");
        let srv = UnixDatagram::bind(&sock_path).unwrap();
        srv.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        std::env::set_var("NOTIFY_SOCKET", &sock_path);
        assert!(ready());
        let mut buf = [0u8; 64];
        let n = srv.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1");
        std::env::remove_var("NOTIFY_SOCKET");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
