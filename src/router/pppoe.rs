use crate::locks::mutex;
use super::cfg::{RouterCfg, V6Mode, WanMode};
use super::net::PPP;
use std::io::Write;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const SECRET: &str = "pppoe.secret";
pub const PEER_DNS: &str = "/etc/ppp/resolv.conf";
pub const MAX_MTU: u16 = 1492;

pub fn secret(dir: &str) -> Option<String> {
    std::fs::read_to_string(format!("{dir}/{SECRET}")).ok().filter(|s| !s.is_empty())
}

pub fn has_secret(dir: &str) -> bool {
    secret(dir).is_some()
}

pub fn save_secret(dir: &str, pw: &str) -> Result<(), String> {
    let p = format!("{dir}/{SECRET}");
    crate::safefile::write(&p, pw.as_bytes(), true, false).map_err(|e| format!("can't save the PPPoE password: {e}"))
}

pub fn restore_secret(dir: &str, prev: Option<String>) {
    match prev {
        Some(pw) => {
            let _ = save_secret(dir, &pw);
        }
        None => {
            let _ = std::fs::remove_file(format!("{dir}/{SECRET}"));
        }
    }
}

pub fn mtu(r: &RouterCfg) -> u16 {
    if r.wan.mtu > 0 { r.wan.mtu.min(MAX_MTU) } else { MAX_MTU }
}

pub fn args(wan: &str, r: &RouterCfg) -> Vec<String> {
    let m = mtu(r).to_string();
    let mut a: Vec<String> = [
        "plugin", "pppoe.so", &format!("nic-{wan}"), "plugin", "passwordfd.so", "passwordfd", "0",
        "ifname", PPP, "user", &r.wan.pppoe_user, "nodetach", "noauth", "persist", "maxfail", "0", "holdoff", "5",
        "lcp-echo-interval", "10", "lcp-echo-failure", "6", "mtu", &m, "mru", &m,
        "noipdefault", "defaultroute", "replacedefaultroute", "usepeerdns",
        "novj", "nodeflate", "nobsdcomp", "noaccomp", "nopcomp", "noccp",
        "ip-up-script", "/bin/true", "ip-down-script", "/bin/true",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    if r.ipv6.mode == V6Mode::Off {
        a.push("noipv6".into());
    } else {
        a.extend(["+ipv6", "ipv6-up-script", "/bin/true", "ipv6-down-script", "/bin/true"].map(String::from));
    }
    a
}

struct Dialer {
    child: Child,
    key: String,
}

static DIALER: Mutex<Option<Dialer>> = Mutex::new(None);
static LAST_START: Mutex<Option<Instant>> = Mutex::new(None);
const RESTART_GAP: Duration = Duration::from_secs(10);

pub fn pppd_path() -> Option<&'static str> {
    ["/usr/sbin/pppd", "/sbin/pppd"].into_iter().find(|p| std::path::Path::new(p).exists())
}

pub fn problem(dir: &str, r: &RouterCfg) -> Option<String> {
    if pppd_path().is_none() {
        Some("pppd isn't installed on the gateway (package ppp).".into())
    } else if r.wan.pppoe_user.is_empty() {
        Some("No PPPoE username is set.".into())
    } else if !has_secret(dir) {
        Some("No PPPoE password is set.".into())
    } else {
        None
    }
}

fn stop(d: &mut Option<Dialer>) {
    if let Some(mut x) = d.take() {
        let _ = Command::new("kill").args(["-TERM", &x.child.id().to_string()]).status();
        for _ in 0..30 {
            if matches!(x.child.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = x.child.kill();
        let _ = x.child.wait();
    }
}

pub fn tick(dir: &str, wan: &str, r: &RouterCfg, want: bool) {
    let mut d = mutex(&DIALER);
    let want = want && r.wan.mode == WanMode::Pppoe && problem(dir, r).is_none();
    if !want {
        stop(&mut d);
        return;
    }
    let pw = secret(dir).unwrap_or_default();
    let a = args(wan, r);
    let key = format!("{}\n{}", a.join(" "), { use std::hash::{Hash, Hasher}; let mut h = std::collections::hash_map::DefaultHasher::new(); pw.hash(&mut h); h.finish() });
    if let Some(x) = d.as_mut() {
        let gone = !matches!(x.child.try_wait(), Ok(None));
        if !gone && x.key == key {
            return;
        }
        stop(&mut d);
    }
    let mut last = mutex(&LAST_START);
    if last.is_some_and(|t| t.elapsed() < RESTART_GAP) {
        return;
    }
    *last = Some(Instant::now());
    let Some(bin) = pppd_path() else { return };
    match Command::new(bin).args(&a).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn() {
        Ok(mut child) => {
            if let Some(mut i) = child.stdin.take() {
                let _ = i.write_all(pw.as_bytes());
            }
            *d = Some(Dialer { child, key });
        }
        Err(e) => eprintln!("PPPoE: can't start pppd: {e}"),
    }
}

pub fn redial() {
    stop(&mut mutex(&DIALER));
    *mutex(&LAST_START) = None;
}

pub fn dialing() -> bool {
    mutex(&DIALER).as_mut().is_some_and(|x| matches!(x.child.try_wait(), Ok(None)))
}

pub fn peer_dns() -> Vec<std::net::Ipv4Addr> {
    if !std::path::Path::new(&format!("/sys/class/net/{PPP}")).exists() {
        return vec![];
    }
    parse_resolv(&std::fs::read_to_string(PEER_DNS).unwrap_or_default())
}

pub fn parse_resolv(t: &str) -> Vec<std::net::Ipv4Addr> {
    t.lines().filter_map(|l| l.trim().strip_prefix("nameserver")).filter_map(|a| a.trim().parse().ok()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_line_never_carries_the_password_and_uses_our_link() {
        let mut r = RouterCfg::default();
        r.wan.mode = WanMode::Pppoe;
        r.wan.pppoe_user = "tony@isp".into();
        let a = args("eth0", &r).join(" ");
        for want in ["plugin pppoe.so nic-eth0", "passwordfd 0", "ifname ppp-fgw", "user tony@isp", "mtu 1492 mru 1492", "persist", "+ipv6", "usepeerdns", "ip-up-script /bin/true"] {
            assert!(a.contains(want), "missing {want:?} in {a}");
        }
        assert!(!a.contains("password ") && !a.contains("secret"));
        r.wan.mtu = 1500;
        assert!(args("eth0", &r).join(" ").contains("mtu 1492 "), "PPPoE can't go past 1492");
        r.wan.mtu = 1452;
        r.ipv6.mode = V6Mode::Off;
        let a = args("eth0", &r).join(" ");
        assert!(a.contains("mtu 1452 ") && a.contains("noipv6") && !a.contains("+ipv6"));
    }

    #[test]
    fn password_is_kept_owner_only_and_problems_are_named() {
        let dir = std::env::temp_dir().join(format!("fgw-ppp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let d = dir.to_str().unwrap();
        let mut r = RouterCfg::default();
        r.wan.mode = WanMode::Pppoe;
        if pppd_path().is_some() {
            assert_eq!(problem(d, &r).unwrap(), "No PPPoE username is set.");
            r.wan.pppoe_user = "u".into();
            assert_eq!(problem(d, &r).unwrap(), "No PPPoE password is set.");
        }
        save_secret(d, "s3cret").unwrap();
        assert_eq!(secret(d).as_deref(), Some("s3cret"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(format!("{d}/{SECRET}")).unwrap().permissions().mode();
            assert_eq!(m & 0o077, 0, "only the owner may read it");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[ignore]
    fn write_args() {
        let mut r = RouterCfg::default();
        r.wan.mode = WanMode::Pppoe;
        r.wan.pppoe_user = "lab@isp".into();
        std::fs::write(std::env::var("FGW_PPP_ARGS").unwrap(), args("wan0", &r).join("\n") + "\n").unwrap();
    }

    #[test]
    fn peer_dns_reads_nameservers() {
        assert_eq!(parse_resolv("nameserver 1.1.1.1\nnameserver 9.9.9.9\n# x\n").len(), 2);
    }
}
