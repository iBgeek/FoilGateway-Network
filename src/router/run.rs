use super::{cfg, dhcpd};
use crate::bridge::NAME;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

struct Running {
    stop: Arc<AtomicBool>,
    plan: Arc<RwLock<dhcpd::Plan>>,
    lan_ip: Ipv4Addr,
    iface: String,
    leases: String,
}

static SERVERS: Mutex<Vec<Running>> = Mutex::new(Vec::new());

pub fn leases_file(id: u32) -> String {
    if id == cfg::MAIN_VLAN { dhcpd::LEASES.to_string() } else { format!("leases-v{id}.json") }
}

fn has_addr(dev: &str, a: Ipv4Addr) -> bool {
    v4_addrs(dev).contains(&a)
}

pub(crate) fn v4_addrs(dev: &str) -> Vec<Ipv4Addr> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return vec![];
    }
    let mut found = vec![];
    let mut cur = head;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        if ifa.ifa_addr.is_null() || ifa.ifa_name.is_null() || unsafe { (*ifa.ifa_addr).sa_family } as i32 != libc::AF_INET {
            continue;
        }
        let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) };
        let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
        if name.to_bytes() == dev.as_bytes() {
            found.push(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)));
        }
    }
    unsafe { libc::freeifaddrs(head) };
    found
}

fn wan_dns(wan: &str) -> Vec<Ipv4Addr> {
    let Ok(idx) = std::fs::read_to_string(format!("/sys/class/net/{wan}/ifindex")) else { return vec![] };
    let lease = std::fs::read_to_string(format!("/run/systemd/netif/leases/{}", idx.trim())).unwrap_or_default();
    lease.lines().find_map(|l| l.strip_prefix("DNS=")).map(|d| d.split_whitespace().filter_map(|a| a.parse().ok()).collect()).unwrap_or_default()
}

pub fn dns_for(r: &cfg::RouterCfg, wan: &str, dns_module: bool) -> Vec<Ipv4Addr> {
    if dns_module {
        return vec![r.lan.dns_addr()];
    }
    if r.dns_source == "custom" && !r.dns_servers.is_empty() {
        return r.dns_servers.clone();
    }
    isp_dns(r, wan)
}

pub fn isp_dns(r: &cfg::RouterCfg, wan: &str) -> Vec<Ipv4Addr> {
    let got = if r.wan.mode == cfg::WanMode::Pppoe { super::pppoe::peer_dns() } else { wan_dns(wan) };
    if got.is_empty() { r.wan.dns.clone() } else { got }
}

pub fn next_tick_wait(serving: bool, since_start: std::time::Duration) -> std::time::Duration {
    if !serving && since_start < std::time::Duration::from_secs(15) {
        std::time::Duration::from_millis(250)
    } else {
        std::time::Duration::from_secs(2)
    }
}

pub fn lan_up(r: &cfg::RouterCfg) -> bool {
    crate::bridge::exists() && has_addr(NAME, r.lan.lan_ip)
}

static SYNC: Mutex<()> = Mutex::new(());

pub fn sync_forwards(dir: &str, wan: &str, r: &cfg::RouterCfg) -> Result<(), String> {
    let _g = SYNC.lock().unwrap_or_else(|e| e.into_inner());
    super::forwards::changed();
    super::forwards::sync(dir, &super::net::uplink(wan, r), NAME, r, lan_up(r));
    super::forwards::failed().map_or(Ok(()), Err)
}

pub fn tick(dir: &str, wan: &str, dns_module: bool, block_ipv6: bool) -> bool {
    let g = SYNC.lock().unwrap_or_else(|e| e.into_inner());
    let r = cfg::load(dir);
    let want = lan_up(&r);
    super::pppoe::tick(dir, wan, &r, want);
    super::wanstat::watch(dir, wan, &r);
    super::ra::tick(&r, dns_module, block_ipv6);
    super::forwards::sync(dir, &super::net::uplink(wan, &r), NAME, &r, want);
    drop(g);
    if crate::bridge::exists() {
        let _ = crate::bridge::filtering();
    }
    let mut wanted: Vec<(String, String, dhcpd::Plan)> = vec![];
    if want {
        let dns = dns_for(&r, wan, dns_module);
        wanted.push((NAME.to_string(), leases_file(cfg::MAIN_VLAN), dhcpd::Plan::from_lan(&r.lan, dns.clone())));
        for v in &r.vlans {
            let i = super::vlans::iface(v.tag);
            if has_addr(&i, v.lan.lan_ip) {
                let mut p = dhcpd::Plan::from_lan(&v.lan, if dns_module { vec![v.lan.dns_addr()] } else { dns.clone() });
                p.unicast = super::vlans::unicast_macs(&r, v.id);
                wanted.push((i, leases_file(v.id), p));
            }
        }
    }
    let mut servers = SERVERS.lock().unwrap_or_else(|e| e.into_inner());
    servers.retain(|s| {
        let keep = !s.stop.load(Ordering::Relaxed) && wanted.iter().any(|(i, l, p)| *i == s.iface && *l == s.leases && p.us == s.lan_ip);
        if !keep {
            s.stop.store(true, Ordering::Relaxed);
        }
        keep
    });
    for (iface, leases, plan) in wanted {
        if let Some(s) = servers.iter().find(|s| s.iface == iface) {
            *s.plan.write().unwrap_or_else(|e| e.into_inner()) = plan;
            continue;
        }
        let mac = crate::dhcp::mac_bytes(&std::fs::read_to_string(format!("/sys/class/net/{iface}/address")).unwrap_or_default().trim().to_string()).unwrap_or([0; 6]);
        let stop = Arc::new(AtomicBool::new(false));
        let lan_ip = plan.us;
        let plan = Arc::new(RwLock::new(plan));
        let (st, pl, d, i, l) = (stop.clone(), plan.clone(), dir.to_string(), iface.clone(), leases.clone());
        std::thread::spawn(move || {
            if let Err(e) = dhcpd::serve(&i, mac, &d, &l, &pl, &st) {
                eprintln!("DHCP server on {i}: {e}");
            }
            st.store(true, Ordering::Relaxed);
        });
        servers.push(Running { stop, plan, lan_ip, iface, leases });
    }
    want
}

pub fn stop_dhcp() {
    let mut servers = SERVERS.lock().unwrap_or_else(|e| e.into_inner());
    if servers.is_empty() {
        return;
    }
    for s in servers.iter() {
        s.stop.store(true, Ordering::Relaxed);
    }
    servers.clear();
    drop(servers);
    std::thread::sleep(std::time::Duration::from_millis(700));
}

pub fn serving() -> bool {
    SERVERS.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|s| s.iface == NAME && !s.stop.load(Ordering::Relaxed))
}

#[cfg(test)]
mod tick_wait_tests {
    use std::time::Duration;

    #[test]
    fn interface_addresses_are_read_without_starting_a_program() {
        assert!(super::has_addr("lo", std::net::Ipv4Addr::LOCALHOST));
        assert!(!super::has_addr("lo", std::net::Ipv4Addr::new(203, 0, 113, 9)));
        assert!(!super::has_addr("no-such-if0", std::net::Ipv4Addr::LOCALHOST));
    }

    #[test]
    fn dhcp_start_is_retried_quickly_right_after_a_restart_and_slowly_after() {
        assert_eq!(super::next_tick_wait(false, Duration::from_secs(1)), Duration::from_millis(250), "LAN not up yet right after a restart");
        assert_eq!(super::next_tick_wait(true, Duration::from_secs(1)), Duration::from_secs(2), "serving already");
        assert_eq!(super::next_tick_wait(false, Duration::from_secs(16)), Duration::from_secs(2), "no fast loop forever when the LAN is really down");
    }
}
