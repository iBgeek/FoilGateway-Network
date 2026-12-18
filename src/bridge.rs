use crate::net::ip_json;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::process::{Command, Stdio};

pub const NAME: &str = "br-fgw";

#[derive(Default, Serialize, Deserialize, Debug, Clone)]
pub struct Saved {
    pub addrs: Vec<(String, Vec<String>)>,
    pub routes: Vec<(String, String)>,
    #[serde(default)]
    pub networkd: bool,
    #[serde(default)]
    pub nm: Vec<String>,
}

fn ip(args: &[&str]) -> Result<(), String> {
    let out = Command::new("ip").args(args).stdout(Stdio::null()).stderr(Stdio::piped()).output().map_err(|e| format!("can't run ip: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("ip {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()))
    }
}

fn path(dir: &str) -> String {
    format!("{dir}/bridge.json")
}

pub fn exists() -> bool {
    std::path::Path::new(&format!("/sys/class/net/{NAME}/bridge")).exists()
}

pub fn members() -> Vec<String> {
    let Ok(dir) = std::fs::read_dir(format!("/sys/class/net/{NAME}/brif")) else { return vec![] };
    let mut out: Vec<String> = dir.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    out.sort();
    out
}

fn filtering_on() -> Result<(), String> {
    if !std::path::Path::new("/proc/sys/net/bridge/bridge-nf-call-iptables").exists() {
        let _ = Command::new("modprobe").arg("br_netfilter").stdout(Stdio::null()).stderr(Stdio::null()).status();
    }
    for f in ["bridge-nf-call-iptables", "bridge-nf-call-ip6tables", "bridge-nf-filter-vlan-tagged", "bridge-nf-filter-pppoe-tagged"] {
        std::fs::write(format!("/proc/sys/net/bridge/{f}"), "1").map_err(|_| "the kernel has no br_netfilter, so bridged traffic can't be filtered".to_string())?;
    }
    Ok(())
}

pub fn up(dir: &str, wan: &str, lan: &[String], ours: &[String]) -> Result<(), String> {
    let _l = net_lock();
    filtering_on()?;
    let ports: Vec<String> = std::iter::once(wan.to_string()).chain(lan.iter().cloned()).collect();
    if !exists() && ports.iter().any(|p| networkd_manages(p)) {
        let saved = Saved { networkd: true, ..Default::default() };
        std::fs::write(path(dir), serde_json::to_string_pretty(&saved).unwrap_or_default()).map_err(|e| format!("can't save the port state: {e}"))?;
        return networkd_up(wan, lan);
    }
    if !exists() {
        let mut saved = Saved::default();
        for p in &ports {
            let addrs: Vec<String> = ip_json(&["-j", "addr", "show", "dev", p])
                .iter()
                .flat_map(|a| a["addr_info"].as_array().cloned().unwrap_or_default())
                .filter(|i| i["scope"] == "global")
                .filter_map(|i| Some(format!("{}/{}", i["local"].as_str()?, i["prefixlen"])))
                .filter(|c| !ours.contains(c))
                .collect();
            saved.addrs.push((p.clone(), addrs));
            for r in ip_json(&["-j", "-4", "route", "show", "default", "dev", p]) {
                if let Some(g) = r["gateway"].as_str() {
                    saved.routes.push((p.clone(), g.to_string()));
                }
            }
        }
        for p in ports.iter().filter(|p| nm_manages(p)) {
            nmcli_managed(p, false);
            saved.nm.push(p.clone());
        }
        std::fs::write(path(dir), serde_json::to_string_pretty(&saved).unwrap_or_default()).map_err(|e| format!("can't save the port state: {e}"))?;
        let mac = std::fs::read_to_string(format!("/sys/class/net/{wan}/address")).unwrap_or_default();
        ip(&["link", "add", NAME, "type", "bridge", "stp_state", "0", "forward_delay", "0"])?;
        if !mac.trim().is_empty() {
            let _ = ip(&["link", "set", NAME, "address", mac.trim()]);
        }
    }
    for p in &ports {
        if !members().contains(p) {
            let _ = ip(&["addr", "flush", "dev", p, "scope", "global"]);
            let _ = ip(&["addr", "flush", "dev", p, "scope", "link"]);
            ip(&["link", "set", p, "master", NAME])?;
        }
        let _ = ip(&["link", "set", p, "up"]);
    }
    ip(&["link", "set", NAME, "up"])
}

pub fn down(dir: &str) -> Result<(), String> {
    let saved: Saved = std::fs::read_to_string(path(dir)).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
    let had: Vec<String> = members();
    if saved.networkd || networkd_files().iter().any(|f| std::path::Path::new(f).exists()) {
        let mut removed = false;
        for f in networkd_files() {
            removed |= std::fs::remove_file(f).is_ok();
        }
        if exists() {
            let _ = ip(&["link", "del", NAME]);
        }
        for args in teardown_calls(removed, &had) {
            let a: Vec<&str> = args.iter().map(String::as_str).collect();
            networkctl(&a);
        }
        let _ = std::fs::remove_file(path(dir));
        return Ok(());
    }
    for p in &had {
        let _ = ip(&["link", "set", p, "nomaster"]);
    }
    if exists() {
        ip(&["link", "del", NAME])?;
    }
    for (p, addrs) in &saved.addrs {
        let v6 = format!("/proc/sys/net/ipv6/conf/{p}/disable_ipv6");
        let _ = std::fs::write(&v6, "1");
        let _ = std::fs::write(&v6, "0");
        for a in addrs {
            let _ = ip(&["addr", "replace", a, "dev", p]);
        }
    }
    for (p, g) in &saved.routes {
        let _ = ip(&["route", "replace", "default", "via", g, "dev", p]);
    }
    for p in &saved.nm {
        nmcli_managed(p, true);
    }
    let _ = std::fs::remove_file(nm_conf());
    let _ = std::fs::remove_file(path(dir));
    Ok(())
}

pub fn port_of_mac(mac: &str) -> Option<String> {
    let mac = mac.to_ascii_lowercase();
    ip_json_bridge(&["-j", "fdb", "show", "br", NAME]).iter().find(|e| e["mac"].as_str().is_some_and(|m| m.eq_ignore_ascii_case(&mac)) && e["flags"].as_array().is_none_or(|f| !f.iter().any(|x| x == "self"))).and_then(|e| e["ifname"].as_str().map(String::from))
}

fn ip_json_bridge(args: &[&str]) -> Vec<Value> {
    Command::new("bridge").args(args).output().ok().and_then(|o| serde_json::from_slice(&o.stdout).ok()).unwrap_or_default()
}

fn flag(dir: &str) -> String {
    format!("{dir}/bridge-pending")
}

pub fn mark_pending(dir: &str) {
    let _ = std::fs::write(flag(dir), "");
}

pub fn clear_pending(dir: &str) {
    let _ = std::fs::remove_file(flag(dir));
}

pub fn pending(dir: &str) -> bool {
    std::path::Path::new(&flag(dir)).exists()
}

pub fn macs_on(ports: &[String]) -> Vec<String> {
    let mut out: Vec<String> = ip_json_bridge(&["-j", "fdb", "show", "br", NAME])
        .iter()
        .filter(|e| e["state"].as_str() != Some("permanent") && e["flags"].as_array().is_none_or(|f| !f.iter().any(|x| x == "self")))
        .filter(|e| e["ifname"].as_str().is_some_and(|i| ports.iter().any(|p| p == i)))
        .filter_map(|e| crate::policy::normal_mac(e["mac"].as_str()?))
        .filter(|m| u8::from_str_radix(&m[..2], 16).is_ok_and(|b| b & 1 == 0))
        .collect();
    out.sort();
    out.dedup();
    out
}

fn prev_path(dir: &str) -> String {
    format!("{dir}/bridge-prev.json")
}

pub fn reshape(dir: &str, wan: &str, lan: &[String]) -> Result<(), String> {
    let want: Vec<String> = std::iter::once(wan.to_string()).chain(lan.iter().cloned()).collect();
    let had = members();
    if !std::path::Path::new(&prev_path(dir)).exists() {
        let _ = std::fs::write(prev_path(dir), serde_json::to_string(&had).unwrap_or_default());
    }
    set_members(&had, &want)
}

fn set_members(had: &[String], want: &[String]) -> Result<(), String> {
    for p in had.iter().filter(|p| !want.contains(p)) {
        let _ = ip(&["link", "set", p, "nomaster"]);
    }
    for p in want.iter().filter(|p| !had.contains(p)) {
        let _ = ip(&["addr", "flush", "dev", p, "scope", "global"]);
        ip(&["link", "set", p, "master", NAME])?;
        let _ = ip(&["link", "set", p, "up"]);
    }
    Ok(())
}

pub fn unshape(dir: &str) {
    if let Some(old) = std::fs::read_to_string(prev_path(dir)).ok().and_then(|t| serde_json::from_str::<Vec<String>>(&t).ok()) {
        if exists() {
            let _ = set_members(&members(), &old);
        }
    }
    let _ = std::fs::remove_file(prev_path(dir));
}

pub fn keep_shape(dir: &str) {
    let _ = std::fs::remove_file(prev_path(dir));
}

const RUN_NET: &str = "/run/systemd/network";
const ETC_NET: &str = "/etc/systemd/network";
const FILES: [&str; 3] = ["05-foilgw-bridge.netdev", "05-foilgw-bridge.network", "05-foilgw-ports.network"];
const PENDING: &str = "04-foilgw-pending.network";

fn teardown_calls(files_removed: bool, had: &[String]) -> Vec<Vec<String>> {
    let mut v = vec![vec!["reload".to_string()]];
    if !files_removed && !had.is_empty() {
        v.push(std::iter::once("reconfigure".to_string()).chain(had.iter().cloned()).collect());
    }
    v
}

fn networkd_files() -> Vec<String> {
    let mut v: Vec<String> = [RUN_NET, ETC_NET].iter().flat_map(|d| FILES.iter().map(move |f| format!("{d}/{f}"))).collect();
    v.push(format!("{RUN_NET}/{PENDING}"));
    v
}

pub static LOCAL_DNS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub const LOCAL_DNS_SERVER: &str = "127.0.0.1:5335";

static NETWORKCTL: std::sync::Mutex<()> = std::sync::Mutex::new(());
const RELOAD_TRIES: u32 = 5;
const RELOAD_WAIT_MS: u64 = 400;

pub(crate) fn networkctl_failure(code: Option<i32>, stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let text = text.trim();
    let code = code.map_or_else(|| "killed by a signal".to_string(), |c| format!("exit {c}"));
    if text.is_empty() { code } else { format!("{code}: {text}") }
}

fn networkctl_with(args: &[&str], run: &mut dyn FnMut(&[&str]) -> Result<(), String>, wait: std::time::Duration) -> Result<(), String> {
    let _one_at_a_time = mutex(&NETWORKCTL);
    let tries = if args.first() == Some(&"reload") { RELOAD_TRIES } else { 1 };
    let mut last = String::new();
    for n in 0..tries {
        if n > 0 {
            std::thread::sleep(wait);
        }
        match run(args) {
            Ok(()) => return Ok(()),
            Err(e) => last = e,
        }
    }
    Err(format!("networkctl {} failed: {last}", args.join(" ")))
}

fn reload_and_apply_with(file_changed: bool, link: &str, run: &mut dyn FnMut(&[&str]) -> Result<(), String>, wait: std::time::Duration) -> Result<(), String> {
    networkctl_with(&["reload"], run, wait)?;
    if file_changed {
        return Ok(());
    }
    networkctl_with(&["reconfigure", link], run, wait)
}

pub(crate) fn networkctl_try(args: &[&str]) -> Result<(), String> {
    networkctl_with(args, &mut system_networkctl, std::time::Duration::from_millis(RELOAD_WAIT_MS))
}

fn system_networkctl(a: &[&str]) -> Result<(), String> {
    let o = Command::new("networkctl").args(a).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped()).output().map_err(|e| format!("can't run networkctl: {e}"))?;
    if o.status.success() { Ok(()) } else { Err(networkctl_failure(o.status.code(), &o.stderr)) }
}

fn reload_and_apply(file_changed: bool, link: &str) -> Result<(), String> {
    reload_and_apply_with(file_changed, link, &mut system_networkctl, std::time::Duration::from_millis(RELOAD_WAIT_MS))
}

pub(crate) fn networkctl(args: &[&str]) -> bool {
    match networkctl_try(args) {
        Ok(()) => true,
        Err(e) => {
            eprintln!("bridge: {e}");
            false
        }
    }
}

fn listed(cmd: &str, args: &[&str]) -> String {
    Command::new(cmd).args(args).stderr(Stdio::null()).output().ok().filter(|o| o.status.success()).map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default()
}

pub fn networkd_manages(port: &str) -> bool {
    listed("networkctl", &["list", "--no-legend", "--no-pager"]).lines().any(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        f.get(1) == Some(&port) && f.get(4).is_some_and(|s| *s != "unmanaged" && *s != "unlinked")
    })
}

pub fn nm_manages(port: &str) -> bool {
    listed("nmcli", &["-t", "-f", "DEVICE,STATE", "device"]).lines().any(|l| l.split_once(':').is_some_and(|(d, s)| d == port && !s.starts_with("unmanaged")))
}

fn nmcli_managed(port: &str, on: bool) {
    let _ = Command::new("nmcli").args(["device", "set", port, "managed", if on { "yes" } else { "no" }]).stdout(Stdio::null()).stderr(Stdio::null()).status();
}

fn nm_conf() -> String {
    "/etc/NetworkManager/conf.d/90-foilgw.conf".into()
}

pub(crate) fn wan_client_id(wan: &str) -> Option<String> {
    let idx = std::fs::read_to_string(format!("/sys/class/net/{wan}/ifindex")).ok()?;
    let lease = std::fs::read_to_string(format!("/run/systemd/netif/leases/{}", idx.trim())).ok()?;
    lease.lines().find_map(|l| l.strip_prefix("CLIENTID=")).map(|c| c.trim().to_ascii_lowercase())
}

pub fn setup_dhcp(client_id: Option<&str>) -> String {
    match client_id {
        Some(c) if c.starts_with("ff") && c.len() >= 10 => match u32::from_str_radix(&c[2..10], 16) {
            Ok(iaid) => format!("ClientIdentifier=duid\nIAID={iaid}\n"),
            Err(_) => dhcp_section(),
        },
        _ => dhcp_section(),
    }
}

pub fn to_mac(text: &str) -> Option<String> {
    let mut out = String::new();
    let mut changed = false;
    for l in text.lines() {
        let bare = l.trim_start_matches("# ");
        let note = if bare.len() < l.len() { "# " } else { "" };
        if bare.starts_with("IAID=") {
            changed = true;
            continue;
        }
        if bare.starts_with("ClientIdentifier=") && bare != "ClientIdentifier=mac" {
            changed = true;
            out += &format!("{note}ClientIdentifier=mac\n");
            continue;
        }
        out += l;
        out.push('\n');
    }
    changed.then_some(out)
}

fn ask_with_mac() {
    let f = format!("{ETC_NET}/{}", FILES[1]);
    let Some(new) = std::fs::read_to_string(&f).ok().and_then(|t| to_mac(&t)) else { return };
    if std::fs::write(&f, &new).is_err() || !new.contains("DHCP=yes") {
        return;
    }
    std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_secs(3));
        if let Err(e) = reload_and_apply(true, NAME) {
            eprintln!("bridge: {e}");
        }
    });
}

pub fn dhcp_section() -> String {
    "ClientIdentifier=mac\n".into()
}

pub static FIXED: std::sync::Mutex<Option<crate::config::Fixed>> = std::sync::Mutex::new(None);

pub fn bridge_network(dhcp: &str, fixed: Option<&crate::config::Fixed>) -> String {
    let head = format!("[Match]\nName={NAME}\n\n[Network]\n");
    let common = "LinkLocalAddressing=ipv6\nIPv6AcceptRA=yes\nConfigureWithoutCarrier=yes\n";
    match fixed {
        None => format!("{head}DHCP=yes\n{common}\n[DHCPv4]\n{dhcp}RouteMetric=100\nUseMTU=yes\n"),
        Some(f) => {
            let gw = f.gateway.map(|g| format!("Gateway={g}\n")).unwrap_or_default();
            let mut dns: String = f.dns.iter().map(|d| format!("DNS={d}\n")).collect();
            if dns.is_empty() && LOCAL_DNS.load(std::sync::atomic::Ordering::Relaxed) {
                dns = format!("DNS={LOCAL_DNS_SERVER}\n");
            }
            let keep: String = dhcp.lines().map(|l| format!("# {l}\n")).collect();
            format!("{head}DHCP=no\nAddress={}\n{gw}{dns}{common}\n{keep}", f.cidr())
        }
    }
}

pub fn networkd_address(fixed: Option<&crate::config::Fixed>) -> Result<bool, String> {
    if !networkd_owned() {
        return Ok(false);
    }
    let dhcp = dhcp_section();
    std::fs::create_dir_all(RUN_NET).map_err(|e| format!("can't write networkd files: {e}"))?;
    let file = format!("{RUN_NET}/{PENDING}");
    let text = bridge_network(&dhcp, fixed);
    let changed = std::fs::read_to_string(&file).ok().as_deref() != Some(text.as_str());
    std::fs::write(&file, text).map_err(|e| format!("can't write networkd files: {e}"))?;
    let ip = fixed.map(|f| f.ip.to_string());
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(1500));
        if let Err(e) = reload_and_apply(changed, NAME) {
            eprintln!("bridge: {e}");
        }
        if let Some(ip) = ip {
            announce(&ip);
        }
    });
    Ok(true)
}

fn announce(ip: &str) {
    for _ in 0..20 {
        let up = std::process::Command::new("ip").args(["-4", "-o", "addr", "show", "dev", NAME]).output().map(|o| String::from_utf8_lossy(&o.stdout).contains(&format!("inet {ip}/"))).unwrap_or(false);
        if up {
            let mac = std::fs::read_to_string(format!("/sys/class/net/{NAME}/address")).unwrap_or_default();
            let mac: Vec<u8> = mac.trim().split(':').filter_map(|h| u8::from_str_radix(h, 16).ok()).collect();
            if let (Ok(a), Ok(m)) = (ip.parse::<std::net::Ipv4Addr>(), <[u8; 6]>::try_from(mac.as_slice())) {
                for _ in 0..3 {
                    gratuitous_arp(&m, a);
                    std::thread::sleep(std::time::Duration::from_millis(1000));
                }
            }
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}

fn garp_packet(mac: &[u8; 6], ip: std::net::Ipv4Addr, op: u8) -> Vec<u8> {
    let mut p = vec![0u8, 1, 8, 0, 6, 4, 0, op];
    p.extend_from_slice(mac);
    p.extend_from_slice(&ip.octets());
    p.extend_from_slice(if op == 2 { &[0xff; 6] } else { &[0; 6] });
    p.extend_from_slice(&ip.octets());
    p
}

fn gratuitous_arp(mac: &[u8; 6], ip: std::net::Ipv4Addr) {
    let Ok(name) = std::ffi::CString::new(NAME) else { return };
    let proto = (libc::ETH_P_ARP as u16).to_be();
    unsafe {
        let idx = libc::if_nametoindex(name.as_ptr());
        if idx == 0 {
            return;
        }
        let fd = libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, proto as libc::c_int);
        if fd < 0 {
            return;
        }
        let mut to: libc::sockaddr_ll = std::mem::zeroed();
        to.sll_family = libc::AF_PACKET as u16;
        to.sll_protocol = proto;
        to.sll_ifindex = idx as libc::c_int;
        to.sll_halen = 6;
        to.sll_addr[..6].copy_from_slice(&[0xff; 6]);
        let sl = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
        for op in [1u8, 2] {
            let p = garp_packet(mac, ip, op);
            libc::sendto(fd, p.as_ptr() as *const libc::c_void, p.len(), 0, &to as *const _ as *const libc::sockaddr, sl);
        }
        libc::close(fd);
    }
}

fn mutex<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}


pub fn networkd_text(wan: &str, lan: &[String], mac: &str, dhcp: &str) -> [String; 3] {
    let mac = if mac.is_empty() { String::new() } else { format!("MACAddress={mac}\n") };
    let ports: Vec<&str> = std::iter::once(wan).chain(lan.iter().map(String::as_str)).collect();
    [
        format!("# FoilGateway bridge mode.\n[NetDev]\nName={NAME}\nKind=bridge\n{mac}\n[Bridge]\nSTP=no\nForwardDelaySec=0\n"),
        bridge_network(dhcp, mutex(&FIXED).as_ref()),
        format!("[Match]\nName={}\n\n[Network]\nBridge={NAME}\nLinkLocalAddressing=no\nDHCP=no\nIPv6AcceptRA=no\n", ports.join(" ")),
    ]
}

fn networkd_up(wan: &str, lan: &[String]) -> Result<(), String> {
    let mac = std::fs::read_to_string(format!("/sys/class/net/{wan}/address")).unwrap_or_default();
    let text = networkd_text(wan, lan, mac.trim(), &setup_dhcp(wan_client_id(wan).as_deref()));
    std::fs::create_dir_all(RUN_NET).map_err(|e| format!("can't write networkd files: {e}"))?;
    let _ = std::fs::remove_file(format!("{RUN_NET}/{PENDING}"));
    let mut changed = false;
    for (f, t) in FILES.iter().zip(text.iter()) {
        let fp = format!("{RUN_NET}/{f}");
        if std::fs::read_to_string(&fp).is_ok_and(|old| old == *t) {
            continue;
        }
        std::fs::write(&fp, t).map_err(|e| format!("can't write networkd files: {e}"))?;
        changed = true;
    }
    networkctl_try(&["reload"])?;
    let ports: Vec<String> = std::iter::once(wan.to_string()).chain(lan.iter().cloned()).collect();
    if !changed {
        let mut again = vec!["reconfigure"];
        again.extend(ports.iter().map(String::as_str));
        networkctl(&again);
    }
    for _ in 0..50 {
        let m = members();
        if ports.iter().all(|p| m.contains(p)) {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    Err(format!("networkd didn't put {} in {NAME}", ports.join(", ")))
}

pub fn persist(dir: &str) {
    let saved: Saved = std::fs::read_to_string(path(dir)).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
    for f in FILES {
        let from = format!("{RUN_NET}/{f}");
        if let Ok(t) = std::fs::read_to_string(&from) {
            let _ = std::fs::create_dir_all(ETC_NET);
            if std::fs::write(format!("{ETC_NET}/{f}"), t).is_ok() {
                let _ = std::fs::remove_file(&from);
            }
        }
    }
    let pending = format!("{RUN_NET}/{PENDING}");
    if let Ok(t) = std::fs::read_to_string(&pending) {
        let _ = std::fs::create_dir_all(ETC_NET);
        if std::fs::write(format!("{ETC_NET}/{}", FILES[1]), t).is_ok() {
            let _ = std::fs::remove_file(&pending);
        }
    }
    ask_with_mac();
    if !saved.nm.is_empty() {
        let mut names: Vec<String> = saved.nm.iter().map(|p| format!("interface-name:{p}")).collect();
        names.push(format!("interface-name:{NAME}"));
        let _ = std::fs::write(nm_conf(), format!("# FoilGateway bridge mode.\n[keyfile]\nunmanaged-devices={}\n", names.join(";")));
    }
}

pub fn networkd_owned() -> bool {
    networkd_files().iter().any(|f| std::path::Path::new(f).exists())
}

pub struct NetLock {
    _file: Option<std::fs::File>,
    _guard: Option<std::sync::MutexGuard<'static, ()>>,
}

thread_local!(static NET_DEPTH: std::cell::Cell<u32> = const { std::cell::Cell::new(0) });
static NET_IN: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub fn net_lock() -> NetLock {
    net_lock_in(&crate::state_dir())
}

pub fn net_lock_in(dir: &str) -> NetLock {
    if NET_DEPTH.with(|d| d.get()) > 0 {
        NET_DEPTH.with(|d| d.set(d.get() + 1));
        return NetLock { _file: None, _guard: None };
    }
    let guard = NET_IN.lock().unwrap_or_else(|e| e.into_inner());
    let _ = std::fs::create_dir_all(&dir);
    let file = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(format!("{dir}/net.lock")).ok().filter(|f| {
        use std::os::fd::AsRawFd;
        loop {
            if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } == 0 {
                return true;
            }
            if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                return false;
            }
        }
    });
    NET_DEPTH.with(|d| d.set(1));
    NetLock { _file: file, _guard: Some(guard) }
}

impl Drop for NetLock {
    fn drop(&mut self) {
        NET_DEPTH.with(|d| d.set(d.get() - 1));
    }
}

pub fn filtering() -> Result<(), String> {
    let _l = net_lock();
    let loaded = lan_table_loaded();
    #[cfg(test)]
    if let Some(ms) = std::env::var("FOILGW_TEST_FILTER_GAP_MS").ok().and_then(|v| v.parse().ok()) {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
    if loaded { filtering_off() } else { filtering_on() }
}

pub fn filtering_on_now() -> Result<(), String> {
    let _l = net_lock();
    filtering_on()
}

fn filtering_off() -> Result<(), String> {
    for f in ["bridge-nf-call-iptables", "bridge-nf-call-ip6tables"] {
        let p = format!("/proc/sys/net/bridge/{f}");
        if std::path::Path::new(&p).exists() {
            std::fs::write(&p, "0").map_err(|e| format!("can't turn bridge filtering off: {e}"))?;
        }
    }
    Ok(())
}

pub fn lan_table_loaded() -> bool {
    crate::nftnl::table_exists("bridge", crate::rules::TABLE)
}

pub fn lan_table_supported() -> bool {
    static OK: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *OK.get_or_init(|| {
        let _ = Command::new("modprobe").args(["-a", "nf_conntrack_bridge", "nft_meta_bridge"]).stdout(Stdio::null()).stderr(Stdio::null()).status();
        let t = "foilgateway_probe";
        let text = format!("table bridge {t}\ndelete table bridge {t}\ntable bridge {t} {{\n  chain forward {{\n    type filter hook forward priority filter; policy accept;\n    meta protocol != {{ ip, ip6 }} accept\n    ct state established,related accept\n    ct mark set ct mark or 0x1\n  }}\n}}\ndelete table bridge {t}\n");
        crate::nft(&["-f", "-"], Some(&text)).is_ok()
    })
}

pub const HOLD_TABLE: &str = "foilgateway_hold";

pub fn hold_text() -> String {
    format!("table bridge {HOLD_TABLE}\ndelete table bridge {HOLD_TABLE}\ntable bridge {HOLD_TABLE} {{\n  chain forward {{\n    type filter hook forward priority -300; policy drop;\n  }}\n}}\n")
}

pub fn hold_text_inet() -> String {
    format!("table inet {HOLD_TABLE}\ndelete table inet {HOLD_TABLE}\ntable inet {HOLD_TABLE} {{\n  chain forward {{\n    type filter hook forward priority -300; policy drop;\n  }}\n}}\n")
}

pub fn hold() -> Result<(), String> {
    let _l = net_lock();
    match crate::nft(&["-f", "-"], Some(&hold_text())) {
        Ok(_) => Ok(()),
        Err(e) => {
            let _ = filtering_on();
            crate::nft(&["-f", "-"], Some(&hold_text_inet())).map(|_| ()).map_err(|e2| format!("{e}; {e2}"))
        }
    }
}

pub fn release() -> Result<(), String> {
    let _l = net_lock();
    for fam in ["bridge", "inet"] {
        if crate::nftnl::table_exists(fam, HOLD_TABLE) {
            crate::nft(&["delete", "table", fam, HOLD_TABLE], None)?;
        }
    }
    Ok(())
}

pub fn holding() -> bool {
    ["bridge", "inet"].iter().any(|fam| crate::nftnl::table_exists(fam, HOLD_TABLE))
}

pub const HOLD_UNIT: &str = "foilgw-hold.service";

pub fn hold_unit_text(exe: &str) -> String {
    format!(
        "[Unit]\nDescription=FoilGateway: hold bridged traffic until the rules load\nDefaultDependencies=no\nAfter=local-fs.target systemd-modules-load.service\nBefore=systemd-networkd.service network-pre.target\nWants=network-pre.target\n\n[Service]\nType=oneshot\nExecStart={exe} hold\n\n[Install]\nWantedBy=sysinit.target\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hold_only_stops_forwarding() {
        let t = hold_text();
        assert!(t.contains("table bridge foilgateway_hold"));
        assert!(t.contains("hook forward") && t.contains("policy drop"));
        assert!(!t.contains("hook input") && !t.contains("hook output"));
        let i = hold_text_inet();
        assert!(i.contains("table inet foilgateway_hold") && i.contains("hook forward") && i.contains("policy drop") && !i.contains("hook input"));
        let u = hold_unit_text("/usr/local/bin/foilgw");
        assert!(u.contains("Before=systemd-networkd.service") && u.contains("ExecStart=/usr/local/bin/foilgw hold") && u.contains("WantedBy=sysinit.target"));
    }

    #[test]
    fn bridge_asks_with_the_wan_ports_client_id() {
        assert_eq!(dhcp_section(), "ClientIdentifier=mac\n", "always the MAC, so a MAC reservation matches");
        assert_eq!(setup_dhcp(Some("ff00000007000200")), "ClientIdentifier=duid\nIAID=7\n", "setup keeps the WAN port's id");
        assert_eq!(setup_dhcp(Some("01aabbccddeeff")), "ClientIdentifier=mac\n");
        assert_eq!(setup_dhcp(None), "ClientIdentifier=mac\n");
        let kept = bridge_network("ClientIdentifier=duid\nIAID=7\n", None);
        let m = to_mac(&kept).expect("a DUID file changes");
        assert!(m.contains("ClientIdentifier=mac\n") && !m.contains("IAID") && !m.contains("duid") && m.contains("DHCP=yes"));
        assert!(to_mac(&m).is_none(), "already the MAC: nothing to do");
        let fixed = "[Network]\nDHCP=no\nAddress=10.10.10.3/24\n# ClientIdentifier=duid\n# IAID=7\n";
        assert_eq!(to_mac(fixed).unwrap(), "[Network]\nDHCP=no\nAddress=10.10.10.3/24\n# ClientIdentifier=mac\n");
    }

    #[test]
    fn networkd_files_name_the_ports() {
        let t = networkd_text("eth3", &["eth2".into()], "aa:bb:cc:dd:ee:ff", &dhcp_section());
        assert!(t[0].contains("MACAddress=aa:bb:cc:dd:ee:ff"));
        assert!(t[2].contains("Name=eth3 eth2") && t[2].contains("Bridge=br-fgw"));
    }

    #[test]
    fn fixed_address_keeps_the_client_id() {
        let f = crate::config::Fixed { ip: "10.10.10.5".parse().unwrap(), prefix: 24, gateway: Some("10.10.10.1".parse().unwrap()), dns: vec!["9.9.9.9".parse().unwrap()] };
        let t = bridge_network("ClientIdentifier=duid\nIAID=7\n", Some(&f));
        assert!(t.contains("DHCP=no\nAddress=10.10.10.5/24\nGateway=10.10.10.1\nDNS=9.9.9.9\n"));
        assert!(t.contains("# IAID=7"));
        assert!(bridge_network("ClientIdentifier=mac\n", None).contains("DHCP=yes"));
    }
}

#[cfg(test)]
mod lock_tests {
    use super::*;

    fn pause() {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }

    fn sysctl() -> String {
        std::fs::read_to_string("/proc/sys/net/bridge/bridge-nf-call-iptables").unwrap_or_default().trim().to_string()
    }

    #[test]
    #[ignore]
    fn filtering_matches_loaded_rules_under_races() {
        let st = format!("/run/fgw-lock-{}", std::process::id());
        std::env::set_var("FOILGW_STATE", &st);
        std::env::set_var("FOILGW_TEST_FILTER_GAP_MS", "30");
        let t = crate::rules::TABLE;
        let load = format!("table bridge {t}\ndelete table bridge {t}\ntable bridge {t} {{\n  chain forward {{\n    type filter hook forward priority filter; policy accept;\n  }}\n}}\n");
        let _ = Command::new("modprobe").args(["-a", "br_netfilter", "nf_conntrack_bridge", "nft_meta_bridge"]).status();
        filtering_on().unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut hs = vec![];
        let (l, s) = (load.clone(), stop.clone());
        hs.push(std::thread::spawn(move || while !s.load(std::sync::atomic::Ordering::Relaxed) {
            {
                let _g = net_lock();
                if let Err(e) = crate::nft(&["-f", "-"], Some(&l)).and_then(|_| filtering()) {
                    eprintln!("lock race worker: load: {e}");
                }
            }
            pause();
        }));
        let s2 = stop.clone();
        hs.push(std::thread::spawn(move || while !s2.load(std::sync::atomic::Ordering::Relaxed) {
            {
                let _g = net_lock();
                if let Err(e) = filtering_on_now() {
                    eprintln!("lock race worker: on: {e}");
                }
                let _ = crate::nft(&["delete", "table", "bridge", crate::rules::TABLE], None);
            }
            pause();
        }));
        for _ in 0..2 {
            let s3 = stop.clone();
            hs.push(std::thread::spawn(move || while !s3.load(std::sync::atomic::Ordering::Relaxed) {
                if let Err(e) = filtering() {
                    eprintln!("lock race worker: decide: {e}");
                }
                pause();
            }));
        }
        let mut checks = 0;
        let end = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while checks < 300 && std::time::Instant::now() < end {
            {
                let _g = net_lock();
                let want = if lan_table_loaded() { "0" } else { "1" };
                assert_eq!(sysctl(), want, "br_netfilter doesn't match the loaded rules after {checks} checks");
                checks += 1;
            }
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for h in hs {
            h.join().unwrap();
        }
        let _ = crate::nft(&["delete", "table", "bridge", crate::rules::TABLE], None);
        let _ = std::fs::remove_dir_all(&st);
        assert!(checks >= 300, "only {checks} checks ran");
        eprintln!("lock race: {checks} checks, all consistent");
    }

    #[test]
    fn net_lock_blocks_another_process() {
        if let Ok(st) = std::env::var("FOILGW_TEST_LOCK_HOLD") {
            let _g = net_lock_in(&st);
            std::fs::write(format!("{st}/held"), "").unwrap();
            std::thread::sleep(std::time::Duration::from_millis(1500));
            return;
        }
        let st = std::env::temp_dir().join(format!("fgw-lock2-{}", std::process::id())).to_string_lossy().into_owned();
        let _ = std::fs::remove_dir_all(&st);
        std::fs::create_dir_all(&st).unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "bridge::lock_tests::net_lock_blocks_another_process", "--test-threads", "1"])
            .env("FOILGW_TEST_LOCK_HOLD", &st)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let t0 = std::time::Instant::now();
        while !std::path::Path::new(&format!("{st}/held")).exists() {
            assert!(t0.elapsed().as_secs() < 20, "the child never took the lock");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let t1 = std::time::Instant::now();
        let g = net_lock_in(&st);
        let waited = t1.elapsed();
        drop(g);
        child.wait().unwrap();
        let _ = std::fs::remove_dir_all(&st);
        assert!(waited.as_millis() >= 900, "took the lock after {waited:?} while another process held it");
    }
}

#[cfg(test)]
mod networkctl_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn two_networkctl_calls_never_run_at_the_same_time() {
        let inside = Arc::new(AtomicUsize::new(0));
        let overlaps = Arc::new(AtomicUsize::new(0));
        let runs = Arc::new(AtomicUsize::new(0));
        let threads: Vec<_> = (0..8)
            .map(|n| {
                let (inside, overlaps, runs) = (inside.clone(), overlaps.clone(), runs.clone());
                std::thread::spawn(move || {
                    let args: &[&str] = if n % 2 == 0 { &["reload"] } else { &["reconfigure", NAME] };
                    let mut run = |_: &[&str]| -> Result<(), String> {
                        if inside.fetch_add(1, Ordering::SeqCst) != 0 {
                            overlaps.fetch_add(1, Ordering::SeqCst);
                        }
                        runs.fetch_add(1, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(15));
                        inside.fetch_sub(1, Ordering::SeqCst);
                        Ok(())
                    };
                    networkctl_with(args, &mut run, Duration::ZERO)
                })
            })
            .collect();
        for t in threads {
            assert_eq!(t.join().unwrap(), Ok(()));
        }
        assert_eq!(runs.load(Ordering::SeqCst), 8);
        assert_eq!(overlaps.load(Ordering::SeqCst), 0, "reloads collided");
    }

    #[test]
    fn a_busy_reload_is_tried_again_and_goes_in() {
        let mut calls = 0;
        let mut run = |_: &[&str]| -> Result<(), String> {
            calls += 1;
            if calls < 3 { Err(networkctl_failure(Some(1), b"Failed to reload network settings: Device or resource busy\n")) } else { Ok(()) }
        };
        assert_eq!(networkctl_with(&["reload"], &mut run, Duration::ZERO), Ok(()));
        assert_eq!(calls, 3);
    }

    #[test]
    fn a_reload_that_keeps_failing_names_the_exit_code_and_networkctls_own_words() {
        let mut calls = 0u32;
        let mut run = |_: &[&str]| -> Result<(), String> {
            calls += 1;
            Err(networkctl_failure(Some(1), b"Failed to reload network settings: Connection timed out\n"))
        };
        let e = networkctl_with(&["reload"], &mut run, Duration::ZERO).unwrap_err();
        assert_eq!(calls, RELOAD_TRIES);
        assert_eq!(e, "networkctl reload failed: exit 1: Failed to reload network settings: Connection timed out");
    }

    #[test]
    fn a_link_whose_network_file_changed_is_restarted_once_by_the_reload_alone() {
        let mut seen: Vec<String> = Vec::new();
        let mut run = |a: &[&str]| -> Result<(), String> {
            seen.push(a.join(" "));
            Ok(())
        };
        assert_eq!(reload_and_apply_with(true, NAME, &mut run, Duration::ZERO), Ok(()));
        assert_eq!(seen, vec!["reload"]);
    }

    #[test]
    fn a_link_whose_network_file_is_unchanged_is_still_reconfigured() {
        let mut seen: Vec<String> = Vec::new();
        let mut run = |a: &[&str]| -> Result<(), String> {
            seen.push(a.join(" "));
            Ok(())
        };
        assert_eq!(reload_and_apply_with(false, NAME, &mut run, Duration::ZERO), Ok(()));
        assert_eq!(seen, vec!["reload".to_string(), format!("reconfigure {NAME}")]);
    }

    #[test]
    fn a_busy_reload_before_applying_is_still_tried_again() {
        let mut calls = 0;
        let mut run = |_: &[&str]| -> Result<(), String> {
            calls += 1;
            if calls < 3 { Err(networkctl_failure(Some(1), b"Failed to reload network settings: Device or resource busy
")) } else { Ok(()) }
        };
        assert_eq!(reload_and_apply_with(true, NAME, &mut run, Duration::ZERO), Ok(()));
        assert_eq!(calls, 3);
    }

    #[test]
    fn a_bridge_teardown_that_removed_its_files_only_reloads_so_dhcp_is_not_restarted_twice() {
        let had = vec!["eth2".to_string(), "eth3".to_string()];
        assert_eq!(teardown_calls(true, &had), vec![vec!["reload".to_string()]]);
    }

    #[test]
    fn a_bridge_teardown_with_no_files_to_remove_still_reconfigures_the_former_members() {
        let had = vec!["eth2".to_string(), "eth3".to_string()];
        assert_eq!(teardown_calls(false, &had), vec![vec!["reload".to_string()], vec!["reconfigure".to_string(), "eth2".to_string(), "eth3".to_string()]]);
        assert_eq!(teardown_calls(false, &[]), vec![vec!["reload".to_string()]]);
    }

    #[test]
    fn other_networkctl_commands_run_once() {
        let mut calls = 0;
        let mut run = |_: &[&str]| -> Result<(), String> {
            calls += 1;
            Err(networkctl_failure(None, b""))
        };
        let e = networkctl_with(&["reconfigure", "eth0"], &mut run, Duration::ZERO).unwrap_err();
        assert_eq!(calls, 1);
        assert_eq!(e, "networkctl reconfigure eth0 failed: killed by a signal");
        assert_eq!(networkctl_failure(Some(4), b"  \n"), "exit 4");
    }
}
