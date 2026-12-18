use super::cfg::RouterCfg;
use super::net;
use crate::bridge::{self, NAME};
use serde::{Deserialize, Serialize};
use std::process::{Command, Stdio};

const RUN_NET: &str = "/run/systemd/network";
const ETC_NET: &str = "/etc/systemd/network";
const WAIT: &str = "04-foilgw-";
const KEPT: &str = "05-foilgw-";
const BOUNCE_SECS: u64 = 4;

#[derive(Serialize, Deserialize, Default, Debug, Clone, PartialEq)]
struct Saved {
    to_router: bool,
    wan: String,
    lan: Vec<String>,
    bridge_mac: String,
    forward4: String,
    forward6: String,
    nft_before: String,
    netdev: String,
}

fn flag(dir: &str) -> String {
    format!("{dir}/router-switch.json")
}

pub fn pending(dir: &str) -> bool {
    std::path::Path::new(&flag(dir)).exists()
}

pub fn pending_to_router(dir: &str) -> bool {
    load(dir).is_some_and(|s| s.to_router)
}

fn load(dir: &str) -> Option<Saved> {
    std::fs::read_to_string(flag(dir)).ok().and_then(|t| serde_json::from_str(&t).ok())
}

pub fn files(to_router: bool, wan: &str, lan: &[String], r: &RouterCfg) -> Vec<(String, String)> {
    let strip = |n: &str| n.strip_prefix(KEPT).unwrap_or(n).to_string();
    let (mac, all): (String, Vec<(String, String)>) = if to_router {
        let mac = lan.first().map(|p| sysread(&format!("/sys/class/net/{p}/address"))).unwrap_or_default();
        (mac.clone(), net::networkd(wan, lan, &mac, r).into_iter().map(|(n, t)| (strip(&n), t)).collect())
    } else {
        let mac = sysread(&format!("/sys/class/net/{wan}/address"));
        let t = bridge::networkd_text(wan, lan, &mac, &bridge::dhcp_section());
        (mac, ["bridge.netdev", "bridge.network", "ports.network"].iter().zip(t).map(|(n, t)| (n.to_string(), t)).collect())
    };
    all.into_iter().map(|(n, t)| if n == "bridge.network" { (n, link_mac(&t, &mac)) } else { (n, t) }).collect()
}

fn link_mac(text: &str, mac: &str) -> String {
    if mac.is_empty() || text.contains("[Link]") {
        return text.to_string();
    }
    match text.find("[Network]") {
        Some(i) => format!("{}[Link]\nMACAddress={mac}\n\n{}", &text[..i], &text[i..]),
        None => text.to_string(),
    }
}

fn sysread(p: &str) -> String {
    std::fs::read_to_string(p).map(|s| s.trim().to_string()).unwrap_or_default()
}

fn run(cmd: &str, args: &[&str]) -> Result<(), String> {
    let out = Command::new(cmd).args(args).stdout(Stdio::null()).stderr(Stdio::piped()).output().map_err(|e| format!("can't run {cmd}: {e}"))?;
    if out.status.success() { Ok(()) } else { Err(format!("{cmd} {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim())) }
}

pub fn networkd_ready() -> bool {
    std::path::Path::new(&format!("{ETC_NET}/{KEPT}bridge.netdev")).exists()
}

fn wait_files() -> Vec<String> {
    std::fs::read_dir(RUN_NET).map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with(WAIT)).map(|n| format!("{RUN_NET}/{n}")).collect()).unwrap_or_default()
}

static LOADED: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

fn router_table() -> String {
    if !crate::nftnl::table_exists("inet", net::NAT_TABLE) {
        return String::new();
    }
    if let Some(t) = crate::locks::mutex(&LOADED).clone() {
        return t;
    }
    crate::nft(&["list", "table", "inet", net::NAT_TABLE], None).unwrap_or_default()
}

fn set_router_table(text: &str) -> Result<(), String> {
    let t = net::NAT_TABLE;
    *crate::locks::mutex(&LOADED) = None;
    crate::nft(&["-f", "-"], Some(&format!("table inet {t}\ndelete table inet {t}\n{text}")))?;
    *crate::locks::mutex(&LOADED) = Some(text.to_string());
    Ok(())
}

fn set_forwarding(v4: &str, v6: &str) {
    let _ = std::fs::write("/proc/sys/net/ipv4/ip_forward", v4);
    let _ = std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", v6);
}

fn bounce(lan: &[String]) {
    for p in lan {
        let _ = run("ip", &["link", "set", p, "down"]);
    }
    std::thread::sleep(std::time::Duration::from_secs(BOUNCE_SECS));
    for p in lan {
        let _ = run("ip", &["link", "set", p, "up"]);
    }
}

fn reconfigure(wan: &str, lan: &[String]) -> Result<(), String> {
    bridge::networkctl_try(&["reload"])?;
    bridge::networkctl(&reconfigure_args(wan, lan));
    Ok(())
}

fn reconfigure_args<'a>(wan: &'a str, lan: &'a [String]) -> Vec<&'a str> {
    let mut args = vec!["reconfigure", NAME, wan];
    args.extend(lan.iter().map(String::as_str));
    args
}

fn needs_reconfigure(files_changed: bool) -> bool {
    !files_changed
}

fn settle(to_router: bool, wan: &str, lan: &[String], mac: &str, table: &str) -> Result<(), String> {
    if to_router {
        let _ = run("ip", &["link", "set", wan, "nomaster"]);
    } else {
        super::run::stop_dhcp();
    }
    if !mac.is_empty() {
        let _ = run("ip", &["link", "set", NAME, "address", mac]);
    }
    if table.is_empty() {
        if crate::nftnl::table_exists("inet", net::NAT_TABLE) {
            crate::nft(&["delete", "table", "inet", net::NAT_TABLE], None)?;
            *crate::locks::mutex(&LOADED) = None;
        }
    } else {
        set_router_table(table)?;
    }
    reconfigure(wan, lan)
}

pub fn start(dir: &str, wan: &str, lan: &[String], r: Option<&RouterCfg>) -> Result<(), String> {
    if !networkd_ready() {
        return Err("Router mode needs systemd-networkd to look after the ports, and on this gateway it doesn't build the bridge, so nothing was changed.".into());
    }
    if pending(dir) {
        return Err("A switch between bridge and router is already waiting to be kept or undone.".into());
    }
    let to_router = r.is_some();
    let rc = r.cloned().unwrap_or_default();
    let all = files(to_router, wan, lan, &rc);
    let netdev = all.iter().find(|(n, _)| n.ends_with(".netdev")).map(|(_, t)| t.clone()).unwrap_or_default();
    let saved = Saved {
        to_router,
        wan: wan.into(),
        lan: lan.to_vec(),
        bridge_mac: sysread(&format!("/sys/class/net/{NAME}/address")),
        forward4: sysread("/proc/sys/net/ipv4/ip_forward"),
        forward6: sysread("/proc/sys/net/ipv6/conf/all/forwarding"),
        nft_before: router_table(),
        netdev,
    };
    crate::safefile::write(&flag(dir), serde_json::to_string_pretty(&saved).unwrap_or_default().as_bytes(), true, false)
        .map_err(|e| format!("Couldn't save the undo for the switch, so nothing was changed: {e}"))?;
    let go = || -> Result<(), String> {
        std::fs::create_dir_all(RUN_NET).map_err(|e| format!("can't write networkd files: {e}"))?;
        for (n, t) in all.iter().filter(|(n, _)| !n.ends_with(".netdev")) {
            std::fs::write(format!("{RUN_NET}/{WAIT}{n}"), t).map_err(|e| format!("can't write networkd files: {e}"))?;
        }
        if to_router {
            set_forwarding("1", if rc.ipv6.mode == super::cfg::V6Mode::Off { &saved.forward6 } else { "1" });
            let mac = lan.first().map(|p| sysread(&format!("/sys/class/net/{p}/address"))).unwrap_or_default();
            settle(true, wan, lan, &mac, &net::nft(&net::uplink(wan, &rc)))
        } else {
            settle(false, wan, lan, &sysread(&format!("/sys/class/net/{wan}/address")), "")
        }
    };
    if let Err(e) = go() {
        let _ = undo(dir);
        return Err(format!("The switch didn't go through, so the ports were put back: {e}"));
    }
    bounce(lan);
    Ok(())
}

pub fn undo(dir: &str) -> Result<(), String> {
    let Some(s) = load(dir) else {
        let _ = std::fs::remove_file(flag(dir));
        return Ok(());
    };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let what = if s.to_router { "Nobody kept the router setup in time, so the gateway went back to how it was." } else { "Nobody kept the change in time, so the router stayed on." };
    let _ = crate::safefile::write(&format!("{dir}/router-rolled-back.json"), serde_json::json!({ "at": now, "reason": what }).to_string().as_bytes(), false, false);
    for f in wait_files() {
        let _ = std::fs::remove_file(f);
    }
    set_forwarding(&s.forward4, &s.forward6);
    let res = settle(!s.to_router, &s.wan, &s.lan, &s.bridge_mac, &s.nft_before);
    bounce(&s.lan);
    let _ = std::fs::remove_file(flag(dir));
    res
}

pub fn confirm(dir: &str) -> Result<(), String> {
    let Some(s) = load(dir) else { return Ok(()) };
    let prev = format!("{dir}/net-prev");
    let _ = std::fs::remove_dir_all(&prev);
    let _ = std::fs::create_dir_all(&prev);
    let kept: Vec<String> = std::fs::read_dir(ETC_NET).map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with(KEPT)).collect()).unwrap_or_default();
    for n in &kept {
        let _ = std::fs::copy(format!("{ETC_NET}/{n}"), format!("{prev}/{n}"));
    }
    let mut new: Vec<(String, String)> = wait_files().iter().filter_map(|f| {
        let n = f.rsplit('/').next()?.strip_prefix(WAIT)?.to_string();
        Some((n, std::fs::read_to_string(f).ok()?))
    }).collect();
    if !s.netdev.is_empty() {
        new.push(("bridge.netdev".into(), s.netdev.clone()));
    }
    if new.is_empty() {
        let _ = std::fs::remove_file(flag(dir));
        return Err("the switch's networkd files were gone, so there was nothing to keep".into());
    }
    std::fs::create_dir_all(ETC_NET).map_err(|e| e.to_string())?;
    for (n, t) in &new {
        crate::safefile::write(&format!("{ETC_NET}/{KEPT}{n}"), t.as_bytes(), false, false).map_err(|e| format!("can't write {n}: {e}"))?;
    }
    for n in kept.iter().filter(|n| !new.iter().any(|(m, _)| format!("{KEPT}{m}") == **n)) {
        let _ = std::fs::remove_file(format!("{ETC_NET}/{n}"));
    }
    for f in wait_files() {
        let _ = std::fs::remove_file(f);
    }
    bridge::networkctl(&["reload"]);
    let _ = std::fs::remove_file(flag(dir));
    Ok(())
}

pub fn apply(dir: &str, wan: &str, lan: &[String], r: &RouterCfg) -> Result<(), String> {
    if pending(dir) {
        return Err("A switch between bridge and router is waiting to be kept or undone. Keep or undo it first.".into());
    }
    if !networkd_ready() {
        return Err("Router mode needs systemd-networkd to look after the ports, and it isn't set up on this gateway.".into());
    }
    let changed = write_router_files(dir, wan, lan, r)?;
    restore(wan, r)?;
    apply_links(changed, wan, lan)
}

fn apply_links(files_changed: bool, wan: &str, lan: &[String]) -> Result<(), String> {
    if needs_reconfigure(files_changed) {
        reconfigure(wan, lan)
    } else {
        bridge::networkctl_try(&["reload"])
    }
}

fn write_router_files(dir: &str, wan: &str, lan: &[String], r: &RouterCfg) -> Result<bool, String> {
    let new = files(true, wan, lan, r);
    std::fs::create_dir_all(ETC_NET).map_err(|e| e.to_string())?;
    let mut changed = false;
    for (n, t) in &new {
        let path = format!("{ETC_NET}/{KEPT}{n}");
        let before = std::fs::read_to_string(&path).unwrap_or_default();
        if before == *t {
            continue;
        }
        if mac_to_save(&before, t, wan) && !dir.is_empty() {
            if let Some(orig) = original_wan_mac(dir, wan).or_else(|| valid_mac(&sysread(&format!("/sys/class/net/{wan}/address")))) {
                let _ = crate::safefile::write(&perm_mac_path(dir), orig.as_bytes(), false, false);
            }
        }
        crate::safefile::write(&path, t.as_bytes(), false, false).map_err(|e| format!("can't write {n}: {e}"))?;
        changed = true;
        if let Some(m) = mtu_to_put_back(&before, t, wan) {
            run("ip", &["link", "set", wan, "mtu", &m.to_string()]).map_err(|e| format!("can't put the internet port back to the usual MTU: {e}"))?;
        }
        if mac_to_put_back(&before, t, wan) {
            if let Some(mac) = original_wan_mac(dir, wan) {
                restore_wan_mac(wan, &mac).map_err(|e| format!("can't put the internet port back to its own MAC address: {e}"))?;
                if !dir.is_empty() {
                    let _ = std::fs::remove_file(perm_mac_path(dir));
                }
            }
        }
    }
    let kept: Vec<String> = std::fs::read_dir(ETC_NET).map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with(KEPT)).collect()).unwrap_or_default();
    for n in kept.iter().filter(|n| !new.iter().any(|(m, _)| format!("{KEPT}{m}") == **n)) {
        changed |= std::fs::remove_file(format!("{ETC_NET}/{n}")).is_ok();
    }
    Ok(changed)
}

const USUAL_MTU: u16 = 1500;

fn sets_mtu(text: &str) -> bool {
    text.lines().any(|l| l.trim_start().starts_with("MTUBytes="))
}

fn is_port_file(text: &str, port: &str) -> bool {
    text.lines().any(|l| l.trim() == format!("Name={port}"))
}

fn mtu_to_put_back(before: &str, after: &str, wan: &str) -> Option<u16> {
    (is_port_file(after, wan) && sets_mtu(before) && !sets_mtu(after)).then_some(USUAL_MTU)
}

fn sets_mac(text: &str) -> bool {
    text.lines().any(|l| l.trim_start().starts_with("MACAddress="))
}

fn mac_to_save(before: &str, after: &str, wan: &str) -> bool {
    is_port_file(after, wan) && !sets_mac(before) && sets_mac(after)
}

fn mac_to_put_back(before: &str, after: &str, wan: &str) -> bool {
    is_port_file(after, wan) && sets_mac(before) && !sets_mac(after)
}

fn valid_mac(s: &str) -> Option<String> {
    let t = s.trim().to_ascii_lowercase();
    let b = crate::dhcp::mac_bytes(&t)?;
    (b != [0; 6] && b != [0xff; 6] && (b[0] & 1) == 0).then_some(t)
}

fn parse_ip_permaddr(json: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    v.as_array()?.first()?.get("permaddr")?.as_str().and_then(valid_mac)
}

fn parse_ethtool_permaddr(text: &str) -> Option<String> {
    text.lines().find_map(|l| l.split_once(':').and_then(|(_, r)| valid_mac(r)))
}

fn perm_mac_path(dir: &str) -> String {
    format!("{dir}/wan-perm-mac")
}

fn original_wan_mac(dir: &str, wan: &str) -> Option<String> {
    if let Ok(o) = Command::new("ip").args(["-j", "link", "show", "dev", wan]).stderr(Stdio::null()).output() {
        if o.status.success() {
            if let Some(m) = parse_ip_permaddr(&String::from_utf8_lossy(&o.stdout)) {
                return Some(m);
            }
        }
    }
    if let Ok(o) = Command::new("ethtool").args(["-P", wan]).stderr(Stdio::null()).output() {
        if o.status.success() {
            if let Some(m) = parse_ethtool_permaddr(&String::from_utf8_lossy(&o.stdout)) {
                return Some(m);
            }
        }
    }
    if !dir.is_empty() {
        if let Some(m) = valid_mac(&sysread(&perm_mac_path(dir))) {
            return Some(m);
        }
    }
    None
}

fn restore_wan_mac(wan: &str, mac: &str) -> Result<(), String> {
    if run("ip", &["link", "set", wan, "address", mac]).is_ok() {
        return Ok(());
    }
    let _ = run("ip", &["link", "set", wan, "down"]);
    let res = run("ip", &["link", "set", wan, "address", mac]);
    let _ = run("ip", &["link", "set", wan, "up"]);
    res
}

pub fn resume(dir: &str, wan: &str, lan: &[String], r: &RouterCfg) -> Result<(), String> {
    if networkd_ready() && write_router_files(dir, wan, lan, r)? {
        reconfigure(wan, lan)?;
    }
    restore(wan, r)
}

pub fn restore(wan: &str, r: &RouterCfg) -> Result<(), String> {
    set_forwarding("1", if r.ipv6.mode == super::cfg::V6Mode::Off { "0" } else { "1" });
    set_router_table(&net::nft(&net::uplink(wan, r)))
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_router_apply_that_changed_port_files_only_reloads_so_dhcp_is_not_restarted_twice() {
        assert!(!super::needs_reconfigure(true), "reload already applies changed files; a reconfigure after it drops the new WAN lease");
        assert!(super::needs_reconfigure(false));
        let lan = vec!["lan1".to_string(), "lan2".to_string()];
        assert_eq!(super::reconfigure_args("wan", &lan), vec!["reconfigure", super::NAME, "wan", "lan1", "lan2"]);
    }

    use super::*;

    #[test]
    fn clearing_a_custom_wan_mtu_puts_the_internet_port_back_to_the_usual_size() {
        let wan_file = |r: &RouterCfg| files(true, "eth3", &["eth2".into()], r).into_iter().map(|(_, t)| t).find(|t| is_port_file(t, "eth3")).unwrap();
        let mut r = RouterCfg::default();
        r.wan.mtu = 1400;
        let custom = wan_file(&r);
        r.wan.mtu = 0;
        let usual = wan_file(&r);
        assert!(sets_mtu(&custom) && !sets_mtu(&usual));
        assert_eq!(mtu_to_put_back(&custom, &usual, "eth3"), Some(USUAL_MTU), "networkd leaves a removed MTUBytes in place, so a 1400 WAN drops full-size VPN packets");
        assert_eq!(mtu_to_put_back(&usual, &custom, "eth3"), None, "networkd applies a set MTU itself");
        assert_eq!(mtu_to_put_back(&usual, &usual, "eth3"), None);
        assert_eq!(mtu_to_put_back("", &usual, "eth3"), None);
        let lan_file = files(true, "eth3", &["eth2".into()], &r).into_iter().map(|(_, t)| t).find(|t| !is_port_file(t, "eth3")).unwrap();
        assert_eq!(mtu_to_put_back(&custom, &lan_file, "eth3"), None);
    }

    #[test]
    fn router_files_have_short_names_and_skip_the_wan_in_ports() {
        let f = files(true, "eth3", &["eth2".into()], &RouterCfg::default());
        let names: Vec<&str> = f.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["bridge.netdev", "bridge.network", "ports.network", "wan.network"]);
        assert!(f[2].1.contains("Name=eth2\n"));
    }

    #[test]
    fn bridge_files_put_the_wan_back_in_the_bridge() {
        let f = files(false, "eth3", &["eth2".into()], &RouterCfg::default());
        assert_eq!(f.len(), 3);
        assert!(f[2].0 == "ports.network" && f[2].1.contains("Name=eth3 eth2\n"));
    }

    #[test]
    fn clearing_a_cloned_wan_mac_restores_the_permanent_address_and_parses_kernel_permaddr() {
        let wan_file = |r: &RouterCfg| files(true, "eth3", &["eth2".into()], r).into_iter().map(|(_, t)| t).find(|t| is_port_file(t, "eth3")).unwrap();
        let mut r = RouterCfg::default();
        let plain = wan_file(&r);
        r.wan.mac_clone = "02:11:22:33:44:55".into();
        let cloned = wan_file(&r);
        assert!(!sets_mac(&plain) && sets_mac(&cloned));
        assert!(mac_to_save(&plain, &cloned, "eth3"));
        assert!(!mac_to_save(&cloned, &cloned, "eth3"));
        assert!(mac_to_put_back(&cloned, &plain, "eth3"));
        assert!(!mac_to_put_back(&plain, &cloned, "eth3"));
        assert!(!mac_to_put_back(&plain, &plain, "eth3"));
        assert_eq!(parse_ip_permaddr(r#"[{"ifname":"eth3","address":"02:11:22:33:44:55","permaddr":"AA:BB:CC:DD:EE:FF"}]"#), Some("aa:bb:cc:dd:ee:ff".into()));
        assert_eq!(parse_ip_permaddr(r#"[{"ifname":"eth3","address":"02:11:22:33:44:55"}]"#), None);
        assert_eq!(parse_ip_permaddr(r#"[{"ifname":"eth3","permaddr":"00:00:00:00:00:00"}]"#), None);
        assert_eq!(parse_ip_permaddr(r#"[{"ifname":"eth3","permaddr":"01:00:5e:00:00:01"}]"#), None);
        assert_eq!(parse_ethtool_permaddr("Permanent address: 10:20:30:40:50:60
"), Some("10:20:30:40:50:60".into()));
        assert_eq!(parse_ethtool_permaddr("Permanent address: not set
"), None);
        assert_eq!(parse_ethtool_permaddr("Permanent address: 00:00:00:00:00:00
"), None);
        let dir = std::env::temp_dir().join(format!("fgw-pmac-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ds = dir.to_string_lossy().into_owned();
        std::fs::write(perm_mac_path(&ds), "00:11:22:33:44:55").unwrap();
        assert_eq!(original_wan_mac(&ds, "fgw-nonexistent-nic"), Some("00:11:22:33:44:55".into()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn waiting_names_sort_ahead_of_kept_ones() {
        assert!(format!("{WAIT}bridge.network") < format!("{KEPT}bridge.network"));
        assert!(format!("{WAIT}wan.network") < format!("{KEPT}ports.network"));
    }
}
