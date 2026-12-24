#![recursion_limit = "256"]
mod about;
mod anyport;
mod app;
mod l2;
mod names;
mod nftnl;
mod notify;
mod auth;
mod maptraffic;
mod detection;
mod speedtest;
mod bridge;
mod caplog;
mod certs;
mod config;
mod dhcpwatch;
mod safefile;
mod sdnotify;
mod snapshots;
mod dhcp;
mod dnsmod;
mod geo;
mod lists;
mod locks;
mod mdns;
mod net;
mod oui;
mod pdns;
mod ports;
mod presets;
mod policy;
mod profiles;
mod recent;
mod release;
mod updater;
mod router;
mod rules;
mod side;
mod side_probe;
mod storage;
mod storagejob;
mod telemetry_view;
mod web;
mod wizard;

use config::Config;
use std::fs;
use std::io::Write;
use std::process::{exit, Command, Stdio};

pub const STATE: &str = "/var/lib/foilgateway";
const ROLLBACK_UNIT: &str = "foilgw-rollback";

pub fn state_dir() -> String {
    std::env::var("FOILGW_STATE").unwrap_or(STATE.into())
}


pub(crate) fn run_self_test(conf_path: &str) -> Result<(), String> {
    if !release::verify_embedded_pubkey() {
        return Err("embedded release public key is missing or invalid".into());
    }
    if std::path::Path::new(conf_path).exists() {
        let _ = Config::load(conf_path)?;
    }
    println!("foilgw self-test ok ({})", env!("CARGO_PKG_VERSION"));
    Ok(())
}

#[cfg(test)]
thread_local!(static TEST_RUN_DIR: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) });

fn run_dir() -> String {
    #[cfg(test)]
    if let Some(d) = TEST_RUN_DIR.with(|d| d.borrow().clone()) {
        return d;
    }
    std::env::var("FOILGW_RUN_DIR").unwrap_or_else(|_| "/run/foilgateway".into())
}

fn applied_path() -> String {
    format!("{}/applied.nft", run_dir())
}

fn next_path() -> String {
    format!("{}.next", applied_path())
}

fn write_marker(p: &str, text: &str) {
    if let Some(d) = std::path::Path::new(p).parent() {
        let _ = fs::create_dir_all(d);
    }
    let tmp = format!("{p}.tmp");
    if let Err(e) = fs::write(&tmp, text).and_then(|_| fs::rename(&tmp, p)) {
        static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
            eprintln!("foilgw: warning: couldn't save {p} ({e}); the next restart takes the slow path");
        }
    }
}

pub fn remember_applied(text: &str) {
    settle_marker(&applied_path(), &next_path(), text);
}

fn settle_marker(applied: &str, next: &str, text: &str) {
    write_marker(applied, text);
    let _ = fs::remove_file(next);
}

fn remember_next(text: &str) {
    write_marker(&next_path(), text);
}

pub fn forget_applied() {
    let _ = fs::remove_file(applied_path());
    let _ = fs::remove_file(next_path());
}

pub fn applied_still_loaded() -> Option<String> {
    let (applied, next) = (fs::read_to_string(applied_path()).ok(), fs::read_to_string(next_path()).ok());
    if applied.is_none() && next.is_none() {
        return None;
    }
    let live = nft(&["list", "chain", "inet", rules::TABLE, "pass"], None).ok()?;
    marker_for_kernel(applied, next, &live)
}

fn marker_for_kernel(applied: Option<String>, next: Option<String>, live: &str) -> Option<String> {
    let found = applied.and_then(|t| applied_if_loaded(&t, || Some(live.to_string())));
    found.or_else(|| next.and_then(|t| applied_if_loaded(&t, || Some(live.to_string()))))
}

fn applied_if_loaded(text: &str, live: impl FnOnce() -> Option<String>) -> Option<String> {
    let want = rules::generation_mark(text)?;
    let live = live()?;
    (rules::generation_mark(&live) == Some(want)).then(|| text.to_string())
}

pub static WARM: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn warm() -> bool {
    WARM.load(std::sync::atomic::Ordering::Relaxed)
}

static STARTED: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

pub fn startup(phase: &str) {
    let mut first = false;
    let t = STARTED.get_or_init(|| {
        first = true;
        std::time::Instant::now()
    });
    if first {
        let wall = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
        eprintln!("startup: {phase} +0 ms (wall {wall} ms, process running {} ms)", process_age_ms().unwrap_or(-1));
    } else {
        eprintln!("startup: {phase} +{} ms", t.elapsed().as_millis());
    }
}

fn process_age_ms() -> Option<i64> {
    let stat = fs::read_to_string("/proc/self/stat").ok()?;
    let start: f64 = stat.rsplit(')').next()?.split_whitespace().nth(19)?.parse().ok()?;
    let up: f64 = fs::read_to_string("/proc/uptime").ok()?.split_whitespace().next()?.parse().ok()?;
    Some(((up - start / 100.0) * 1000.0) as i64)
}

pub fn nft(args: &[&str], stdin: Option<&str>) -> Result<String, String> {
    let mut child = Command::new("nft")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("can't run nft: {e}"))?;
    if let Some(text) = stdin {
        child.stdin.take().unwrap().write_all(text.as_bytes()).map_err(|e| e.to_string())?;
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub fn backup_path() -> String {
    backup_path_in(&state_dir())
}

fn backup_path_in(state: &str) -> String {
    format!("{state}/last-good.nft")
}

pub fn apply_text(cfg: &Config, text: &str, prev: &str, state: &str) -> Result<(), String> {
    let _l = bridge::net_lock_in(state);
    let t0 = std::time::Instant::now();
    eprintln!("rules: reloading the whole ruleset ({} bytes); the warm-restart marker stays on the loaded rules until the new ones are in", text.len());
    remember_next(text);
    let res = apply_text_locked(cfg, text, prev, state);
    match &res {
        Ok(()) => eprintln!("rules: whole ruleset loaded in {} ms", t0.elapsed().as_millis()),
        Err(e) => eprintln!("rules: whole ruleset reload stopped after {} ms: {e}", t0.elapsed().as_millis()),
    }
    res
}

fn apply_text_locked(cfg: &Config, text: &str, prev: &str, state: &str) -> Result<(), String> {
    rules::safety_first(cfg, text)?;

    fs::create_dir_all(state).map_err(|e| e.to_string())?;
    let lan_table = text.contains(&format!("\ntable bridge {} {{", rules::TABLE));
    let lan_live = bridge::lan_table_loaded();
    let restore = if prev.starts_with("table netdev") {
        let had = prev.contains(&format!("\ntable bridge {} {{", rules::TABLE));
        if lan_table && !had { format!("{prev}{}", drop_lan_table()) } else { prev.to_string() }
    } else {
        snapshot_rules(|fam| nftnl::table_present(fam, rules::TABLE), |args| nft(args, None), lan_table || lan_live)?
    };
    fs::write(backup_path_in(state), restore).map_err(|e| e.to_string())?;

    let (timer, service) = (format!("{ROLLBACK_UNIT}.timer"), format!("{ROLLBACK_UNIT}.service"));
    for verb in ["stop", "reset-failed"] {
        let _ = Command::new("systemctl").args([verb, &timer, &service]).stdout(Stdio::null()).stderr(Stdio::null()).status();
    }
    let me = std::env::current_exe().map(|p| p.to_string_lossy().into_owned()).unwrap_or("/usr/local/bin/foilgw".into());
    let armed = Command::new("systemd-run")
        .args(["--unit", ROLLBACK_UNIT, &format!("--on-active={}", cfg.rollback_secs), &format!("--setenv=FOILGW_STATE={state}"), &me, "rollback"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !armed && std::env::var("FOILGW_ALLOW_NO_SYSTEMD").as_deref() != Ok("1") {
        return Err("couldn't arm the undo timer, nothing changed".into());
    }

    let text = if !lan_table && lan_live {
        bridge::filtering_on_now()?;
        format!("{text}{}", drop_lan_table())
    } else {
        text.to_string()
    };
    let text = text.as_str();
    if let Err(e) = nft(&["-f", "-"], Some(text)) {
        let _ = Command::new("systemctl").args(["stop", &timer]).stdout(Stdio::null()).stderr(Stdio::null()).status();
        return Err(format!("rules rejected, nothing changed: {e}"));
    }
    verify_loaded_rules(cfg, loaded_rules(),
        || nft(&["-f", &backup_path()], None).inspect(|_| { let _ = bridge::filtering(); }))?;
    if lan_table {
        if let Err(e) = bridge::filtering() {
            let _ = nft(&["-f", &backup_path()], None);
            let _ = bridge::filtering();
            let _ = Command::new("systemctl").args(["stop", &timer]).stdout(Stdio::null()).stderr(Stdio::null()).status();
            return Err(format!("{e}; restored previous rules"));
        }
    }
    Ok(())
}

pub fn apply_elements(batch: &str, text: &str) -> Result<(), String> {
    let _l = bridge::net_lock();
    remember_next(text);
    nft(&["-f", "-"], Some(batch)).map(|_| ())
}

fn drop_lan_table() -> String {
    format!("table bridge {t}\ndelete table bridge {t}\n", t = rules::TABLE)
}

fn loaded_rules() -> Result<String, String> {
    let mut text = String::new();
    let mut chain = String::new();
    for r in nftnl::rules("inet", rules::TABLE)? {
        if r.chain != chain {
            text += &format!("chain {} {{\n", r.chain);
            chain = r.chain;
        }
        text += match r.comment.as_deref() {
            Some(rules::SAFETY_TAG) => "comment \"foilgw-safety\"\n",
            _ => "rule\n",
        };
    }
    Ok(text)
}

fn snapshot_rules(mut present: impl FnMut(&str) -> Result<bool, String>, mut list: impl FnMut(&[&str]) -> Result<String, String>, lan_table: bool) -> Result<String, String> {
    let mut restore = String::new();
    let families: &[&str] = if lan_table { &["netdev", "inet", "bridge"] } else { &["netdev", "inet"] };
    for &fam in families {
        let here = present(fam).map_err(|e| format!("couldn't snapshot existing rules; nothing changed: {e}"))?;
        let previous = if here {
            let text = list(&["list", "table", fam, rules::TABLE])
                .map_err(|e| format!("couldn't snapshot {fam} rules; nothing changed: {e}"))?;
            if !text.trim_start().starts_with(&format!("table {fam} {} {{", rules::TABLE)) {
                return Err(format!("invalid {fam} rule snapshot; nothing changed"));
            }
            text
        } else { String::new() };
        restore += &format!("table {fam} {t}\ndelete table {fam} {t}\n{previous}", t = rules::TABLE);
    }
    Ok(restore)
}

fn verify_loaded_rules(cfg: &Config, listed: Result<String, String>, mut restore: impl FnMut() -> Result<String, String>) -> Result<(), String> {
    let checked = listed.and_then(|text| rules::safety_first(cfg, &text));
    if let Err(e) = checked {
        return match restore() {
            Ok(_) => Err(format!("safety check failed after loading; restored previous rules: {e}")),
            Err(undo) => Err(format!("safety check failed after loading: {e}; immediate restoration failed: {undo}; undo timer remains armed")),
        };
    }
    Ok(())
}

#[cfg(test)]
mod nft_failure_tests {
    use super::*;
    #[test]
    fn snapshot_error_does_not_become_empty_restore() {
        assert!(snapshot_rules(|_| Err("injected netlink abort".into()), |_| Ok(String::new()), false).is_err());
    }
    #[test]
    fn safety_check_reads_rule_comments_from_the_kernel_listing() {
        let cfg = Config::parse("lan=eth1\nwan=eth0\nsafety_hosts=192.168.1.2").unwrap();
        let mut text = String::new();
        for c in ["input", "forward", "output"] {
            text += &format!("chain {c} {{\n");
            for _ in rules::safety(&cfg, c) {
                text += "comment \"foilgw-safety\"\n";
            }
            text += "rule\n";
        }
        assert!(rules::safety_first(&cfg, &text).is_ok());
        assert!(rules::safety_first(&cfg, &text.replacen("chain input {\n", "chain input {\nrule\n", 1)).is_err());
    }
    #[test]
    fn safety_list_error_restores_previous_rules() {
        let mut calls = 0;
        assert!(verify_loaded_rules(&Config::parse("lan=eth1\nwan=eth0\nsafety_hosts=192.168.1.2").unwrap(), Err("injected nft abort".into()), || { calls += 1; Ok(String::new()) }).is_err());
        assert_eq!(calls, 1);
    }
    #[test]
    fn missing_tables_are_valid_only_after_successful_inventory() {
        let mut lists = 0;
        let text = snapshot_rules(|_| Ok(false), |_| { lists += 1; Ok(String::new()) }, false).unwrap();
        assert_eq!(lists, 0);
        assert!(text.contains("delete table inet foilgateway"));
        assert!(!text.contains("bridge"));
        let with = snapshot_rules(|_| Ok(false), |_| Ok(String::new()), true).unwrap();
        assert!(with.contains("table bridge foilgateway\ndelete table bridge foilgateway\n"));
        assert!(snapshot_rules(|fam| if fam == "inet" { Err("EPERM".into()) } else { Ok(false) }, |_| Ok(String::new()), false).is_err());
    }
    #[test]
    fn present_table_listing_failures_and_empty_text_fail_closed() {
        for result in [Err("abort".into()),Ok(String::new())] {
            assert!(snapshot_rules(|fam| Ok(fam == "inet"), |_| result.clone(), false).is_err());
        }
        let ok = snapshot_rules(|fam| Ok(fam == "inet"), |a| Ok(format!("table {} foilgateway {{\n}}\n", a[2])), false).unwrap();
        assert!(ok.ends_with("delete table inet foilgateway\ntable inet foilgateway {\n}\n"));
    }
    #[test]
    fn restore_failure_is_reported_with_timer_retained() {
        let cfg=Config::parse("lan=eth1\nwan=eth0\nsafety_hosts=192.168.1.2").unwrap();
        let e=verify_loaded_rules(&cfg,Err("abort".into()),||Err("restore rejected".into())).unwrap_err();
        assert!(e.contains("restore rejected") && e.contains("timer remains armed"));
    }

}

pub fn confirm() -> Result<(), String> {
    if let Err(e) = router::switch::confirm(&state_dir()) {
        eprintln!("keeping the bridge/router switch: {e}");
    }
    bridge::persist(&state_dir());
    bridge::clear_pending(&state_dir());
    bridge::keep_shape(&state_dir());
    let s = Command::new("systemctl")
        .args(["stop", &format!("{ROLLBACK_UNIT}.timer")])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    match s {
        Ok(s) if s.success() => Ok(()),
        _ if std::env::var("FOILGW_ALLOW_NO_SYSTEMD").as_deref() == Ok("1") => Ok(()),
        _ => Err("no change was waiting".into()),
    }
}

pub fn undo() -> Result<(), String> {
    let _l = bridge::net_lock();
    forget_applied();
    let _ = bridge::filtering_on_now();
    let res = nft(&["-f", &backup_path()], None).map(|_| ());
    let _ = bridge::filtering();
    let res = match router::switch::undo(&state_dir()) {
        Err(e) if res.is_ok() => Err(e),
        _ => res,
    };
    bridge::unshape(&state_dir());
    if bridge::pending(&state_dir()) {
        bridge::down(&state_dir())?;
        bridge::clear_pending(&state_dir());
    }
    res
}

fn read_blocks(path: &str) -> Result<Vec<(&'static str, Vec<String>)>, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("can't read {path}: {e}"))?;
    let mut out: Vec<(&'static str, Vec<String>)> = vec![("input", vec![]), ("forward", vec![]), ("output", vec![])];
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let (chain, rule) = line.split_once(':').ok_or(format!("expected chain: rule, got {line}"))?;
        let slot = out.iter_mut().find(|(c, _)| *c == chain.trim()).ok_or(format!("unknown chain {chain}"))?;
        slot.1.push(rule.trim().to_string());
    }
    Ok(out)
}

const UNIT_PATH: &str = "/etc/systemd/system/foilgw.service";
const UNIT: &str = include_str!(concat!(env!("OUT_DIR"), "/foilgw.service"));

fn unit_text(installed: &str) -> String {
    let want: Vec<&str> = UNIT.lines().find_map(|l| l.strip_prefix("After=")).unwrap_or("").split_whitespace().collect();
    let mut lines: Vec<String> = installed.lines().map(String::from).collect();
    let Some(start) = lines.iter().position(|l| l.trim() == "[Unit]") else { return installed.to_string() };
    let end = lines[start + 1..].iter().position(|l| l.trim_start().starts_with('[')).map_or(lines.len(), |i| start + 1 + i);
    match (start + 1..end).find(|&i| lines[i].trim_start().starts_with("After=")) {
        Some(i) => {
            let have: Vec<&str> = lines[i].trim_start()["After=".len()..].split_whitespace().collect();
            let missing: Vec<&str> = want.iter().copied().filter(|w| !have.contains(w)).collect();
            if missing.is_empty() {
                return installed.to_string();
            }
            lines[i] = format!("After={}", have.iter().chain(missing.iter()).copied().collect::<Vec<_>>().join(" "));
        }
        None if want.is_empty() => return installed.to_string(),
        None => {
            let at = (start + 1..end).find(|&i| lines[i].starts_with("Description=")).map_or(start + 1, |i| i + 1);
            lines.insert(at, format!("After={}", want.join(" ")));
        }
    }
    lines.join("\n") + "\n"
}

fn refresh_unit(path: &std::path::Path) {
    let Ok(old) = std::fs::read_to_string(path) else { return };
    let new = unit_text(&old);
    if old != new && std::fs::write(path, &new).is_ok() {
        let _ = std::process::Command::new("systemctl").arg("daemon-reload").status();
        eprintln!("foilgw: updated {}", path.display());
    }
}

const SANDBOX_MARK: &str = "# Written by FoilGateway";
const SANDBOX_DIR: &str = "/etc/systemd/system/foilgw.service.d";
const SANDBOX_FILE: &str = "10-foilgw-sandbox.conf";

fn sandbox_text() -> String {
    let parent = |p: std::path::PathBuf| p.parent().map(|d| d.display().to_string()).unwrap_or_default();
    let conf = parent(release::conf_path());
    let mut rw: Vec<String> = vec![
        state_dir(),
        conf,
        parent(release::bin_path()),
        release::lib_dir().display().to_string(),
        parent(release::web_dir()),
        "/etc/systemd".into(),
        "/run/systemd".into(),
        "-/etc/NetworkManager".into(),
        "-/etc/resolv.conf".into(),
    ];
    let mut seen = std::collections::HashSet::new();
    rw.retain(|p| !p.is_empty() && seen.insert(p.clone()));
    format!(
        "{SANDBOX_MARK}. It limits what the service can reach (A-20).\n\
         # Delete the line above to keep your own edits; FoilGateway then leaves this file alone.\n\
         [Service]\n\
         NoNewPrivileges=yes\n\
         PrivateTmp=yes\n\
         ProtectHome=yes\n\
         ProtectSystem=strict\n\
         ProtectKernelLogs=no\n\
         ProtectControlGroups=yes\n\
         LockPersonality=yes\n\
         RestrictSUIDSGID=yes\n\
         SystemCallArchitectures=native\n\
         LimitNOFILE=65536\n\
         OOMScoreAdjust=-500\n\
         ReadWritePaths={}\n\
         # Bug 29: /run is read-only under ProtectSystem=strict; this dir keeps the warm-restart marker across restarts (gone at reboot).\n\
         RuntimeDirectory=foilgateway\n\
         RuntimeDirectoryPreserve=yes\n\
         # DNS module: if the service stops for any reason, devices go back to their own DNS.\n\
         ExecStopPost=-/bin/sh -c 'nft delete table inet foilgateway_dns 2>/dev/null || true'\n\
         CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_SYS_MODULE CAP_SYSLOG CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER CAP_CHOWN CAP_FSETID CAP_KILL\n",
        rw.join(" ")
    )
}

fn ensure_sandbox() {
    let dir = std::path::Path::new(SANDBOX_DIR);
    if !std::path::Path::new("/etc/systemd/system").is_dir() || std::env::var("FOILGW_NO_SANDBOX").as_deref() == Ok("1") {
        return;
    }
    for d in [release::lib_dir(), release::web_dir().parent().map(|p| p.to_path_buf()).unwrap_or_default()] {
        if !d.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(&d);
        }
    }
    let path = dir.join(SANDBOX_FILE);
    let have = std::fs::read_to_string(&path).ok();
    if have.as_deref().is_some_and(|h| !h.starts_with(SANDBOX_MARK)) {
        return;
    }
    let text = sandbox_text();
    if have.as_deref() != Some(text.as_str()) && std::fs::create_dir_all(dir).is_ok() && std::fs::write(&path, &text).is_ok() {
        let _ = Command::new("systemctl").arg("daemon-reload").status();
        eprintln!("foilgw: updated {}", path.display());
    }
}

fn ensure_hold_unit() {
    let dir = std::path::Path::new("/etc/systemd/system");
    if !dir.is_dir() || std::env::var("FOILGW_NO_HOLD_UNIT").as_deref() == Ok("1") {
        return;
    }
    let exe = std::env::current_exe().map(|p| p.to_string_lossy().trim_end_matches(" (deleted)").to_string()).unwrap_or("/usr/local/bin/foilgw".into());
    let path = dir.join(bridge::HOLD_UNIT);
    let text = bridge::hold_unit_text(&exe);
    if std::fs::read_to_string(&path).ok().as_deref() != Some(text.as_str()) {
        if std::fs::write(&path, &text).is_err() {
            return;
        }
        let _ = Command::new("systemctl").arg("daemon-reload").status();
    }
    let on = Command::new("systemctl").args(["is-enabled", "--quiet", bridge::HOLD_UNIT]).status().is_ok_and(|s| s.success());
    if !on {
        let _ = Command::new("systemctl").args(["enable", bridge::HOLD_UNIT]).stdout(Stdio::null()).stderr(Stdio::null()).status();
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let conf = std::env::var("FOILGW_CONF").unwrap_or(config::PATH.into());
    let result = match args.first().map(String::as_str) {
        Some("apply") => Config::load(&conf).and_then(|cfg| {
            let text = match args.get(1) {
                Some(p) => rules::ruleset(&cfg, &read_blocks(p)?),
                None => {
                    let a = app::App::open(&conf);
                    a.warm_lists();
                    a.ruleset(&cfg)
                }
            };
            apply_text(&cfg, &text, "", &state_dir())?;
            println!("Applied. Run `foilgw confirm` within {} s or it is undone.", cfg.rollback_secs);
            Ok(())
        }),
        Some("confirm") => confirm().map(|_| println!("Kept.")),
        Some("rollback") => undo().map(|_| println!("Put back.")),
        Some("bridge") => Config::load(&conf).and_then(|cfg| {
            if bridge::exists() {
                return Err(format!("{} is already up", bridge::NAME));
            }
            bridge::mark_pending(&state_dir());
            bridge::up(&state_dir(), &cfg.wan, &cfg.lan, &[]).inspect_err(|_| {
                let _ = undo();
            })?;
            println!("Bridge {} is up. Run `foilgw confirm` to keep it.", bridge::NAME);
            Ok(())
        }),
        Some("show") => Config::load(&conf).map(|cfg| print!("{}", app::App::open(&conf).ruleset(&cfg))),
        Some("hold") => {
            let enabled = Command::new("systemctl").args(["is-enabled", "--quiet", "foilgw.service"]).status().is_ok_and(|s| s.success());
            if Config::load(&conf).is_ok() && bridge::networkd_owned() && enabled {
                match bridge::hold() {
                    Ok(()) => println!("Bridged traffic held until FoilGateway loads its rules."),
                    Err(e) => eprintln!("foilgw: couldn't hold bridged traffic: {e}"),
                }
            }
            Ok(())
        }
        Some("sandbox") => {
            ensure_sandbox();
            Ok(())
        }
        Some("self-test") => {
            let cfg_arg = args.windows(2).find(|w| w[0] == "--config").map(|w| w[1].as_str()).unwrap_or(&conf);
            run_self_test(cfg_arg)
        }
        Some("serve") => {
            startup("begin");
            refresh_unit(std::path::Path::new(UNIT_PATH));
            ensure_hold_unit();
            ensure_sandbox();
            startup("units checked");
            let app = app::App::open(&conf);
            startup("state loaded");
            web::serve(app)
        }
        Some("dns-watch") => match args.get(1) {
            Some(port) => {
                let secs: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(30);
                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_secs(secs));
                    exit(0)
                });
                pdns::watch(port, &mut |mac, a| {
                    let ips: Vec<String> = a.ips.iter().map(|(ip, ttl)| format!("{ip} ttl {ttl}")).collect();
                    println!("{} looked up {}: {}", pdns::mac_text(&mac), a.name, ips.join(", "));
                })
            }
            None => Err("usage: foilgw dns-watch <port> [seconds]".into()),
        },
        Some("update") => match args.get(1) {
            Some(b) => release::update(std::path::Path::new(b), args.get(2).map(std::path::Path::new)).map(|m| {
                println!("{m}");
                println!("Restart to run it: systemctl restart foilgw (devices lose the internet for a few seconds, everyone signs in again).");
            }),
            None => Err("usage: foilgw update <new-binary> [web.tar.gz | web-folder]".into()),
        },
        Some("update-watchdog") => crate::updater::watchdog_fire(&state_dir()).map(|m| println!("{m}")),
        Some("verify-release") => match (args.get(1), args.get(2)) {
            (Some(sums), Some(sig)) => updater::verify_release_files(std::path::Path::new(sums), std::path::Path::new(sig)).map(|_| println!("Signature OK: {sums} is signed by the FoilGateway publisher.")),
            _ => Err("usage: foilgw verify-release <SHA256SUMS> <SHA256SUMS.sig>".into()),
        },
        Some("rollback-version") => release::rollback().map(|m| {
            println!("{m}");
            let ok = Command::new("systemctl").args(["restart", "foilgw"]).status().map(|s| s.success()).unwrap_or(false);
            if ok {
                println!("Restarted.");
            } else {
                println!("Restart FoilGateway to run it (systemctl restart foilgw).");
            }
        }),
        Some("settings-schema") => {
            println!("{}", release::SETTINGS_SCHEMA);
            Ok(())
        }
        Some("version") => {
            println!("foilgw {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        _ => Err("usage: foilgw serve | hold | apply [rules-file] | bridge | confirm | rollback | show | dns-watch <port> [seconds] | update <binary> [web] | verify-release <SHA256SUMS> <sig> | rollback-version | version".into()),
    };
    if let Err(e) = result {
        eprintln!("{e}");
        exit(1);
    }
}

#[cfg(test)]
mod unit_tests {
    #[test]
    fn unit_upgrade_keeps_the_binary_path() {
        let old = "[Unit]\nAfter=network-online.target\n\n[Service]\nExecStart=/opt/fg/foilgw serve\n";
        let new = super::unit_text(old);
        assert!(new.contains("After=network-online.target systemd-networkd.service NetworkManager.service"));
        assert!(new.contains("ExecStart=/opt/fg/foilgw serve\n"));
        assert_eq!(super::unit_text(&new), new);
    }

    #[test]
    fn sandbox_lets_the_service_write_only_where_it_keeps_files() {
        let s = super::sandbox_text();
        assert!(s.starts_with(super::SANDBOX_MARK));
        for want in ["NoNewPrivileges=yes", "PrivateTmp=yes", "ProtectHome=yes", "ProtectSystem=strict", "CAP_NET_ADMIN", "CAP_NET_RAW", "\nRuntimeDirectory=foilgateway\n", "\nRuntimeDirectoryPreserve=yes\n"] {
            assert!(s.contains(want), "{want}");
        }
        let rw = s.lines().find_map(|l| l.strip_prefix("ReadWritePaths=")).unwrap();
        let dir = |p: std::path::PathBuf| p.parent().unwrap().display().to_string();
        let want = [dir(super::release::bin_path()), super::release::lib_dir().display().to_string(), dir(super::release::web_dir()), dir(super::release::conf_path()), super::state_dir(), "/etc/systemd".into(), "/run/systemd".into()];
        for w in &want {
            assert!(rw.split(' ').any(|p| p == w), "{w} in {rw}");
        }
        let all: Vec<&str> = rw.split(' ').collect();
        assert_eq!(all.len(), all.iter().collect::<std::collections::HashSet<_>>().len(), "no repeats: {rw}");
        assert!(!s.contains("CAP_SYS_ADMIN") && !s.contains("CAP_SYS_BOOT"));
        assert!(!s.contains("ProtectKernelLogs=yes"));
        assert!(s.contains("ProtectKernelLogs=no"));
        assert!(s.contains("CAP_SYSLOG"));
        assert!(!s.contains("PrivateDevices=yes"));
    }

    #[test]
    fn unit_upgrade_leaves_the_owners_lines_alone() {
        let old = "[Unit]\nDescription=mine\nAfter=network-online.target my.service\n\n[Service]\nEnvironment=FOILGW_PORT=9443\nExecStart=/usr/local/bin/foilgw serve\nRestart=on-failure\nRestartSec=10\nProtectHome=yes\n\n[Install]\nWantedBy=multi-user.target\n";
        let new = super::unit_text(old);
        assert_eq!(new, old.replace("After=network-online.target my.service", "After=network-online.target my.service systemd-networkd.service NetworkManager.service"));
        assert_eq!(super::unit_text(&new), new);
        let ours = super::UNIT;
        assert_eq!(super::unit_text(ours), ours);
        let bare = "[Unit]\nDescription=x\n[Service]\nExecStart=/x serve\n";
        assert_eq!(super::unit_text(bare), "[Unit]\nDescription=x\nAfter=network-online.target systemd-networkd.service NetworkManager.service\n[Service]\nExecStart=/x serve\n");
    }
}

#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(test)]
mod applied_tests {
    #[test]
    fn remembered_rules_count_only_with_the_same_generation_in_the_kernel() {
        let text = "  chain pass {\n    ct mark and 0x00fffffc != 0x00abcd48 ct mark set ct mark and 0xff000000 or 0x00abcd48\n";
        let same = || Some("ct mark & 0x00fffffc != 0x00abcd48 ct mark set".to_string());
        let other = || Some("ct mark & 0x00fffffc != 0x00abcd4c ct mark set".to_string());
        assert_eq!(super::applied_if_loaded(text, same).as_deref(), Some(text));
        assert_eq!(super::applied_if_loaded(text, other), None, "kernel changed since");
        assert_eq!(super::applied_if_loaded(text, || None), None, "no table (after a reboot or a flush)");
        assert_eq!(super::applied_if_loaded("no mark", same), None);
    }

    #[test]
    fn a_reload_that_does_not_finish_keeps_the_marker_for_the_loaded_rules() {
        let dir = std::env::temp_dir().join(format!("fg-marker-{}", crate::auth::token()));
        std::fs::create_dir_all(&dir).unwrap();
        super::TEST_RUN_DIR.with(|d| *d.borrow_mut() = Some(dir.display().to_string()));
        let loaded = "  chain pass {\n    ct mark and 0x00fffffc != 0x00abcd48 ct mark set ct mark and 0xff000000 or 0x00abcd48\n";
        super::remember_applied(loaded);
        let cfg = crate::config::Config::parse("mode=bridge\nlan=eth1\nwan=eth0\nsafety_hosts=10.10.10.42\nadmin_port=8443\n").unwrap();
        let res = super::apply_text(&cfg, "table inet foilgateway {\n}\n", loaded, &dir.display().to_string());
        let kept = std::fs::read_to_string(dir.join("applied.nft"));
        super::TEST_RUN_DIR.with(|d| *d.borrow_mut() = None);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(res.is_err(), "the reload must stop before loading anything");
        assert_eq!(kept.ok().as_deref(), Some(loaded), "a restart now must still find the marker for the rules in the kernel");
    }

    #[test]
    fn a_run_killed_during_an_in_place_list_update_still_restarts_warm() {
        let dir = std::env::temp_dir().join(format!("fg-marker-{}", crate::auth::token()));
        std::fs::create_dir_all(&dir).unwrap();
        super::TEST_RUN_DIR.with(|d| *d.borrow_mut() = Some(dir.display().to_string()));
        let old = "  chain pass {\n    ct mark and 0x00fffffc != 0x00abcd48 ct mark set ct mark and 0xff000000 or 0x00abcd48\n";
        let new = "  chain pass {\n    ct mark and 0x00fffffc != 0x00abcd4c ct mark set ct mark and 0xff000000 or 0x00abcd4c\n";
        super::remember_applied(old);
        let _ = super::apply_elements("add element inet foilgateway nosuchset { 10.0.0.1 }\n", new);
        let applied = std::fs::read_to_string(dir.join("applied.nft")).ok();
        let next = std::fs::read_to_string(dir.join("applied.nft.next")).ok();
        super::TEST_RUN_DIR.with(|d| *d.borrow_mut() = None);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(applied.as_deref(), Some(old));
        assert_eq!(next.as_deref(), Some(new), "the new rules are noted before nft runs, so a kill after the kernel took them is not lost");
        assert_eq!(super::marker_for_kernel(applied.clone(), next.clone(), "ct mark & 0x00fffffc != 0x00abcd4c ct mark set").as_deref(), Some(new));
        assert_eq!(super::marker_for_kernel(applied, next, "ct mark & 0x00fffffc != 0x00abcd48 ct mark set").as_deref(), Some(old));
    }

    #[test]
    fn a_run_killed_after_the_kernel_took_new_rules_still_restarts_warm() {
        let old = "  chain pass {\n    ct mark and 0x00fffffc != 0x00abcd48 ct mark set ct mark and 0xff000000 or 0x00abcd48\n";
        let new = "  chain pass {\n    ct mark and 0x00fffffc != 0x00abcd4c ct mark set ct mark and 0xff000000 or 0x00abcd4c\n";
        let kernel_old = "ct mark & 0x00fffffc != 0x00abcd48 ct mark set";
        let kernel_new = "ct mark & 0x00fffffc != 0x00abcd4c ct mark set";
        assert_eq!(super::marker_for_kernel(Some(old.into()), Some(new.into()), kernel_new).as_deref(), Some(new), "killed between the nft commit and the marker rename");
        assert_eq!(super::marker_for_kernel(Some(old.into()), Some(new.into()), kernel_old).as_deref(), Some(old), "killed before the nft commit");
        assert_eq!(super::marker_for_kernel(Some(old.into()), None, kernel_old).as_deref(), Some(old));
        assert_eq!(super::marker_for_kernel(None, Some(new.into()), kernel_old), None, "neither matches: cold path");
        assert_eq!(super::marker_for_kernel(None, None, kernel_new), None);
    }

    #[test]
    fn a_finished_reload_leaves_only_the_applied_marker() {
        let dir = std::env::temp_dir().join(format!("fg-next-{}", crate::auth::token()));
        let (applied, next) = (dir.join("applied.nft").to_string_lossy().into_owned(), dir.join("applied.nft.next").to_string_lossy().into_owned());
        super::write_marker(&next, "b");
        let mid = (std::fs::read_to_string(&next).ok(), std::fs::read_to_string(&applied).ok());
        super::settle_marker(&applied, &next, "b");
        let after = (std::path::Path::new(&next).exists(), std::fs::read_to_string(&applied).ok());
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(mid, (Some("b".to_string()), None));
        assert_eq!(after, (false, Some("b".to_string())));
    }
}
