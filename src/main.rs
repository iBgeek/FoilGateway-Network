#![recursion_limit = "256"]
mod about;
mod anyport;
mod app;
mod l2;
mod names;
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
mod dhcp;
mod geo;
mod lists;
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
mod rules;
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
    format!("{}/last-good.nft", state_dir())
}

/// Loads the table in one transaction, checks the safety rules are first,
/// and arms a timer that puts the previous table back unless confirmed.
/// The daemon also undoes it itself when the time runs out, which is the
/// only undo on a box without systemd (FOILGW_ALLOW_NO_SYSTEMD=1, tests).
///
/// `prev` is the text this daemon last loaded, if it knows it: it becomes
/// the undo file as is, so a big country set isn't listed back out of the
/// kernel. The load is one nft transaction, so a rejected file changes
/// nothing and needs no separate check run (that parsed everything twice).
pub fn apply_text(cfg: &Config, text: &str, prev: &str) -> Result<(), String> {
    rules::safety_first(cfg, text)?;

    fs::create_dir_all(state_dir()).map_err(|e| e.to_string())?;
    let restore = if prev.starts_with("table netdev") {
        prev.to_string()
    } else {
        snapshot_rules(|args| nft(args, None))?
    };
    fs::write(backup_path(), restore).map_err(|e| e.to_string())?;

    // Clear any earlier undo unit so the name is free again.
    let (timer, service) = (format!("{ROLLBACK_UNIT}.timer"), format!("{ROLLBACK_UNIT}.service"));
    for verb in ["stop", "reset-failed"] {
        let _ = Command::new("systemctl").args([verb, &timer, &service]).stdout(Stdio::null()).stderr(Stdio::null()).status();
    }
    // `foilgw rollback` puts the rules back, and takes the bridge apart
    // too if this change built it.
    let me = std::env::current_exe().map(|p| p.to_string_lossy().into_owned()).unwrap_or("/usr/local/bin/foilgw".into());
    let armed = Command::new("systemd-run")
        .args(["--unit", ROLLBACK_UNIT, &format!("--on-active={}", cfg.rollback_secs), &format!("--setenv=FOILGW_STATE={}", state_dir()), &me, "rollback"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !armed && std::env::var("FOILGW_ALLOW_NO_SYSTEMD").as_deref() != Ok("1") {
        return Err("couldn't arm the undo timer, nothing changed".into());
    }

    if let Err(e) = nft(&["-f", "-"], Some(text)) {
        let _ = Command::new("systemctl").args(["stop", &timer]).stdout(Stdio::null()).stderr(Stdio::null()).status();
        return Err(format!("rules rejected, nothing changed: {e}"));
    }
    // -t leaves set contents out: only the rules' order is checked.
    verify_loaded_rules(cfg, nft(&["-t", "list", "table", "inet", rules::TABLE], None),
        || nft(&["-f", &backup_path()], None))?;
    Ok(())
}

fn snapshot_rules(mut list: impl FnMut(&[&str]) -> Result<String, String>) -> Result<String, String> {
    let inventory = list(&["-j", "list", "tables"])
        .map_err(|e| format!("couldn't snapshot existing rules; nothing changed: {e}"))?;
    let inventory: serde_json::Value = serde_json::from_str(&inventory)
        .map_err(|e| format!("invalid table inventory; nothing changed: {e}"))?;
    let tables = inventory.get("nftables").and_then(|v| v.as_array())
        .ok_or("missing table inventory; nothing changed")?;
    let mut restore = String::new();
    for fam in ["netdev", "inet"] {
        let present = tables.iter().filter_map(|v| v.get("table"))
            .any(|t| t.get("family").and_then(|v| v.as_str()) == Some(fam)
                && t.get("name").and_then(|v| v.as_str()) == Some(rules::TABLE));
        let previous = if present {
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
        assert!(snapshot_rules(|_| Err("injected nft abort".into())).is_err());
    }
    #[test]
    fn safety_list_error_restores_previous_rules() {
        let mut calls = 0;
        assert!(verify_loaded_rules(&Config::parse("lan=eth1\nwan=eth0\nsafety_hosts=192.168.1.2").unwrap(), Err("injected nft abort".into()), || { calls += 1; Ok(String::new()) }).is_err());
        assert_eq!(calls, 1);
    }
    #[test]
    fn missing_tables_are_valid_only_after_successful_inventory() {
        let mut calls = 0;
        let text = snapshot_rules(|args| {
            calls += 1;
            assert_eq!(args, &["-j", "list", "tables"]);
            Ok("{\"nftables\":[]}".into())
        }).unwrap();
        assert_eq!(calls,1);
        assert!(text.contains("delete table inet foilgateway"));
        assert!(snapshot_rules(|_| Ok("{}".into())).is_err());
        assert!(snapshot_rules(|_| Ok("not json".into())).is_err());
    }
    #[test]
    fn present_table_listing_failures_and_empty_text_fail_closed() {
        for result in [Err("abort".into()),Ok(String::new())] {
            assert!(snapshot_rules(|args| {
                if args==["-j", "list", "tables"] {
                    Ok("{\"nftables\":[{\"table\":{\"family\":\"inet\",\"name\":\"foilgateway\"}}]}".into())
                } else { result.clone() }
            }).is_err());
        }
    }
    #[test]
    fn restore_failure_is_reported_with_timer_retained() {
        let cfg=Config::parse("lan=eth1\nwan=eth0\nsafety_hosts=192.168.1.2").unwrap();
        let e=verify_loaded_rules(&cfg,Err("abort".into()),||Err("restore rejected".into())).unwrap_err();
        assert!(e.contains("restore rejected") && e.contains("timer remains armed"));
    }

}

pub fn confirm() -> Result<(), String> {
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
    let res = nft(&["-f", &backup_path()], None).map(|_| ());
    bridge::unshape(&state_dir());
    if bridge::pending(&state_dir()) {
        bridge::down(&state_dir())?;
        bridge::clear_pending(&state_dir());
    }
    res
}

/// Reads extra block rules for testing: lines of "chain: rule".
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
// Built from the unit in scripts/install.sh (see build.rs).
const UNIT: &str = include_str!(concat!(env!("OUT_DIR"), "/foilgw.service"));

/// The installed unit with the start order this version needs. Only the
/// [Unit] After= line is touched: what it lacks from ours is added, and
/// every other line (ExecStart, Environment, hardening, Restart tuning)
/// is left exactly as the owner has it (A-13).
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

/// An upgrade only swaps the binary, so bring an installed unit up to
/// date here. Takes effect from the next start.
fn refresh_unit(path: &std::path::Path) {
    let Ok(old) = std::fs::read_to_string(path) else { return };
    let new = unit_text(&old);
    if old != new && std::fs::write(path, &new).is_ok() {
        let _ = std::process::Command::new("systemctl").arg("daemon-reload").status();
        eprintln!("foilgw: updated {}", path.display());
    }
}

/// The service sandbox (A-20), as a drop-in next to the unit so an owner's
/// own unit stays untouched (A-13). Paths come from where this install
/// really keeps its files, so a moved install still updates itself.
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
         ReadWritePaths={}\n\
         CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_SYS_MODULE CAP_SYSLOG CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER CAP_CHOWN CAP_FSETID CAP_KILL\n",
        rw.join(" ")
    )
}

/// Writes the sandbox drop-in when it is missing or ours and out of date.
/// Takes effect from the next start, like the unit refresh.
fn ensure_sandbox() {
    let dir = std::path::Path::new(SANDBOX_DIR);
    if !std::path::Path::new("/etc/systemd/system").is_dir() || std::env::var("FOILGW_NO_SANDBOX").as_deref() == Ok("1") {
        return;
    }
    // Folders the sandbox lets the service write must exist before it starts.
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

/// Installs and enables the early boot hold (B-3), with this binary's path.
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
        // With a file: the old test path, safety rules plus those lines.
        // Without: the rules from the saved settings, same as the web page.
        Some("apply") => Config::load(&conf).and_then(|cfg| {
            let text = match args.get(1) {
                Some(p) => rules::ruleset(&cfg, &read_blocks(p)?),
                None => {
                    let a = app::App::open(&conf);
                    a.warm_lists();
                    a.ruleset(&cfg)
                }
            };
            apply_text(&cfg, &text, "")?;
            println!("Applied. Run `foilgw confirm` within {} s or it is undone.", cfg.rollback_secs);
            Ok(())
        }),
        Some("confirm") => confirm().map(|_| println!("Kept.")),
        Some("rollback") => undo().map(|_| println!("Put back.")),
        // Builds the bridge from the configured ports, after `apply`. The
        // same undo timer takes it apart unless `confirm` comes first.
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
        // Early boot (foilgw-hold.service): hold bridged traffic until
        // `serve` has loaded the rules (B-3). Never fails the boot.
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
        // Writes the service sandbox drop-in (A-20); the installer runs it.
        Some("sandbox") => {
            ensure_sandbox();
            Ok(())
        }
        Some("serve") => {
            refresh_unit(std::path::Path::new(UNIT_PATH));
            ensure_hold_unit();
            ensure_sandbox();
            web::serve(app::App::open(&conf))
        }
        // Prints the DNS answers seen on a port, for checking from SSH:
        // foilgw dns-watch eth1 [seconds]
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
        // Checks a signed checksum list with the key built into this binary.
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
        // A-20
        let s = super::sandbox_text();
        assert!(s.starts_with(super::SANDBOX_MARK));
        for want in ["NoNewPrivileges=yes", "PrivateTmp=yes", "ProtectHome=yes", "ProtectSystem=strict", "CAP_NET_ADMIN", "CAP_NET_RAW"] {
            assert!(s.contains(want), "{want}");
        }
        let rw = s.lines().find_map(|l| l.strip_prefix("ReadWritePaths=")).unwrap();
        // Wherever this install keeps its files (the FOILGW_* paths when moved).
        let dir = |p: std::path::PathBuf| p.parent().unwrap().display().to_string();
        let want = [dir(super::release::bin_path()), super::release::lib_dir().display().to_string(), dir(super::release::web_dir()), dir(super::release::conf_path()), super::state_dir(), "/etc/systemd".into(), "/run/systemd".into()];
        for w in &want {
            assert!(rw.split(' ').any(|p| p == w), "{w} in {rw}");
        }
        let all: Vec<&str> = rw.split(' ').collect();
        assert_eq!(all.len(), all.iter().collect::<std::collections::HashSet<_>>().len(), "no repeats: {rw}");
        assert!(!s.contains("CAP_SYS_ADMIN") && !s.contains("CAP_SYS_BOOT"));
    }

    #[test]
    fn unit_upgrade_leaves_the_owners_lines_alone() {
        let old = "[Unit]\nDescription=mine\nAfter=network-online.target my.service\n\n[Service]\nEnvironment=FOILGW_PORT=9443\nExecStart=/usr/local/bin/foilgw serve\nRestart=on-failure\nRestartSec=10\nProtectHome=yes\n\n[Install]\nWantedBy=multi-user.target\n";
        let new = super::unit_text(old);
        assert_eq!(new, old.replace("After=network-online.target my.service", "After=network-online.target my.service systemd-networkd.service NetworkManager.service"));
        // A second start changes nothing more.
        assert_eq!(super::unit_text(&new), new);
        // Already right: untouched byte for byte.
        let ours = super::UNIT;
        assert_eq!(super::unit_text(ours), ours);
        // No After= at all: one is added under Description.
        let bare = "[Unit]\nDescription=x\n[Service]\nExecStart=/x serve\n";
        assert_eq!(super::unit_text(bare), "[Unit]\nDescription=x\nAfter=network-online.target systemd-networkd.service NetworkManager.service\n[Service]\nExecStart=/x serve\n");
    }
}

// musl's allocator kept growing under load; this one gives memory back.
#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;
