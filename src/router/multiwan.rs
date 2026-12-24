use crate::config::{Config, MultiWan, NetMode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::{SocketAddr, TcpStream};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ActiveWan {
    Primary,
    Backup,
}

impl Default for ActiveWan {
    fn default() -> Self {
        ActiveWan::Primary
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiWanState {
    pub active: ActiveWan,
    pub primary_ok: bool,
    pub backup_ok: bool,
    pub primary_fails: u32,
    pub primary_passes: u32,
    pub backup_fails: u32,
    pub backup_passes: u32,
    pub failover_count: u64,
    pub last_switch_at: i64,
    pub last_probe_at: i64,
    pub manual_override: Option<ActiveWan>,
}

impl Default for MultiWanState {
    fn default() -> Self {
        Self {
            active: ActiveWan::Primary,
            primary_ok: true,
            backup_ok: false,
            primary_fails: 0,
            primary_passes: 0,
            backup_fails: 0,
            backup_passes: 0,
            failover_count: 0,
            last_switch_at: 0,
            last_probe_at: 0,
            manual_override: None,
        }
    }
}

impl MultiWanState {
    pub fn step(&mut self, cfg: &MultiWan, primary_ok: bool, backup_ok: bool, now: i64) -> Option<ActiveWan> {
        self.primary_ok = primary_ok;
        self.backup_ok = backup_ok;
        self.last_probe_at = now;

        if primary_ok {
            self.primary_fails = 0;
            self.primary_passes = self.primary_passes.saturating_add(1);
        } else {
            self.primary_passes = 0;
            self.primary_fails = self.primary_fails.saturating_add(1);
        }

        if backup_ok {
            self.backup_fails = 0;
            self.backup_passes = self.backup_passes.saturating_add(1);
        } else {
            self.backup_passes = 0;
            self.backup_fails = self.backup_fails.saturating_add(1);
        }

        if let Some(target) = self.manual_override {
            self.primary_passes = 0;
            self.backup_passes = 0;
            if self.active != target {
                self.active = target;
                self.last_switch_at = now;
                self.failover_count = self.failover_count.saturating_add(1);
                return Some(target);
            }
            return None;
        }

        if !cfg.enabled || cfg.backup_iface.trim().is_empty() {
            if self.active != ActiveWan::Primary {
                self.active = ActiveWan::Primary;
                self.last_switch_at = now;
                return Some(ActiveWan::Primary);
            }
            return None;
        }

        let fail_thresh = cfg.fail_threshold.clamp(1, 20);
        let recover_thresh = cfg.recover_threshold.clamp(1, 30);

        match self.active {
            ActiveWan::Primary => {
                if !primary_ok && self.primary_fails >= fail_thresh && backup_ok {
                    self.active = ActiveWan::Backup;
                    self.last_switch_at = now;
                    self.failover_count = self.failover_count.saturating_add(1);
                    self.primary_passes = 0;
                    return Some(ActiveWan::Backup);
                }
            }
            ActiveWan::Backup => {
                if cfg.auto_failback && primary_ok && self.primary_passes >= recover_thresh {
                    self.active = ActiveWan::Primary;
                    self.last_switch_at = now;
                    self.primary_fails = 0;
                    return Some(ActiveWan::Primary);
                }
                if !backup_ok && self.backup_fails >= fail_thresh && primary_ok {
                    self.active = ActiveWan::Primary;
                    self.last_switch_at = now;
                    self.primary_fails = 0;
                    return Some(ActiveWan::Primary);
                }
            }
        }
        None
    }
}

fn state_lock() -> &'static Mutex<MultiWanState> {
    static STATE: OnceLock<Mutex<MultiWanState>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(MultiWanState::default()))
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn snapshot() -> MultiWanState {
    state_lock().lock().unwrap_or_else(|e| e.into_inner()).clone()
}

pub fn status_json(cfg: &MultiWan) -> Value {
    let st = snapshot();
    json!({
        "enabled": cfg.enabled,
        "backup_iface": cfg.backup_iface,
        "active": st.active,
        "primary_ok": st.primary_ok,
        "backup_ok": st.backup_ok,
        "primary_fails": st.primary_fails,
        "primary_passes": st.primary_passes,
        "backup_fails": st.backup_fails,
        "backup_passes": st.backup_passes,
        "failover_count": st.failover_count,
        "last_switch_at": st.last_switch_at,
        "last_probe_at": st.last_probe_at,
        "manual_override": st.manual_override,
        "auto_failback": cfg.auto_failback
    })
}

pub fn set_manual_override(target: Option<ActiveWan>, cfg: &MultiWan) -> (MultiWanState, Option<ActiveWan>) {
    let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    g.manual_override = target;
    let switched = if let Some(t) = target {
        if g.active != t {
            g.active = t;
            g.last_switch_at = now_unix();
            g.failover_count = g.failover_count.saturating_add(1);
            Some(t)
        } else {
            None
        }
    } else if !cfg.enabled && g.active != ActiveWan::Primary {
        g.active = ActiveWan::Primary;
        g.last_switch_at = now_unix();
        Some(ActiveWan::Primary)
    } else {
        None
    };
    (g.clone(), switched)
}

pub fn probe_tcp_targets(targets: &[String], timeout: Duration) -> bool {
    if targets.is_empty() {
        return false;
    }
    for raw in targets {
        let Ok(addr) = raw.trim().parse::<SocketAddr>() else {
            continue;
        };
        if TcpStream::connect_timeout(&addr, timeout).is_ok() {
            return true;
        }
    }
    false
}

fn probe_iface(iface: &str, targets: &[String], is_active: bool) -> bool {
    if iface.trim().is_empty() {
        return false;
    }
    if !crate::net::iface_carrier_up(iface) {
        return false;
    }
    if !is_active {
        return has_ipv4_addr(iface);
    }
    probe_tcp_targets(targets, Duration::from_secs(2))
}

fn has_ipv4_addr(iface: &str) -> bool {
    Command::new("ip")
        .args(["-j", "-4", "addr", "show", "dev", iface])
        .output()
        .ok()
        .and_then(|o| serde_json::from_slice::<Value>(&o.stdout).ok())
        .and_then(|v| crate::router::wanstat::wan_v4(&v))
        .is_some()
}

pub fn apply_active_wan(cfg: &Config, target: ActiveWan) -> Result<(), String> {
    if cfg.mode != NetMode::Router {
        return Ok(());
    }
    let iface = match target {
        ActiveWan::Primary => cfg.wan.as_str(),
        ActiveWan::Backup => cfg.multiwan.backup_iface.as_str(),
    };
    if iface.is_empty() || cfg.is_lan(iface) {
        return Err("Refusing to switch WAN to an empty or LAN interface.".into());
    }
    if target == ActiveWan::Backup && cfg.multiwan.backup_mode == "static" {
        if !cfg.multiwan.backup_ip.is_empty() {
            let cidr = format!("{}/{}", cfg.multiwan.backup_ip, cfg.multiwan.backup_prefix.clamp(1, 32));
            let _ = Command::new("ip").args(["addr", "replace", &cidr, "dev", iface]).status();
        }
        let _ = Command::new("ip").args(["link", "set", iface, "up"]).status();
        if !cfg.multiwan.backup_gateway.is_empty() {
            let _ = Command::new("ip")
                .args(["route", "replace", "default", "via", &cfg.multiwan.backup_gateway, "dev", iface])
                .status();
        }
    } else if let Some(gw) = default_gw_for(iface) {
        let _ = Command::new("ip")
            .args(["route", "replace", "default", "via", &gw, "dev", iface])
            .status();
    } else {
        let _ = Command::new("ip")
            .args(["route", "replace", "default", "dev", iface])
            .status();
    }
    let _ = Command::new("nft")
        .args(["flush", "chain", "inet", "foilgw_router", "postrouting"])
        .status();
    let _ = Command::new("nft")
        .args(["add", "rule", "inet", "foilgw_router", "postrouting", "oifname", iface, "masquerade"])
        .status();
    Ok(())
}

fn default_gw_for(iface: &str) -> Option<String> {
    let out = Command::new("ip")
        .args(["-j", "-4", "route", "show", "default", "dev", iface])
        .output()
        .ok()?;
    let v: Value = serde_json::from_slice(&out.stdout).ok()?;
    crate::router::wanstat::default_gw(&v)
}

pub fn start_monitor(app: Arc<crate::app::App>, stop: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) && !app.restart.load(Ordering::Relaxed) {
            let cfg_opt = crate::locks::read_lock(&app.cfg).clone();
            let interval = cfg_opt
                .as_ref()
                .map(|c| c.multiwan.probe_interval_secs.clamp(2, 60))
                .unwrap_or(5);

            if let Some(cfg) = cfg_opt {
                if cfg.multiwan.enabled && !cfg.multiwan.backup_iface.is_empty() {
                    let active = snapshot().active;
                    let targets = if cfg.multiwan.probe_targets.is_empty() {
                        MultiWan::default().probe_targets
                    } else {
                        cfg.multiwan.probe_targets.clone()
                    };
                    let p_ok = probe_iface(&cfg.wan, &targets, active == ActiveWan::Primary);
                    let b_ok = probe_iface(&cfg.multiwan.backup_iface, &targets, active == ActiveWan::Backup);
                    let switched = {
                        let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
                        g.step(&cfg.multiwan, p_ok, b_ok, now_unix())
                    };
                    if let Some(target) = switched {
                        let label = match target {
                            ActiveWan::Primary => format!("primary WAN ({})", cfg.wan),
                            ActiveWan::Backup => format!("backup WAN ({})", cfg.multiwan.backup_iface),
                        };
                        match apply_active_wan(&cfg, target) {
                            Ok(()) => app.log.note("setting", &format!("Dual-WAN switched active internet uplink to {label}.")),
                            Err(e) => app.log.note("alert", &format!("Dual-WAN switch to {label} failed: {e}")),
                        }
                    }
                }
            }

            let steps = interval * 4;
            for _ in 0..steps {
                if stop.load(Ordering::Relaxed) || app.restart.load(Ordering::Relaxed) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        }
    });
}
