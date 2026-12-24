use crate::locks::mutex;
use super::cfg::RouterCfg;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const IFB: &str = "fgw-ifb";
pub const TABLE: &str = "foilgw_qos";
const TEST_DEV: &str = "fgw-qtest";

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct QosCfg {
    pub on: bool,
    pub down_mbps: u32,
    pub up_mbps: u32,
    pub auto_tune: bool,
    pub latency: Option<Latency>,
    pub tuned_day: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Latency {
    pub idle_ms: Option<f64>,
    pub loaded_off_ms: Option<f64>,
    pub loaded_on_ms: Option<f64>,
    pub at: u64,
}

#[derive(Clone, Debug, Default)]
pub struct Live {
    pub state: Option<&'static str>,
    pub prep: (u32, &'static str, u32),
    pub fail: Option<(u32, String, String)>,
    pub phase: &'static str,
    pub down_mbps: Option<f64>,
    pub pct: u32,
}

pub const PREP_STEPS: u32 = 4;
static LIVE: Mutex<Option<Live>> = Mutex::new(None);

pub fn live() -> Live {
    mutex(&LIVE).clone().unwrap_or_default()
}

fn set_live(f: impl FnOnce(&mut Live)) {
    let mut g = mutex(&LIVE);
    f(g.get_or_insert_with(Live::default));
}

pub fn busy() -> bool {
    matches!(live().state, Some("preparing") | Some("measuring"))
}

fn run(cmd: &str, args: &[&str]) -> Result<String, String> {
    let o = Command::new(cmd).args(args).output().map_err(|e| format!("{cmd}: {e}"))?;
    if o.status.success() {
        Ok(String::from_utf8_lossy(&o.stdout).into_owned())
    } else {
        Err(format!("{} {}: {}{}", cmd, args.join(" "), String::from_utf8_lossy(&o.stderr).trim(), String::from_utf8_lossy(&o.stdout).trim()))
    }
}

fn quiet(cmd: &str, args: &[&str]) {
    let _ = Command::new(cmd).args(args).stdout(Stdio::null()).stderr(Stdio::null()).status();
}

fn link_exists(dev: &str) -> bool {
    std::path::Path::new(&format!("/sys/class/net/{dev}")).exists()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QosTier {
    CakeIfb,
    CakeBridge,
    HtbFqCodel,
    Unsupported,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    pub supported: bool,
    pub tier: QosTier,
    pub label: String,
    pub download_via: String,
    pub use_tbf: bool,
    pub ctinfo: bool,
    pub note: Option<String>,
    pub missing: Vec<String>,
}

pub fn capabilities_from(p: &super::kcap::Probe) -> Capabilities {
    let mut missing_tools = vec![];
    if !p.has_tc { missing_tools.push("tc".to_string()); }
    if !p.has_nft { missing_tools.push("nft".to_string()); }
    if !missing_tools.is_empty() {
        return Capabilities {
            supported: false,
            tier: QosTier::Unsupported,
            label: "Unavailable".into(),
            download_via: "none".into(),
            use_tbf: false,
            ctinfo: false,
            note: Some(format!("Required traffic control tools ({}) are not installed on this gateway.", missing_tools.join(", "))),
            missing: missing_tools,
        };
    }

    let mut missing_ifb = vec![];
    if !p.ifb { missing_ifb.push("ifb".to_string()); }
    if !p.sch_ingress { missing_ifb.push("sch_ingress".to_string()); }
    if !p.cls_matchall { missing_ifb.push("cls_matchall".to_string()); }
    if !p.act_mirred { missing_ifb.push("act_mirred".to_string()); }
    let ifb_ok = missing_ifb.is_empty();

    if p.sch_cake && ifb_ok {
        let missing = if p.act_ctinfo { vec![] } else { vec!["act_ctinfo".to_string()] };
        let note = if p.act_ctinfo {
            None
        } else {
            Some("Download DSCP priority restoration needs act_ctinfo, which is missing from this kernel; bandwidth shaping and fair queuing still work.".into())
        };
        return Capabilities {
            supported: true,
            tier: QosTier::CakeIfb,
            label: "CAKE + IFB".into(),
            download_via: "ifb".into(),
            use_tbf: false,
            ctinfo: p.act_ctinfo,
            note,
            missing,
        };
    }

    if p.sch_cake {
        return Capabilities {
            supported: true,
            tier: QosTier::CakeBridge,
            label: "CAKE (WAN + LAN bridge)".into(),
            download_via: "lan_bridge".into(),
            use_tbf: false,
            ctinfo: false,
            note: Some(format!("This kernel does not include {}, so download shaping runs on the LAN bridge ({}) instead of an IFB redirect.", missing_ifb.join(", "), crate::bridge::NAME)),
            missing: missing_ifb,
        };
    }

    if (p.sch_htb || p.sch_tbf) && p.sch_fq_codel {
        let use_tbf = !p.sch_htb;
        let label = if use_tbf { "TBF + fq_codel" } else { "HTB + fq_codel" };
        let mut missing = vec!["sch_cake".to_string()];
        if !ifb_ok {
            missing.extend(missing_ifb.clone());
        }
        let note = if ifb_ok {
            format!("This kernel does not include CAKE (sch_cake), so traffic shaping uses {label}.")
        } else {
            format!("This kernel does not include CAKE or IFB redirection ({}), so traffic shaping uses {label} with download shaping on the LAN bridge ({}).", missing_ifb.join(", "), crate::bridge::NAME)
        };
        return Capabilities {
            supported: true,
            tier: QosTier::HtbFqCodel,
            label: label.into(),
            download_via: if ifb_ok { "ifb".into() } else { "lan_bridge".into() },
            use_tbf,
            ctinfo: ifb_ok && p.act_ctinfo,
            note: Some(note),
            missing,
        };
    }

    let mut missing = vec![];
    if !p.sch_cake { missing.push("sch_cake".to_string()); }
    if !p.sch_htb { missing.push("sch_htb".to_string()); }
    if !p.sch_tbf { missing.push("sch_tbf".to_string()); }
    if !p.sch_fq_codel { missing.push("sch_fq_codel".to_string()); }
    missing.extend(missing_ifb);
    Capabilities {
        supported: false,
        tier: QosTier::Unsupported,
        label: "Unavailable".into(),
        download_via: "none".into(),
        use_tbf: false,
        ctinfo: false,
        note: Some("This device's Linux kernel does not include traffic shaping modules (CAKE or HTB/TBF + fq_codel). Your network works normally without SQM.".into()),
        missing,
    }
}

pub fn capabilities() -> Capabilities {
    capabilities_from(&super::kcap::probe())
}

fn modules() {
    for m in ["sch_cake", "sch_htb", "sch_tbf", "sch_fq_codel", "ifb", "act_mirred", "act_ctinfo", "cls_matchall", "sch_ingress"] {
        quiet("modprobe", &[m]);
    }
}

fn tbf_burst(mbps: u32) -> u64 {
    ((mbps as u64 * 125_000) / 250).max(16_384)
}

fn htb_or_tbf_cmds(dev: &str, mbps: u32, use_tbf: bool) -> Vec<(String, Vec<String>)> {
    let rate = format!("{mbps}mbit");
    if use_tbf {
        let burst = tbf_burst(mbps).to_string();
        vec![
            ("tc".into(), vec!["qdisc".into(), "replace".into(), "dev".into(), dev.into(), "root".into(), "handle".into(), "1:".into(), "tbf".into(), "rate".into(), rate, "burst".into(), burst, "latency".into(), "50ms".into()]),
            ("tc".into(), vec!["qdisc".into(), "replace".into(), "dev".into(), dev.into(), "parent".into(), "1:".into(), "handle".into(), "10:".into(), "fq_codel".into()]),
        ]
    } else {
        vec![
            ("tc".into(), vec!["qdisc".into(), "replace".into(), "dev".into(), dev.into(), "root".into(), "handle".into(), "1:".into(), "htb".into(), "default".into(), "10".into()]),
            ("tc".into(), vec!["class".into(), "replace".into(), "dev".into(), dev.into(), "parent".into(), "1:".into(), "classid".into(), "1:10".into(), "htb".into(), "rate".into(), rate.clone(), "ceil".into(), rate]),
            ("tc".into(), vec!["qdisc".into(), "replace".into(), "dev".into(), dev.into(), "parent".into(), "1:10".into(), "handle".into(), "10:".into(), "fq_codel".into()]),
        ]
    }
}

fn ingress_filter_args(up: &str, ctinfo: bool) -> Vec<String> {
    let mut a: Vec<String> = ["filter", "add", "dev", up, "parent", "ffff:", "protocol", "all", "prio", "10", "matchall"]
        .into_iter().map(String::from).collect();
    if ctinfo {
        a.extend(["action", "ctinfo", "dscp", "0xfc000000", "0x01000000", "pipe"].into_iter().map(String::from));
    }
    a.extend(["action", "mirred", "egress", "redirect", "dev", IFB].into_iter().map(String::from));
    a
}

pub fn shape_plan(caps: &Capabilities, up: &str, lan_br: &str, down_mbps: u32, up_mbps: u32) -> Result<Vec<(String, Vec<String>)>, String> {
    if !caps.supported {
        return Err(caps.note.clone().unwrap_or_else(|| "Traffic shaping isn't supported by this kernel.".into()));
    }
    let up_rate = format!("{up_mbps}mbit");
    let down_rate = format!("{down_mbps}mbit");
    let mut cmds: Vec<(String, Vec<String>)> = vec![];
    match caps.tier {
        QosTier::CakeIfb => {
            cmds.push(("tc".into(), vec!["qdisc".into(), "replace".into(), "dev".into(), up.into(), "root".into(), "cake".into(), "bandwidth".into(), up_rate, "diffserv4".into(), "nat".into(), "dual-srchost".into()]));
            cmds.push(("ip".into(), vec!["link".into(), "set".into(), IFB.into(), "up".into()]));
            cmds.push(("tc".into(), vec!["qdisc".into(), "replace".into(), "dev".into(), IFB.into(), "root".into(), "cake".into(), "bandwidth".into(), down_rate, "diffserv4".into(), "nat".into(), "dual-dsthost".into(), "ingress".into()]));
            cmds.push(("tc".into(), vec!["qdisc".into(), "add".into(), "dev".into(), up.into(), "handle".into(), "ffff:".into(), "ingress".into()]));
            cmds.push(("tc".into(), ingress_filter_args(up, caps.ctinfo)));
        }
        QosTier::CakeBridge => {
            cmds.push(("tc".into(), vec!["qdisc".into(), "replace".into(), "dev".into(), up.into(), "root".into(), "cake".into(), "bandwidth".into(), up_rate, "diffserv4".into(), "nat".into(), "dual-srchost".into()]));
            cmds.push(("tc".into(), vec!["qdisc".into(), "replace".into(), "dev".into(), lan_br.into(), "root".into(), "cake".into(), "bandwidth".into(), down_rate, "diffserv4".into(), "nat".into(), "dual-dsthost".into()]));
        }
        QosTier::HtbFqCodel => {
            cmds.extend(htb_or_tbf_cmds(up, up_mbps, caps.use_tbf));
            if caps.download_via == "ifb" {
                cmds.push(("ip".into(), vec!["link".into(), "set".into(), IFB.into(), "up".into()]));
                cmds.extend(htb_or_tbf_cmds(IFB, down_mbps, caps.use_tbf));
                cmds.push(("tc".into(), vec!["qdisc".into(), "add".into(), "dev".into(), up.into(), "handle".into(), "ffff:".into(), "ingress".into()]));
                cmds.push(("tc".into(), ingress_filter_args(up, caps.ctinfo)));
            } else {
                cmds.extend(htb_or_tbf_cmds(lan_br, down_mbps, caps.use_tbf));
            }
        }
        QosTier::Unsupported => {
            return Err(caps.note.clone().unwrap_or_else(|| "Traffic shaping isn't supported by this kernel.".into()));
        }
    }
    Ok(cmds)
}

pub fn prepare() -> Result<(), (u32, String, String)> {
    let caps = capabilities();
    if !caps.supported {
        return Err((1, "find kernel traffic shaping support".into(), caps.note.unwrap_or_else(|| "This kernel does not include traffic shaping modules.".into())));
    }
    let step = |n: u32, label: &'static str| set_live(|l| { l.state = Some("preparing"); l.prep = (n, label, (n - 1) * 100 / PREP_STEPS); });
    let cleanup = || quiet("ip", &["link", "del", TEST_DEV]);
    step(1, "Checking the traffic control tools");
    run("tc", &["-V"]).map_err(|e| (1, "run the traffic control tool (tc)".into(), e))?;
    run("nft", &["-v"]).map_err(|e| (1, "run the packet marking tool (nft)".into(), e))?;
    step(2, if caps.tier == QosTier::HtbFqCodel { "Loading the HTB/TBF + fq_codel shaper" } else { "Loading the CAKE shaper" });
    modules();
    cleanup();
    run("ip", &["link", "add", TEST_DEV, "type", "dummy"]).map_err(|e| (2, "make a test device".into(), e))?;
    let r = match caps.tier {
        QosTier::CakeIfb | QosTier::CakeBridge => {
            run("tc", &["qdisc", "add", "dev", TEST_DEV, "root", "cake", "bandwidth", "10mbit", "diffserv4", "nat"]).map(|_| ())
        }
        QosTier::HtbFqCodel => {
            (|| -> Result<(), String> {
                for (cmd, args) in htb_or_tbf_cmds(TEST_DEV, 10, caps.use_tbf) {
                    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                    run(&cmd, &refs)?;
                }
                Ok(())
            })()
        }
        QosTier::Unsupported => Err("unsupported".into()),
    };
    if let Err(e) = r {
        cleanup();
        return Err((2, format!("load the {} shaper", caps.label), e));
    }
    step(3, if caps.download_via == "ifb" { "Loading the download redirect" } else { "Checking the LAN bridge shaper path" });
    if caps.download_via == "ifb" {
        let r = (|| {
            if !link_exists(IFB) {
                run("ip", &["link", "add", IFB, "type", "ifb"])?;
            }
            run("tc", &["qdisc", "add", "dev", TEST_DEV, "handle", "ffff:", "ingress"])?;
            run("tc", &["filter", "add", "dev", TEST_DEV, "parent", "ffff:", "protocol", "all", "prio", "10", "matchall", "action", "mirred", "egress", "redirect", "dev", IFB])
        })();
        if let Err(e) = r {
            cleanup();
            return Err((3, "set up the download redirect".into(), e));
        }
    } else if !link_exists(crate::bridge::NAME) {
        cleanup();
        return Err((3, "find the LAN bridge for download shaping".into(), format!("bridge {} does not exist", crate::bridge::NAME)));
    }
    step(4, "Loading download priorities");
    if caps.download_via == "ifb" && caps.ctinfo {
        let r = (|| {
            quiet("tc", &["filter", "del", "dev", TEST_DEV, "parent", "ffff:"]);
            run("tc", &["filter", "add", "dev", TEST_DEV, "parent", "ffff:", "protocol", "all", "prio", "10", "matchall", "action", "ctinfo", "dscp", "0xfc000000", "0x01000000", "pipe", "action", "mirred", "egress", "redirect", "dev", IFB])
        })();
        if let Err(e) = r {
            cleanup();
            return Err((4, "load download priorities".into(), e));
        }
    }
    cleanup();
    Ok(())
}

fn class(level: &str) -> Option<(&'static str, u32)> {
    match level {
        "highest" => Some(("ef", (46 << 26) | 0x0100_0000)),
        "high" => Some(("af41", (34 << 26) | 0x0100_0000)),
        "low" => Some(("cs1", (8 << 26) | 0x0100_0000)),
        _ => None,
    }
}

fn set(level: &str) -> String {
    let (d, m) = class(level).unwrap_or(("cs0", 0));
    format!("meta nfproto ipv4 ip dscp set {d} ct mark set ct mark and 0x00ffffff or 0x{m:08x}
    meta nfproto ipv6 ip6 dscp set {d} ct mark set ct mark and 0x00ffffff or 0x{m:08x}")
}

pub fn ruleset(up: &str, r: &RouterCfg) -> String {
    let mut m = String::new();
    m += &format!("    ct bytes > 50000000 {}
", set("low").replace("
    meta", "
    ct bytes > 50000000 meta"));
    let games = "meta l4proto { tcp, udp } th dport { 3074, 27000-27100 }";
    m += &format!("    {games} {}
", set("high").replace("
    meta", &format!("
    {games} meta")));
    let calls = "meta l4proto udp th dport { 3478-3497, 8801-8810, 19302-19309 }";
    m += &format!("    {calls} {}
", set("highest").replace("
    meta", &format!("
    {calls} meta")));
    for (mac, lvl) in &r.qos_of {
        if class(lvl).is_none() || !crate::dhcp::mac_bytes(mac).is_some() {
            continue;
        }
        let who = format!("ether saddr {mac}");
        m += &format!("    {who} {}
", set(lvl).replace("
    meta", &format!("
    {who} meta")));
    }
    format!("table inet {TABLE}
delete table inet {TABLE}
table inet {TABLE} {{
  chain out_hook {{
    type filter hook forward priority mangle; policy accept;
    oifname \"{up}\" jump set_prio
  }}
  chain set_prio {{
{m}  }}
}}
")
}

fn nft_load(text: &str) -> Result<(), String> {
    let mut c = Command::new("nft").args(["-f", "-"]).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().map_err(|e| format!("nft: {e}"))?;
    let Some(mut stdin) = c.stdin.take() else { return Err("nft: missing stdin".into()); };
    stdin.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
    let o = c.wait_with_output().map_err(|e| e.to_string())?;
    if o.status.success() { Ok(()) } else { Err(String::from_utf8_lossy(&o.stderr).trim().to_string()) }
}

pub fn shape(up: &str, down_mbps: u32, up_mbps: u32) -> Result<(), String> {
    let caps = capabilities();
    let cmds = shape_plan(&caps, up, crate::bridge::NAME, down_mbps, up_mbps)?;
    modules();
    if caps.download_via == "ifb" {
        if !link_exists(IFB) {
            run("ip", &["link", "add", IFB, "type", "ifb"])?;
        }
        quiet("tc", &["qdisc", "del", "dev", up, "ingress"]);
    }
    for (cmd, args) in cmds {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        run(&cmd, &refs)?;
    }
    Ok(())
}

fn root_is_shaper(dev: &str) -> bool {
    run("tc", &["qdisc", "show", "dev", dev, "root"]).is_ok_and(|t| t.contains("cake") || t.contains("htb") || t.contains("tbf"))
}

pub fn unshape(up: &str) {
    if !up.is_empty() && root_is_shaper(up) {
        quiet("tc", &["qdisc", "del", "dev", up, "root"]);
    }
    if !up.is_empty() && run("tc", &["qdisc", "show", "dev", up, "ingress"]).is_ok_and(|t| t.contains("ingress")) {
        quiet("tc", &["qdisc", "del", "dev", up, "ingress"]);
    }
    if link_exists(IFB) {
        quiet("ip", &["link", "del", IFB]);
    }
    if link_exists(crate::bridge::NAME) && root_is_shaper(crate::bridge::NAME) {
        quiet("tc", &["qdisc", "del", "dev", crate::bridge::NAME, "root"]);
    }
}

pub fn unmark() {
    if crate::nftnl::table_exists("inet", TABLE) {
        quiet("nft", &["delete", "table", "inet", TABLE]);
    }
}

fn has_cake(dev: &str, mbps: u32) -> bool {
    let Ok(t) = run("tc", &["-j", "qdisc", "show", "dev", dev, "root"]) else { return false };
    let v: Vec<serde_json::Value> = serde_json::from_str(&t).unwrap_or_default();
    v.iter().any(|q| q["kind"] == "cake" && q["options"]["bandwidth"].as_u64() == Some(mbps as u64 * 125_000))
}

fn has_htb_or_tbf(dev: &str, mbps: u32, use_tbf: bool) -> bool {
    let want = mbps as u64 * 125_000;
    if use_tbf {
        let Ok(t) = run("tc", &["-j", "qdisc", "show", "dev", dev]) else { return false };
        let v: Vec<serde_json::Value> = serde_json::from_str(&t).unwrap_or_default();
        let has_tbf = v.iter().any(|q| q["kind"] == "tbf" && q["options"]["rate"].as_u64() == Some(want));
        let has_fq = v.iter().any(|q| q["kind"] == "fq_codel");
        has_tbf && has_fq
    } else {
        let Ok(t) = run("tc", &["-j", "class", "show", "dev", dev]) else { return false };
        let v: Vec<serde_json::Value> = serde_json::from_str(&t).unwrap_or_default();
        let has_cls = v.iter().any(|c| c["kind"] == "htb" && c["options"]["rate"].as_u64() == Some(want));
        let Ok(qt) = run("tc", &["-j", "qdisc", "show", "dev", dev]) else { return false };
        let qv: Vec<serde_json::Value> = serde_json::from_str(&qt).unwrap_or_default();
        let has_fq = qv.iter().any(|q| q["kind"] == "fq_codel");
        has_cls && has_fq
    }
}

pub fn shaped(up: &str, down_mbps: u32, up_mbps: u32) -> bool {
    let caps = capabilities();
    let has_mirred = || run("tc", &["filter", "show", "dev", up, "parent", "ffff:"]).is_ok_and(|t| t.contains("mirred"));
    match caps.tier {
        QosTier::CakeIfb => has_cake(up, up_mbps) && has_cake(IFB, down_mbps) && has_mirred(),
        QosTier::CakeBridge => has_cake(up, up_mbps) && has_cake(crate::bridge::NAME, down_mbps),
        QosTier::HtbFqCodel => {
            let down_dev = if caps.download_via == "ifb" { IFB } else { crate::bridge::NAME };
            has_htb_or_tbf(up, up_mbps, caps.use_tbf)
                && has_htb_or_tbf(down_dev, down_mbps, caps.use_tbf)
                && (caps.download_via != "ifb" || has_mirred())
        }
        QosTier::Unsupported => false,
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Applied {
    Unknown,
    Clean,
    Active(String, String, u32, u32),
}

static APPLIED: Mutex<Applied> = Mutex::new(Applied::Unknown);

fn sync_off(state: &mut Applied, up: &str, mut do_unshape: impl FnMut(&str), mut do_unmark: impl FnMut()) {
    match std::mem::replace(state, Applied::Clean) {
        Applied::Clean => {}
        Applied::Unknown => {
            do_unshape(up);
            do_unmark();
        }
        Applied::Active(old_up, ..) => {
            do_unshape(&old_up);
            if !up.is_empty() && up != old_up {
                do_unshape(up);
            }
            do_unmark();
        }
    }
}

pub fn sync(up: &str, r: &RouterCfg, router_on: bool) -> Result<(), String> {
    if busy() {
        return Ok(());
    }
    let q = &r.qos;
    let want = router_on && q.on && q.down_mbps > 0 && q.up_mbps > 0 && link_exists(up);
    let mut g = mutex(&APPLIED);
    if !want {
        sync_off(&mut g, up, unshape, unmark);
        return Ok(());
    }
    let text = ruleset(up, r);
    let same = matches!(&*g, Applied::Active(u, t, d, p) if u == up && *t == text && *d == q.down_mbps && *p == q.up_mbps);
    if same && shaped(up, q.down_mbps, q.up_mbps) {
        return Ok(());
    }
    if let Applied::Active(old_up, ..) = &*g {
        if old_up != up {
            unshape(old_up);
        }
    }
    *g = Applied::Unknown;
    shape(up, q.down_mbps, q.up_mbps)?;
    nft_load(&text)?;
    *g = Applied::Active(up.to_string(), text, q.down_mbps, q.up_mbps);
    Ok(())
}

pub fn reset_applied() {
    *mutex(&APPLIED) = Applied::Unknown;
}

fn endpoint() -> String {
    std::env::var("FOILGW_QOS_URL").unwrap_or_else(|_| "https://speed.cloudflare.com".into())
}

fn ping_target() -> String {
    std::env::var("FOILGW_QOS_PING").unwrap_or_else(|_| "1.1.1.1".into())
}

fn median(mut v: Vec<f64>) -> Option<f64> {
    if v.is_empty() {
        return None;
    }
    v.retain(|x| x.is_finite());
    if v.is_empty() {
        return None;
    }
    v.sort_by(f64::total_cmp);
    let m = v[v.len() / 2];
    Some((m * 10.0).round() / 10.0)
}

fn ping_for(secs: u64) -> Vec<f64> {
    let Ok(o) = Command::new("ping").args(["-n", "-i", "0.2", "-W", "1", "-w", &secs.to_string(), &ping_target()]).stderr(Stdio::null()).output() else { return vec![] };
    String::from_utf8_lossy(&o.stdout).lines().filter_map(|l| l.split("time=").nth(1)?.split_whitespace().next()?.parse().ok()).collect()
}

const STREAMS: usize = 4;

fn load(upload: bool, secs: u64, tick: &dyn Fn(f64)) -> Result<f64, String> {
    let total = Arc::new(AtomicU64::new(0));
    let start = Instant::now();
    let end = start + Duration::from_secs(secs);
    let errs = Arc::new(Mutex::new(Vec::<String>::new()));
    let spans = Arc::new(Mutex::new(Vec::<Span>::new()));
    let mut threads = vec![];
    for stream in 0..STREAMS {
        let (total, errs, spans) = (total.clone(), errs.clone(), spans.clone());
        threads.push(std::thread::spawn(move || {
            let mut size = UP_FIRST;
            while Instant::now() + Duration::from_millis(300) < end {
                let left = end.saturating_duration_since(Instant::now()).as_secs_f64();
                let bytes: u64 = if upload { size } else { 100_000_000 };
                let began = start.elapsed().as_secs_f64();
                let mut cmd = Command::new("curl");
                cmd.args(["--disable", "--silent", "--show-error", "--fail", "--noproxy", "*", "--connect-timeout", "3", "--max-time", &format!("{left:.2}"), "--header", "Accept-Encoding: identity"]);
                let url = if upload {
                    cmd.args(["--request", "POST", "--upload-file", "-", "--header", &format!("Content-Length: {bytes}"), "--header", "Expect:", "--header", "Transfer-Encoding:", "--header", "Content-Type: application/octet-stream", "--output", "/dev/null"]);
                    format!("{}/__up", endpoint())
                } else {
                    cmd.args(["--output", "-"]);
                    format!("{}/__down?bytes={bytes}", endpoint())
                };
                cmd.arg(url).stdout(Stdio::piped()).stderr(Stdio::piped()).stdin(if upload { Stdio::piped() } else { Stdio::null() });
                let mut child = match cmd.spawn() {
                    Ok(c) => c,
                    Err(e) => { mutex(&errs).push(format!("curl: {e}")); return; }
                };
                let mut moved = 0u64;
                if upload {
                    let Some(mut w) = child.stdin.take() else { continue; };
                    let buf = [0u8; 65536];
                    while moved < bytes && Instant::now() < end {
                        let n = (bytes - moved).min(buf.len() as u64) as usize;
                        if w.write_all(&buf[..n]).is_err() { break; }
                        moved += n as u64;
                    }
                    drop(w);
                    if moved < bytes {
                        let _ = child.kill();
                    }
                    let o = child.wait_with_output();
                    let ended = start.elapsed().as_secs_f64();
                    match o {
                        Ok(o) if o.status.success() && moved == bytes => {
                            mutex(&spans).push(Span { stream, start: began, end: ended, bytes });
                            total.fetch_add(bytes, Ordering::Relaxed);
                            if ended - began < UP_GROW_BELOW {
                                size = (size * 2).min(UP_MAX);
                            }
                        }
                        o => {
                            if moved == 0 {
                                let why = o.ok().map(|o| String::from_utf8_lossy(&o.stderr).trim().to_string()).filter(|s| !s.is_empty()).unwrap_or_else(|| "no data moved".into());
                                mutex(&errs).push(why);
                                std::thread::sleep(Duration::from_millis(300));
                            }
                        }
                    }
                    continue;
                } else {
                    let Some(mut r) = child.stdout.take() else { continue; };
                    let mut buf = [0u8; 65536];
                    while Instant::now() < end {
                        match r.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                moved += n as u64;
                                total.fetch_add(n as u64, Ordering::Relaxed);
                            }
                        }
                    }
                }
                let _ = child.kill();
                let o = child.wait_with_output();
                if moved == 0 {
                    let why = o.ok().map(|o| String::from_utf8_lossy(&o.stderr).trim().to_string()).filter(|s| !s.is_empty()).unwrap_or_else(|| "no data moved".into());
                    mutex(&errs).push(why);
                    std::thread::sleep(Duration::from_millis(300));
                }
            }
        }));
    }
    let warm = Duration::from_secs((secs / 3).clamp(1, 2));
    let mut base: Option<(u64, f64)> = None;
    while Instant::now() < end {
        std::thread::sleep(Duration::from_millis(250));
        if base.is_none() && start.elapsed() >= warm {
            base = Some((total.load(Ordering::Relaxed), start.elapsed().as_secs_f64()));
        }
        tick((start.elapsed().as_secs_f64() / secs as f64).min(1.0));
    }
    for t in threads {
        let _ = t.join();
    }
    let secs = start.elapsed().as_secs_f64();
    let b = total.load(Ordering::Relaxed);
    if b == 0 {
        let e = mutex(&errs).first().cloned().unwrap_or_else(|| "no data moved".into());
        return Err(format!("The speed test couldn't reach the test server: {e}"));
    }
    if upload {
        let spans = mutex(&spans).clone();
        return Ok(delivered_mbps(&spans, warm.as_secs_f64()).unwrap_or_else(|| steady_mbps(b, secs, None)));
    }
    Ok(steady_mbps(b, secs, base))
}

const UP_FIRST: u64 = 256 * 1024;
const UP_MAX: u64 = 64 * 1024 * 1024;
const UP_GROW_BELOW: f64 = 0.5;

#[derive(Clone, Copy, Debug)]
struct Span {
    stream: usize,
    start: f64,
    end: f64,
    bytes: u64,
}

fn delivered_mbps(spans: &[Span], from: f64) -> Option<f64> {
    let mut last = std::collections::HashMap::<usize, f64>::new();
    for s in spans {
        let e = last.entry(s.stream).or_insert(s.end);
        *e = e.max(s.end);
    }
    let to = last.values().copied().fold(f64::INFINITY, f64::min);
    if !to.is_finite() {
        return None;
    }
    let from = if to - from > 0.5 { from } else { spans.iter().map(|s| s.start).fold(f64::INFINITY, f64::min) };
    if to - from <= 0.0 {
        return None;
    }
    let bytes: f64 = spans
        .iter()
        .filter(|s| s.end > s.start)
        .map(|s| s.bytes as f64 * (s.end.min(to) - s.start.max(from)).max(0.0) / (s.end - s.start))
        .sum();
    Some((bytes * 8.0 / (to - from) / 1e6 * 10.0).round() / 10.0)
}

fn steady_mbps(total: u64, secs: f64, base: Option<(u64, f64)>) -> f64 {
    let (bytes, span) = match base {
        Some((b0, t0)) if total > b0 && secs - t0 > 0.5 => (total - b0, secs - t0),
        _ => (total, secs),
    };
    (bytes as f64 * 8.0 / span / 1e6 * 10.0).round() / 10.0
}

fn loaded(upload: bool, secs: u64, tick: &dyn Fn(f64)) -> Result<(f64, Vec<f64>), String> {
    let p = std::thread::spawn(move || ping_for(secs));
    let m = load(upload, secs, tick);
    let pings = p.join().unwrap_or_default();
    Ok((m?, pings))
}

pub struct Measured {
    pub down_mbps: f64,
    pub up_mbps: f64,
    pub latency: Latency,
}

pub fn measure(up: &str, limits: Option<(u32, u32)>, now: u64) -> Result<Measured, String> {
    let (on_secs, off_secs) = (4u64, 7u64);
    let total = 2 + off_secs * 2 + if limits.is_some() { on_secs * 2 } else { 0 };
    let done = Arc::new(Mutex::new(0f64));
    let mk = |base: u64, len: u64, phase: &'static str| {
        let done = done.clone();
        move |f: f64| {
            let pct = ((base as f64 + f * len as f64) / total as f64 * 100.0) as u32;
            *mutex(&done) = f;
            set_live(|l| { l.phase = phase; l.pct = pct.min(99); });
        }
    };
    set_live(|l| { l.state = Some("measuring"); l.phase = "download"; l.pct = 0; l.down_mbps = None; });
    {
        let mut g = mutex(&APPLIED);
        unshape(up);
        *g = Applied::Unknown;
    }
    let idle = ping_for(2);
    let (down, pd) = loaded(false, off_secs, &mk(2, off_secs, "download"))?;
    set_live(|l| l.down_mbps = Some(down));
    let (upm, pu) = loaded(true, off_secs, &mk(2 + off_secs, off_secs, "upload"))?;
    let mut lat = Latency { idle_ms: median(idle), loaded_off_ms: median([pd, pu].concat()), loaded_on_ms: None, at: now };
    if let Some((d, u)) = limits {
        shape(up, d, u)?;
        let r = (|| {
            let (_, a) = loaded(false, on_secs, &mk(2 + 2 * off_secs, on_secs, "upload"))?;
            let (_, b) = loaded(true, on_secs, &mk(2 + 2 * off_secs + on_secs, on_secs, "upload"))?;
            Ok::<_, String>([a, b].concat())
        })();
        unshape(up);
        lat.loaded_on_ms = median(r?);
    }
    Ok(Measured { down_mbps: down, up_mbps: upm, latency: lat })
}

pub fn limit_of(mbps: f64) -> u32 {
    ((mbps * 0.9).floor() as u32).max(1)
}

pub fn retune(old: u32, new: u32) -> bool {
    old == 0 || (new as f64 - old as f64).abs() > old as f64 * 0.1
}

pub fn set_failed(step: u32, what: String, details: String) {
    set_live(|l| { l.state = Some("failed"); l.fail = Some((step, what, details)); });
}

pub fn clear() {
    set_live(|l| { l.state = None; l.fail = None; });
}

#[cfg(test)]
mod tests {
    fn paced(streams: usize, line_mbps: f64, secs: f64, offset: f64) -> Vec<super::Span> {
        let per = line_mbps * 1e6 / 8.0 / streams as f64;
        let mut v = vec![];
        for stream in 0..streams {
            let mut t = offset * stream as f64;
            let mut size = super::UP_FIRST;
            loop {
                let d = size as f64 / per;
                if t + d > secs { break; }
                v.push(super::Span { stream, start: t, end: t + d, bytes: size });
                if d < super::UP_GROW_BELOW { size = (size * 2).min(super::UP_MAX); }
                t += d + 0.003;
            }
        }
        v
    }

    #[test]
    fn upload_counts_only_bytes_the_server_confirmed() {
        let spans = paced(4, 10.0, 7.0, 0.11);
        let got = super::delivered_mbps(&spans, 2.0).unwrap();
        assert!((9.9..=10.0).contains(&got), "10 Mb/s line read as {got}");
        let fast = paced(4, 200.0, 7.0, 0.05);
        let got = super::delivered_mbps(&fast, 2.0).unwrap();
        assert!((198.0..=200.0).contains(&got), "200 Mb/s line read as {got}");
        let written_into_buffers = (10.0e6 / 8.0 * 7.0) as u64 + 4 * 4_194_304;
        assert!(super::steady_mbps(written_into_buffers, 7.0, None) > 12.0, "counting bytes handed to curl overstates the line");
    }

    #[test]
    fn an_upload_that_never_finished_counts_nothing() {
        assert_eq!(super::delivered_mbps(&[], 2.0), None);
        let one = [super::Span { stream: 0, start: 0.0, end: 1.0, bytes: 1_250_000 }];
        assert_eq!(super::delivered_mbps(&one, 2.0), Some(10.0));
    }
    #[test]
    fn speed_counts_only_after_the_buffers_fill() {
        let rate = 10.0e6 / 8.0;
        let buffers = 2_500_000.0;
        let total = (buffers + rate * 7.0) as u64;
        let at_warm = (buffers + rate * 2.0) as u64;
        assert_eq!(super::steady_mbps(total, 7.0, Some((at_warm, 2.0))), 10.0);
        assert!(super::steady_mbps(total, 7.0, None) > 12.0, "counting the buffer fill overstates the line");
        assert_eq!(super::steady_mbps(5_000_000, 4.0, Some((6_000_000, 1.0))), 10.0);
    }

    use super::*;

    #[test]
    fn classes_and_device_overrides_mark_both_ways() {
        let mut r = RouterCfg::default();
        r.qos_of.insert("aa:bb:cc:dd:ee:01".into(), "high".into());
        r.qos_of.insert("bogus".into(), "high".into());
        r.qos_of.insert("aa:bb:cc:dd:ee:02".into(), "weird".into());
        let t = ruleset("eth0", &r);
        assert!(t.contains("oifname \"eth0\" jump set_prio"));
        assert!(t.contains("udp th dport { 3478-3497, 8801-8810, 19302-19309 } meta nfproto ipv4 ip dscp set ef ct mark set ct mark and 0x00ffffff or 0xb9000000"));
        assert!(t.contains("udp th dport { 3478-3497, 8801-8810, 19302-19309 } meta nfproto ipv6 ip6 dscp set ef"));
        assert!(t.contains("ct bytes > 50000000 meta nfproto ipv4 ip dscp set cs1 ct mark set ct mark and 0x00ffffff or 0x21000000"));
        assert!(t.contains("ether saddr aa:bb:cc:dd:ee:01 meta nfproto ipv4 ip dscp set af41 ct mark set ct mark and 0x00ffffff or 0x89000000"));
        assert!(!t.contains("bogus") && !t.contains("ee:02"));
        assert!(t.find("ether saddr").unwrap() > t.find("dscp set ef").unwrap());
        assert!(t.find("dscp set ef").unwrap() > t.find("dscp set cs1").unwrap());
    }

    #[test]
    fn qos_off_after_restart_cleans_stale_kernel_state_once_and_does_not_repeat() {
        let mut st = Applied::Unknown;
        let mut unshaped: Vec<String> = vec![];
        let mut unmarked = 0usize;
        sync_off(&mut st, "eth3", |u| unshaped.push(u.into()), || unmarked += 1);
        assert_eq!(st, Applied::Clean);
        assert_eq!(unshaped, vec!["eth3"]);
        assert_eq!(unmarked, 1);
        sync_off(&mut st, "eth3", |u| unshaped.push(u.into()), || unmarked += 1);
        assert_eq!(unshaped, vec!["eth3"]);
        assert_eq!(unmarked, 1);
        st = Applied::Active("ppp-fgw".into(), "rules".into(), 100, 20);
        sync_off(&mut st, "eth3", |u| unshaped.push(u.into()), || unmarked += 1);
        assert_eq!(st, Applied::Clean);
        assert_eq!(unshaped, vec!["eth3", "ppp-fgw", "eth3"]);
        assert_eq!(unmarked, 2);
    }

    #[test]
    fn limits_and_retune() {
        assert_eq!(limit_of(100.0), 90);
        assert_eq!(limit_of(0.4), 1);
        assert!(!retune(90, 95) && retune(90, 70) && retune(0, 5));
        assert_eq!(median(vec![3.0, 1.0, 2.0]), Some(2.0));
        assert_eq!(median(vec![]), None);
        assert_eq!(median(vec![f64::NAN, 4.0, f64::INFINITY]), Some(4.0), "a broken ping sample must not panic the QoS latency check");
        assert_eq!(median(vec![f64::NAN]), None);
    }


    #[test]
    fn qos_capabilities_all_four_tiers_and_shape_plans() {
        let full = crate::router::kcap::Probe {
            has_tc: true, has_nft: true, sch_cake: true, sch_htb: true, sch_tbf: true,
            sch_fq_codel: true, sch_ingress: true, ifb: true, cls_act: true, cls_matchall: true,
            cls_flower: true, act_mirred: true, act_ctinfo: true, act_vlan: true, act_gact: true,
        };
        let c1 = capabilities_from(&full);
        assert!(c1.supported && c1.tier == QosTier::CakeIfb && c1.download_via == "ifb" && c1.ctinfo && c1.missing.is_empty());
        let p1 = shape_plan(&c1, "eth0", "fgw-br0", 200, 50).unwrap();
        assert!(p1.iter().any(|(_, a)| a.contains(&"cake".to_string()) && a.contains(&"50mbit".to_string())));
        assert!(p1.iter().any(|(_, a)| a.contains(&IFB.to_string()) && a.contains(&"200mbit".to_string())));
        assert!(p1.iter().any(|(_, a)| a.contains(&"ctinfo".to_string())));

        let mut no_ctinfo = full.clone();
        no_ctinfo.act_ctinfo = false;
        let c1b = capabilities_from(&no_ctinfo);
        assert!(c1b.supported && c1b.tier == QosTier::CakeIfb && !c1b.ctinfo);
        let p1b = shape_plan(&c1b, "eth0", "fgw-br0", 200, 50).unwrap();
        assert!(!p1b.iter().any(|(_, a)| a.contains(&"ctinfo".to_string())));
        assert!(p1b.iter().any(|(_, a)| a.contains(&"mirred".to_string())));

        let mut edge = full.clone();
        edge.ifb = false;
        edge.sch_ingress = false;
        let c2 = capabilities_from(&edge);
        assert!(c2.supported && c2.tier == QosTier::CakeBridge && c2.download_via == "lan_bridge");
        assert!(c2.missing.contains(&"ifb".to_string()) && c2.missing.contains(&"sch_ingress".to_string()));
        let p2 = shape_plan(&c2, "eth0", "fgw-br0", 200, 50).unwrap();
        assert_eq!(p2.len(), 2);
        assert!(p2[0].1.contains(&"eth0".to_string()) && p2[0].1.contains(&"50mbit".to_string()));
        assert!(p2[1].1.contains(&"fgw-br0".to_string()) && p2[1].1.contains(&"200mbit".to_string()));

        let mut htb_only = full.clone();
        htb_only.sch_cake = false;
        let c3 = capabilities_from(&htb_only);
        assert!(c3.supported && c3.tier == QosTier::HtbFqCodel && !c3.use_tbf && c3.download_via == "ifb");
        let p3 = shape_plan(&c3, "eth0", "fgw-br0", 100, 20).unwrap();
        assert!(p3.iter().any(|(_, a)| a.contains(&"htb".to_string()) && a.contains(&"20mbit".to_string())));
        assert!(p3.iter().any(|(_, a)| a.contains(&"fq_codel".to_string()) && a.contains(&IFB.to_string())));

        let mut tbf_bridge = htb_only.clone();
        tbf_bridge.sch_htb = false;
        tbf_bridge.ifb = false;
        let c3b = capabilities_from(&tbf_bridge);
        assert!(c3b.supported && c3b.tier == QosTier::HtbFqCodel && c3b.use_tbf && c3b.download_via == "lan_bridge");
        let p3b = shape_plan(&c3b, "eth0", "fgw-br0", 100, 20).unwrap();
        assert!(p3b.iter().any(|(_, a)| a.contains(&"tbf".to_string()) && a.contains(&"fgw-br0".to_string())));

        let r2s_cur = crate::router::kcap::Probe {
            has_tc: true, has_nft: true, sch_fq_codel: true, ..Default::default()
        };
        let c4 = capabilities_from(&r2s_cur);
        assert!(!c4.supported && c4.tier == QosTier::Unsupported && c4.download_via == "none");
        assert!(c4.missing.contains(&"sch_cake".to_string()) && c4.missing.contains(&"sch_htb".to_string()));
        assert!(shape_plan(&c4, "eth0", "fgw-br0", 100, 20).is_err());

        let no_tc = crate::router::kcap::Probe { has_nft: true, sch_cake: true, ..Default::default() };
        let c4b = capabilities_from(&no_tc);
        assert!(!c4b.supported && c4b.missing == vec!["tc".to_string()]);
    }


    #[test]
    #[ignore]
    fn lab_qos() {
        let up = std::env::var("FGW_QOS_UP").unwrap();
        prepare().map_err(|e| format!("prep step {} {}: {}", e.0, e.1, e.2)).unwrap();
        println!("LAB prepared");
        assert!(!link_exists(TEST_DEV), "test device left behind");
        let m = measure(&up, None, 0).unwrap();
        let (d, u) = (limit_of(m.down_mbps), limit_of(m.up_mbps));
        println!("LAB measured down {} up {} limits {d} {u}", m.down_mbps, m.up_mbps);
        shape(&up, d, u).unwrap();
        println!("LAB shaped {}", shaped(&up, d, u));
        println!("LAB shaped_other {}", shaped(&up, d + 1, u));
        unshape(&up);
        println!("LAB unshaped {}", !shaped(&up, d, u) && !link_exists(IFB));
        let m2 = measure(&up, Some((d, u)), 0).unwrap();
        let l = m2.latency;
        println!("LAB latency idle {:?} off {:?} on {:?}", l.idle_ms, l.loaded_off_ms, l.loaded_on_ms);
        println!("LAB left_off {}", !shaped(&up, d, u));
        clear();
        let mut r = RouterCfg::default();
        r.qos = QosCfg { on: true, down_mbps: d, up_mbps: u, ..Default::default() };
        r.qos_of.insert(std::env::var("FGW_QOS_MAC").unwrap(), "high".into());
        sync(&up, &r, true).unwrap();
        println!("LAB synced {}", shaped(&up, d, u));
        quiet("tc", &["qdisc", "del", "dev", &up, "root"]);
        sync(&up, &r, true).unwrap();
        println!("LAB repaired {}", shaped(&up, d, u));
        println!("LAB limits {d} {u}");
    }
}
