use crate::locks::mutex;
use flate2::read::GzDecoder;
use std::collections::HashSet;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Probe {
    pub has_tc: bool,
    pub has_nft: bool,
    pub sch_cake: bool,
    pub sch_htb: bool,
    pub sch_tbf: bool,
    pub sch_fq_codel: bool,
    pub sch_ingress: bool,
    pub ifb: bool,
    pub cls_act: bool,
    pub cls_matchall: bool,
    pub cls_flower: bool,
    pub act_mirred: bool,
    pub act_ctinfo: bool,
    pub act_vlan: bool,
    pub act_gact: bool,
}

static CACHE: Mutex<Option<(Instant, String, Probe)>> = Mutex::new(None);
const CACHE_TTL: Duration = Duration::from_secs(60);

fn cmd_ok(cmd: &str, args: &[&str]) -> bool {
    Command::new(cmd).args(args).stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success())
}

fn read_config(rel: &str) -> String {
    if let Ok(f) = std::fs::File::open("/proc/config.gz") {
        let mut s = String::new();
        if GzDecoder::new(f).read_to_string(&mut s).is_ok() && !s.is_empty() {
            return s;
        }
    }
    if !rel.is_empty() {
        if let Ok(s) = std::fs::read_to_string(format!("/boot/config-{rel}")) {
            return s;
        }
    }
    String::new()
}

pub(crate) fn cfg_has(cfg: &str, sym: &str) -> bool {
    if sym.is_empty() || cfg.is_empty() {
        return false;
    }
    let y = format!("{sym}=y");
    let m = format!("{sym}=m");
    cfg.lines().any(|l| {
        let t = l.trim();
        t == y || t == m
    })
}

pub(crate) fn mod_listed(text: &str, mod_name: &str) -> bool {
    if mod_name.is_empty() || text.is_empty() {
        return false;
    }
    let dash = mod_name.replace('_', "-");
    let needle1 = format!("/{mod_name}.ko");
    let needle2 = format!("/{dash}.ko");
    text.lines().any(|l| l.contains(&needle1) || (dash != mod_name && l.contains(&needle2)))
}

pub(crate) fn ksym_has(syms: &str, sym: &str) -> bool {
    if sym.is_empty() || syms.is_empty() {
        return false;
    }
    let tail = format!(" {sym}");
    let tab = format!(" {sym}	");
    syms.lines().any(|l| l.ends_with(&tail) || l.contains(&tab))
}

fn apply_disable(p: &mut Probe, disable: &str) {
    let set: HashSet<&str> = disable.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
    if set.is_empty() {
        return;
    }
    if set.contains("tc") { p.has_tc = false; }
    if set.contains("nft") { p.has_nft = false; }
    if set.contains("cake") || set.contains("sch_cake") { p.sch_cake = false; }
    if set.contains("htb") || set.contains("sch_htb") { p.sch_htb = false; }
    if set.contains("tbf") || set.contains("sch_tbf") { p.sch_tbf = false; }
    if set.contains("fq_codel") || set.contains("sch_fq_codel") { p.sch_fq_codel = false; }
    if set.contains("ingress") || set.contains("sch_ingress") { p.sch_ingress = false; }
    if set.contains("ifb") { p.ifb = false; }
    if set.contains("cls_act") || set.contains("clsact") { p.cls_act = false; }
    if set.contains("matchall") || set.contains("cls_matchall") { p.cls_matchall = false; }
    if set.contains("flower") || set.contains("cls_flower") { p.cls_flower = false; }
    if set.contains("mirred") || set.contains("act_mirred") { p.act_mirred = false; }
    if set.contains("ctinfo") || set.contains("act_ctinfo") { p.act_ctinfo = false; }
    if set.contains("vlan") || set.contains("act_vlan") { p.act_vlan = false; }
    if set.contains("gact") || set.contains("act_gact") { p.act_gact = false; }
}

fn probe_live(disable: &str) -> Probe {
    let rel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let rel = rel.trim();
    let cfg = read_config(rel);
    let builtin = if rel.is_empty() { String::new() } else { std::fs::read_to_string(format!("/lib/modules/{rel}/modules.builtin")).unwrap_or_default() };
    let dep = if rel.is_empty() { String::new() } else { std::fs::read_to_string(format!("/lib/modules/{rel}/modules.dep")).unwrap_or_default() };
    let mut syms: Option<String> = None;

    let mut has = |mod_name: &str, cfg_sym: &str, ksym: &str| -> bool {
        if !mod_name.is_empty() && Path::new(&format!("/sys/module/{mod_name}")).exists() {
            return true;
        }
        if cfg_has(&cfg, cfg_sym) {
            return true;
        }
        if mod_listed(&builtin, mod_name) || mod_listed(&dep, mod_name) {
            return true;
        }
        if !mod_name.is_empty() && cmd_ok("modinfo", &["-n", mod_name]) {
            return true;
        }
        if !ksym.is_empty() {
            let s = syms.get_or_insert_with(|| std::fs::read_to_string("/proc/kallsyms").unwrap_or_default());
            if ksym_has(s, ksym) {
                return true;
            }
        }
        false
    };

    let mut p = Probe {
        has_tc: cmd_ok("tc", &["-V"]),
        has_nft: cmd_ok("nft", &["-v"]),
        sch_cake: has("sch_cake", "CONFIG_NET_SCH_CAKE", "cake_qdisc_ops"),
        sch_htb: has("sch_htb", "CONFIG_NET_SCH_HTB", "htb_qdisc_ops"),
        sch_tbf: has("sch_tbf", "CONFIG_NET_SCH_TBF", "tbf_qdisc_ops"),
        sch_fq_codel: has("sch_fq_codel", "CONFIG_NET_SCH_FQ_CODEL", "fq_codel_qdisc_ops"),
        sch_ingress: has("sch_ingress", "CONFIG_NET_SCH_INGRESS", "ingress_qdisc_ops"),
        ifb: has("ifb", "CONFIG_IFB", "ifb_link_ops"),
        cls_act: has("", "CONFIG_NET_CLS_ACT", "clsact_qdisc_ops"),
        cls_matchall: has("cls_matchall", "CONFIG_NET_CLS_MATCHALL", "cls_mall_ops"),
        cls_flower: has("cls_flower", "CONFIG_NET_CLS_FLOWER", "cls_fl_ops"),
        act_mirred: has("act_mirred", "CONFIG_NET_ACT_MIRRED", "act_mirred_ops"),
        act_ctinfo: has("act_ctinfo", "CONFIG_NET_ACT_CTINFO", "act_ctinfo_ops"),
        act_vlan: has("act_vlan", "CONFIG_NET_ACT_VLAN", "act_vlan_ops"),
        act_gact: has("act_gact", "CONFIG_NET_ACT_GACT", "act_gact_ops"),
    };
    apply_disable(&mut p, disable);
    p
}

pub fn probe() -> Probe {
    let disable = std::env::var("FOILGW_KCAP_DISABLE").unwrap_or_default();
    let mut g = mutex(&CACHE);
    if let Some((at, ref key, ref p)) = *g {
        if key == &disable && at.elapsed() < CACHE_TTL {
            return p.clone();
        }
    }
    let p = probe_live(&disable);
    *g = Some((Instant::now(), disable, p.clone()));
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_and_module_parsers_match_exact_symbols() {
        let cfg = "# CONFIG_NET_SCH_CAKE is not set
CONFIG_NET_SCH_HTB=m
CONFIG_NET_SCH_FQ_CODEL=y
";
        assert!(!cfg_has(cfg, "CONFIG_NET_SCH_CAKE"));
        assert!(cfg_has(cfg, "CONFIG_NET_SCH_HTB"));
        assert!(cfg_has(cfg, "CONFIG_NET_SCH_FQ_CODEL"));
        let dep = "kernel/net/sched/sch_cake.ko.xz:
kernel/drivers/net/ifb.ko.zst:
";
        assert!(mod_listed(dep, "sch_cake"));
        assert!(mod_listed(dep, "ifb"));
        assert!(!mod_listed(dep, "sch_htb"));
        let syms = "ffffffff81000000 d cake_qdisc_ops
ffffffff81000010 d cls_fl_ops	[cls_flower]
";
        assert!(ksym_has(syms, "cake_qdisc_ops"));
        assert!(ksym_has(syms, "cls_fl_ops"));
        assert!(!ksym_has(syms, "htb_qdisc_ops"));
    }

    #[test]
    fn disable_override_turns_off_named_capabilities() {
        let mut p = Probe {
            has_tc: true, has_nft: true, sch_cake: true, sch_htb: true, sch_tbf: true,
            sch_fq_codel: true, sch_ingress: true, ifb: true, cls_act: true, cls_matchall: true,
            cls_flower: true, act_mirred: true, act_ctinfo: true, act_vlan: true, act_gact: true,
        };
        apply_disable(&mut p, "ifb, ingress, flower, act_vlan");
        assert!(p.sch_cake && !p.ifb && !p.sch_ingress && !p.cls_flower && !p.act_vlan);
    }
}
