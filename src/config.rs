use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};

pub const PATH: &str = "/etc/foilgateway/gateway.conf";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NetMode {
    #[default]
    Bridge,
    Router,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    pub mode: NetMode,
    pub placement: crate::presets::Placement,
    pub lan: Vec<String>,
    pub wan: String,
    pub wan2: String,
    pub safety: bool,
    pub safety_hosts: Vec<IpAddr>,
    pub safety_ports: Vec<u16>,
    pub rollback_secs: u64,
    pub admin_port: u16,
    pub admin_from_wan: bool,
    pub ssh_from_wan: Option<bool>,
    pub fixed: Option<Fixed>,
    pub multiwan: MultiWan,
    pub kept: Vec<String>,
}

const KNOWN: &[&str] = &["mode", "placement", "lan", "wan", "wan2", "safety", "safety_hosts", "safety_ports", "rollback_secs", "admin_port", "admin_from", "ssh_from", "address", "gateway", "dns", "multiwan_enabled", "multiwan_backup_iface", "multiwan_backup_mode", "multiwan_backup_ip", "multiwan_backup_prefix", "multiwan_backup_gateway", "multiwan_probe_targets", "multiwan_probe_interval_secs", "multiwan_fail_threshold", "multiwan_recover_threshold", "multiwan_auto_failback"];

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct MultiWan {
    pub enabled: bool,
    pub backup_iface: String,
    pub backup_mode: String,
    pub backup_ip: String,
    pub backup_prefix: u8,
    pub backup_gateway: String,
    pub probe_targets: Vec<String>,
    pub probe_interval_secs: u64,
    pub fail_threshold: u32,
    pub recover_threshold: u32,
    pub auto_failback: bool,
}

impl Default for MultiWan {
    fn default() -> Self {
        Self {
            enabled: false,
            backup_iface: String::new(),
            backup_mode: "dhcp".into(),
            backup_ip: String::new(),
            backup_prefix: 24,
            backup_gateway: String::new(),
            probe_targets: vec!["1.1.1.1:53".into(), "9.9.9.9:53".into()],
            probe_interval_secs: 5,
            fail_threshold: 3,
            recover_threshold: 5,
            auto_failback: true,
        }
    }
}

impl MultiWan {
    pub fn normalized(mut self) -> Self {
        self.backup_iface = self.backup_iface.trim().to_string();
        self.backup_mode = if self.backup_mode.trim().eq_ignore_ascii_case("static") { "static".into() } else { "dhcp".into() };
        self.backup_ip = self.backup_ip.trim().to_string();
        self.backup_prefix = self.backup_prefix.clamp(1, 32);
        self.backup_gateway = self.backup_gateway.trim().to_string();
        self.probe_targets.retain(|t| !t.trim().is_empty());
        if self.probe_targets.is_empty() {
            self.probe_targets = vec!["1.1.1.1:53".into(), "9.9.9.9:53".into()];
        } else if self.probe_targets.len() > 8 {
            self.probe_targets.truncate(8);
        }
        self.probe_interval_secs = self.probe_interval_secs.clamp(2, 60);
        self.fail_threshold = self.fail_threshold.clamp(1, 20);
        self.recover_threshold = self.recover_threshold.clamp(1, 30);
        self
    }

    pub fn validate(&self, primary_wan: &str, lan: &[String]) -> Result<(), String> {
        if !self.backup_iface.is_empty() {
            if self.backup_iface.len() > 15
                || !self.backup_iface.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
            {
                return Err("Backup WAN interface name is not valid.".into());
            }
            if self.backup_iface == primary_wan || lan.iter().any(|l| l == &self.backup_iface) {
                return Err(format!("{} can't be backup WAN and also primary WAN or LAN.", self.backup_iface));
            }
        }
        if self.enabled && self.backup_iface.is_empty() {
            return Err("Pick a backup WAN interface before enabling Dual-WAN failover.".into());
        }
        if self.backup_mode != "dhcp" && self.backup_mode != "static" {
            return Err("Backup WAN mode must be dhcp or static.".into());
        }
        if self.enabled && self.backup_mode == "static" {
            if self.backup_ip.parse::<Ipv4Addr>().is_err() {
                return Err("Backup WAN static IP must be a valid IPv4 address.".into());
            }
            if !(1..=32).contains(&self.backup_prefix) {
                return Err("Backup WAN prefix must be between 1 and 32.".into());
            }
            if self.backup_gateway.parse::<Ipv4Addr>().is_err() {
                return Err("Backup WAN gateway must be a valid IPv4 address.".into());
            }
        }
        for t in &self.probe_targets {
            if t.trim().parse::<std::net::SocketAddr>().is_err() {
                return Err(format!("Probe target {t} must be host:port (like 1.1.1.1:53)."));
            }
        }
        Ok(())
    }
}

const KEPT_HEAD: &str = "# Kept as written: this version doesn't use these lines.";

#[derive(Clone, Debug, PartialEq)]
pub struct Fixed {
    pub ip: Ipv4Addr,
    pub prefix: u8,
    pub gateway: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
}

impl Fixed {
    pub fn cidr(&self) -> String {
        format!("{}/{}", self.ip, self.prefix)
    }
}

pub const ROLLBACK_MIN: u64 = 10;
pub const ROLLBACK_MAX: u64 = 3600;

impl Config {
    pub fn internet_facing(&self) -> bool {
        self.mode == NetMode::Router || self.placement == crate::presets::Placement::InternetSwitch
    }

    pub fn ssh_wan(&self) -> bool {
        self.ssh_wan_on(self.internet_facing())
    }

    pub fn ssh_wan_on(&self, internet: bool) -> bool {
        self.ssh_from_wan.unwrap_or(!internet && self.admin_from_wan)
    }

    pub fn load(path: &str) -> Result<Config, String> {
        let text = fs::read_to_string(path).map_err(|e| format!("can't read {path}: {e}"))?;
        Config::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Config, String> {
        let mut kv = HashMap::new();
        let mut notes: Vec<String> = Vec::new();
        let mut kept: Vec<String> = Vec::new();
        for (n, raw) in text.lines().enumerate() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                if raw.trim().starts_with('#') {
                    notes.push(raw.trim_end().to_string());
                } else {
                    kept.append(&mut std::mem::take(&mut notes));
                }
                continue;
            }
            let (k, v) = line
                .split_once('=')
                .ok_or(format!("line {}: expected name = value", n + 1))?;
            if KNOWN.contains(&k.trim()) {
                kept.append(&mut std::mem::take(&mut notes));
            } else {
                kept.append(&mut notes);
                kept.push(raw.trim_end().to_string());
            }
            kv.insert(k.trim().to_string(), v.trim().to_string());
        }
        kept.append(&mut std::mem::take(&mut notes));
        let get = |k: &str| kv.get(k).cloned().unwrap_or_default();
        let list = |k: &str| get(k).split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect::<Vec<_>>();
        let iface = |k: &str, v: String| -> Result<String, String> {
            if v.is_empty() || v.len() > 15 || !v.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_') {
                return Err(format!("{k}: not a valid interface name"));
            }
            Ok(v)
        };

        let safety = match get("safety").as_str() {
            "on" | "" => true,
            "off" => false,
            v => return Err(format!("safety: expected on or off, got {v}")),
        };
        let safety_hosts = list("safety_hosts")
            .iter()
            .map(|s| s.parse::<IpAddr>().map_err(|_| format!("safety_hosts: {s} is not an IP address")))
            .collect::<Result<Vec<IpAddr>, String>>()?;
        if safety && safety_hosts.is_empty() {
            return Err("safety is on but safety_hosts is empty".into());
        }
        let mut safety_ports = list("safety_ports")
            .iter()
            .map(|s| s.parse().map_err(|_| format!("safety_ports: {s} is not a port")))
            .collect::<Result<Vec<u16>, String>>()?;
        if !safety_ports.contains(&22) {
            safety_ports.insert(0, 22);
        }
        let rollback_secs = match get("rollback_secs").as_str() {
            "" => 180,
            v => v.parse::<u64>().map_err(|_| format!("rollback_secs: {v} is not a number"))?.clamp(ROLLBACK_MIN, ROLLBACK_MAX),
        };
        let admin_port = match get("admin_port").as_str() {
            "" => 8443,
            v => v.parse().ok().filter(|p| *p > 0).ok_or(format!("admin_port: {v} is not a port"))?,
        };
        if !safety_ports.contains(&admin_port) {
            safety_ports.push(admin_port);
        }
        let admin_from_wan = match get("admin_from").as_str() {
            "" => None,
            "both" => Some(true),
            "lan" => Some(false),
            v => return Err(format!("admin_from: expected both or lan, got {v}")),
        };
        let ssh_from_wan = match get("ssh_from").as_str() {
            "" | "auto" => None,
            "lan" => Some(false),
            "both" => Some(true),
            v => return Err(format!("ssh_from: expected both, lan or auto, got {v}")),
        };
        let mode = match get("mode").as_str() {
            "" | "bridge" => NetMode::Bridge,
            "router" => NetMode::Router,
            v => return Err(format!("mode: expected bridge or router, got {v}")),
        };
        let placement = match get("placement").as_str() {
            "" => crate::presets::Placement::RouterSwitch,
            v => crate::presets::Placement::parse(v).ok_or_else(|| {
                format!("placement: expected internet_switch or router_switch, got {v}")
            })?,
        };
        let admin_from_wan = admin_from_wan.unwrap_or(mode != NetMode::Router && placement != crate::presets::Placement::InternetSwitch);
        let wan = iface("wan", get("wan"))?;
        let mut lan = Vec::new();
        for l in list("lan") {
            let l = iface("lan", l)?;
            if l == wan {
                return Err(format!("{l} can't be both LAN and WAN"));
            }
            if !lan.contains(&l) {
                lan.push(l);
            }
        }
        if lan.is_empty() {
            return Err("lan: not a valid interface name".into());
        }
        let wan2 = match get("wan2").as_str() {
            "" => String::new(),
            v => {
                let v = iface("wan2", v.to_string())?;
                if v == wan || lan.contains(&v) {
                    return Err(format!("{v} can't be WAN 2 and also WAN or LAN"));
                }
                v
            }
        };
        let fixed = match get("address").as_str() {
            "" | "dhcp" => None,
            v => {
                let (ip, prefix) = v.split_once('/').ok_or(format!("address: expected dhcp or an address like 10.10.10.5/24, got {v}"))?;
                let ip: Ipv4Addr = ip.parse().map_err(|_| format!("address: {ip} is not an IPv4 address"))?;
                let prefix: u8 = prefix.parse().ok().filter(|p| (1..=32).contains(p)).ok_or(format!("address: /{prefix} is not a network size"))?;
                let gateway = match get("gateway").as_str() {
                    "" => None,
                    g => Some(g.parse().map_err(|_| format!("gateway: {g} is not an IPv4 address"))?),
                };
                let mut dns = Vec::new();
                for d in list("dns") {
                    dns.push(d.parse().map_err(|_| format!("dns: {d} is not an IPv4 address"))?);
                }
                Some(Fixed { ip, prefix, gateway, dns })
            }
        };
        let mut multiwan = MultiWan::default();
        if let Some(v) = kv.get("multiwan_enabled") {
            multiwan.enabled = matches!(v.as_str(), "on" | "true" | "1");
        }
        if let Some(v) = kv.get("multiwan_backup_iface") {
            if !v.is_empty() {
                multiwan.backup_iface = iface("multiwan_backup_iface", v.clone())?;
            }
        }
        if multiwan.backup_iface.is_empty() && !wan2.is_empty() {
            multiwan.backup_iface = wan2.clone();
        }
        if let Some(v) = kv.get("multiwan_backup_mode") {
            multiwan.backup_mode = v.clone();
        }
        if let Some(v) = kv.get("multiwan_backup_ip") {
            multiwan.backup_ip = v.clone();
        }
        if let Some(v) = kv.get("multiwan_backup_prefix") {
            if let Ok(p) = v.parse::<u8>() {
                multiwan.backup_prefix = p;
            }
        }
        if let Some(v) = kv.get("multiwan_backup_gateway") {
            multiwan.backup_gateway = v.clone();
        }
        if kv.contains_key("multiwan_probe_targets") {
            let targets = list("multiwan_probe_targets");
            if !targets.is_empty() {
                multiwan.probe_targets = targets;
            }
        }
        if let Some(v) = kv.get("multiwan_probe_interval_secs") {
            if let Ok(n) = v.parse::<u64>() {
                multiwan.probe_interval_secs = n;
            }
        }
        if let Some(v) = kv.get("multiwan_fail_threshold") {
            if let Ok(n) = v.parse::<u32>() {
                multiwan.fail_threshold = n;
            }
        }
        if let Some(v) = kv.get("multiwan_recover_threshold") {
            if let Ok(n) = v.parse::<u32>() {
                multiwan.recover_threshold = n;
            }
        }
        if let Some(v) = kv.get("multiwan_auto_failback") {
            multiwan.auto_failback = !matches!(v.as_str(), "off" | "false" | "0");
        }
        let multiwan = multiwan.normalized();
        multiwan.validate(&wan, &lan)?;
        let mut c = Config { mode, placement, lan, wan, wan2, safety, safety_hosts, safety_ports, rollback_secs, admin_port, admin_from_wan, ssh_from_wan, fixed, multiwan, kept: Vec::new() };
        let ours: std::collections::HashSet<String> = c.to_text().lines().chain(include_str!("../gateway.conf.example").lines()).chain([KEPT_HEAD]).map(|l| l.trim().to_string()).collect();
        kept.retain(|l| !(l.trim_start().starts_with('#') && ours.contains(l.trim())));
        while kept.first().is_some_and(|l| l.trim().is_empty()) {
            kept.remove(0);
        }
        c.kept = kept;
        Ok(c)
    }

    pub fn to_text(&self) -> String {
        let join = |v: Vec<String>| v.join(", ");
        format!(
            "# FoilGateway network edition settings. Written by the settings page;\n# hand edits are fine, then run `foilgw apply`.\n\n# bridge: the gateway sits between two network sides.\nmode = {}\n# Where the box sits: internet_switch or router_switch (not Router mode).\nplacement = {}\n# wan goes toward the internet/router side, lan toward the switch or wifi.\nlan = {}\nwan = {}\n\n# While on, these computers can always reach the gateway (settings page and SSH),\n# never a free pass to the internet.\nsafety = {}\nsafety_hosts = {}\nsafety_ports = {}\n\nadmin_port = {}\n# both: the settings page answers from the router side too. lan: only from\n# your devices (SSH and the safety computers still work from both).\nadmin_from = {}\n# both: SSH answers from the WAN side too. lan: only from your devices (and\n# the safety computers). auto: off when the gateway is on the internet (Router\n# mode, Between Internet And Switch), else the same as admin_from.\nssh_from = {}\nrollback_secs = {}\n\n# The gateway's own address: dhcp, or fixed with gateway and dns.\naddress = {}\n{}",
            if self.mode == NetMode::Router { "router" } else { "bridge" },
            self.placement.conf_value(),
            self.lan.join(", "),
            if self.wan2.is_empty() { self.wan.clone() } else { format!("{}\nwan2 = {}", self.wan, self.wan2) },
            if self.safety { "on" } else { "off" },
            join(self.safety_hosts.iter().map(|h| h.to_string()).collect()),
            join(self.safety_ports.iter().map(|p| p.to_string()).collect()),
            self.admin_port,
            if self.admin_from_wan { "both" } else { "lan" },
            match self.ssh_from_wan { Some(true) => "both", Some(false) => "lan", None => "auto" },
            self.rollback_secs,
            self.fixed.as_ref().map(|f| f.cidr()).unwrap_or("dhcp".into()),
            format!("{}{}", self.fixed.as_ref().map(|f| format!("gateway = {}\ndns = {}\n", f.gateway.map(|g| g.to_string()).unwrap_or_default(), join(f.dns.iter().map(|d| d.to_string()).collect()))).unwrap_or_default(), if self.multiwan == MultiWan::default() || (!self.multiwan.enabled && self.multiwan.backup_iface == self.wan2 && self.multiwan.backup_mode == "dhcp" && self.multiwan.backup_ip.is_empty() && self.multiwan.backup_gateway.is_empty() && self.multiwan.probe_targets == MultiWan::default().probe_targets && self.multiwan.probe_interval_secs == 5 && self.multiwan.fail_threshold == 3 && self.multiwan.recover_threshold == 5 && self.multiwan.auto_failback) { String::new() } else { format!("\nmultiwan_enabled = {}\nmultiwan_backup_iface = {}\nmultiwan_backup_mode = {}\nmultiwan_backup_ip = {}\nmultiwan_backup_prefix = {}\nmultiwan_backup_gateway = {}\nmultiwan_probe_targets = {}\nmultiwan_probe_interval_secs = {}\nmultiwan_fail_threshold = {}\nmultiwan_recover_threshold = {}\nmultiwan_auto_failback = {}\n", if self.multiwan.enabled { "on" } else { "off" }, self.multiwan.backup_iface, self.multiwan.backup_mode, self.multiwan.backup_ip, self.multiwan.backup_prefix, self.multiwan.backup_gateway, self.multiwan.probe_targets.join(", "), self.multiwan.probe_interval_secs, self.multiwan.fail_threshold, self.multiwan.recover_threshold, if self.multiwan.auto_failback { "on" } else { "off" }) })
        ) + &if self.kept.is_empty() { String::new() } else { format!("\n{KEPT_HEAD}\n{}\n", self.kept.join("\n")) }
    }

    pub fn is_lan(&self, port: &str) -> bool {
        self.lan.iter().any(|l| l == port)
    }

    pub fn save(&self, path: &str) -> Result<(), String> {
        let text = self.to_text();
        Config::parse(&text)?;
        if let Some(dir) = std::path::Path::new(path).parent() {
            fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        crate::safefile::write(path, text.as_bytes(), false, false).map_err(|e| format!("can't write {path}: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_lines_and_own_comments_survive_a_save() {
        let text = "# my note about the gateway\nlan=eth3\nwan=eth2\nsafety=off\n# for the next version\nfuture_key = 1\n";
        let c = Config::parse(text).unwrap();
        let out = c.to_text();
        assert!(out.contains("future_key = 1"), "{out}");
        assert!(out.contains("# for the next version"));
        assert!(out.contains("# my note about the gateway"));
        let again = Config::parse(&out).unwrap();
        assert_eq!(again, c);
        assert_eq!(again.to_text(), out);
        let ex = Config::parse(include_str!("../gateway.conf.example")).unwrap();
        assert!(ex.kept.is_empty(), "{:?}", ex.kept);
    }

    #[test]
    fn rollback_secs_is_kept_in_a_sane_range() {
        let r = |v: &str| Config::parse(&format!("lan=eth3\nwan=eth2\nsafety=off\nrollback_secs={v}")).map(|c| c.rollback_secs);
        assert_eq!(r("0"), Ok(ROLLBACK_MIN));
        assert_eq!(r("99999999999"), Ok(ROLLBACK_MAX));
        assert_eq!(r("120"), Ok(120));
        assert!(r("soon").is_err());
    }

    #[test]
    fn example_parses() {
        let c = Config::parse(include_str!("../gateway.conf.example")).unwrap();
        assert_eq!(c.lan, vec!["eth3".to_string()]);
        assert!(c.safety);
        assert_eq!(c.safety_hosts, vec![IpAddr::V4(Ipv4Addr::new(10, 10, 10, 42))]);
        assert_eq!(c.safety_ports, vec![22, 8443]);
    }

    #[test]
    fn safety_hosts_accept_ipv6() {
        let c = Config::parse("lan=eth3\nwan=eth2\nsafety_hosts=10.10.10.42, 2001:db8::1\nsafety_ports=22,8443").unwrap();
        assert_eq!(c.safety_hosts.len(), 2);
        assert!(c.safety_hosts.iter().any(|h| h.is_ipv6()));
        assert!(c.to_text().contains("2001:db8::1"));
    }

    #[test]
    fn ssh_is_always_kept() {
        let c = Config::parse("lan=eth3\nwan=eth2\nsafety_hosts=10.0.0.5\nsafety_ports=8443").unwrap();
        assert_eq!(c.safety_ports, vec![22, 8443]);
    }

    #[test]
    fn safety_needs_a_host() {
        assert!(Config::parse("lan=eth3\nwan=eth2\nsafety=on").is_err());
    }

    #[test]
    fn admin_port_is_kept_open() {
        let c = Config::parse("lan=eth3\nwan=eth2\nsafety_hosts=10.0.0.5\nadmin_port=9443").unwrap();
        assert_eq!(c.admin_port, 9443);
        assert_eq!(c.safety_ports, vec![22, 9443]);
    }

    #[test]
    fn written_file_reads_back_the_same() {
        let c = Config::parse("lan=eth3\nwan=eth2\nsafety_hosts=10.0.0.5, 10.0.0.6\nrollback_secs=60").unwrap();
        assert_eq!(Config::parse(&c.to_text()).unwrap(), c);
    }

    #[test]
    fn bad_port_rejected() {
        assert!(Config::parse("lan=eth3\nwan=eth2\nsafety=off\nadmin_port=0").is_err());
        assert!(Config::parse("lan=eth3\nwan=eth2\nsafety=off\nadmin_port=99999").is_err());
    }

    #[test]
    fn several_lan_ports() {
        let c = Config::parse("lan=eth0, eth1\nwan=eth3\nsafety=off").unwrap();
        assert_eq!(c.lan, vec!["eth0".to_string(), "eth1".to_string()]);
        assert_eq!(Config::parse(&c.to_text()).unwrap(), c);
        assert!(Config::parse("lan=eth0, eth3\nwan=eth3\nsafety=off").is_err());
    }

    #[test]
    fn placement_round_trips() {
        let c = Config::parse("lan=eth3\nwan=eth2\nsafety=off\nplacement=internet_switch").unwrap();
        assert_eq!(c.placement, crate::presets::Placement::InternetSwitch);
        assert_eq!(Config::parse(&c.to_text()).unwrap().placement, crate::presets::Placement::InternetSwitch);
        let d = Config::parse("lan=eth3\nwan=eth2\nsafety=off").unwrap();
        assert_eq!(d.placement, crate::presets::Placement::RouterSwitch);
        assert!(Config::parse("lan=eth3\nwan=eth2\nsafety=off\nplacement=router_mode").is_err());
    }

    #[test]
    fn admin_from_not_set_answers_only_your_devices_when_facing_the_internet() {
        assert!(Config::parse("lan=eth3\nwan=eth2\nsafety=off").unwrap().admin_from_wan);
        assert!(!Config::parse("lan=eth3\nwan=eth2\nsafety=off\nplacement=internet_switch").unwrap().admin_from_wan);
        assert!(!Config::parse("lan=eth3\nwan=eth2\nsafety=off\nmode=router").unwrap().admin_from_wan);
        assert!(Config::parse("lan=eth3\nwan=eth2\nsafety=off\nmode=router\nadmin_from=both").unwrap().admin_from_wan, "an owner's choice is kept");
    }

    #[test]
    fn router_mode_round_trips() {
        let c = Config::parse("mode=router\nlan=eth3\nwan=eth2\nwan2=eth0\nsafety=off").unwrap();
        assert_eq!((c.mode, c.wan2.as_str()), (NetMode::Router, "eth0"));
        assert_eq!(Config::parse(&c.to_text()).unwrap(), c);
        assert!(Config::parse("mode=router\nlan=eth3\nwan=eth2\nwan2=eth3\nsafety=off").is_err());
        assert!(Config::parse("mode=router\nlan=eth3\nwan=eth2\nwan2=eth2\nsafety=off").is_err());
        assert!(Config::parse("mode=routr\nlan=eth3\nwan=eth2\nsafety=off").is_err());
        assert_eq!(Config::parse("mode=bridge\nlan=eth3\nwan=eth2\nsafety=off").unwrap().mode, NetMode::Bridge);
    }

    #[test]
    fn bad_interface_rejected() {
        assert!(Config::parse("lan=eth3; flush ruleset\nwan=eth2\nsafety=off").is_err());
    }
}

#[cfg(test)]
mod fixed_tests {
    use super::*;

    #[test]
    fn fixed_address_round_trips() {
        let c = Config::parse("lan=eth2\nwan=eth3\nsafety=off\naddress=10.10.10.5/24\ngateway=10.10.10.1\ndns=10.10.10.1, 9.9.9.9").unwrap();
        let f = c.fixed.clone().unwrap();
        assert_eq!((f.cidr(), f.gateway, f.dns.len()), ("10.10.10.5/24".into(), Some(Ipv4Addr::new(10, 10, 10, 1)), 2));
        assert_eq!(Config::parse(&c.to_text()).unwrap(), c);
        assert!(Config::parse("lan=eth2\nwan=eth3\nsafety=off\naddress=10.10.10.5").is_err());
        assert_eq!(Config::parse("lan=eth2\nwan=eth3\nsafety=off").unwrap().fixed, None);
    }

    #[test]
    fn a_config_save_replaces_the_file_whole_and_leaves_no_temporary_copy() {
        let d = std::env::temp_dir().join(format!("fg-cfgsave-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let p = d.join("gateway.conf").display().to_string();
        let a = Config::parse("mode=bridge\nlan=eth1\nwan=eth0\nsafety_hosts=10.10.10.42\nadmin_port=8443\n").unwrap();
        a.save(&p).unwrap();
        let first = Config::parse(&fs::read_to_string(&p).unwrap()).unwrap();
        assert_eq!(first.to_text(), a.to_text());
        let b = Config::parse("mode=bridge\nlan=eth1\nwan=eth0\nsafety_hosts=10.10.10.43\nadmin_port=8444\n").unwrap();
        b.save(&p).unwrap();
        assert_eq!(fs::read_to_string(&p).unwrap(), b.to_text());
        assert!(!std::path::Path::new(&format!("{p}.new")).exists());
        let _ = fs::remove_dir_all(&d);
    }
}

