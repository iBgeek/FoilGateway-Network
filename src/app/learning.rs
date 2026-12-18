use super::*;

#[derive(Default)]
pub struct Learning {
    minute: i64,
    this_minute: usize,
    pub(super) flood_noted: bool,
    last_reload: Option<Instant>,
    reload_due: bool,
}

impl Learning {
    pub fn admit(&mut self, t: i64, known: usize) -> bool {
        if t / 60 != self.minute {
            self.minute = t / 60;
            self.this_minute = 0;
        }
        if known >= DEVICES_MAX || self.this_minute >= NEW_DEVICES_PER_MIN {
            return false;
        }
        self.this_minute += 1;
        true
    }

    pub fn reload_now(&mut self, wanted: bool, at: Instant) -> bool {
        self.reload_due |= wanted;
        if !self.reload_due || self.last_reload.is_some_and(|l| at.duration_since(l) < NEW_DEVICE_RELOAD_EVERY) {
            return false;
        }
        self.reload_due = false;
        self.last_reload = Some(at);
        true
    }
}

pub fn forget_old_devices(p: &mut Policy, t: i64) -> usize {
    let default = p.new_devices;
    let ports: std::collections::BTreeSet<String> = p.inbound.iter().map(|i| i.mac.clone()).collect();
    let before = p.devices.len();
    p.devices.retain(|mac, d| {
        let untouched = d.name.is_empty() && d.policy == default && !d.telemetry && !d.telemetry_off && d.allow.is_empty() && d.deny.is_empty() && d.allow_until.is_empty() && d.audit_until == 0 && !ports.contains(mac);
        !(untouched && t - d.last_seen > DEVICE_FORGET_SECS)
    });
    before - p.devices.len()
}

pub fn own_macs() -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    for e in std::fs::read_dir("/sys/class/net").into_iter().flatten().flatten() {
        if let Ok(t) = std::fs::read_to_string(e.path().join("address")) {
            let m = t.trim().to_lowercase();
            if m.len() == 17 && m != "00:00:00:00:00:00" {
                out.insert(m);
            }
        }
    }
    out
}

pub fn strip_own(p: &mut Policy, own: &std::collections::BTreeSet<String>) -> usize {
    if own.is_empty() {
        return 0;
    }
    let before = p.devices.len() + p.inbound.len();
    p.devices.retain(|mac, _| !own.contains(&mac.to_lowercase()));
    p.inbound.retain(|i| i.mac.is_empty() || !own.contains(&i.mac.to_lowercase()));
    before - p.devices.len() - p.inbound.len()
}

pub const SEEN_PORTS_MAX: usize = 500;
pub(super) const SEEN_SAVE_EVERY: Duration = Duration::from_secs(10);
pub(super) static SEEN_TRIM_NOTED: AtomicBool = AtomicBool::new(false);
pub(super) const WAITING: &str = "a change is waiting to be kept";
#[cfg(test)]
pub const WAITING_FOR_TEST: &str = WAITING;

pub fn trim_seen(list: &mut Vec<crate::policy::InPort>) -> usize {
    let seen_only = |i: &crate::policy::InPort| !i.mac.is_empty() && i.new && !i.custom && !i.is_own();
    let n = list.iter().filter(|i| seen_only(i)).count();
    if n <= SEEN_PORTS_MAX {
        return 0;
    }
    let mut ages: Vec<i64> = list.iter().filter(|i| seen_only(i)).map(|i| i.last_seen).collect();
    ages.sort_unstable();
    let extra = n - SEEN_PORTS_MAX;
    let cut = ages[extra - 1];
    let mut ties = extra - ages.iter().filter(|a| **a < cut).count();
    list.retain(|i| {
        if !seen_only(i) || i.last_seen > cut {
            return true;
        }
        if i.last_seen < cut {
            return false;
        }
        if ties > 0 {
            ties -= 1;
            return false;
        }
        true
    });
    extra
}

pub fn month_of(t: i64) -> (String, String) {
    let days = t.div_euclid(86400);
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let mp = (5 * (doe - (365 * yoe + yoe / 4 - yoe / 100)) + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    let (py, pm) = if m == 1 { (y - 1, 12) } else { (y, m - 1) };
    (format!("{y:04}-{m:02}"), format!("{py:04}-{pm:02}"))
}

#[cfg(test)]
mod own_tests {
    use super::*;

    #[test]
    fn own_macs_are_never_devices_or_port_owners() {
        let own: std::collections::BTreeSet<String> = ["c0:74:2b:fa:42:57".to_string()].into_iter().collect();
        let mut p = Policy::default();
        let base = p.inbound.len();
        p.devices.insert("C0:74:2B:FA:42:57".into(), crate::policy::Device { telemetry: true, hostname: "orangepir2s".into(), ..Default::default() });
        p.devices.insert("bc:fc:e7:71:82:0d".into(), crate::policy::Device { name: "PC".into(), policy: crate::policy::DevicePolicy::Trusted, ..Default::default() });
        p.inbound.push(crate::policy::InPort { proto: "tcp".into(), port: 443, mac: "c0:74:2b:fa:42:57".into(), hits: 9, ..Default::default() });
        p.inbound.push(crate::policy::InPort { proto: "tcp".into(), port: 3389, mac: "bc:fc:e7:71:82:0d".into(), hits: 1, ..Default::default() });
        p.inbound.push(crate::policy::InPort { proto: "tcp".into(), port: 22, hits: 1, ..Default::default() });
        assert_eq!(strip_own(&mut p, &own), 2);
        assert_eq!(p.devices.len(), 1);
        assert_eq!(p.devices["bc:fc:e7:71:82:0d"].name, "PC");
        assert_eq!(p.inbound.len(), base + 2);
        assert!(p.inbound.iter().all(|i| i.mac != "c0:74:2b:fa:42:57"));
        assert_eq!(strip_own(&mut p, &own), 0);
        assert_eq!(strip_own(&mut p, &Default::default()), 0);
    }

    #[test]
    fn own_macs_reads_real_interfaces() {
        let own = own_macs();
        assert!(own.iter().all(|m| m.len() == 17 && m != "00:00:00:00:00:00" && *m == m.to_lowercase()));
    }
}
