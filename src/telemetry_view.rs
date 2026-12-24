use serde::Serialize;
use std::collections::{BTreeMap, HashSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CategoryInfo {
    pub id: &'static str,
    pub title: &'static str,
    pub why: &'static str,
}

pub const SMART_TV: CategoryInfo = CategoryInfo {
    id: "smart_tv",
    title: "Smart TV Analytics",
    why: "Background viewing telemetry",
};

pub const CAMERA_IOT: CategoryInfo = CategoryInfo {
    id: "camera_iot",
    title: "Camera & IoT Telemetry",
    why: "Device usage diagnostics",
};

pub const OS_DIAG: CategoryInfo = CategoryInfo {
    id: "os_diag",
    title: "OS Diagnostics",
    why: "Background diagnostic upload",
};

pub const GPU_DRIVER: CategoryInfo = CategoryInfo {
    id: "gpu_driver",
    title: "GPU & Driver Telemetry",
    why: "Graphics driver usage telemetry",
};

pub const APP_ADS: CategoryInfo = CategoryInfo {
    id: "app_ads",
    title: "App & Ad Beacons",
    why: "Advertising tracker",
};

pub const VENDOR: CategoryInfo = CategoryInfo {
    id: "vendor",
    title: "Vendor Telemetry",
    why: "Background vendor telemetry",
};

const SMART_TV_KEYS: &[&str] = &[
    "smarttv",
    "roku",
    "samsungcloud",
    "samsungqbe",
    "samsungelectronics",
    "lgsmartad",
    "lgtvsdp",
    "vizio",
    "inscape.tv",
    "sony",
    "hisense",
    "tcl",
    "firetv",
    "appletv",
    "androidtv",
    "acr.",
    ".acr.",
    "tv-metrics",
    "stb.",
];

const CAMERA_IOT_KEYS: &[&str] = &[
    "cam-cloud",
    "ring.com",
    "wyze",
    "nest.com",
    "arlo",
    "blink",
    "eufy",
    "tuya",
    "tapo",
    "reolink",
    "hikvision",
    "dahua",
    "aqara",
    "sonoff",
    "shelly",
    "ecobee",
    "smartthings",
    "iot.",
    ".iot.",
    "camera",
    "doorbell",
    "thermostat",
];

const GPU_DRIVER_KEYS: &[&str] = &[
    "nvidia",
    "geforce",
    "amd.com",
    "radeon",
    "intel.com",
];

const OS_DIAG_KEYS: &[&str] = &[
    "v10.events.data",
    "v20.events.data",
    "events.data.microsoft",
    "vortex.data.microsoft",
    "watson.telemetry",
    "watson.microsoft",
    "aria.microsoft",
    "telemetry.microsoft",
    "events.data.",
    "diagnostics",
    "metrics.icloud",
    "xp.apple",
    "iphonesubmissions",
    "radarsubmissions",
    "play.googleapis",
    "firebaselogging",
    "ubuntu.com",
    "canonical.com",
    "telemetry.mozilla",
];

const APP_ADS_KEYS: &[&str] = &[
    "ads.",
    ".ads.",
    "adservice",
    "doubleclick",
    "googlesyndication",
    "googleadservices",
    "track.",
    ".track.",
    "tracker.",
    ".tracker.",
    "tracking.",
    ".tracking.",
    "beacon.",
    ".beacon.",
    "metrics.",
    ".metrics.",
    "analytics.",
    ".analytics.",
    "app-measurement",
    "adjust.com",
    "appsflyer",
    "mixpanel",
    "amplitude",
    "segment.io",
    "segment.com",
    "branch.io",
    "braze",
    "flurry",
    "crashlytics",
    "sentry.io",
    "mobile-ads",
    "adnxs",
    "criteo",
    "taboola",
    "outbrain",
    "scorecardresearch",
    "demdex",
    "omtrdc",
    "hotjar",
    "datadog",
    "newrelic",
];

fn has_any(domain: &str, keys: &[&str]) -> bool {
    keys.iter().any(|k| domain.contains(k))
}

pub fn classify(domain: &str, feed_id: &str) -> CategoryInfo {
    match feed_id {
        "telemetry-smarttv" => return SMART_TV,
        "telemetry-nvidia" => return GPU_DRIVER,
        "telemetry-windows" | "telemetry-windows-ips" => return OS_DIAG,
        _ => {}
    }
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.is_empty() {
        return VENDOR;
    }
    if has_any(&d, SMART_TV_KEYS) {
        return SMART_TV;
    }
    if has_any(&d, CAMERA_IOT_KEYS) {
        return CAMERA_IOT;
    }
    if has_any(&d, GPU_DRIVER_KEYS) {
        return GPU_DRIVER;
    }
    if has_any(&d, OS_DIAG_KEYS) {
        return OS_DIAG;
    }
    if has_any(&d, APP_ADS_KEYS) {
        return APP_ADS;
    }
    VENDOR
}

pub fn is_known_telemetry_domain(domain: &str) -> bool {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.is_empty() {
        return false;
    }
    d.contains("telemetry")
        || has_any(&d, SMART_TV_KEYS)
        || has_any(&d, CAMERA_IOT_KEYS)
        || has_any(&d, GPU_DRIVER_KEYS)
        || has_any(&d, OS_DIAG_KEYS)
        || has_any(&d, APP_ADS_KEYS)
}

pub fn primary_port(ports: &str) -> u16 {
    for part in ports.split(',') {
        for tok in part.split_whitespace().rev() {
            if let Ok(p) = tok.parse::<u16>() {
                if p > 0 {
                    return p;
                }
            }
        }
    }
    0
}

pub fn format_target(domain: &str, remote: &str, ports: &str) -> String {
    let host = {
        let d = domain.trim().trim_end_matches('.');
        if !d.is_empty() {
            d
        } else {
            remote.trim()
        }
    };
    if host.is_empty() {
        return "unknown".into();
    }
    let port = primary_port(ports);
    if port > 0 {
        if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        }
    } else {
        host.to_string()
    }
}

#[derive(Clone, Debug)]
pub struct EventInput {
    pub device: String,
    pub mac: String,
    pub host: String,
    pub ip: String,
    pub ports: String,
    pub count: i64,
    pub last: i64,
    pub feed_id: String,
    pub list: String,
    pub source: &'static str,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct CategoryEntry {
    pub device: String,
    pub mac: String,
    pub target: String,
    pub host: String,
    pub ip: String,
    pub ports: String,
    pub count: i64,
    pub last: i64,
    pub why: String,
    pub list: String,
    pub source: String,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct CategoryGroup {
    pub id: String,
    pub title: String,
    pub why: String,
    pub blocked: i64,
    pub entries: Vec<CategoryEntry>,
}

pub fn build_categories(events: &[EventInput], max_entries_per_cat: usize) -> Vec<CategoryGroup> {
    let mut by_cat: BTreeMap<&'static str, (CategoryInfo, i64, BTreeMap<(String, String, String), CategoryEntry>)> = BTreeMap::new();
    for ev in events {
        let cat = classify(&ev.host, &ev.feed_id);
        let target = format_target(&ev.host, &ev.ip, &ev.ports);
        let device = if ev.device.trim().is_empty() {
            if !ev.mac.is_empty() {
                ev.mac.clone()
            } else {
                "Unknown device".into()
            }
        } else {
            ev.device.clone()
        };
        let cnt = ev.count.max(1);
        let slot = by_cat.entry(cat.id).or_insert_with(|| (cat, 0, BTreeMap::new()));
        slot.1 += cnt;
        let key = (device.clone(), ev.mac.clone(), target.clone());
        let e = slot.2.entry(key).or_insert_with(|| CategoryEntry {
            device,
            mac: ev.mac.clone(),
            target,
            host: ev.host.clone(),
            ip: ev.ip.clone(),
            ports: ev.ports.clone(),
            count: 0,
            last: ev.last,
            why: cat.why.into(),
            list: ev.list.clone(),
            source: ev.source.into(),
        });
        e.count += cnt;
        if ev.last > e.last {
            e.last = ev.last;
        }
        if e.list.is_empty() && !ev.list.is_empty() {
            e.list = ev.list.clone();
        }
    }
    let mut out: Vec<CategoryGroup> = by_cat
        .into_values()
        .map(|(cat, blocked, map)| {
            let mut entries: Vec<CategoryEntry> = map.into_values().collect();
            entries.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| b.last.cmp(&a.last)).then_with(|| a.target.cmp(&b.target)));
            if max_entries_per_cat > 0 && entries.len() > max_entries_per_cat {
                entries.truncate(max_entries_per_cat);
            }
            CategoryGroup {
                id: cat.id.into(),
                title: cat.title.into(),
                why: cat.why.into(),
                blocked,
                entries,
            }
        })
        .collect();
    out.sort_by(|a, b| b.blocked.cmp(&a.blocked).then_with(|| a.title.cmp(&b.title)));
    out
}

pub fn dedup_key(device_key: &str, domain: &str) -> (String, String) {
    (device_key.trim().to_ascii_lowercase(), domain.trim().trim_end_matches('.').to_ascii_lowercase())
}

pub fn seen_firewall_keys(events: &[EventInput]) -> HashSet<(String, String)> {
    let mut s = HashSet::new();
    for ev in events {
        if !ev.host.is_empty() {
            let dk = if !ev.mac.is_empty() { &ev.mac } else { &ev.device };
            s.insert(dedup_key(dk, &ev.host));
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_feeds_and_domains_accurately() {
        assert_eq!(classify("metrics.smarttv-vendor.net", ""), SMART_TV);
        assert_eq!(classify("anything.example", "telemetry-smarttv"), SMART_TV);
        assert_eq!(classify("telemetry.cam-cloud.io", ""), CAMERA_IOT);
        assert_eq!(classify("v10.events.data.vendor.com", ""), OS_DIAG);
        assert_eq!(classify("vortex.data.microsoft.com", "telemetry-windows"), OS_DIAG);
        assert_eq!(classify("events.gfe.nvidia.com", "telemetry-nvidia"), GPU_DRIVER);
        assert_eq!(classify("track.mobile-ads.net", ""), APP_ADS);
        assert_eq!(classify("unknown.example.org", ""), VENDOR);
        assert_eq!(classify("", ""), VENDOR);
    }

    #[test]
    fn formats_targets_with_and_without_ports() {
        assert_eq!(format_target("metrics.smarttv-vendor.net.", "203.0.113.10", "tcp 443"), "metrics.smarttv-vendor.net:443");
        assert_eq!(format_target("", "203.0.113.10", "udp 443,tcp 443"), "203.0.113.10:443");
        assert_eq!(format_target("", "2001:db8::1", "tcp 443"), "[2001:db8::1]:443");
        assert_eq!(format_target("track.mobile-ads.net", "198.51.100.5", ""), "track.mobile-ads.net");
        assert_eq!(format_target("", "", ""), "unknown");
    }

    #[test]
    fn groups_sorts_and_falls_back_cleanly() {
        let events = vec![
            EventInput {
                device: "Living Room TV".into(),
                mac: "aa:bb:cc:dd:ee:01".into(),
                host: "metrics.smarttv-vendor.net".into(),
                ip: "203.0.113.10".into(),
                ports: "tcp 443".into(),
                count: 400,
                last: 1000,
                feed_id: "telemetry-smarttv".into(),
                list: "Perflyst Smart TV list".into(),
                source: "firewall",
            },
            EventInput {
                device: "Living Room TV".into(),
                mac: "aa:bb:cc:dd:ee:01".into(),
                host: "metrics.smarttv-vendor.net".into(),
                ip: "203.0.113.10".into(),
                ports: "tcp 443".into(),
                count: 212,
                last: 1200,
                feed_id: "telemetry-smarttv".into(),
                list: "Perflyst Smart TV list".into(),
                source: "firewall",
            },
            EventInput {
                device: "".into(),
                mac: "aa:bb:cc:dd:ee:02".into(),
                host: "telemetry.cam-cloud.io".into(),
                ip: "203.0.113.20".into(),
                ports: "tcp 443".into(),
                count: 295,
                last: 1100,
                feed_id: "".into(),
                list: "".into(),
                source: "firewall",
            },
            EventInput {
                device: "CaptainsChair".into(),
                mac: "aa:bb:cc:dd:ee:03".into(),
                host: "v10.events.data.vendor.com".into(),
                ip: "20.42.65.92".into(),
                ports: "tcp 443".into(),
                count: 284,
                last: 1150,
                feed_id: "telemetry-windows".into(),
                list: "WindowsSpyBlocker spy hosts".into(),
                source: "firewall",
            },
        ];
        let cats = build_categories(&events, 8);
        assert_eq!(cats.len(), 3);
        assert_eq!(cats[0].title, "Smart TV Analytics");
        assert_eq!(cats[0].blocked, 612);
        assert_eq!(cats[0].entries.len(), 1);
        assert_eq!(cats[0].entries[0].target, "metrics.smarttv-vendor.net:443");
        assert_eq!(cats[0].entries[0].count, 612);
        assert_eq!(cats[0].entries[0].last, 1200);
        assert_eq!(cats[1].title, "Camera & IoT Telemetry");
        assert_eq!(cats[1].blocked, 295);
        assert_eq!(cats[1].entries[0].device, "aa:bb:cc:dd:ee:02");
        assert_eq!(cats[2].title, "OS Diagnostics");
        assert_eq!(cats[2].blocked, 284);
    }

    #[test]
    fn empty_events_returns_empty_categories() {
        assert!(build_categories(&[], 8).is_empty());
    }
}
