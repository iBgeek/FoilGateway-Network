use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const MOUNT: &str = "/run/foilgw-drive";
pub const LABEL: &str = "foilgw";

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct StorageCfg {
    pub on: bool,
    pub uuid: String,
    pub schedule: Schedule,
    pub keep: u32,
    pub logs_moved: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Schedule {
    pub on: bool,
    pub every: String,
    pub days: Vec<u32>,
    pub time: String,
}

impl Default for Schedule {
    fn default() -> Self {
        Schedule { on: false, every: "daily".into(), days: (0..7).collect(), time: "03:00".into() }
    }
}

impl Schedule {
    fn minute(&self) -> Option<u32> {
        let (h, m) = self.time.split_once(':')?;
        let (h, m): (u32, u32) = (h.parse().ok()?, m.parse().ok()?);
        (h < 24 && m < 60 && self.time.len() == 5).then_some(h * 60 + m)
    }

    fn day_set(&self) -> Vec<u32> {
        if self.every == "daily" { (0..7).collect() } else { self.days.clone() }
    }

    pub fn check(&self) -> Result<(), String> {
        if !self.on { return Ok(()); }
        if !["daily", "weekly", "custom"].contains(&self.every.as_str()) { return Err("Pick Daily, Weekly or Custom.".into()); }
        if self.minute().is_none() { return Err("Pick a time for the backup.".into()); }
        let d = self.day_set();
        if d.is_empty() || d.iter().any(|x| *x > 6) { return Err("Pick at least one day.".into()); }
        if self.every == "weekly" && d.len() != 1 { return Err("Pick one day for a weekly backup.".into()); }
        Ok(())
    }

    pub fn next_after(&self, last_local: i64) -> Option<i64> {
        if !self.on || self.check().is_err() { return None; }
        let at = self.minute()? as i64 * 60;
        let days = self.day_set();
        let day0 = last_local.div_euclid(86400);
        (day0..day0 + 8).filter(|d| days.contains(&((d + 4).rem_euclid(7) as u32))).map(|d| d * 86400 + at).find(|t| *t > last_local)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Drive {
    pub disk: String,
    pub dev: String,
    pub model: String,
    pub size: u64,
    pub fstype: String,
    pub uuid: String,
    pub tran: String,
    pub mounted_at: String,
}

fn s(v: &serde_json::Value, k: &str) -> String {
    v[k].as_str().unwrap_or("").trim().to_string()
}

fn num(v: &serde_json::Value, k: &str) -> u64 {
    v[k].as_u64().or_else(|| v[k].as_str().and_then(|t| t.parse().ok())).unwrap_or(0)
}

pub fn parse_drives(lsblk_json: &str, state_dir: &str) -> Vec<Drive> {
    let v: serde_json::Value = serde_json::from_str(lsblk_json).unwrap_or_default();
    let mut out = vec![];
    let Some(disks) = v["blockdevices"].as_array() else { return out };
    for d in disks {
        let name = s(d, "name");
        if s(d, "type") != "disk" || name.starts_with("mmcblk") || name.starts_with("zram") || name.starts_with("loop") || name.starts_with("sr") {
            continue;
        }
        let parts: Vec<&serde_json::Value> = d["children"].as_array().map(|c| c.iter().collect()).unwrap_or_default();
        let system = |p: &serde_json::Value| {
            let mut mps: Vec<String> = p["mountpoints"].as_array().map(|a| a.iter().filter_map(|m| m.as_str().map(String::from)).collect()).unwrap_or_default();
            mps.push(s(p, "mountpoint"));
            mps.iter().any(|m| m == "/" || m.starts_with("/boot") || m == "[SWAP]" || m == "/var" || m == "/var/lib" || (!state_dir.is_empty() && state_dir.starts_with(m.as_str()) && m != "" && m != MOUNT))
        };
        if system(d) || parts.iter().any(|p| system(p)) {
            continue;
        }
        let model = s(d, "model");
        let tran = s(d, "tran");
        let mk = |p: &serde_json::Value| {
            let mut mp = s(p, "mountpoint");
            if mp.is_empty() {
                mp = p["mountpoints"].as_array().and_then(|a| a.iter().find_map(|m| m.as_str().map(String::from))).unwrap_or_default();
            }
            Drive { disk: s(d, "path"), dev: s(p, "path"), model: model.clone(), size: num(p, "size"), fstype: s(p, "fstype"), uuid: s(p, "uuid"), tran: tran.clone(), mounted_at: mp }
        };
        if parts.is_empty() {
            out.push(mk(d));
        } else {
            out.extend(parts.iter().map(|p| mk(p)));
        }
    }
    out
}

pub fn drives() -> Result<Vec<Drive>, String> {
    let o = Command::new("lsblk").args(["-J", "-b", "-o", "NAME,PATH,TYPE,SIZE,FSTYPE,UUID,MODEL,TRAN,MOUNTPOINT,MOUNTPOINTS"]).output().map_err(|e| format!("lsblk: {e}"))?;
    if !o.status.success() {
        return Err(String::from_utf8_lossy(&o.stderr).trim().to_string());
    }
    Ok(parse_drives(&String::from_utf8_lossy(&o.stdout), &crate::state_dir()))
}

pub fn mounted(uuid: &str) -> bool {
    if uuid.is_empty() {
        return false;
    }
    let Ok(dev) = std::fs::canonicalize(format!("/dev/disk/by-uuid/{uuid}")) else { return false };
    let info = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    mounted_in(&info, &dev.to_string_lossy())
}

pub fn mounted_in(mountinfo: &str, dev: &str) -> bool {
    mountinfo.lines().any(|l| {
        let f: Vec<&str> = l.split(' ').collect();
        let Some(sep) = f.iter().position(|x| *x == "-") else { return false };
        f.len() > sep + 2 && f.get(4) == Some(&MOUNT) && f[sep + 2] == dev && f.get(5).is_some_and(|o| o.split(',').any(|x| x == "rw"))
    })
}

pub fn mount(uuid: &str) -> Result<(), String> {
    if mounted(uuid) {
        return Ok(());
    }
    outside(&["mkdir", "-p", MOUNT]).map_err(|e| format!("mkdir: {e}"))?;
    let info = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    if info.lines().any(|l| l.split(' ').nth(4) == Some(MOUNT)) {
        let _ = outside(&["umount", "-l", MOUNT]);
    }
    let o = outside(&["mount", "-t", "ext4", "-o", "nodev,nosuid,noexec,noatime", &format!("UUID={uuid}"), MOUNT]).map_err(|e| format!("mount: {e}"))?;
    if o.status.success() && mounted(uuid) {
        Ok(())
    } else {
        Err(format!("The drive couldn't be mounted: {}", String::from_utf8_lossy(&o.stderr).trim()))
    }
}

pub fn unmount() {
    let _ = outside(&["umount", MOUNT]);
}

fn outside(args: &[&str]) -> std::io::Result<std::process::Output> {
    if std::env::var_os("INVOCATION_ID").is_some() {
        Command::new("systemd-run").args(["--quiet", "--wait", "--pipe", "--collect", "--"]).args(args).output()
    } else {
        Command::new(args[0]).args(&args[1..]).output()
    }
}

pub fn format(dev: &str, progress: &dyn Fn(u8)) -> Result<String, String> {
    let list = drives()?;
    let Some(d) = list.iter().find(|d| d.dev == dev) else { return Err("That drive isn't attached any more, or it's one the gateway runs from.".into()) };
    if !d.mounted_at.is_empty() && d.mounted_at != MOUNT {
        return Err(format!("That drive is in use at {}. Unplug and replug it, then try again.", d.mounted_at));
    }
    if d.mounted_at == MOUNT {
        unmount();
    }
    let mut ch = Command::new("mkfs.ext4").args(["-F", "-L", LABEL, "-m", "0", "-E", "lazy_itable_init=1,lazy_journal_init=1", dev])
        .stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().map_err(|e| format!("mkfs.ext4: {e}"))?;
    let Some(mut out) = ch.stdout.take() else { return Err("mkfs.ext4: stdout unavailable".into()); };
    let Some(mut err) = ch.stderr.take() else { return Err("mkfs.ext4: stderr unavailable".into()); };
    let et = std::thread::spawn(move || { let mut s = String::new(); let _ = std::io::Read::read_to_string(&mut err, &mut s); s });
    let mut seen = Vec::new();
    let mut buf = [0u8; 512];
    let mut last = None;
    loop {
        let n = match std::io::Read::read(&mut out, &mut buf) { Ok(0) | Err(_) => break, Ok(n) => n };
        seen.extend_from_slice(&buf[..n]);
        let p = mkfs_pct(&String::from_utf8_lossy(&seen));
        if Some(p) != last { last = Some(p); progress(p); }
    }
    let st = ch.wait().map_err(|e| format!("mkfs.ext4: {e}"))?;
    let stderr = et.join().unwrap_or_default();
    if !st.success() {
        return Err(format!("Formatting failed: {}", stderr.trim()));
    }
    let _ = Command::new("udevadm").args(["settle", "-t", "10"]).output();
    let o = Command::new("blkid").args(["-s", "UUID", "-o", "value", dev]).output().map_err(|e| format!("blkid: {e}"))?;
    let uuid = String::from_utf8_lossy(&o.stdout).trim().to_string();
    if uuid.is_empty() {
        return Err("Formatted, but the drive's ID couldn't be read.".into());
    }
    Ok(uuid)
}

const MKFS_STEPS: [&str; 5] = ["Discarding device blocks", "Allocating group tables", "Writing inode tables", "Creating journal", "Writing superblocks"];

pub fn mkfs_pct(out: &str) -> u8 {
    let mut best = 0.0f64;
    for (i, name) in MKFS_STEPS.iter().enumerate() {
        let Some(at) = out.rfind(name) else { continue };
        let rest = &out[at + name.len()..];
        let rest = rest.split('\n').next().unwrap_or("");
        let frac = if rest.contains("done") { 1.0 } else {
            rest.split(|c: char| c == '\u{8}' || c.is_whitespace()).filter_map(|t| {
                let (a, b) = t.split_once('/')?;
                let (a, b) = (a.parse::<f64>().ok()?, b.parse::<f64>().ok()?);
                (b > 0.0).then(|| (a / b).min(1.0))
            }).last().unwrap_or(0.0)
        };
        best = best.max((i as f64 + frac) / MKFS_STEPS.len() as f64);
    }
    ((best * 100.0) as u8).min(99)
}

pub fn space(path: &str) -> Option<(u64, u64)> {
    let c = std::ffi::CString::new(path).ok()?;
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
        return None;
    }
    let frsize = if s.f_frsize > 0 { s.f_frsize as u64 } else { s.f_bsize as u64 };
    let size = (s.f_blocks as u64).saturating_mul(frsize);
    let free = (s.f_bfree as u64).saturating_mul(frsize);
    Some((size.saturating_sub(free), size))
}

pub fn backup_dir(on_drive: bool, state_dir: &str) -> PathBuf {
    if on_drive { Path::new(MOUNT).join("foilgw/backups") } else { Path::new(state_dir).join("backups") }
}

pub fn log_dir(on_drive: bool, state_dir: &str) -> PathBuf {
    if on_drive { Path::new(MOUNT).join("foilgw/logs") } else { PathBuf::from(state_dir) }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Kept {
    pub name: String,
    pub at: i64,
    pub size: u64,
    pub scheduled: bool,
}

pub fn backup_name(at: i64, scheduled: bool) -> String {
    format!("foilgw-{at}-{}.json", if scheduled { "auto" } else { "manual" })
}

pub fn parse_name(name: &str) -> Option<(i64, bool)> {
    let rest = name.strip_prefix("foilgw-")?.strip_suffix(".json")?;
    let (at, kind) = rest.split_once('-')?;
    let at = at.parse().ok()?;
    match kind { "auto" => Some((at, true)), "manual" => Some((at, false)), _ => None }
}

pub fn list(dir: &Path) -> Vec<Kept> {
    let mut v: Vec<Kept> = std::fs::read_dir(dir).into_iter().flatten().flatten().filter_map(|e| {
        let name = e.file_name().to_string_lossy().to_string();
        let (at, scheduled) = parse_name(&name)?;
        Some(Kept { name, at, size: e.metadata().ok()?.len(), scheduled })
    }).collect();
    v.sort_by(|a, b| b.at.cmp(&a.at));
    v
}

pub fn to_prune(kept: &[Kept], keep: u32) -> Vec<String> {
    kept.iter().skip(keep.max(1) as usize).map(|k| k.name.clone()).collect()
}

pub fn prune_dir(dir: &Path, keep: u32) -> usize {
    to_prune(&list(dir), keep).into_iter().filter(|old| std::fs::remove_file(dir.join(old)).is_ok()).count()
}

pub const FILE: &str = "storage.json";

pub fn drive_id(d: &Drive) -> String {
    if d.uuid.is_empty() { format!("dev:{}", d.dev) } else { d.uuid.clone() }
}

pub fn conn_text(d: &Drive) -> String {
    match d.tran.as_str() {
        "usb" => match usb_speed(&d.disk) {
            Some(s) if s >= 10000 => format!("USB 3 ({} Gbps)", s / 1000),
            Some(s) if s >= 5000 => "USB 3 (5 Gbps)".into(),
            Some(480) => "USB 2 (480 Mbps)".into(),
            Some(s) => format!("USB ({s} Mbps)"),
            None => "USB".into(),
        },
        "nvme" => "Internal NVMe".into(),
        "sata" | "ata" => "SATA".into(),
        "" => String::new(),
        t => t.to_uppercase(),
    }
}

fn usb_speed(disk: &str) -> Option<u32> {
    let name = disk.rsplit('/').next()?;
    let mut p = std::fs::canonicalize(format!("/sys/block/{name}/device")).ok()?;
    while p.pop() {
        if let Ok(t) = std::fs::read_to_string(p.join("speed")) {
            return t.trim().parse::<f64>().ok().map(|x| x as u32);
        }
        if p.as_os_str().len() < 6 { break; }
    }
    None
}

pub fn reserve(size: u64) -> u64 {
    (size / 10).min(2 << 30)
}

pub fn space_level(used: u64, size: u64) -> &'static str {
    let above = size.saturating_sub(used).saturating_sub(reserve(size));
    if above < (1 << 20) { "full" } else if above < size / 20 { "low" } else { "ok" }
}

pub fn load(dir: &str) -> StorageCfg {
    let p = format!("{dir}/{FILE}");
    std::fs::read_to_string(&p).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

pub fn save(dir: &str, c: &StorageCfg) -> Result<(), String> {
    c.schedule.check()?;
    let p = format!("{dir}/{FILE}");
    let t = serde_json::to_string_pretty(c).map_err(|e| e.to_string())?;
    crate::safefile::write(&p, t.as_bytes(), true, true).map_err(|e| format!("can't write {p}: {e}"))
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Status {
    pub drive_missing: bool,
    pub logs_on_drive: bool,
    pub fell_back_at: Option<i64>,
    pub last_backup: Option<i64>,
    pub last_error: Option<String>,
    pub missed: Option<i64>,
    pub used: Option<u64>,
    pub size: Option<u64>,
    pub format: Option<String>,
    pub format_error: Option<String>,
    pub format_pct: Option<u8>,
    pub format_id: Option<String>,
    pub backup_running: bool,
    pub last_ok: Option<bool>,
    pub last_at: Option<i64>,
    pub restore: Option<String>,
    pub restore_from: Option<i64>,
    pub restore_error: Option<String>,
}

pub const MIN_FREE: u64 = 64 << 20;

pub fn due_at(s: &Schedule, kept: &[Kept], now: i64, tz_offset: i64) -> Option<i64> {
    let last = kept.iter().filter(|k| k.scheduled).map(|k| k.at).max().unwrap_or(now);
    s.next_after(last + tz_offset).map(|l| l - tz_offset)
}

pub fn write_backup(dir: &Path, json: &str, at: i64, scheduled: bool, keep: u32, on_drive: bool, uuid: &str) -> Result<String, String> {
    if on_drive && !mounted(uuid) {
        return Err("the backup drive isn't connected".into());
    }
    std::fs::create_dir_all(dir).map_err(|e| format!("can't make the backup folder: {e}"))?;
    if let Some((used, size)) = space(dir.to_str().unwrap_or("")) {
        if size.saturating_sub(used) < if on_drive { reserve(size) } else { MIN_FREE } + json.len() as u64 {
            return Err("the backup drive is full".into());
        }
    }
    let name = backup_name(at, scheduled);
    let p = dir.join(&name);
    crate::safefile::write(p.to_str().unwrap_or(""), json.as_bytes(), true, false).map_err(|e| format!("can't write the backup: {e}"))?;
    prune_dir(dir, keep);
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_day_past_u32_kept_as_max_is_refused_not_wrapped_to_sunday() {
        let wrapped = u32::try_from(4294967296u64).unwrap_or(u32::MAX);
        let sc = Schedule { on: true, every: "custom".into(), days: vec![wrapped], time: "03:00".into() };
        assert!(sc.check().is_err());
        let ok = Schedule { on: true, every: "custom".into(), days: vec![0], time: "03:00".into() };
        assert!(ok.check().is_ok());
    }

    #[test]
    #[ignore]
    fn lab_drive() {
        let state = std::env::var("FOILGW_STATE").unwrap_or("/var/lib/foilgateway".into());
        let d = drives().unwrap();
        println!("LAB listed {}", d.iter().map(|x| format!("{}:{}", x.dev, x.fstype)).collect::<Vec<_>>().join(","));
        let sys = d.iter().any(|x| x.mounted_at == "/" || x.mounted_at.starts_with("/boot"));
        println!("LAB system_offered {sys}");
        let dev = std::env::var("FGW_LAB_DEV").unwrap();
        let Some(blank) = d.iter().find(|x| x.dev == dev || x.disk == dev) else { println!("LAB missing {dev}"); return };
        let uuid = format(&blank.dev, &|_| {}).unwrap();
        println!("LAB formatted {}", !uuid.is_empty());
        println!("LAB mounted_before {}", mounted(&uuid));
        mount(&uuid).unwrap();
        println!("LAB mounted {}", mounted(&uuid));
        let bd = backup_dir(true, &state);
        let r = write_backup(&bd, "{\"x\":1}", 1000, true, 2, true, &uuid);
        println!("LAB backup_written {}", r.is_ok());
        for at in [2000, 3000] { write_backup(&bd, "{}", at, true, 2, true, &uuid).unwrap(); }
        println!("LAB kept {}", list(&bd).len());
        println!("LAB space {}", space(MOUNT).map(|s| s.1 > 0).unwrap_or(false));
        unmount();
        println!("LAB mounted_after_unmount {}", mounted(&uuid));
        let r = write_backup(&bd, "{}", 4000, true, 2, true, &uuid);
        println!("LAB unplugged_refused {}", r.is_err());
        println!("LAB nothing_on_mountpoint {}", list(&bd).is_empty());
        mount(&uuid).unwrap();
        println!("LAB remount_kept {}", list(&bd).len());
        unmount();
    }

    #[test]
    fn backups_are_written_kept_and_due() {
        let dir = std::env::temp_dir().join(format!("fgw-bk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for at in [1000, 2000, 3000] {
            write_backup(&dir, "{}", at, true, 2, false, "").unwrap();
        }
        write_backup(&dir, "{}", 1500, false, 2, false, "").unwrap();
        let k = list(&dir);
        assert_eq!(k.iter().map(|k| k.at).collect::<Vec<_>>(), vec![3000, 2000], "scheduled and manual together count toward the limit");
        assert!(write_backup(&dir, "{}", 4000, true, 2, true, "no-such-uuid").is_err());
        assert_eq!(list(&dir).len(), 2);
        let daily = Schedule { on: true, every: "daily".into(), days: vec![], time: "02:00".into() };
        assert_eq!(due_at(&daily, &k, 3000, 0), Some(7200), "the next 2:00 after the newest scheduled one");
        assert_eq!(due_at(&Schedule::default(), &k, 3000, 0), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scheduled_and_manual_backups_share_one_limit() {
        let dir = std::env::temp_dir().join(format!("fgw-bk-mix-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for (at, sched) in [(1000, true), (1100, false), (1200, true), (1300, false), (1400, true)] {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(backup_name(at, sched)), "{}").unwrap();
        }
        std::fs::write(dir.join("notes.txt"), "x").unwrap();
        assert_eq!(prune_dir(&dir, 3), 2);
        assert_eq!(list(&dir).iter().map(|k| k.at).collect::<Vec<_>>(), vec![1400, 1300, 1200]);
        assert_eq!(prune_dir(&dir, 3), 0);
        assert_eq!(prune_dir(&dir, 1), 2);
        assert_eq!(list(&dir).iter().map(|k| k.at).collect::<Vec<_>>(), vec![1400]);
        assert_eq!(prune_dir(&dir, 0), 0, "zero still keeps the newest one");
        assert_eq!(list(&dir).len(), 1);
        assert!(dir.join("notes.txt").exists(), "files that are not backups are left alone");
        write_backup(&dir, "{}", 1500, false, 2, false, "").unwrap();
        write_backup(&dir, "{}", 1600, true, 2, false, "").unwrap();
        write_backup(&dir, "{}", 1700, false, 2, false, "").unwrap();
        assert_eq!(list(&dir).iter().map(|k| (k.at, k.scheduled)).collect::<Vec<_>>(), vec![(1700, false), (1600, true)]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn drives_leave_out_the_system() {
        let j = r#"{"blockdevices":[
          {"name":"mmcblk0","path":"/dev/mmcblk0","type":"disk","size":31268536320,"fstype":null,"uuid":null,"model":null,"tran":null,"mountpoint":null,"mountpoints":[null],
           "children":[{"name":"mmcblk0p1","path":"/dev/mmcblk0p1","type":"part","size":31000000000,"fstype":"ext4","uuid":"r","mountpoint":"/","mountpoints":["/"]}]},
          {"name":"zram1","path":"/dev/zram1","type":"disk","size":52428800,"fstype":"ext4","uuid":"z","model":null,"tran":null,"mountpoint":"/var/log","mountpoints":["/var/log"]},
          {"name":"sda","path":"/dev/sda","type":"disk","size":1000170586112,"fstype":null,"uuid":null,"model":"My Passport 25E2","tran":"usb","mountpoint":null,"mountpoints":[null],
           "children":[{"name":"sda1","path":"/dev/sda1","type":"part","size":1000168488960,"fstype":"ntfs","uuid":"ABCD","mountpoint":null,"mountpoints":[null]}]},
          {"name":"sdb","path":"/dev/sdb","type":"disk","size":64000000000,"fstype":"ext4","uuid":"U2","model":"Flash","tran":"usb","mountpoint":"/run/foilgw-drive","mountpoints":["/run/foilgw-drive"]},
          {"name":"sdc","path":"/dev/sdc","type":"disk","size":500000000000,"model":"SSD","tran":"sata","mountpoint":null,"mountpoints":[null],
           "children":[{"name":"sdc1","path":"/dev/sdc1","type":"part","size":4000000,"fstype":"vfat","uuid":"b","mountpoint":"/boot/efi","mountpoints":["/boot/efi"]}]}
        ]}"#;
        let d = parse_drives(j, "/var/lib/foilgateway");
        assert_eq!(d.len(), 2, "{d:?}");
        assert_eq!((d[0].dev.as_str(), d[0].model.as_str(), d[0].fstype.as_str(), d[0].tran.as_str(), d[0].size), ("/dev/sda1", "My Passport 25E2", "ntfs", "usb", 1000168488960));
        assert_eq!((d[1].dev.as_str(), d[1].mounted_at.as_str(), d[1].uuid.as_str()), ("/dev/sdb", MOUNT, "U2"));
        assert!(parse_drives("not json", "").is_empty());
    }

    #[test]
    fn mounted_reads_mountinfo() {
        let mi = "36 25 8:1 / /run/foilgw-drive rw,nodev,noatime shared:1 - ext4 /dev/sda1 rw\n37 25 8:17 / /mnt rw - ext4 /dev/sdb1 rw\n";
        assert!(mounted_in(mi, "/dev/sda1"));
        assert!(!mounted_in(mi, "/dev/sdb1"), "mounted somewhere else");
        assert!(!mounted_in("36 25 8:1 / /run/foilgw-drive ro,nodev - ext4 /dev/sda1 ro\n", "/dev/sda1"), "read-only is no good");
        assert!(!mounted_in("", "/dev/sda1"));
    }

    #[test]
    fn schedules() {
        let day = 20788i64;
        assert_eq!((day + 4).rem_euclid(7), 2);
        let t = |d: i64, h: i64, m: i64| d * 86400 + h * 3600 + m * 60;
        let sc = |every: &str, days: Vec<u32>, time: &str| Schedule { on: true, every: every.into(), days, time: time.into() };
        let daily = sc("daily", vec![], "03:00");
        assert_eq!(daily.next_after(t(day, 2, 0)), Some(t(day, 3, 0)));
        assert_eq!(daily.next_after(t(day, 3, 0)), Some(t(day + 1, 3, 0)));
        let weekly = sc("weekly", vec![0], "01:30");
        assert_eq!(weekly.next_after(t(day, 12, 0)), Some(t(day + 5, 1, 30)));
        let custom = sc("custom", vec![2, 5], "01:00");
        assert_eq!(custom.next_after(t(day, 0, 30)), Some(t(day, 1, 0)));
        assert_eq!(custom.next_after(t(day, 1, 0)), Some(t(day + 3, 1, 0)), "Tuesday, then Friday");
        assert_eq!(Schedule::default().next_after(0), None, "off");
        assert!(sc("custom", vec![], "01:00").check().is_err() && sc("daily", vec![], "24:00").check().is_err() && sc("weekly", vec![1, 2], "01:00").check().is_err() && sc("daily", vec![], "").check().is_err());
        assert!(daily.check().is_ok());
    }

    #[test]
    fn keeping_backups() {
        assert_eq!(parse_name(&backup_name(1764576000, true)), Some((1764576000, true)));
        assert_eq!(parse_name("foilgw-12-manual.json"), Some((12, false)));
        assert_eq!(parse_name("other.json"), None);
        let k = |at, scheduled| Kept { name: backup_name(at, scheduled), at, size: 1, scheduled };
        let kept = vec![k(5, true), k(4, false), k(3, true), k(2, true), k(1, false)];
        assert_eq!(to_prune(&kept, 2), vec![backup_name(3, true), backup_name(2, true), backup_name(1, false)]);
        assert_eq!(to_prune(&kept, 0), vec![backup_name(4, false), backup_name(3, true), backup_name(2, true), backup_name(1, false)], "always keeps at least one");
        let tb = 1000u64 << 30;
        assert_eq!(reserve(tb), 2 << 30);
        assert_eq!(space_level(10 << 30, tb), "ok");
        assert_eq!(space_level(tb - (3 << 30), tb), "low");
        assert_eq!(space_level(tb - (2 << 30), tb), "full", "only the space kept for logs is left");
    }
}

#[cfg(test)]
mod pct_tests {
    use super::mkfs_pct;
    #[test]
    fn mkfs_progress() {
        assert_eq!(mkfs_pct(""), 0);
        assert_eq!(mkfs_pct("Discarding device blocks:       0/2097152\u{8}\u{8}"), 0);
        assert_eq!(mkfs_pct("Discarding device blocks: 1048576/2097152"), 10);
        assert_eq!(mkfs_pct("Discarding device blocks: done                            \nCreating filesystem with 2097152 4k blocks\n"), 20);
        assert_eq!(mkfs_pct("Allocating group tables:  0/64\u{8}\u{8}\u{8}\u{8}\u{8}     \u{8}\u{8}\u{8}\u{8}\u{8}done \nWriting inode tables: 32/64"), 50);
        assert_eq!(mkfs_pct("Creating journal (16384 blocks): done\nWriting superblocks and filesystem accounting information: done\n\n"), 99);
        assert_eq!(mkfs_pct("Allocating group tables: done\n"), 40);
    }
}
