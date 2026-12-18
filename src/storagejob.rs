use crate::app::App;
use crate::locks::{mutex, read_lock, write_lock};
use crate::storage::{self, Status};
use std::path::Path;

const LOGS: [&str; 2] = ["capture.db", "queries.db"];

fn remove_db(p: &Path) {
    for ext in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{ext}", p.display()));
    }
}

pub fn keep_of(c: &storage::StorageCfg) -> u32 {
    if c.keep == 0 { 30 } else { c.keep }
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

impl App {
    fn switch_logs(&self, to_drive: bool, copy: bool) -> Result<(), String> {
        let dir = storage::log_dir(to_drive, &self.dir);
        std::fs::create_dir_all(&dir).map_err(|e| format!("can't make the log folder: {e}"))?;
        let p = |n: &str| dir.join(n).to_string_lossy().to_string();
        if copy {
            LOGS.iter().for_each(|n| remove_db(&dir.join(n)));
        }
        self.log.switch_to(&p(LOGS[0]), copy)?;
        self.dns.qlog.switch_to(&p(LOGS[1]), copy)
    }

    fn merge_logs(&self, since: i64) {
        let dir = storage::log_dir(false, &self.dir);
        let p = |n: &str| dir.join(n).to_string_lossy().to_string();
        if let Err(e) = self.log.merge_from(&p(LOGS[0]), since).and_then(|_| self.dns.qlog.merge_from(&p(LOGS[1]), since)) {
            self.log.note("alert", &format!("Some log entries made while the drive was away couldn't be copied to it: {e}."));
        }
    }

    fn set_moved(&self, moved: bool) {
        let mut c = write_lock(&self.storage);
        c.logs_moved = moved;
        if let Err(e) = storage::save(&self.dir, &c) {
            self.log.note("alert", &format!("Couldn't save the storage settings: {e}."));
        }
    }

    pub fn storage_tick(&self, started: i64) {
        let cfg = read_lock(&self.storage).clone();
        let mut st = mutex(&self.storage_status).clone();
        let t = now();
        let using = cfg.on && !cfg.uuid.is_empty() && st.format.as_deref() != Some("formatting");
        if !using {
            if cfg.logs_moved {
                if storage::mounted(&cfg.uuid) || storage::mount(&cfg.uuid).is_ok() {
                    if st.logs_on_drive || self.switch_logs(true, false).is_ok() {
                        match self.switch_logs(false, true) {
                            Ok(()) => self.set_moved(false),
                            Err(e) => st.last_error = Some(format!("Couldn't move the logs back to built-in storage: {e}")),
                        }
                    }
                } else {
                    self.set_moved(false);
                }
                storage::unmount();
            }
            st.drive_missing = false;
            st.logs_on_drive = false;
            st.fell_back_at = None;
            st.used = None;
            st.size = None;
            self.backup_tick(&cfg, &mut st, started, t, false);
            *mutex(&self.storage_status) = st;
            return;
        }
        let here = storage::mounted(&cfg.uuid) || storage::mount(&cfg.uuid).is_ok();
        st.drive_missing = !here;
        if !here {
            if st.logs_on_drive {
                let _ = self.switch_logs(false, false);
                st.logs_on_drive = false;
                st.fell_back_at = Some(t);
                self.log.note("alert", "The storage drive is gone, so logs are kept in built-in storage until it's back.");
            }
            st.used = None;
            st.size = None;
        } else {
            if !st.logs_on_drive {
                let r = if cfg.logs_moved {
                    self.switch_logs(true, false).map(|_| self.merge_logs(st.fell_back_at.unwrap_or(started)))
                } else {
                    self.switch_logs(true, true).map(|_| self.set_moved(true))
                };
                match r {
                    Ok(()) => {
                        st.logs_on_drive = true;
                        st.fell_back_at = None;
                    }
                    Err(e) => {
                        let _ = self.switch_logs(false, false);
                        st.last_error = Some(format!("Couldn't keep the logs on the drive: {e}"));
                    }
                }
            }
            let sp = storage::space(storage::MOUNT);
            st.used = sp.map(|s| s.0);
            st.size = sp.map(|s| s.1);
        }
        self.backup_tick(&cfg, &mut st, started, t, here);
        *mutex(&self.storage_status) = st;
    }

    fn backup_tick(&self, cfg: &storage::StorageCfg, st: &mut Status, started: i64, t: i64, on_drive: bool) {
        let bdir = storage::backup_dir(on_drive, &self.dir);
        let kept = storage::list(&bdir);
        if let Some(due) = storage::due_at(&cfg.schedule, &kept, started.min(t), self.tz_offset()) {
            if t >= due && !st.backup_running {
                match storage::write_backup(&bdir, &self.backup_json(), t, true, keep_of(cfg), on_drive, &cfg.uuid) {
                    Ok(_) => {
                        st.missed = None;
                        st.last_error = None;
                        st.last_ok = Some(true);
                    }
                    Err(e) => {
                        st.missed.get_or_insert(due);
                        st.last_error = Some(e);
                        st.last_ok = Some(false);
                    }
                }
                st.last_at = Some(t);
            }
        }
    }

    pub fn backup_now(self: &std::sync::Arc<Self>) {
        {
            let mut st = mutex(&self.storage_status);
            if st.backup_running { return; }
            st.backup_running = true;
        }
        let a = self.clone();
        std::thread::spawn(move || {
            let cfg = read_lock(&a.storage).clone();
            let on = cfg.on && !cfg.uuid.is_empty() && storage::mounted(&cfg.uuid);
            let r = storage::write_backup(&storage::backup_dir(on, &a.dir), &a.backup_json(), now(), false, keep_of(&cfg), on, &cfg.uuid);
            let mut st = mutex(&a.storage_status);
            st.backup_running = false;
            st.last_at = Some(now());
            st.last_ok = Some(r.is_ok());
            st.last_error = r.err();
        });
    }

    pub fn format_drive(self: &std::sync::Arc<Self>, d: storage::Drive, user: String) {
        {
            let mut st = mutex(&self.storage_status);
            if st.format.as_deref() == Some("formatting") { return; }
            st.format = Some("formatting".into());
            st.format_error = None;
            st.format_pct = None;
            st.format_id = Some(storage::drive_id(&d));
        }
        let a = self.clone();
        std::thread::spawn(move || {
            let p = a.clone();
            let r = storage::format(&d.dev, &move |pct| { mutex(&p.storage_status).format_pct = Some(pct); });
            let mut st = mutex(&a.storage_status);
            match r {
                Ok(uuid) => {
                    st.format_pct = Some(100);
                    st.format = None;
                    st.format_id = None;
                    drop(st);
                    a.log.note("change", &format!("Drive {} erased and prepared for the gateway by {user}.", d.dev));
                    let mut c = write_lock(&a.storage);
                    c.uuid = uuid;
                    c.logs_moved = false;
                    let _ = storage::save(&a.dir, &c);
                    drop(c);
                    let b = a.clone();
                    std::thread::spawn(move || b.storage_tick(now()));
                }
                Err(e) => {
                    st.format = Some("failed".into());
                    st.format_error = Some(e);
                }
            }
        });
    }

    pub fn backup_json(&self) -> String {
        let mut b = serde_json::json!({ "foilgateway_backup": 1, "gateway_conf": read_lock(&self.cfg).as_ref().map(|c| c.to_text()), "policy": *read_lock(&self.policy) });
        if std::path::Path::new(&format!("{}/{}", self.dir, crate::router::cfg::FILE)).exists() {
            b["router"] = serde_json::to_value(crate::router::cfg::load(&self.dir)).unwrap_or(serde_json::Value::Null);
        }
        serde_json::to_string_pretty(&b).unwrap_or_default()
    }
}
