use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(1);

fn sync_parent(path: &str) {
    if let Some(dir) = std::path::Path::new(path).parent() {
        let target = if dir.as_os_str().is_empty() { std::path::Path::new(".") } else { dir };
        if let Ok(d) = std::fs::File::open(target) {
            let _ = d.sync_all();
        }
    }
}

fn write_synced(tmp: &str, data: &[u8], private: bool) -> std::io::Result<()> {
    {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(tmp, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub fn write(path: &str, data: &[u8], private: bool, keep_prev: bool) -> std::io::Result<()> {
    let pid = std::process::id();
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = format!("{path}.new.{pid}.{seq}");
    if let Err(e) = write_synced(&tmp, data, private) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if keep_prev && std::path::Path::new(path).exists() {
        let prev = format!("{path}.prev");
        let prev_tmp = format!("{path}.prev.tmp.{pid}.{seq}");
        let old = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                return Err(e);
            }
        };
        if let Err(e) = write_synced(&prev_tmp, &old, private).and_then(|_| std::fs::rename(&prev_tmp, &prev)) {
            let _ = std::fs::remove_file(&prev_tmp);
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    sync_parent(path);
    Ok(())
}

pub fn bad_name(path: &str) -> String {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    format!("{path}.bad-{t}")
}

#[cfg(test)]
mod tests {
    #[test]
    fn keeps_last_good_copy() {
        let dir = std::env::temp_dir().join(format!("fg-safefile-{}", crate::auth::token()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("x.json").display().to_string();
        super::write(&p, b"one", true, true).unwrap();
        assert!(!std::path::Path::new(&format!("{p}.prev")).exists());
        super::write(&p, b"two", true, true).unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "two");
        assert_eq!(std::fs::read_to_string(format!("{p}.prev")).unwrap(), "one");
        assert!(!std::path::Path::new(&format!("{p}.new")).exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn keeps_the_old_file_when_the_last_good_copy_cannot_be_made() {
        let dir = std::env::temp_dir().join(format!("fg-safefile-{}", crate::auth::token()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("x.json").display().to_string();
        super::write(&p, b"one", false, true).unwrap();
        std::fs::create_dir_all(format!("{p}.prev")).unwrap();
        assert!(super::write(&p, b"two", false, true).is_err());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "one");
        assert!(!std::path::Path::new(&format!("{p}.new")).exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn concurrent_writers_do_not_clobber_temp_files() {
        let dir = std::env::temp_dir().join(format!("fg-safefile-conc-{}", crate::auth::token()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("c.json").display().to_string();
        let mut hs = Vec::new();
        for i in 0..8 {
            let p2 = p.clone();
            hs.push(std::thread::spawn(move || {
                for j in 0..25 {
                    let body = serde_json::json!({"t": i, "j": j}).to_string();
                    super::write(&p2, body.as_bytes(), false, true).unwrap();
                }
            }));
        }
        for h in hs {
            h.join().unwrap();
        }
        let final_txt = std::fs::read_to_string(&p).unwrap();
        assert!(serde_json::from_str::<serde_json::Value>(&final_txt).is_ok());
        let _ = std::fs::remove_dir_all(dir);
    }
}
