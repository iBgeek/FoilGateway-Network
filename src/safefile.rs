use std::io::Write;

pub fn write(path: &str, data: &[u8], private: bool, keep_prev: bool) -> std::io::Result<()> {
    let tmp = format!("{path}.new");
    {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    if keep_prev && std::path::Path::new(path).exists() {
        let prev = format!("{path}.prev");
        if let Err(e) = std::fs::copy(path, &prev) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&prev, std::fs::Permissions::from_mode(0o600));
        }
    }
    std::fs::rename(&tmp, path)?;
    if let Some(dir) = std::path::Path::new(path).parent() {
        if let Ok(d) = std::fs::File::open(if dir.as_os_str().is_empty() { std::path::Path::new(".") } else { dir }) {
            let _ = d.sync_all();
        }
    }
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
}
