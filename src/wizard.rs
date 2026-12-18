use serde::{Deserialize, Serialize};

#[derive(Default, Serialize, Deserialize, Clone, Debug)]
pub struct Wizard {
    pub active: bool,
    pub step: String,
    pub user: String,
    #[serde(default)]
    pub pw_hash: String,
    pub lan: Vec<String>,
    pub wan: String,
    pub admin_port: u16,
    pub safety: String,
    pub safety_hosts: String,
    pub new_devices: String,
    #[serde(default)]
    pub placement: String,
    pub applied: Option<Applied>,
    pub note: String,
    pub created_user: String,
    pub old_cfg: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Applied {
    pub at: i64,
    pub secs: u64,
}

pub fn path(dir: &str) -> String {
    format!("{dir}/setup.json")
}

pub fn load(dir: &str) -> Wizard {
    std::fs::read_to_string(path(dir)).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

pub fn save(dir: &str, w: &Wizard) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let text = serde_json::to_string_pretty(w).map_err(|e| e.to_string())?;
    let target = path(dir);
    let tmp = format!("{target}.tmp");
    let r = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| f.write_all(text.as_bytes()).and_then(|_| f.sync_all()))
        .and_then(|_| std::fs::rename(&tmp, &target));
    if let Err(e) = r {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("Couldn't save the setup progress in {target}: {e}"));
    }
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn save_is_whole_and_reports_failure() {
        let dir = std::env::temp_dir().join(format!("fgw-wiz-{}", crate::auth::token()));
        std::fs::create_dir_all(&dir).unwrap();
        let d = dir.to_str().unwrap();
        let w = Wizard { step: "Apply".into(), old_cfg: Some("lan=eth1\n".into()), ..Default::default() };
        save(d, &w).unwrap();
        assert_eq!(load(d).old_cfg.as_deref(), Some("lan=eth1\n"));
        assert!(!std::path::Path::new(&format!("{d}/setup.json.tmp")).exists());
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(path(d)).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(save(&format!("{d}/missing-folder"), &w).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}
