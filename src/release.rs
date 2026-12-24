use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const SETTINGS_SCHEMA: u32 = 3;
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
const SETTINGS: [&str; 4] = ["policy.json", "users.json", "router.json", "storage.json"];
const TRACKED: &str = ".tracked";

pub fn lib_dir() -> PathBuf {
    std::env::var("FOILGW_LIB").unwrap_or_else(|_| "/usr/local/lib/foilgateway".into()).into()
}
pub fn bin_path() -> PathBuf {
    std::env::var("FOILGW_BIN").unwrap_or_else(|_| "/usr/local/bin/foilgw".into()).into()
}
pub fn web_dir() -> PathBuf {
    std::env::var("FOILGW_WEB").unwrap_or_else(|_| "/usr/share/foilgateway/web".into()).into()
}
pub fn conf_path() -> PathBuf {
    std::env::var("FOILGW_CONF").unwrap_or_else(|_| crate::config::PATH.into()).into()
}
fn prev_dir() -> PathBuf {
    lib_dir().join("previous")
}

#[derive(Debug, Clone, PartialEq)]
pub struct Kept {
    pub version: String,
    pub schema: Option<u32>,
}

fn read_kept(dir: &Path) -> Option<Kept> {
    if !dir.join("foilgw").is_file() {
        return None;
    }
    let text = fs::read_to_string(dir.join("VERSION")).unwrap_or_default();
    let get = |k: &str| text.lines().find_map(|l| l.strip_prefix(k).map(|v| v.trim().to_string()));
    Some(Kept { version: get("version=").unwrap_or_else(|| "unknown".into()), schema: get("schema=").and_then(|s| s.parse().ok()) })
}

pub fn previous() -> Option<Kept> {
    read_kept(&prev_dir())
}

pub fn info() -> serde_json::Value {
    let p = previous();
    let differs = p.as_ref().map(|k| k.schema != Some(SETTINGS_SCHEMA)).unwrap_or(false);
    let lost: Vec<&str> = if differs {
        vec![
            "Device policies and names added since the update",
            "Whitelist and Blacklist entries added since the update",
            "Port overrides and Geo-Blocking picks made since the update",
            "Users, passwords and API keys changed since the update (deleted users, old passwords and revoked keys come back)",
        ]
    } else {
        vec![]
    };
    serde_json::json!({
        "current": VERSION,
        "previous": p.as_ref().map(|k| k.version.clone()),
        "schema_differs": differs,
        "lost": lost,
    })
}

fn probe(bin: &Path) -> Kept {
    let run = |a: &str| Command::new(bin).arg(a).output().ok().filter(|o| o.status.success()).map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
    let version = run("version").map(|v| v.trim_start_matches("foilgw ").to_string()).unwrap_or_else(|| "unknown".into());
    Kept { version, schema: run("settings-schema").and_then(|s| s.parse().ok()) }
}

fn copy_dir(from: &Path, to: &Path) -> Result<(), String> {
    fs::create_dir_all(to).map_err(|e| format!("{}: {e}", to.display()))?;
    for e in fs::read_dir(from).map_err(|e| format!("{}: {e}", from.display()))? {
        let e = e.map_err(|e| e.to_string())?;
        let (src, dst) = (e.path(), to.join(e.file_name()));
        if e.file_type().map_err(|e| e.to_string())?.is_dir() {
            copy_dir(&src, &dst)?;
        } else {
            fs::copy(&src, &dst).map_err(|e| format!("{}: {e}", src.display()))?;
        }
    }
    Ok(())
}

fn rm(p: &Path) {
    if p.is_dir() {
        let _ = fs::remove_dir_all(p);
    } else {
        let _ = fs::remove_file(p);
    }
}

fn sibling(p: &Path, tag: &str) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(format!(".{tag}-{}", std::process::id()));
    s.into()
}

fn install_file(from: &Path, to: &Path, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let tmp = sibling(to, "new");
    fs::copy(from, &tmp).map_err(|e| format!("{} -> {}: {e}", from.display(), tmp.display()))?;
    match fs::metadata(to) {
        Ok(m) => {
            use std::os::unix::fs::MetadataExt;
            let _ = fs::set_permissions(&tmp, m.permissions());
            let _ = std::os::unix::fs::chown(&tmp, Some(m.uid()), Some(m.gid()));
        }
        Err(_) => {
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode));
        }
    }
    let f = fs::File::open(&tmp).map_err(|e| e.to_string())?;
    let _ = f.sync_all();
    fs::rename(&tmp, to).map_err(|e| {
        rm(&tmp);
        format!("{}: {e}", to.display())
    })
}

fn exchange(a: &Path, b: &Path) -> Result<(), String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    if !b.exists() {
        return fs::rename(a, b).map_err(|e| format!("{}: {e}", b.display()));
    }
    let ca = CString::new(a.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
    let cb = CString::new(b.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
    const RENAME_EXCHANGE: libc::c_uint = 2;
    let r = unsafe { libc::syscall(libc::SYS_renameat2, libc::AT_FDCWD, ca.as_ptr(), libc::AT_FDCWD, cb.as_ptr(), RENAME_EXCHANGE) };
    if r == 0 {
        Ok(())
    } else {
        Err(format!("swap {} and {}: {}", a.display(), b.display(), std::io::Error::last_os_error()))
    }
}

fn install_web(from: Option<&Path>) -> Result<(), String> {
    let web = web_dir();
    match from {
        Some(src) => {
            let tmp = sibling(&web, "new");
            rm(&tmp);
            if src.is_dir() {
                copy_dir(src, &tmp)?;
            } else {
                fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
                if let Err(e) = unpack_safe_tar_gz(src, &tmp) {
                    rm(&tmp);
                    return Err(format!("couldn't unpack {}: {e}", src.display()));
                }
            }
            if let Some(p) = web.parent() {
                let _ = fs::create_dir_all(p);
            }
            exchange(&tmp, &web)?;
            rm(&tmp);
        }
        None => {
            let old = sibling(&web, "old");
            if web.exists() {
                fs::rename(&web, &old).map_err(|e| e.to_string())?;
                rm(&old);
            }
        }
    }
    Ok(())
}


pub fn verify_embedded_pubkey() -> bool {
    crate::updater::has_valid_release_pubkey()
}

fn parse_octal(field: &[u8]) -> Option<u64> {
    let s = std::str::from_utf8(field).ok()?.trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
    if s.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(s, 8).ok()
}

fn clean_tar_path(raw: &str) -> Result<PathBuf, String> {
    if raw.is_empty() || raw.contains('\0') || raw.starts_with('/') {
        return Err(format!("unsafe archive path: {raw}"));
    }
    let p = Path::new(raw);
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(seg) => out.push(seg),
            std::path::Component::ParentDir | std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                return Err(format!("unsafe archive path traversal: {raw}"));
            }
        }
    }
    Ok(out)
}


fn stays_inside(archive: &Path) -> bool {
    let dir = std::env::temp_dir().join(format!("fg-tarcheck-{}-{}", std::process::id(), crate::auth::token()));
    let _ = fs::create_dir_all(&dir);
    let ok = unpack_safe_tar_gz(archive, &dir).is_ok();
    let _ = fs::remove_dir_all(&dir);
    ok
}

pub(crate) fn unpack_safe_tar_gz(archive: &Path, dst: &Path) -> Result<(), String> {
    use std::io::{Read, Write};
    const MAX_TOTAL: u64 = 64 * 1024 * 1024;
    let file = fs::File::open(archive).map_err(|e| format!("{}: {e}", archive.display()))?;
    let mut gz = flate2::read::GzDecoder::new(file);
    let mut header = [0u8; 512];
    let mut total = 0u64;
    let mut long_name: Option<String> = None;
    loop {
        let mut read_n = 0usize;
        while read_n < 512 {
            let n = gz.read(&mut header[read_n..]).map_err(|e| format!("tar read: {e}"))?;
            if n == 0 {
                if read_n == 0 {
                    return Ok(());
                }
                return Err("truncated tar header".into());
            }
            read_n += n;
        }
        if header.iter().all(|&b| b == 0) {
            return Ok(());
        }
        let size = parse_octal(&header[124..136]).ok_or_else(|| "invalid tar entry size".to_string())?;
        let typeflag = header[156];
        let name_end = header[..100].iter().position(|&b| b == 0).unwrap_or(100);
        let base_name = std::str::from_utf8(&header[..name_end]).map_err(|_| "non-utf8 tar entry name".to_string())?;
        let prefix_end = header[345..500].iter().position(|&b| b == 0).unwrap_or(155);
        let prefix = std::str::from_utf8(&header[345..345 + prefix_end]).unwrap_or("");
        let raw_name = match long_name.take() {
            Some(ln) => ln,
            None if !prefix.is_empty() => format!("{prefix}/{base_name}"),
            None => base_name.to_string(),
        };
        let padded = (size + 511) & !511;
        let skip = padded - size;
        match typeflag {
            b'L' => {
                if size > 8192 {
                    return Err("tar long name too large".into());
                }
                let mut buf = vec![0u8; size as usize];
                gz.read_exact(&mut buf).map_err(|e| format!("tar long name: {e}"))?;
                if skip > 0 {
                    let mut pad = vec![0u8; skip as usize];
                    gz.read_exact(&mut pad).map_err(|e| format!("tar pad: {e}"))?;
                }
                let s = String::from_utf8(buf).map_err(|_| "non-utf8 tar long name".to_string())?;
                long_name = Some(s.trim_end_matches('\0').to_string());
                continue;
            }
            b'x' | b'g' => {
                if size > 65536 {
                    return Err("tar pax header too large".into());
                }
                let mut buf = vec![0u8; padded as usize];
                gz.read_exact(&mut buf).map_err(|e| format!("tar pax: {e}"))?;
                continue;
            }
            b'1' | b'2' | b'3' | b'4' | b'6' => {
                return Err(format!("refusing unsafe tar entry type for {raw_name}"));
            }
            b'5' => {
                let rel = clean_tar_path(&raw_name)?;
                if !rel.as_os_str().is_empty() {
                    fs::create_dir_all(dst.join(&rel)).map_err(|e| format!("{}: {e}", rel.display()))?;
                }
                if padded > 0 {
                    let mut pad = vec![0u8; padded as usize];
                    gz.read_exact(&mut pad).map_err(|e| format!("tar dir pad: {e}"))?;
                }
            }
            b'0' | 0 => {
                total = total.saturating_add(size);
                if total > MAX_TOTAL {
                    return Err("archive exceeds maximum unpacked size".into());
                }
                let rel = clean_tar_path(&raw_name)?;
                if rel.as_os_str().is_empty() {
                    return Err("empty tar file path".into());
                }
                let target = dst.join(&rel);
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
                }
                let mut out = fs::File::create(&target).map_err(|e| format!("{}: {e}", target.display()))?;
                let mut left = size;
                let mut buf = [0u8; 8192];
                while left > 0 {
                    let take = left.min(buf.len() as u64) as usize;
                    gz.read_exact(&mut buf[..take]).map_err(|e| format!("tar data: {e}"))?;
                    out.write_all(&buf[..take]).map_err(|e| format!("{}: {e}", target.display()))?;
                    left -= take as u64;
                }
                out.sync_all().map_err(|e| format!("{}: {e}", target.display()))?;
                if skip > 0 {
                    let mut pad = [0u8; 512];
                    gz.read_exact(&mut pad[..skip as usize]).map_err(|e| format!("tar pad: {e}"))?;
                }
            }
            _ => {
                return Err(format!("unsupported tar entry type for {raw_name}"));
            }
        }
    }
}


fn snapshot_settings(state: &Path, conf: &Path, out: &Path) -> Result<(), String> {
    fs::create_dir_all(out).map_err(|e| format!("{}: {e}", out.display()))?;
    for f in SETTINGS {
        if state.join(f).is_file() {
            fs::copy(state.join(f), out.join(f)).map_err(|e| e.to_string())?;
        }
    }
    fs::write(out.join(TRACKED), SETTINGS.join("\n")).map_err(|e| e.to_string())?;
    if conf.is_file() {
        fs::copy(conf, out.join("gateway.conf")).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn restore_settings(snap: &Path, state: &Path, conf: &Path) -> Result<(), String> {
    let tracked: Vec<String> = fs::read_to_string(snap.join(TRACKED)).unwrap_or_default().lines().map(String::from).collect();
    for f in SETTINGS {
        let src = snap.join(f);
        let dst = state.join(f);
        if src.is_file() {
            install_file(&src, &dst, 0o600)?;
        } else if tracked.iter().any(|t| t == f) {
            let _ = fs::remove_file(&dst);
        }
    }
    let c = snap.join("gateway.conf");
    if c.is_file() {
        install_file(&c, conf, 0o644)?;
    }
    Ok(())
}

fn snapshot(dir: &Path, kept: &Kept) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    rm(dir);
    fs::create_dir_all(dir.join("settings")).map_err(|e| format!("{}: {e}", dir.display()))?;
    fs::copy(bin_path(), dir.join("foilgw")).map_err(|e| format!("{}: {e}", bin_path().display()))?;
    let _ = fs::set_permissions(dir.join("foilgw"), fs::Permissions::from_mode(0o755));
    if web_dir().is_dir() {
        copy_dir(&web_dir(), &dir.join("web"))?;
    }
    snapshot_settings(&PathBuf::from(crate::state_dir()), &conf_path(), &dir.join("settings"))?;
    let schema = kept.schema.map(|s| s.to_string()).unwrap_or_default();
    fs::write(dir.join("VERSION"), format!("version={}\nschema={schema}\n", kept.version)).map_err(|e| e.to_string())
}

fn promote(slot: &Path) -> Result<(), String> {
    let prev = prev_dir();
    exchange(slot, &prev)?;
    rm(slot);
    Ok(())
}

fn make_runnable(bin: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(bin).map_err(|e| format!("{}: {e}", bin.display()))?.permissions().mode();
    if mode & 0o111 == 0 {
        fs::set_permissions(bin, fs::Permissions::from_mode(0o755)).map_err(|e| format!("couldn't make {} runnable: {e}", bin.display()))?;
    }
    Ok(())
}

pub fn update(new_bin: &Path, web: Option<&Path>) -> Result<String, String> {
    if !new_bin.is_file() {
        return Err(format!("{} isn't there", new_bin.display()));
    }
    make_runnable(new_bin)?;
    let new = probe(new_bin);
    if new.version == "unknown" {
        return Err(format!("{} doesn't run as foilgw here", new_bin.display()));
    }
    fs::create_dir_all(lib_dir()).map_err(|e| format!("{}: {e}", lib_dir().display()))?;
    let mut kept_old = None;
    if bin_path().is_file() {
        let cur = probe(&bin_path());
        let slot = lib_dir().join(format!(".slot-{}", std::process::id()));
        snapshot(&slot, &cur)?;
        promote(&slot)?;
        kept_old = Some(cur.version);
    }
    install_file(new_bin, &bin_path(), 0o755)?;
    if web.is_some() {
        install_web(web)?;
    }
    Ok(match kept_old {
        Some(v) => format!("Installed {}. Kept {v} for going back.", new.version),
        None => format!("Installed {}.", new.version),
    })
}

pub fn rollback() -> Result<String, String> {
    let prev = previous().ok_or("No previous version is kept, so there's nothing to go back to.")?;
    let pdir = prev_dir();
    let cur = probe(&bin_path());
    let cur = Kept { version: if cur.version == "unknown" { VERSION.into() } else { cur.version }, schema: cur.schema };
    let slot = lib_dir().join(format!(".slot-{}", std::process::id()));
    snapshot(&slot, &cur)?;
    install_file(&pdir.join("foilgw"), &bin_path(), 0o755)?;
    let pweb = pdir.join("web");
    install_web(pweb.is_dir().then_some(pweb.as_path()))?;
    let restore = prev.schema != cur.schema || prev.schema.is_none();
    let mut accounts = String::new();
    if restore {
        let state = PathBuf::from(crate::state_dir());
        accounts = accounts_back(&state.join("users.json"), &pdir.join("settings/users.json"));
        restore_settings(&pdir.join("settings"), &state, &conf_path())?;
    }
    promote(&slot)?;
    Ok(format!(
        "Now on {} again ({} is kept; run rollback-version again to switch back).{}{}",
        prev.version,
        cur.version,
        if restore { " Settings were put back to how they were at the update." } else { "" },
        accounts
    ))
}

fn accounts_back(now: &Path, then: &Path) -> String {
    let read = |p: &Path| -> Vec<(String, String, String)> {
        let v: serde_json::Value = fs::read_to_string(p).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
        v.as_array().map(|a| a.iter().map(|u| (u["name"].as_str().unwrap_or("").to_string(), format!("{}{}", u["hash"].as_str().unwrap_or(""), u["pw"].as_str().unwrap_or("")), u["key_hash"].as_str().unwrap_or("").to_string())).collect()).unwrap_or_default()
    };
    let (now, then) = (read(now), read(then));
    if then.is_empty() {
        return String::new();
    }
    let back: Vec<&str> = then.iter().filter(|t| !now.iter().any(|n| n.0 == t.0)).map(|t| t.0.as_str()).collect();
    let changed: Vec<&str> = then.iter().filter(|t| now.iter().any(|n| n.0 == t.0 && (n.1 != t.1 || n.2 != t.2))).map(|t| t.0.as_str()).collect();
    let mut out = String::new();
    if !back.is_empty() {
        out += &format!(" Accounts deleted since the update are back: {}.", back.join(", "));
    }
    if !changed.is_empty() {
        out += &format!(" These accounts have their password or API key from before the update again: {}.", changed.join(", "));
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_downloaded_binary_without_the_execute_bit_still_runs() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("foilgw-runnable-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("foilgw-riscv64");
        std::fs::write(&bin, "#!/bin/sh\n[ \"$1\" = version ] && echo 'foilgw 9.9.9'\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(probe(&bin).version, "unknown", "a 0644 file can't run, as the bug showed");
        make_runnable(&bin).unwrap();
        assert_eq!(std::fs::metadata(&bin).unwrap().permissions().mode() & 0o777, 0o755);
        assert_eq!(probe(&bin).version, "9.9.9");
        let _ = std::fs::remove_dir_all(&dir);
    }

    use super::*;

    #[test]
    fn exchange_swaps_folders() {
        let d = std::env::temp_dir().join(format!("fgrel-{}", std::process::id()));
        rm(&d);
        fs::create_dir_all(d.join("a")).unwrap();
        fs::create_dir_all(d.join("b")).unwrap();
        fs::write(d.join("a/x"), "A").unwrap();
        fs::write(d.join("b/x"), "B").unwrap();
        exchange(&d.join("a"), &d.join("b")).unwrap();
        assert_eq!(fs::read_to_string(d.join("a/x")).unwrap(), "B");
        assert_eq!(fs::read_to_string(d.join("b/x")).unwrap(), "A");
        exchange(&d.join("a"), &d.join("c")).unwrap();
        assert!(d.join("c/x").exists() && !d.join("a").exists());
        rm(&d);
    }

    #[test]
    fn a_web_archive_that_climbs_out_is_not_unpacked() {
        let d = std::env::temp_dir().join(format!("fgrel-tar-{}", std::process::id()));
        rm(&d);
        fs::create_dir_all(d.join("in/web")).unwrap();
        fs::write(d.join("in/web/app.js"), "x").unwrap();
        let tar = |name: &str, args: &[&str]| {
            assert!(Command::new("tar").arg("czf").arg(d.join(name)).arg("-C").arg(d.join("in/web")).args(args).status().unwrap().success());
            d.join(name)
        };
        assert!(stays_inside(&tar("good.tgz", &["app.js"])));
        assert!(!stays_inside(&tar("up.tgz", &["--transform=s,^,../,", "app.js"])));
        assert!(!stays_inside(&tar("abs.tgz", &["-P", "--transform=s,^,/tmp/,", "app.js"])));
        assert!(!stays_inside(&d.join("missing.tgz")));
        rm(&d);
    }

    #[test]
    fn snapshot_and_rollback_include_router_and_storage_settings() {
        let d = std::env::temp_dir().join(format!("fgrel-set-{}", crate::auth::token()));
        rm(&d);
        let state = d.join("state");
        let conf = d.join("gateway.conf");
        let snap = d.join("snap");
        fs::create_dir_all(&state).unwrap();
        fs::write(state.join("policy.json"), r#"{"v":1}"#).unwrap();
        fs::write(state.join("users.json"), r#"[{"name":"a"}]"#).unwrap();
        fs::write(state.join("router.json"), r#"{"main_name":"Main1"}"#).unwrap();
        fs::write(state.join("storage.json"), r#"{"on":true}"#).unwrap();
        fs::write(&conf, "mode=router\n").unwrap();
        snapshot_settings(&state, &conf, &snap).unwrap();
        for f in SETTINGS {
            assert!(snap.join(f).is_file(), "snapshot must capture {f}");
        }
        assert!(snap.join("gateway.conf").is_file());
        fs::write(state.join("policy.json"), r#"{"v":2}"#).unwrap();
        fs::write(state.join("users.json"), r#"[{"name":"b"}]"#).unwrap();
        fs::write(state.join("router.json"), r#"{"main_name":"Main2"}"#).unwrap();
        fs::write(state.join("storage.json"), r#"{"on":false}"#).unwrap();
        fs::write(&conf, "mode=bridge\n").unwrap();
        restore_settings(&snap, &state, &conf).unwrap();
        assert_eq!(fs::read_to_string(state.join("policy.json")).unwrap(), r#"{"v":1}"#);
        assert_eq!(fs::read_to_string(state.join("users.json")).unwrap(), r#"[{"name":"a"}]"#);
        assert_eq!(fs::read_to_string(state.join("router.json")).unwrap(), r#"{"main_name":"Main1"}"#);
        assert_eq!(fs::read_to_string(state.join("storage.json")).unwrap(), r#"{"on":true}"#);
        assert_eq!(fs::read_to_string(&conf).unwrap(), "mode=router\n");
        let snap2 = d.join("snap2");
        fs::remove_file(state.join("router.json")).unwrap();
        fs::remove_file(state.join("storage.json")).unwrap();
        snapshot_settings(&state, &conf, &snap2).unwrap();
        assert!(!snap2.join("router.json").exists() && !snap2.join("storage.json").exists());
        fs::write(state.join("router.json"), r#"{"new_schema":1}"#).unwrap();
        fs::write(state.join("storage.json"), r#"{"new_schema":1}"#).unwrap();
        restore_settings(&snap2, &state, &conf).unwrap();
        assert!(!state.join("router.json").exists(), "rollback removes files that did not exist before the update");
        assert!(!state.join("storage.json").exists());
        let legacy = d.join("legacy");
        fs::create_dir_all(&legacy).unwrap();
        fs::write(legacy.join("policy.json"), r#"{"v":0}"#).unwrap();
        fs::write(state.join("router.json"), r#"{"keep":true}"#).unwrap();
        restore_settings(&legacy, &state, &conf).unwrap();
        assert_eq!(fs::read_to_string(state.join("policy.json")).unwrap(), r#"{"v":0}"#);
        assert!(state.join("router.json").is_file(), "legacy snapshot without .tracked must not delete router.json");
        rm(&d);
    }
}

#[cfg(test)]
mod accounts_back_tests {
    #[test]
    fn rollback_says_which_accounts_come_back() {
        let d = std::env::temp_dir().join(format!("fg-rel-{}", crate::auth::token()));
        std::fs::create_dir_all(&d).unwrap();
        let (now, then) = (d.join("now.json"), d.join("then.json"));
        std::fs::write(&now, r#"[{"name":"tony","hash":"h2","key_hash":""}]"#).unwrap();
        std::fs::write(&then, r#"[{"name":"tony","hash":"h1","key_hash":""},{"name":"old","hash":"x","key_hash":"k"}]"#).unwrap();
        let m = super::accounts_back(&now, &then);
        assert!(m.contains("deleted since the update are back: old."), "{m}");
        assert!(m.contains("from before the update again: tony."), "{m}");
        std::fs::write(&then, r#"[{"name":"tony","hash":"h2","key_hash":""}]"#).unwrap();
        assert_eq!(super::accounts_back(&now, &then), "");
        let _ = std::fs::remove_dir_all(&d);
    }
}
