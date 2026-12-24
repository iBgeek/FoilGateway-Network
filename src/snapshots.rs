use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_SNAPSHOTS: usize = 10;
static SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnapshotMeta {
    pub id: String,
    pub timestamp: i64,
    pub reason: String,
    pub size_bytes: u64,
}

fn dir_path(state_dir: &str) -> PathBuf {
    Path::new(state_dir).join("snapshots")
}

pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 80
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn save(state_dir: &str, reason: &str, backup_json: &str) -> Result<SnapshotMeta, String> {
    let backup: Value = serde_json::from_str(backup_json)
        .map_err(|e| format!("invalid backup payload: {e}"))?;
    let dir = dir_path(state_dir);
    fs::create_dir_all(&dir).map_err(|e| format!("can't create snapshots dir: {e}"))?;
    let ts = now_unix();
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let id = format!("snap-{ts}-{seq:04}");
    let clean_reason: String = reason.trim().chars().take(120).collect();
    let doc = json!({
        "id": id,
        "timestamp": ts,
        "reason": clean_reason,
        "backup": backup
    });
    let bytes = serde_json::to_vec(&doc).map_err(|e| e.to_string())?;
    let file_path = dir.join(format!("{id}.json"));
    crate::safefile::write(&file_path.to_string_lossy(), &bytes, true, false).map_err(|e| format!("can't write snapshot: {e}"))?;
    prune(&dir);
    Ok(SnapshotMeta {
        id,
        timestamp: ts,
        reason: clean_reason,
        size_bytes: bytes.len() as u64,
    })
}

fn prune(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut files: Vec<(String, PathBuf)> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            if name.ends_with(".json") && !name.contains(".new.") && !name.ends_with(".tmp") {
                Some((name, e.path()))
            } else {
                None
            }
        })
        .collect();
    files.sort_by(|a, b| b.0.cmp(&a.0));
    for (_, path) in files.into_iter().skip(MAX_SNAPSHOTS) {
        let _ = fs::remove_file(path);
    }
}

pub fn list(state_dir: &str) -> Vec<SnapshotMeta> {
    let dir = dir_path(state_dir);
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.ends_with(".json") || name.contains(".new.") || name.ends_with(".tmp") {
            continue;
        }
        let size_bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
        let Ok(raw) = fs::read_to_string(entry.path()) else {
            continue;
        };
        let Ok(v) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        let id = v["id"]
            .as_str()
            .map(String::from)
            .unwrap_or_else(|| name.trim_end_matches(".json").to_string());
        if !valid_id(&id) {
            continue;
        }
        out.push(SnapshotMeta {
            id,
            timestamp: v["timestamp"].as_i64().unwrap_or(0),
            reason: v["reason"].as_str().unwrap_or("").to_string(),
            size_bytes,
        });
    }
    out.sort_by(|a, b| b.timestamp.cmp(&a.timestamp).then_with(|| b.id.cmp(&a.id)));
    out.truncate(MAX_SNAPSHOTS);
    out
}

pub fn load(state_dir: &str, id: &str) -> Result<Value, String> {
    if !valid_id(id) {
        return Err("Invalid snapshot id.".into());
    }
    let path = dir_path(state_dir).join(format!("{id}.json"));
    let raw = fs::read_to_string(&path).map_err(|_| "Snapshot not found.".to_string())?;
    let v: Value = serde_json::from_str(&raw).map_err(|_| "Snapshot file is damaged.".to_string())?;
    if v["backup"].is_object() {
        Ok(v["backup"].clone())
    } else {
        Err("Snapshot has no backup payload.".into())
    }
}
