use super::*;


fn hex_encode(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        use std::fmt::Write;
        let _ = write!(&mut s, "{x:02x}");
    }
    s
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err("Invalid encrypted backup encoding.".into());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let v = u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| "Invalid encrypted backup encoding.".to_string())?;
        out.push(v);
    }
    Ok(out)
}

pub(crate) fn encrypt_backup(plain: &str, passphrase: &str) -> Result<Value, String> {
    if passphrase.chars().count() < 8 {
        return Err("Use a backup passphrase of at least 8 characters.".into());
    }
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    getrandom::getrandom(&mut salt).map_err(|_| "Could not generate backup salt.".to_string())?;
    getrandom::getrandom(&mut nonce_bytes).map_err(|_| "Could not generate backup nonce.".to_string())?;
    let mut key = [0u8; 32];
    argon2::Argon2::default()
        .hash_password_into(passphrase.as_bytes(), &salt, &mut key)
        .map_err(|_| "Could not derive backup encryption key.".to_string())?;
    let unbound = ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, &key)
        .map_err(|_| "Could not initialize backup cipher.".to_string())?;
    let sealing = ring::aead::LessSafeKey::new(unbound);
    let nonce = ring::aead::Nonce::assume_unique_for_key(nonce_bytes);
    let mut buf = plain.as_bytes().to_vec();
    sealing
        .seal_in_place_append_tag(nonce, ring::aead::Aad::from(b"foilgw-backup-v1"), &mut buf)
        .map_err(|_| "Could not encrypt backup.".to_string())?;
    Ok(json!({
        "encrypted": true,
        "format": "foilgw-backup-v1",
        "kdf": "argon2id",
        "cipher": "aes-256-gcm",
        "salt": hex_encode(&salt),
        "nonce": hex_encode(&nonce_bytes),
        "ciphertext": hex_encode(&buf)
    }))
}

pub(crate) fn decrypt_backup(envelope: &Value, passphrase: &str) -> Result<Value, String> {
    if passphrase.is_empty() {
        return Err("Enter the passphrase to restore this encrypted backup.".into());
    }
    if envelope["format"].as_str() != Some("foilgw-backup-v1") {
        return Err("Unsupported encrypted backup format.".into());
    }
    let salt = hex_decode(envelope["salt"].as_str().unwrap_or(""))?;
    let nonce_vec = hex_decode(envelope["nonce"].as_str().unwrap_or(""))?;
    if salt.len() != 16 || nonce_vec.len() != 12 {
        return Err("The encrypted backup header is damaged.".into());
    }
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes.copy_from_slice(&nonce_vec);
    let mut key = [0u8; 32];
    argon2::Argon2::default()
        .hash_password_into(passphrase.as_bytes(), &salt, &mut key)
        .map_err(|_| "Could not derive backup decryption key.".to_string())?;
    let unbound = ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, &key)
        .map_err(|_| "Could not initialize backup cipher.".to_string())?;
    let opening = ring::aead::LessSafeKey::new(unbound);
    let nonce = ring::aead::Nonce::assume_unique_for_key(nonce_bytes);
    let mut buf = hex_decode(envelope["ciphertext"].as_str().unwrap_or(""))?;
    let plain = opening
        .open_in_place(nonce, ring::aead::Aad::from(b"foilgw-backup-v1"), &mut buf)
        .map_err(|_| "Wrong passphrase or damaged encrypted backup.".to_string())?;
    serde_json::from_slice(plain).map_err(|_| "The decrypted backup is not valid JSON.".to_string())
}

pub(super) fn restore_value(app: &Arc<App>, raw: Value, user: &str) -> Resp {
    let b = if raw["encrypted"].as_bool() == Some(true) {
        match decrypt_backup(&raw, raw["passphrase"].as_str().unwrap_or("")) {
            Ok(v) => v,
            Err(e) => return bad(e),
        }
    } else if raw["backup"]["encrypted"].as_bool() == Some(true) {
        match decrypt_backup(&raw["backup"], raw["passphrase"].as_str().unwrap_or("")) {
            Ok(v) => v,
            Err(e) => return bad(e),
        }
    } else {
        raw
    };
    let Some(mut pol) = Policy::from_value_migrated(b["policy"].clone()) else { return bad("That file isn't a FoilGateway settings backup.") };
    for n in pol.validate() {
        app.log.note("alert", &format!("Backup from {user}: {n}."));
    }
    let cfg = match b["gateway_conf"].as_str().map(Config::parse) {
        Some(Ok(c)) => Some(c),
        Some(Err(e)) => return bad(format!("The ports part of the backup is broken: {e}")),
        None => None,
    };
    if let Some(c) = &cfg {
        let cur = read_lock(&app.cfg).as_ref().map(|o| o.admin_port);
        if let Some(e) = (cur != Some(c.admin_port)).then(|| port_problem(c.admin_port as u64, cur.unwrap_or(0))).flatten() {
            return bad(format!("The backup's settings port can't be used: {e}"));
        }
    }
    let router = match router_part(&b) {
        Ok(r) => r,
        Err(e) => return bad(e),
    };
    if router.is_some() && crate::router::switch::pending(&app.dir) {
        return bad("A switch between bridge and router is waiting to be kept or undone. Keep or undo it first.");
    }
    let old_mode = read_lock(&app.cfg).as_ref().map(|c| c.mode);
    let old_ports = read_lock(&app.cfg).as_ref().map(|c| (c.wan.clone(), c.lan.clone()));
    let new_ports = cfg.as_ref().map(|c| (c.wan.clone(), c.lan.clone()));
    let r = app.change_with_router(cfg, pol, &format!("settings restored from a backup by {user}"), router.as_ref());
    if let (Ok(_), Some(rc)) = (&r, &router) {
        let now_cfg = read_lock(&app.cfg).clone();
        if let Some(c) = now_cfg.filter(|c| c.mode == crate::config::NetMode::Router && old_mode == Some(c.mode)) {
            if let Err(e) = crate::router::switch::apply(&app.dir, &c.wan, &c.lan, rc) {
                app.undo_now();
                return bad(format!("Couldn't put the backup's router settings in force, so the restore is undone: {e}"));
            }
            let (dns_on, block_v6) = { let p = read_lock(&app.policy); (p.dns_on, p.block_ipv6) };
            crate::router::run::tick(&app.dir, &c.wan, dns_on, block_v6);
        }
    }
    if let Some(p) = r.as_ref().ok().and(app.pending_port()) {
        spawn_listener(app, p);
    }
    if let (true, Some((wan, lan))) = (r.is_ok(), &new_ports) {
        if old_ports.as_ref() != new_ports.as_ref() && crate::bridge::exists() {
            if let Err(e) = crate::bridge::reshape(&app.dir, wan, lan) {
                app.undo_now();
                return bad(format!("Couldn't change the bridge ports, so the restore is undone: {e}"));
            }
        }
    }
    done(r)
}

pub(super) fn router_part(b: &Value) -> Result<Option<crate::router::cfg::RouterCfg>, String> {
    let v = match b.get("router") {
        None | Some(Value::Null) => return Ok(None),
        Some(v) => v.clone(),
    };
    let r: crate::router::cfg::RouterCfg = serde_json::from_value(v).map_err(|e| format!("The router part of the backup is broken: {e}"))?;
    if let Err((f, m)) = crate::router::cfg::check_lan(&r.lan) {
        return Err(format!("The router part of the backup has a bad LAN {f}: {m}"));
    }
    for vl in &r.vlans {
        if let Err((f, m)) = crate::router::cfg::check_lan(&vl.lan) {
            return Err(format!("The router part of the backup has a bad VLAN \"{}\" {f}: {m}", vl.name));
        }
    }
    let mut nets: Vec<(String, std::net::Ipv4Addr, u8)> = vec![("the LAN".into(), r.lan.lan_ip, r.lan.prefix_len)];
    nets.extend(r.vlans.iter().map(|v| (format!("the VLAN \"{}\"", v.name), v.lan.lan_ip, v.lan.prefix_len)));
    if r.vpn.on {
        nets.push(("the VPN".into(), r.vpn.subnet, r.vpn.prefix_len));
    }
    for (i, a) in nets.iter().enumerate() {
        for b in &nets[i + 1..] {
            let m = crate::router::cfg::mask(a.2.min(b.2));
            if u32::from(a.1) & m == u32::from(b.1) & m {
                return Err(format!("The router part of the backup has overlapping networks: {} and {}.", a.0, b.0));
            }
        }
    }
    Ok(Some(r))
}

pub(super) fn storage_view(app: &Arc<App>) -> Value {
    use crate::storage as s;
    let c = read_lock(&app.storage).clone();
    let st = mutex(&app.storage_status).clone();
    let drives = s::drives().unwrap_or_default();
    let item = |d: &s::Drive| json!({ "uuid": s::drive_id(d), "name": if d.model.is_empty() { d.dev.clone() } else { d.model.clone() }, "size": d.size, "fs": d.fstype, "conn": s::conn_text(d), "mounted": !d.mounted_at.is_empty() });
    let here = c.on && !c.uuid.is_empty() && s::mounted(&c.uuid);
    let state = if !c.on { "off" }
        else if st.format.as_deref() == Some("formatting") { "formatting" }
        else if st.format.as_deref() == Some("failed") { "format_failed" }
        else if c.uuid.is_empty() { "choose" }
        else if here { "in_use" } else { "missing" };
    let chosen = st.format_id.clone().filter(|_| st.format.is_some()).unwrap_or(c.uuid.clone());
    let mut drive = drives.iter().find(|d| s::drive_id(d) == chosen).map(item).unwrap_or(json!({ "uuid": chosen, "name": "The chosen drive" }));
    let mut space = Value::Null;
    if here {
        if let (Some(used), Some(size)) = (st.used, st.size) {
            drive["used"] = json!(used);
            drive["free"] = json!(size.saturating_sub(used));
            drive["reserve"] = json!(s::reserve(size));
            drive["size"] = json!(size);
            space = json!(s::space_level(used, size));
        }
    }
    let kept = s::list(&s::backup_dir(here, &app.dir));
    let sc = &c.schedule;
    let next = s::due_at(sc, &kept, now(), app.tz_offset());
    json!({
        "on": c.on, "state": state,
        "drives": drives.iter().map(item).collect::<Vec<_>>(),
        "drive": drive, "space": space,
        "dest": { "logs": if st.logs_on_drive { "drive" } else { "builtin" }, "backups": if here { "drive" } else { "builtin" } },
        "format": { "pct": if st.format.as_deref() == Some("formatting") { json!(st.format_pct) } else { Value::Null }, "error": st.format_error },
        "schedule": { "on": sc.on, "every": sc.every, "days": sc.days, "time": sc.time, "keep": crate::storagejob::keep_of(&c), "next": next },
        "backups": {
            "list": kept.iter().map(|k| json!({ "id": k.name, "at": k.at, "size": k.size, "kind": if k.scheduled { "scheduled" } else { "manual" } })).collect::<Vec<_>>(),
            "running": st.backup_running,
            "last": st.last_at.map(|at| json!({ "at": at, "ok": st.last_ok.unwrap_or(false), "error": st.last_error })),
            "missed": st.missed,
            "restore": st.restore.as_ref().map(|r| json!({ "state": r, "from": st.restore_from, "error": st.restore_error })),
        },
    })
}

pub(super) fn storage_action(app: &Arc<App>, b: Value, user: &str) -> Resp {
    use crate::storage as s;
    let save = |c: s::StorageCfg| -> Resp {
        if let Err(e) = s::save(&app.dir, &c) { return bad(e); }
        *write_lock(&app.storage) = c;
        let a = app.clone();
        std::thread::spawn(move || a.storage_tick(now()));
        ok(json!({ "ok": true }))
    };
    let mut c = read_lock(&app.storage).clone();
    let id = b["uuid"].as_str().unwrap_or("").to_string();
    let find = || s::drives().unwrap_or_default().into_iter().find(|d| s::drive_id(d) == id);
    match b["action"].as_str().unwrap_or("") {
        "on" => { c.on = true; app.log.note("change", &format!("External storage turned on by {user}.")); save(c) }
        "off" => {
            c.on = false;
            let mut st = mutex(&app.storage_status);
            st.format = None; st.format_error = None; st.format_id = None;
            drop(st);
            app.log.note("change", &format!("External storage turned off by {user}."));
            save(c)
        }
        "choose" => {
            if c.logs_moved { return bad("Stop using the current drive first, so its logs come back."); }
            c.uuid.clear();
            let mut st = mutex(&app.storage_status);
            st.format = None; st.format_error = None; st.format_id = None;
            drop(st);
            save(c)
        }
        "use" => match find() {
            Some(d) if d.fstype == "ext4" && !d.uuid.is_empty() => {
                if !d.mounted_at.is_empty() && d.mounted_at != s::MOUNT { return bad(format!("That drive is in use at {}.", d.mounted_at)); }
                c.uuid = d.uuid; c.logs_moved = false;
                app.log.note("change", &format!("{user} picked {} for logs and backups.", d.dev));
                save(c)
            }
            Some(_) => bad("That drive has to be erased and formatted first."),
            None => bad("That drive isn't attached any more."),
        },
        "format" => {
            if c.logs_moved { return bad("Stop using the current drive first."); }
            let Some(d) = find() else { return bad("That drive isn't attached any more.") };
            app.format_drive(d, user.to_string());
            ok(json!({ "ok": true }))
        }
        "schedule" => {
            let mut sc = c.schedule.clone();
            if let Some(on) = b["on"].as_bool() { sc.on = on; }
            if let Some(e) = b["every"].as_str() { sc.every = e.into(); }
            if let Some(d) = b["days"].as_array() { sc.days = d.iter().filter_map(|x| x.as_u64()).map(|x| u32::try_from(x).unwrap_or(u32::MAX)).collect(); }
            if let Some(t) = b["time"].as_str() { sc.time = t.into(); }
            if let Some(k) = b.get("keep").filter(|k| !k.is_null()) {
                match k.as_u64() { Some(k) if (1..=365).contains(&k) => c.keep = k as u32, _ => return bad("Keep between 1 and 365 backups.") }
            }
            if let Err(e) = sc.check() { return bad(e); }
            c.schedule = sc;
            app.log.note("change", &format!("Backup schedule changed by {user}."));
            let keep = crate::storagejob::keep_of(&c);
            let r = save(c.clone());
            if r.status == 200 {
                let here = c.on && !c.uuid.is_empty() && s::mounted(&c.uuid);
                let gone = s::prune_dir(&s::backup_dir(here, &app.dir), keep);
                if gone > 0 {
                    app.log.note("change", &format!("{gone} older backup{} removed by {user} to keep the newest {keep}.", if gone == 1 { "" } else { "s" }));
                }
            }
            r
        }
        "delete" => {
            let here = c.on && !c.uuid.is_empty() && s::mounted(&c.uuid);
            let name = b["id"].as_str().unwrap_or("").to_string();
            if !kept_name_ok(&name) { return bad("No such backup."); }
            let p = s::backup_dir(here, &app.dir).join(&name);
            if !p.is_file() { return bad("That backup isn't there any more."); }
            if let Err(e) = std::fs::remove_file(&p) { return bad(format!("That backup couldn't be removed: {e}")); }
            app.log.note("change", &format!("Backup {name} removed by {user}."));
            ok(json!({ "ok": true }))
        }
        "backup_now" => { app.backup_now(); ok(json!({ "ok": true })) }
        "restore" => {
            let here = c.on && !c.uuid.is_empty() && s::mounted(&c.uuid);
            let name = b["id"].as_str().unwrap_or("").to_string();
            if s::parse_name(&name).is_none() || name.contains('/') { return bad("No such backup."); }
            let from = s::parse_name(&name).map(|x| x.0);
            {
                let mut st = mutex(&app.storage_status);
                st.restore = Some("running".into()); st.restore_from = from; st.restore_error = None;
            }
            let r = std::fs::read_to_string(s::backup_dir(here, &app.dir).join(&name)).map_err(|_| "That backup isn't there any more.".to_string())
                .and_then(|t| serde_json::from_str::<Value>(&t).map_err(|_| "That backup file is damaged.".to_string()))
                .and_then(|v| { let r = restore_value(app, v, user); if r.status == 200 { Ok(()) } else { Err(serde_json::from_slice::<Value>(&r.body).ok().and_then(|v| v["error"].as_str().map(String::from)).unwrap_or("The restore didn't work.".into())) } });
            let mut st = mutex(&app.storage_status);
            match r {
                Ok(()) => st.restore = Some("done".into()),
                Err(e) => { st.restore = Some("failed".into()); st.restore_error = Some(e); }
            }
            ok(json!({ "ok": true }))
        }
        "restore_clear" => {
            let mut st = mutex(&app.storage_status);
            st.restore = None; st.restore_error = None; st.restore_from = None;
            ok(json!({ "ok": true }))
        }
        _ => bad("Unknown storage action."),
    }
}

pub(super) fn done(r: Result<u64, String>) -> Resp {
    match r {
        Ok(secs) => ok(json!({ "pending": secs > 0, "secs": secs })),
        Err(e) => bad(e),
    }
}


pub(super) fn snapshots_restore_post(app: &Arc<App>, b: Value, user: &str) -> Resp {
    let id = s(&b, "id");
    if !crate::snapshots::valid_id(&id) {
        return bad("Invalid snapshot id.");
    }
    let backup = match crate::snapshots::load(&app.dir, &id) {
        Ok(v) => v,
        Err(e) => return bad(e),
    };
    let _ = crate::snapshots::save(&app.dir, &format!("pre-restore before {id}"), &app.backup_json());
    restore_value(app, backup, user)
}

fn kept_name_ok(name: &str) -> bool {
    crate::storage::parse_name(name).is_some() && !name.contains('/') && !name.contains("..")
}

pub(super) fn storage_backup_get(app: &Arc<App>, req: &Req) -> Resp {
    use crate::storage as s;
    let name = qs(req, "id");
    if !kept_name_ok(&name) { return bad("No such backup."); }
    let c = read_lock(&app.storage).clone();
    let here = c.on && !c.uuid.is_empty() && s::mounted(&c.uuid);
    let Ok(bytes) = std::fs::read(s::backup_dir(here, &app.dir).join(&name)) else { return bad("That backup isn't there any more.") };
    let mut r = resp(200, "application/json", bytes);
    r.extra.push(format!("Content-Disposition: attachment; filename=\"{name}\""));
    r
}
