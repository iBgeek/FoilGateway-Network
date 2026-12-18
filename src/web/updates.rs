use super::*;

pub(super) fn speed_test_change(app:&Arc<App>,req:&Req,user:&str)->Resp {
    if !app.auth.who(user).is_some_and(|w|w.can("speed_run")) {return resp(403,"application/json",json!({"error":"This user isn't allowed to run or cancel a speed test."}).to_string());}
    match s(&body(req),"action").as_str() {
        "run"=>match app.speed_test.start(){Ok(())=>ok(json!(app.speed_test.snapshot())),Err(e)=>resp(409,"application/json",json!({"error":e}).to_string())},
        "cancel"=>{app.speed_test.cancel();ok(json!(app.speed_test.snapshot()))},
        _=>bad("Unknown speed-test action."),
    }
}

pub(super) fn supervised() -> bool {
    std::env::var_os("INVOCATION_ID").is_some() || std::env::var("FOILGW_SUPERVISED").as_deref() == Ok("1")
}

pub(super) fn updates_status(app: &Arc<App>) -> Resp {
    ok(crate::updater::status_json(&app.dir))
}

pub(super) fn updates_check(app: &Arc<App>, user: &str) -> Resp {
    if !app.auth.who(user).is_some_and(|w| w.can("updates_check")) {
        return resp(403, "application/json", json!({"error": "This user isn't allowed to check for updates."}).to_string());
    }
    match crate::updater::check_now(&app.dir) {
        Ok(s) => {
            app.log.note("setting", &format!("{user} checked for updates (latest {}).", s.latest));
            ok(crate::updater::status_json(&app.dir))
        }
        Err(e) => {
            let mut st = crate::updater::status_json(&app.dir);
            if let Some(obj) = st.as_object_mut() {
                obj.insert("error".into(), json!(e));
            }
            bad(&e)
        }
    }
}

pub(super) fn updates_install(app: &Arc<App>, user: &str) -> Resp {
    if !app.auth.names().iter().any(|(n, r)| n == user && r == "admin") {
        return resp(403, "application/json", json!({"error": "Only an admin can install updates."}).to_string());
    }
    if mutex(&app.pending).is_some() {
        return bad("A change is waiting to be kept. Keep it or let it go back first.");
    }
    if !supervised() {
        return bad("Nothing would start FoilGateway again here (it isn't running as its service), so nothing was changed.");
    }
    if crate::updater::progress_json()["busy"].as_bool() == Some(true) {
        return bad("An update is already in progress.");
    }
    let _ = read_lock(&app.policy).save(&app.policy_path());
    let app = app.clone();
    let user = user.to_string();
    std::thread::spawn(move || {
        match crate::updater::install(&app.dir) {
            Ok(m) => {
                app.log.note("setting", &format!("{user} installed an update: {m}"));
                eprintln!("foilgw: {m}");
                std::thread::sleep(std::time::Duration::from_millis(500));
                std::process::exit(0);
            }
            Err(e) => {
                app.log.note("alert", &format!("Update install failed: {e}"));
            }
        }
    });
    ok(json!({"started": true}))
}

pub(super) fn updates_ack(app: &Arc<App>) -> Resp {
    let cleared = crate::updater::signed_in_after_update(&app.dir).unwrap_or(false);
    ok(json!({"cleared": cleared}))
}

pub(super) fn restart(app: &Arc<App>, user: &str) -> Resp {
    if !app.auth.names().iter().any(|(n, r)| n == user && r == "admin") {
        return resp(403, "application/json", json!({"error": "Only an admin can restart the gateway."}).to_string());
    }
    if mutex(&app.pending).is_some() {
        return bad("A change is waiting to be kept. Keep it or let it go back first.");
    }
    if !supervised() {
        return bad("Nothing would start FoilGateway again here (it isn't running as its service), so it wasn't stopped.");
    }
    app.log.note("setting", &format!("{user} restarted FoilGateway."));
    let app = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(800));
        let _ = read_lock(&app.policy).save(&app.policy_path());
        eprintln!("foilgw: restart asked for from the settings page");
        std::process::exit(0);
    });
    ok(json!({"restarting": true}))
}

pub(super) fn rollback_version(app: &Arc<App>, user: &str) -> Resp {
    if !app.auth.names().iter().any(|(n, r)| n == user && r == "admin") {
        return resp(403, "application/json", json!({"error": "Only an admin can go back to the previous version."}).to_string());
    }
    let Some(prev) = crate::release::previous() else {
        return bad("No previous version is kept, so there's nothing to go back to.");
    };
    if mutex(&app.pending).is_some() {
        return bad("A change is waiting to be kept. Keep it or let it go back first.");
    }
    if !supervised() {
        return bad("Nothing would start FoilGateway again here (it isn't running as its service), so nothing was changed.");
    }
    let slot = match crate::updater::begin_rollback() { Ok(s) => s, Err(e) => return bad(&e) };
    let _ = read_lock(&app.policy).save(&app.policy_path());
    let _ = crate::updater::ack_pending(&app.dir);
    let (tx, rx) = std::sync::mpsc::channel();
    let app2 = app.clone();
    std::thread::spawn(move || {
        let _slot = slot;
        let _hold = write_lock(&app2.policy);
        match crate::release::rollback() {
            Ok(m) => {
                eprintln!("foilgw: {m}");
                app2.log.note("setting", &m);
                let _ = tx.send(Ok(()));
                std::thread::sleep(std::time::Duration::from_millis(800));
                std::process::exit(0);
            }
            Err(e) => {
                drop(_hold);
                let _ = tx.send(Err(e));
            }
        }
    });
    match rx.recv().unwrap_or_else(|_| Err("the swap stopped unexpectedly".into())) {
        Ok(()) => {
            app.log.note("setting", &format!("{user} went back to FoilGateway {}.", prev.version));
            ok(json!({"restarting": true, "to": prev.version}))
        }
        Err(e) => {
            app.log.note("alert", &format!("Going back to the previous version failed: {e}. Nothing was restarted."));
            bad(format!("Going back to the previous version failed: {e}. Nothing was restarted."))
        }
    }
}

pub(super) fn choice_name(c: &str) -> &'static str {
    match c {
        "allow" => "Allow",
        "block_wan" => "Block Incoming",
        "block_lan" => "Block Outgoing",
        "block_both" => "Block Both",
        _ => "Same as Global",
    }
}
