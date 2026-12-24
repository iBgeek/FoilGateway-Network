use rusqlite::{params, Connection};
use serde::Serialize;
use std::sync::Mutex;

pub struct Log {
    db: Mutex<Connection>,
    added: std::sync::atomic::AtomicU32,
}

pub const MAX_ROWS: i64 = 500_000;
const CHECK_EVERY: u32 = 5_000;

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Row {
    pub id: i64,
    pub first: i64,
    pub last: i64,
    pub kind: String,
    pub device: String,
    pub text: String,
    pub count: i64,
    pub handled: bool,
    pub reason: String,
    pub remote: String,
    pub dir: String,
    pub ports: String,
    pub domain: String,
    pub outcome: String,
}

#[derive(Clone, Debug, Default, Serialize, PartialEq)]
pub struct TelemetryRow {
    pub last: i64,
    pub first: i64,
    pub device: String,
    pub domain: String,
    pub remote: String,
    pub ports: String,
    pub count: i64,
    pub dir: String,
}

#[derive(Clone, Debug, Default, Serialize, PartialEq)]
pub struct Meta {
    pub reason: String,
    pub remote: String,
    pub proto: String,
    pub port: u16,
    pub dir: String,
    pub domain: String,
    pub outcome: String,
}

pub fn port_item(proto: &str, port: u16) -> String {
    if port == 0 { proto.to_string() } else { format!("{proto} {port}") }
}

pub fn port_list(s: &str) -> Vec<(String, u16)> {
    s.split(',').filter(|x| !x.is_empty()).map(|x| match x.split_once(' ') {
        Some((p, n)) => (p.to_string(), n.parse().unwrap_or(0)),
        None => (x.to_string(), 0),
    }).collect()
}

pub const MAX_PORTS: usize = 16;

fn add_port(list: &str, item: &str) -> Option<String> {
    let have: Vec<&str> = list.split(',').filter(|x| !x.is_empty()).collect();
    if have.contains(&item) || have.len() >= MAX_PORTS {
        return None;
    }
    Some(if list.is_empty() { item.to_string() } else { format!("{list},{item}") })
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct AuditRow {
    pub device: String,
    #[serde(flatten)]
    pub meta: Meta,
    pub count: i64,
    pub first: i64,
    pub last: i64,
    pub text: String,
    pub ports: String,
}

pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn quiet_exists(db: &Connection, device: &str, remote: &str, proto: &str, port: u16, dir: &str, extra: &str) -> bool {
    db.query_row(
        "SELECT 1 FROM quiet WHERE device=?1 AND remote=?2 AND proto=?3 AND port=?4 AND dir=?5 AND extra=?6",
        params![device, remote, proto, port, dir, extra],
        |_| Ok(()),
    )
    .is_ok()
}

fn quiet_exists_tx(tx: &rusqlite::Transaction, device: &str, remote: &str, proto: &str, port: u16, dir: &str, extra: &str) -> bool {
    quiet_exists(tx, device, remote, proto, port, dir, extra)
}

fn silence_put(db: &Connection, device: &str, remote: &str, proto: &str, port: u16, dir: &str, extra: &str) {
    if remote.is_empty() && extra.is_empty() {
        return;
    }
    let _ = db.execute(
        "INSERT OR IGNORE INTO quiet (device, remote, proto, port, dir, extra, at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![device, remote, proto, port, dir, extra, now()],
    );
}

fn auth_from_row(row: &Row) -> Option<(String, String)> {
    if row.reason == "auth" && !row.remote.is_empty() {
        return Some((row.domain.clone(), row.remote.clone()));
    }
    auth_from_text(&row.text)
}

fn auth_from_text(text: &str) -> Option<(String, String)> {
    if let Some(rest) = text.strip_prefix("Failed sign-in for ") {
        if let Some((user, ip)) = rest.rsplit_once(" from ") {
            let ip = ip.trim().trim_end_matches('.').to_string();
            if !ip.is_empty() {
                return Some((user.to_string(), ip));
            }
        }
    }
    if let Some(rest) = text.strip_prefix("A wrong API key was used from ") {
        let ip = rest.trim().trim_end_matches('.').to_string();
        if !ip.is_empty() {
            return Some((String::new(), ip));
        }
    }
    None
}

fn row_quiet_keys(row: &Row) -> Vec<(String, String, String, u16, String, String)> {
    if let Some((user, ip)) = auth_from_row(row) {
        return vec![(String::new(), ip, String::new(), 0, String::new(), user)];
    }
    if row.remote.is_empty() {
        return vec![];
    }
    let ports = port_list(&row.ports);
    if ports.is_empty() {
        return vec![];
    }
    ports
        .into_iter()
        .map(|(proto, port)| (row.device.clone(), row.remote.clone(), proto, port, row.dir.clone(), String::new()))
        .collect()
}

fn silence_row(db: &Connection, row: &Row) {
    for (device, remote, proto, port, dir, extra) in row_quiet_keys(row) {
        silence_put(db, &device, &remote, &proto, port, &dir, &extra);
    }
}

fn quiet_phrases(row: &Row) -> Vec<String> {
    row_quiet_keys(row)
        .into_iter()
        .map(|(device, remote, proto, port, dir, extra)| {
            if !extra.is_empty() || (device.is_empty() && port == 0) {
                if extra.is_empty() {
                    format!("sign-ins from {remote}")
                } else {
                    format!("sign-ins for {extra} from {remote}")
                }
            } else {
                let who = if device.is_empty() { "a device".into() } else { device };
                let port_s = if port == 0 { proto } else { format!("{proto} {port}") };
                let way = if dir.is_empty() { String::new() } else { format!(" {dir}") };
                format!("{who} to {remote} on {port_s}{way}")
            }
        })
        .collect()
}

const ROW_COLS: &str = "id, first, last, kind, device, text, count, handled, COALESCE(reason, ''), COALESCE(remote, ''), COALESCE(dir, ''), CASE WHEN COALESCE(ports,'') != '' THEN ports WHEN port > 0 THEN proto || ' ' || port ELSE COALESCE(proto, '') END, COALESCE(domain, ''), COALESCE(outcome,'unknown')";

fn row(r: &rusqlite::Row) -> rusqlite::Result<Row> {
    Ok(Row {
        id: r.get(0)?,
        first: r.get(1)?,
        last: r.get(2)?,
        kind: r.get(3)?,
        device: r.get(4)?,
        text: r.get(5)?,
        count: r.get(6)?,
        handled: r.get::<_, i64>(7)? != 0,
        reason: r.get(8)?,
        remote: r.get(9)?,
        dir: r.get(10)?,
        ports: r.get(11)?,
        domain: r.get(12)?,
        outcome: r.get(13)?,
    })
}

fn get_row(db: &Connection, id: i64) -> Option<Row> {
    db.query_row(&format!("SELECT {ROW_COLS} FROM events WHERE id = ?1"), params![id], row).ok()
}

impl Log {
    pub fn switch_to(&self, path: &str, copy: bool) -> Result<(), String> {
        let g = self.db();
        if copy && !std::path::Path::new(path).exists() {
            g.execute("VACUUM INTO ?1", [path]).map_err(|e| format!("copying the log: {e}"))?;
        }
        drop(g);
        let fresh = Log::open(path)?;
        let new = fresh.db.into_inner().unwrap_or_else(|e| e.into_inner());
        *self.db() = new;
        Ok(())
    }

    pub fn db_count_text(&self, text: &str) -> i64 {
        let g = self.db();
        let cols: Vec<String> = g.prepare("PRAGMA table_info(events)").and_then(|mut st| st.query_map([], |r| r.get::<_, String>(1)).map(|m| m.flatten().collect())).unwrap_or_default();
        let c = ["text", "detail", "msg"].into_iter().find(|c| cols.iter().any(|x| x == c)).unwrap_or("text");
        g.query_row(&format!("SELECT COUNT(*) FROM events WHERE \"{c}\" LIKE ?1"), [format!("%{text}%")], |r| r.get(0)).unwrap_or(-1)
    }

    pub fn merge_from(&self, path: &str, since: i64) -> Result<u64, String> {
        let g = self.db();
        g.execute("ATTACH DATABASE ?1 AS other", [path]).map_err(|e| e.to_string())?;
        let r = (|| {
            let mut n = 0u64;
            let tables: Vec<String> = g.prepare("SELECT name FROM other.sqlite_master WHERE type='table'").and_then(|mut st| st.query_map([], |r| r.get(0)).map(|m| m.flatten().collect())).map_err(|e| e.to_string())?;
            for t in tables {
                let cols: Vec<String> = g.prepare(&format!("PRAGMA main.table_info({t})")).and_then(|mut st| st.query_map([], |r| Ok((r.get::<_, String>(1)?, r.get::<_, i64>(5)?))).map(|m| m.flatten().filter(|(c, pk)| !(*pk == 1 && c == "id")).map(|(c, _)| c).collect())).map_err(|e| e.to_string())?;
                if cols.is_empty() { continue; }
                let other: Vec<String> = g.prepare(&format!("PRAGMA other.table_info({t})")).and_then(|mut st| st.query_map([], |r| r.get::<_, String>(1)).map(|m| m.flatten().collect())).map_err(|e| e.to_string())?;
                let cols: Vec<&String> = cols.iter().filter(|c| other.contains(c)).collect();
                let list = cols.iter().map(|c| format!("\"{c}\"")).collect::<Vec<_>>().join(",");
                let when = ["last", "t"].into_iter().find(|w| cols.iter().any(|c| c.as_str() == *w) && (t == "events" || t == "q"));
                let sql = match when {
                    Some(w) => format!("INSERT INTO main.\"{t}\" ({list}) SELECT {list} FROM other.\"{t}\" WHERE \"{w}\" >= ?1"),
                    None => format!("INSERT OR IGNORE INTO main.\"{t}\" ({list}) SELECT {list} FROM other.\"{t}\" WHERE ?1 = ?1"),
                };
                n += g.execute(&sql, [since]).map_err(|e| e.to_string())? as u64;
            }
            Ok::<_, String>(n)
        })();
        let _ = g.execute("DETACH DATABASE other", []);
        r
    }
    pub fn checkpoint(&self) {
        let g = self.db();
        let _ = g.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    }

    pub fn latest_id(&self) -> i64 {
        let g = self.db();
        g.query_row("SELECT COALESCE(MAX(id), 0) FROM events", [], |r| r.get(0)).unwrap_or(0)
    }

    pub fn quick_check(&self) -> Result<String, String> {
        let g = self.db();
        g.query_row("PRAGMA quick_check", [], |r| r.get::<_, String>(0))
            .map_err(|e| format!("capture.db quick_check failed: {e}"))
    }

    pub fn open(path: &str) -> Result<Log, String> {
        let db = Connection::open(path).map_err(|e| format!("can't open the log: {e}"))?;
        db.execute_batch(
            "PRAGMA auto_vacuum=INCREMENTAL;
             PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             PRAGMA wal_autocheckpoint=200;
             PRAGMA journal_size_limit=1048576;
             CREATE TABLE IF NOT EXISTS events (
               id INTEGER PRIMARY KEY, first INTEGER, last INTEGER, day TEXT,
               kind TEXT, device TEXT, text TEXT, key TEXT, count INTEGER, handled INTEGER DEFAULT 0);
             CREATE INDEX IF NOT EXISTS ev_key ON events(day, key);
             CREATE INDEX IF NOT EXISTS ev_last ON events(last);",
        )
        .map_err(|e| e.to_string())?;
        if path.starts_with(crate::storage::MOUNT) {
            let _ = db.execute_batch("PRAGMA synchronous=FULL;");
        }
        let have: Vec<String> = db
            .prepare("PRAGMA table_info(events)")
            .and_then(|mut st| st.query_map([], |r| r.get::<_, String>(1)).map(|m| m.flatten().collect()))
            .unwrap_or_default();
        for (col, ty) in [("reason", "TEXT DEFAULT ''"), ("remote", "TEXT DEFAULT ''"), ("proto", "TEXT DEFAULT ''"), ("port", "INTEGER DEFAULT 0"), ("dir", "TEXT DEFAULT ''"), ("ports", "TEXT DEFAULT ''"), ("domain", "TEXT DEFAULT ''"), ("outcome", "TEXT DEFAULT 'unknown'")] {
            if !have.iter().any(|c| c == col) {
                db.execute_batch(&format!("ALTER TABLE events ADD COLUMN {col} {ty}")).map_err(|e| e.to_string())?;
            }
        }
        db.execute_batch("CREATE INDEX IF NOT EXISTS ev_kind ON events(kind, handled, last);").map_err(|e| e.to_string())?;
        db.execute_batch("CREATE INDEX IF NOT EXISTS ev_flow ON events(device, remote, kind);").map_err(|e|e.to_string())?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS pattern_support(alert_id INTEGER, port INTEGER, dir TEXT, handled INTEGER DEFAULT 0, PRIMARY KEY(alert_id,port,dir)); UPDATE events SET outcome='dropped' WHERE kind='block' AND outcome IS NOT 'dropped'; UPDATE events SET outcome='audit_allowed' WHERE kind='audit' AND outcome IS NOT 'audit_allowed';").map_err(|e|e.to_string())?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS pattern_flows(alert_id INTEGER, flow TEXT, port INTEGER, dir TEXT, handled INTEGER DEFAULT 0, PRIMARY KEY(alert_id,flow)); CREATE INDEX IF NOT EXISTS pattern_flow_key ON pattern_flows(flow,handled);").map_err(|e|e.to_string())?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS block_tally(day INTEGER PRIMARY KEY, n INTEGER, last INTEGER);").map_err(|e|e.to_string())?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS quiet (
               device TEXT NOT NULL,
               remote TEXT NOT NULL,
               proto TEXT NOT NULL,
               port INTEGER NOT NULL,
               dir TEXT NOT NULL,
               extra TEXT NOT NULL,
               at INTEGER NOT NULL,
               PRIMARY KEY (device, remote, proto, port, dir, extra)
             );
             CREATE INDEX IF NOT EXISTS quiet_lookup ON quiet(device, remote, proto, port);",
        )
        .map_err(|e| e.to_string())?;
        let log=Log { db: Mutex::new(db), added: Default::default() };log.reconcile_stopped_ports();Ok(log)
    }

    fn reconcile_stopped_ports(&self) {
        let db=self.db();
        let Ok(mut st)=db.prepare("SELECT id, device, text, last FROM events NOT INDEXED WHERE kind='device' AND handled=0 AND COALESCE(reason,'')='' ORDER BY id") else{return};
        let Ok(rows)=st.query_map([],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,i64>(3)?)))else{return};
        for(id,device,text,latest)in rows.flatten() {
            if !text.ends_with("It's on the Ports list."){continue;}
            let Some((remote,rest))=text.split_once(" on the router side tried ")else{continue};
            if remote.parse::<std::net::IpAddr>().is_err(){continue;}
            let mut words=rest.split_whitespace();let proto=words.next().unwrap_or("");let Some(port)=words.next().and_then(|s|s.parse::<u16>().ok())else{continue};
            if !matches!(proto,"tcp"|"udp"){continue;}
            let stopped:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM events WHERE kind='block' AND device=?1 AND remote=?2 AND dir='in' AND first>=?3 AND ((proto=?4 AND port=?5) OR instr(','||COALESCE(ports,'')||',',','||?4||' '||?5||',')>0))",params![device,remote,latest,proto,port],|r|r.get(0)).unwrap_or(false);
            if stopped {let _=db.execute("UPDATE events SET handled=1 WHERE id=?1",params![id]);}
        }
    }

    pub fn telemetry_since(&self, since: i64, limit: i64) -> Vec<TelemetryRow> {
        let conn = self.db();
        let Ok(mut q) = conn.prepare("SELECT last, first, device, COALESCE(domain,''), COALESCE(remote,''), COALESCE(ports,''), count, COALESCE(dir,'') FROM events WHERE kind = 'block' AND reason IN ('telemetry', 'fgw:telemetry') AND last >= ?1 ORDER BY last DESC LIMIT ?2") else { return vec![] };
        q.query_map(params![since, limit], |r| Ok(TelemetryRow { last: r.get(0)?, first: r.get(1)?, device: r.get(2)?, domain: r.get(3)?, remote: r.get(4)?, ports: r.get(5)?, count: r.get(6)?, dir: r.get(7)? }))
            .map(|rows| rows.flatten().collect())
            .unwrap_or_default()
    }

    pub fn add_block(&self, kind: &str, device: &str, text: &str, at: i64, tz_offset: i64, m: &Meta) {
        let day = ((at + tz_offset) / 86400).to_string();
        let by_address = kind == "block" || kind == "audit";
        let key = if by_address { format!("{kind}|{device}|{}|{}|{}", m.reason, m.remote, m.dir) } else { format!("{kind}|{device}|{text}") };
        let item = if by_address { port_item(&m.proto, m.port) } else { String::new() };
        let conn = self.db();
        let Ok(tx) = conn.unchecked_transaction() else { return };
        let db = &*tx;
        let outcome=if kind=="block"{"dropped"}else if kind=="audit"{"audit_allowed"}else{match m.outcome.as_str(){"forwarded"=>"forwarded","audit_allowed"=>"audit_allowed","dropped"=>"dropped",_=>"unknown"}};
        let found: Option<(i64, String, String)> = db.query_row("SELECT id, COALESCE(ports,''), COALESCE(domain,'') FROM events WHERE day = ?1 AND key = ?2", params![day, key], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).ok();
        if let Some((id, ports, domain)) = &found {
            let _ = db.execute("UPDATE events SET count = count + 1, last = ?1 WHERE id = ?2", params![at, id]);
            if let Some(p) = add_port(ports, &item) {
                let _ = db.execute("UPDATE events SET ports = ?1 WHERE id = ?2", params![p, id]);
            }
            if domain.is_empty() && !m.domain.is_empty() {
                let _ = db.execute("UPDATE events SET domain = ?1 WHERE id = ?2", params![m.domain, id]);
            }
        }
        if found.is_none() {
            let _ = db.execute(
                "INSERT INTO events (first, last, day, kind, device, text, key, count, reason, remote, proto, port, dir, ports, domain, outcome) VALUES (?1, ?1, ?2, ?3, ?4, ?5, ?6, 1, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                params![at, day, kind, device, text, key, m.reason, m.remote, m.proto, m.port, m.dir, item, m.domain, outcome],
            );
        } else {
            let _=db.execute("UPDATE events SET outcome=?1 WHERE day=?2 AND key=?3",params![outcome,day,key]);
        }
        if kind=="block" && m.dir=="in" && matches!(m.proto.as_str(),"tcp"|"udp") && m.port>0 {
            let prefix=format!("{} on the router side tried {} {} on %",m.remote,m.proto,m.port);
            let _=db.execute("UPDATE events SET handled=1 WHERE kind='device' AND handled=0 AND device=?1 AND COALESCE(reason,'')='' AND text LIKE ?2 AND last<=?3",params![device,prefix,at]);
        }
        let id = found.as_ref().map(|(id, _, _)| *id).unwrap_or_else(|| db.query_row("SELECT id FROM events WHERE day = ?1 AND key = ?2", params![day, key], |r| r.get(0)).unwrap_or(0));
        let quiet_this = quiet_exists(db, device, &m.remote, &m.proto, m.port, &m.dir, "");
        let all_quiet = match get_row(db, id) {
            Some(row) => {
                let keys = row_quiet_keys(&row);
                !keys.is_empty() && keys.iter().all(|(dev, rem, proto, port, dir, extra)| quiet_exists(db, dev, rem, proto, *port, dir, extra))
            }
            None => quiet_this,
        };
        if all_quiet {
            let _ = db.execute("UPDATE events SET handled = 1 WHERE id = ?1", params![id]);
        } else if found.is_some() && !quiet_this {
            let _ = db.execute("UPDATE events SET handled = 0 WHERE id = ?1 AND kind IN ('audit','alert','block')", params![id]);
        }
        let _ = tx.commit();
        drop(conn);
        if found.is_none() {
            self.added_one();
        }
        if !quiet_this && !(kind == "alert" && outcome == "dropped") && !(kind == "device" && m.reason == "port_observed") {
            crate::notify::event_at(kind, device, text, Some(id));
        }
    }

    pub fn audit_list(&self, since: i64, limit: i64) -> (Vec<AuditRow>, i64) {
        let db = self.db();
        let total: i64 = db.query_row("SELECT COUNT(*) FROM (SELECT 1 FROM events WHERE kind = 'audit' AND handled = 0 AND last >= ?1 GROUP BY device, reason, remote)", params![since], |r| r.get(0)).unwrap_or(0);
        let Ok(mut st) = db.prepare("SELECT device, reason, remote, MAX(dir), SUM(count), MIN(first), MAX(last), MAX(text), GROUP_CONCAT(CASE WHEN COALESCE(ports,'') != '' THEN ports ELSE CASE WHEN port > 0 THEN proto || ' ' || port ELSE proto END END, ','), MAX(COALESCE(domain,'')) FROM events WHERE kind = 'audit' AND handled = 0 AND last >= ?1 GROUP BY device, reason, remote ORDER BY MAX(last) DESC LIMIT ?2") else { return (vec![], 0) };
        let rows = st.query_map(params![since, limit], |r| {
            let mut ports = String::new();
            for p in r.get::<_, Option<String>>(8)?.unwrap_or_default().split(',') {
                if let Some(x) = add_port(&ports, p) {
                    ports = x;
                }
            }
            let first = port_list(&ports).into_iter().next().unwrap_or_default();
            Ok(AuditRow {
                device: r.get(0)?,
                meta: Meta { reason: r.get(1)?, remote: r.get(2)?, proto: first.0, port: first.1, dir: r.get(3)?, domain: r.get(9)?, outcome:"audit_allowed".into() },
                count: r.get(4)?,
                first: r.get(5)?,
                last: r.get(6)?,
                text: r.get(7)?,
                ports,
            })
        });
        (rows.map(|r| r.flatten().collect()).unwrap_or_default(), total)
    }

    pub fn handle_audit(&self, device: &str, remote: &str, proto: &str, port: u16, reasons: &[&str]) -> usize {
        let list = reasons.join(",");
        self.db()
            .execute(
                "UPDATE events SET handled = 1 WHERE kind = 'audit' AND handled = 0 AND device = ?1 AND remote = ?2 AND (?3 = '' OR (proto = ?3 AND port = ?4) OR instr(',' || COALESCE(ports,'') || ',', ',' || ?3 || ' ' || ?4 || ',') > 0) AND instr(',' || ?5 || ',', ',' || reason || ',') > 0",
                params![device, remote, proto, port, list],
            )
            .unwrap_or(0)
    }

    pub fn handle_stopped_alerts(&self, device:&str, m:&Meta) {
        let db=self.db();
        let _=db.execute("UPDATE events SET handled=1 WHERE kind='alert' AND reason NOT IN ('port_sweep','tcp_failure') AND device=?1 AND remote=?2 AND ?2!='' AND proto=?3 AND port=?4 AND dir=?5",params![device,m.remote,m.proto,m.port,m.dir]);
        if m.proto=="tcp" {
            let _ = db.execute("UPDATE pattern_support SET handled=1 WHERE port=?1 AND dir=?2 AND alert_id IN (SELECT id FROM events WHERE device=?3 AND remote=?4)", params![m.port, m.dir, device, m.remote]);
            let _ = db.execute("UPDATE pattern_flows SET handled=1 WHERE port=?1 AND dir=?2 AND alert_id IN (SELECT id FROM events WHERE device=?3 AND remote=?4)", params![m.port, m.dir, device, m.remote]);
            let _=db.execute("UPDATE events SET handled=1 WHERE device=?1 AND remote=?2 AND reason IN ('port_sweep','tcp_failure') AND EXISTS(SELECT 1 FROM pattern_support WHERE alert_id=events.id) AND NOT EXISTS(SELECT 1 FROM pattern_support WHERE alert_id=events.id AND handled=0)",params![device,m.remote]);
        }
    }

    pub fn resolve_tcp(&self, keys:&[String])->Result<(),String> {
        if keys.is_empty(){return Ok(());}
        let mut db=self.db();
        let open:Vec<&String>={let mut st=db.prepare_cached("SELECT 1 FROM pattern_flows WHERE flow=?1 AND handled=0 LIMIT 1").map_err(|e|e.to_string())?;keys.iter().filter(|k|st.exists(params![k]).unwrap_or(true)).collect()};
        if open.is_empty(){return Ok(());}
        let tx=db.transaction().map_err(|e|e.to_string())?;let mut affected=std::collections::HashSet::new();
        for key in open {
            let mut st=tx.prepare_cached("SELECT f.alert_id FROM pattern_flows f JOIN events e ON e.id=f.alert_id WHERE f.flow=?1 AND f.handled=0 AND e.handled=0 AND e.reason='tcp_failure'").map_err(|e|e.to_string())?;
            let rows=st.query_map(params![key],|r|r.get::<_,i64>(0)).map_err(|e|e.to_string())?;
            for id in rows{affected.insert(id.map_err(|e|e.to_string())?);}
            tx.execute("UPDATE pattern_flows SET handled=1 WHERE flow=?1 AND alert_id IN (SELECT id FROM events WHERE reason='tcp_failure' AND handled=0)",params![key]).map_err(|e|e.to_string())?;
        }
        for id in affected {tx.execute("UPDATE events SET handled=1 WHERE id=?1 AND NOT EXISTS(SELECT 1 FROM pattern_flows WHERE alert_id=?1 AND handled=0)",params![id]).map_err(|e|e.to_string())?;}
        tx.commit().map_err(|e|e.to_string())?;Ok(())
    }

    pub fn handle_resolved_alerts(&self, device: &str, remote: &str) {
        let _ = self.db().execute("UPDATE events SET handled = 1 WHERE kind = 'alert' AND device = ?1 AND ?2 != '' AND (remote = ?2 OR (COALESCE(remote,'') = '' AND instr(text, ?3) > 0))", params![device, remote, format!(" {remote}, which is on a threat list.")]);
    }

    pub fn pattern(&self, a: &crate::detection::Alert, at: i64, text: &str) -> Result<bool,String> {
        let ports = a.ports.iter().map(|p| format!("tcp {p}")).collect::<Vec<_>>().join(",");
        let dir = if a.outbound { "out" } else { "in" };
        let port = if a.ports.len() == 1 { a.ports[0] } else { 0 };
        let mut db = self.db();
        let tx=db.transaction().map_err(|e|e.to_string())?;
        let recent: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM events WHERE kind='alert' AND device=?1 AND remote=?2 AND reason=?3 AND dir=?4 AND port=?5 AND last>?6 AND last<=?7)", params![a.mac, a.remote, a.reason, dir, port, at.saturating_sub(if a.reason == "possible_scan" { 3600 } else { 300 }), at], |r| r.get(0)).map_err(|e|e.to_string())?;
        if recent { return Ok(false) }
        let key = format!("pattern|{}|{}|{}|{dir}|{port}|{at}", a.mac, a.remote, a.reason);
        tx.execute("INSERT INTO events(first,last,day,kind,device,text,key,count,reason,remote,proto,port,dir,ports,outcome) VALUES(?1,?1,?2,'alert',?3,?4,?5,?6,?7,?8,'tcp',?9,?10,?11,?12)", params![at, (at/86400).to_string(), a.mac, text, key, a.count as i64, a.reason, a.remote, port, dir, ports, if a.audit { "audit_allowed" } else { "forwarded" }]).map_err(|e|e.to_string())?;
        let id = tx.last_insert_rowid();
        for port in &a.ports {
            tx.execute("INSERT INTO pattern_support(alert_id,port,dir) VALUES(?1,?2,?3)", params![id, port, dir]).map_err(|e|e.to_string())?;
        }
        for signal in &a.support {
            tx.execute("INSERT OR IGNORE INTO pattern_flows(alert_id,flow,port,dir) VALUES(?1,?2,?3,?4)",params![id,signal.key(),signal.dport,dir]).map_err(|e|e.to_string())?;
        }
        let quiet_all = if a.ports.is_empty() {
            quiet_exists_tx(&tx, &a.mac, &a.remote, "tcp", port, dir, "")
        } else {
            a.ports.iter().all(|p| quiet_exists_tx(&tx, &a.mac, &a.remote, "tcp", *p, dir, ""))
        };
        if quiet_all {
            tx.execute("UPDATE events SET handled = 1 WHERE id = ?1", params![id]).map_err(|e|e.to_string())?;
        }
        tx.commit().map_err(|e|e.to_string())?;
        drop(db);
        if !quiet_all {
            crate::notify::event_at("alert", &a.mac, text, Some(id));
        }
        Ok(true)
    }

    pub fn handle_id(&self, id: i64) -> usize {
        self.handle_ids(&[id])
    }

    pub fn are_alerts(&self, ids: &[i64]) -> bool {
        self.ids_are(ids, "('alert', 'device')")
    }

    pub fn can_handle(&self, ids: &[i64]) -> bool {
        self.ids_are(ids, "('alert', 'device', 'block', 'audit')")
    }

    fn ids_are(&self, ids: &[i64], kinds: &str) -> bool {
        let db = self.db();
        let Ok(mut st) = db.prepare(&format!("SELECT 1 FROM events WHERE id = ?1 AND kind IN {kinds}")) else { return false };
        !ids.is_empty() && ids.iter().all(|id| st.exists(params![id]).unwrap_or(false))
    }

    pub fn handle_ids(&self, ids: &[i64]) -> usize {
        let mut db = self.db();
        let Ok(tx) = db.transaction() else { return 0 };
        let mut n = 0;
        if let Ok(mut st) = tx.prepare("UPDATE events SET handled = 1 WHERE id = ?1 AND handled = 0 AND kind IN ('alert', 'device', 'block', 'audit')") {
            for id in ids {
                n += st.execute(params![id]).unwrap_or(0);
            }
        }
        for id in ids {
            if let Some(row) = get_row(&tx, *id) {
                silence_row(&tx, &row);
            }
        }
        if tx.commit().is_err() {
            return 0;
        }
        n
    }

    pub fn quiet_notes(&self, ids: &[i64]) -> Vec<String> {
        let db = self.db();
        let mut out = Vec::new();
        for id in ids {
            if let Some(row) = get_row(&db, *id) {
                out.extend(quiet_phrases(&row));
            }
        }
        out
    }

    pub fn row_is_quiet(&self, row: &Row) -> bool {
        let db = self.db();
        row_quiet_keys(row).into_iter().any(|(device, remote, proto, port, dir, extra)| quiet_exists(&db, &device, &remote, &proto, port, &dir, &extra))
    }

    pub fn hear_again(&self, id: i64) -> bool {
        let mut db = self.db();
        let Ok(tx) = db.transaction() else { return false };
        let Some(row) = get_row(&tx, id) else { return false };
        for (device, remote, proto, port, dir, extra) in row_quiet_keys(&row) {
            let _ = tx.execute("DELETE FROM quiet WHERE device=?1 AND remote=?2 AND proto=?3 AND port=?4 AND dir=?5 AND extra=?6", params![device, remote, proto, port, dir, extra]);
        }
        let n = tx.execute("UPDATE events SET handled = 0 WHERE id = ?1 AND kind IN ('alert', 'device', 'block', 'audit')", params![id]).unwrap_or(0);
        tx.commit().is_ok() && (n > 0 || !row_quiet_keys(&row).is_empty())
    }

    pub fn handle_surge(&self, device: &str) {
        let _ = self.db().execute("UPDATE events SET handled = 1 WHERE device = ?1 AND kind = 'alert' AND reason = 'surge'", params![device]);
    }

    pub fn clear_quiet_device(&self, device: &str) -> usize {
        if device.is_empty() {
            return 0;
        }
        self.db().execute("DELETE FROM quiet WHERE device = ?1", params![device]).unwrap_or(0)
    }

    pub fn clear_quiet_tuple(&self, device: &str, remote: &str, proto: &str, port: u16) -> usize {
        if remote.is_empty() {
            return 0;
        }
        let db = self.db();
        if proto.is_empty() || port == 0 {
            db.execute("DELETE FROM quiet WHERE device = ?1 AND remote = ?2", params![device, remote]).unwrap_or(0)
        } else {
            db.execute("DELETE FROM quiet WHERE device = ?1 AND remote = ?2 AND proto = ?3 AND port = ?4", params![device, remote, proto, port]).unwrap_or(0)
        }
    }

    pub fn clear_quiet_remote(&self, remote: &str) -> usize {
        if remote.is_empty() {
            return 0;
        }
        self.db().execute("DELETE FROM quiet WHERE remote = ?1", params![remote]).unwrap_or(0)
    }

    pub fn auth_locked(&self, ip: &str) {
        if ip.is_empty() {
            return;
        }
        let at = now();
        let day = (at / 86400).to_string();
        let key = format!("alert||auth||{ip}|locked");
        let db = self.db();
        let bumped = db.execute("UPDATE events SET count = count + 1, last = ?1 WHERE day = ?2 AND key = ?3", params![at, day, key]).unwrap_or(0);
        if bumped > 0 {
            return;
        }
        let text = format!("Sign-in tries from {ip} were refused: too many wrong tries, so that address is locked out for a while.");
        let _ = db.execute(
            "INSERT INTO events (first, last, day, kind, device, text, key, count, reason, remote, domain) VALUES (?1, ?1, ?2, 'alert', '', ?3, ?4, 1, 'auth', ?5, '')",
            params![at, day, text, key, ip],
        );
        let id: i64 = db.query_row("SELECT id FROM events WHERE day = ?1 AND key = ?2", params![day, key], |r| r.get(0)).unwrap_or(0);
        let quiet = quiet_exists(&db, "", ip, "", 0, "", "");
        if quiet {
            let _ = db.execute("UPDATE events SET handled = 1 WHERE id = ?1", params![id]);
        }
        drop(db);
        if !quiet {
            crate::notify::event_at("alert", "", &text, (id > 0).then_some(id));
        }
    }

    pub fn auth_alert(&self, user: &str, ip: &str, text: &str) {
        if ip.is_empty() {
            self.note("alert", text);
            return;
        }
        let at = now();
        let day = (at / 86400).to_string();
        let key = format!("alert||auth|{user}|{ip}");
        let db = self.db();
        let bumped = db.execute("UPDATE events SET count = count + 1, last = ?1, text = ?2 WHERE day = ?3 AND key = ?4", params![at, text, day, key]).unwrap_or(0);
        if bumped == 0 {
            let _ = db.execute(
                "INSERT INTO events (first, last, day, kind, device, text, key, count, reason, remote, domain) VALUES (?1, ?1, ?2, 'alert', '', ?3, ?4, 1, 'auth', ?5, ?6)",
                params![at, day, text, key, ip, user],
            );
        }
        let id: i64 = db.query_row("SELECT id FROM events WHERE day = ?1 AND key = ?2", params![day, key], |r| r.get(0)).unwrap_or(0);
        let quiet = quiet_exists(&db, "", ip, "", 0, "", user);
        if quiet {
            let _ = db.execute("UPDATE events SET handled = 1 WHERE id = ?1", params![id]);
        } else if bumped > 0 {
            let _ = db.execute("UPDATE events SET handled = 0 WHERE id = ?1", params![id]);
        }
        drop(db);
        if bumped == 0 {
            self.added_one();
        }
        if !quiet {
            crate::notify::event_at("alert", "", text, (id > 0).then_some(id));
        }
    }

    fn db(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn add(&self, kind: &str, device: &str, text: &str, at: i64, tz_offset: i64) {
        let day = ((at + tz_offset) / 86400).to_string();
        let key = format!("{kind}|{device}|{text}");
        let db = self.db();
        let bumped = db
            .execute("UPDATE events SET count = count + 1, last = ?1 WHERE day = ?2 AND key = ?3", params![at, day, key])
            .unwrap_or(0);
        if bumped == 0 {
            let _ = db.execute(
                "INSERT INTO events (first, last, day, kind, device, text, key, count) VALUES (?1, ?1, ?2, ?3, ?4, ?5, ?6, 1)",
                params![at, day, kind, device, text, key],
            );
        }
        let id: i64 = db.query_row("SELECT id FROM events WHERE day = ?1 AND key = ?2", params![day, key], |r| r.get(0)).unwrap_or(0);
        drop(db);
        if bumped == 0 {
            self.added_one();
        }
        crate::notify::event_at(kind, device, text, (id > 0).then_some(id));
    }

    pub fn note(&self, kind: &str, text: &str) {
        self.add(kind, "", text, now(), 0);
    }

    pub fn refused(&self, text: &str) {
        let at = now();
        let day = (at / 86400).to_string();
        let key = format!("alert||{text}");
        let db = self.db();
        let bumped = db.execute("UPDATE events SET count = count + 1, last = ?1 WHERE day = ?2 AND key = ?3", params![at, day, key]).unwrap_or(0);
        if bumped == 0 {
            let _ = db.execute(
                "INSERT INTO events (first, last, day, kind, device, text, key, count, reason) VALUES (?1, ?1, ?2, 'alert', '', ?3, ?4, 1, 'refused')",
                params![at, day, text, key],
            );
        }
    }

    pub fn refused_summary(&self, id: Option<i64>, text: &str) -> i64 {
        let at = now();
        let db = self.db();
        if let Some(id) = id {
            if db.execute("UPDATE events SET text = ?1, last = ?2 WHERE id = ?3", params![text, at, id]).unwrap_or(0) == 1 {
                return id;
            }
        }
        let day = (at / 86400).to_string();
        let key = format!("alert||refused|{at}|{text}");
        let _ = db.execute(
            "INSERT INTO events (first, last, day, kind, device, text, key, count) VALUES (?1, ?1, ?2, 'alert', '', ?3, ?4, 1)",
            params![at, day, text, key],
        );
        let id: i64 = db.query_row("SELECT id FROM events WHERE day = ?1 AND key = ?2", params![day, key], |r| r.get(0)).unwrap_or(0);
        drop(db);
        crate::notify::event_at("alert", "", text, (id > 0).then_some(id));
        id
    }

    pub fn rows(&self, kind: &str, search: &str, since: i64, limit: i64) -> Vec<Row> {
        self.page(kind, search, since, i64::MAX, "new", 0, limit).0
    }

    #[allow(clippy::too_many_arguments)]
    pub fn page(&self, kind: &str, search: &str, since: i64, until: i64, sort: &str, offset: i64, limit: i64) -> (Vec<Row>, i64) {
        let db = self.db();
        let like = format!("%{search}%");
        const COUNT_SQL: &str = "SELECT COUNT(*) FROM events WHERE ((?1 = 'look' AND kind IN ('alert','device') AND handled = 0 AND COALESCE(reason,'') NOT IN ('surge', 'refused') AND COALESCE(outcome,'unknown') != 'dropped' AND NOT (kind = 'device' AND COALESCE(reason,'') = 'port_observed')) OR (?1 = 'alert' AND kind = 'alert' AND handled = 0 AND COALESCE(reason,'') != 'surge' AND COALESCE(outcome,'unknown') != 'dropped' AND NOT (kind = 'device' AND COALESCE(reason,'') = 'port_observed')) OR (?1 NOT IN ('look','alert') AND (?1 = '' OR kind = ?1))) AND (?2 = '%%' OR text LIKE ?2 OR device LIKE ?2 OR remote LIKE ?2 OR domain LIKE ?2) AND last >= ?3 AND last <= ?4";
        const PAGE_NEW: &str = "SELECT id, first, last, kind, device, text, count, handled, COALESCE(reason, ''), COALESCE(remote, ''), COALESCE(dir, ''), CASE WHEN COALESCE(ports,'') != '' THEN ports WHEN port > 0 THEN proto || ' ' || port ELSE COALESCE(proto, '') END, COALESCE(domain, ''), COALESCE(outcome,'unknown') FROM events WHERE ((?1 = 'look' AND kind IN ('alert','device') AND handled = 0 AND COALESCE(reason,'') NOT IN ('surge', 'refused') AND COALESCE(outcome,'unknown') != 'dropped' AND NOT (kind = 'device' AND COALESCE(reason,'') = 'port_observed')) OR (?1 = 'alert' AND kind = 'alert' AND handled = 0 AND COALESCE(reason,'') != 'surge' AND COALESCE(outcome,'unknown') != 'dropped' AND NOT (kind = 'device' AND COALESCE(reason,'') = 'port_observed')) OR (?1 NOT IN ('look','alert') AND (?1 = '' OR kind = ?1))) AND (?2 = '%%' OR text LIKE ?2 OR device LIKE ?2 OR remote LIKE ?2 OR domain LIKE ?2) AND last >= ?3 AND last <= ?4 ORDER BY last DESC LIMIT ?5 OFFSET ?6";
        const PAGE_OLD: &str = "SELECT id, first, last, kind, device, text, count, handled, COALESCE(reason, ''), COALESCE(remote, ''), COALESCE(dir, ''), CASE WHEN COALESCE(ports,'') != '' THEN ports WHEN port > 0 THEN proto || ' ' || port ELSE COALESCE(proto, '') END, COALESCE(domain, ''), COALESCE(outcome,'unknown') FROM events WHERE ((?1 = 'look' AND kind IN ('alert','device') AND handled = 0 AND COALESCE(reason,'') NOT IN ('surge', 'refused') AND COALESCE(outcome,'unknown') != 'dropped' AND NOT (kind = 'device' AND COALESCE(reason,'') = 'port_observed')) OR (?1 = 'alert' AND kind = 'alert' AND handled = 0 AND COALESCE(reason,'') != 'surge' AND COALESCE(outcome,'unknown') != 'dropped' AND NOT (kind = 'device' AND COALESCE(reason,'') = 'port_observed')) OR (?1 NOT IN ('look','alert') AND (?1 = '' OR kind = ?1))) AND (?2 = '%%' OR text LIKE ?2 OR device LIKE ?2 OR remote LIKE ?2 OR domain LIKE ?2) AND last >= ?3 AND last <= ?4 ORDER BY last ASC, id ASC LIMIT ?5 OFFSET ?6";
        const PAGE_COUNT: &str = "SELECT id, first, last, kind, device, text, count, handled, COALESCE(reason, ''), COALESCE(remote, ''), COALESCE(dir, ''), CASE WHEN COALESCE(ports,'') != '' THEN ports WHEN port > 0 THEN proto || ' ' || port ELSE COALESCE(proto, '') END, COALESCE(domain, ''), COALESCE(outcome,'unknown') FROM events WHERE ((?1 = 'look' AND kind IN ('alert','device') AND handled = 0 AND COALESCE(reason,'') NOT IN ('surge', 'refused') AND COALESCE(outcome,'unknown') != 'dropped' AND NOT (kind = 'device' AND COALESCE(reason,'') = 'port_observed')) OR (?1 = 'alert' AND kind = 'alert' AND handled = 0 AND COALESCE(reason,'') != 'surge' AND COALESCE(outcome,'unknown') != 'dropped' AND NOT (kind = 'device' AND COALESCE(reason,'') = 'port_observed')) OR (?1 NOT IN ('look','alert') AND (?1 = '' OR kind = ?1))) AND (?2 = '%%' OR text LIKE ?2 OR device LIKE ?2 OR remote LIKE ?2 OR domain LIKE ?2) AND last >= ?3 AND last <= ?4 ORDER BY count DESC, last DESC LIMIT ?5 OFFSET ?6";
        let page_sql = match sort {
            "old" => PAGE_OLD,
            "count" => PAGE_COUNT,
            _ => PAGE_NEW,
        };
        let total: i64 = db.query_row(COUNT_SQL, params![kind, like, since, until], |r| r.get(0)).unwrap_or(0);
        let mut st = match db.prepare(page_sql) {
            Ok(s) => s,
            Err(_) => return (vec![], 0),
        };
        let rows = st.query_map(params![kind, like, since, until, limit, offset], row);
        let mut rows:Vec<Row>=rows.map(|r|r.flatten().collect()).unwrap_or_default();
        if kind=="alert"||kind=="look" {
            for row in &mut rows {
                if row.reason!="port_sweep"&&row.reason!="tcp_failure"{continue;}
                let flow_count:i64=db.query_row("SELECT COUNT(*) FROM pattern_flows WHERE alert_id=?1",params![row.id],|r|r.get(0)).unwrap_or(0);
                let port_sql = if flow_count > 0 { "SELECT port FROM pattern_flows WHERE alert_id=?1 AND handled=0 ORDER BY port" } else { "SELECT port FROM pattern_support WHERE alert_id=?1 AND handled=0 ORDER BY port" };
                if let Ok(mut st) = db.prepare(port_sql) {
                    if let Ok(ports)=st.query_map(params![row.id],|r|r.get::<_,u16>(0)) {
                        let mut active:Vec<_>=ports.flatten().collect();if active.is_empty(){continue;}
                        let attempts=active.len();active.dedup();let count=if row.reason=="port_sweep"{active.len()}else{attempts};let ports=active.iter().map(|p|format!("tcp {p}")).collect::<Vec<_>>().join(",");
                        if ports!=row.ports||(flow_count>0&&count as i64!=row.count){
                            let label=row.text.split_once(": ").map(|s|format!("{}: ",s.0)).unwrap_or_default();
                            row.text=format!("{label}{count} unresolved TCP {} {} {}.",if row.reason=="port_sweep"{"destination ports"}else{"connection failures"},if row.dir=="out"{"to"}else{"from"},row.remote);
                            row.count=count as i64;row.ports=ports;
                        }
                    }
                }
            }
        }
        (rows,total)
    }

    pub fn get(&self, id: i64) -> Option<Row> {
        get_row(&self.db(), id)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn blocked_between(&self, from: i64, to: i64) -> i64 {
        self.db().query_row(
            "SELECT COALESCE(SUM(count),0) FROM events WHERE kind='block' AND last >= ?1 AND last < ?2",
            params![from, to],
            |r| r.get(0),
        ).unwrap_or(0)
    }
    pub fn tally_blocks(&self, day: i64, counter: u64) {
        let counter = counter.min(i64::MAX as u64) as i64;
        let db = self.db();
        let last: Option<i64> = db.query_row("SELECT last FROM block_tally ORDER BY day DESC LIMIT 1", [], |r| r.get(0)).ok();
        if last == Some(counter) {
            return;
        }
        let delta = match last { Some(l) if counter >= l => counter - l, _ => counter };
        let _ = db.execute("INSERT INTO block_tally(day, n, last) VALUES (?1, ?2, ?3) ON CONFLICT(day) DO UPDATE SET n = n + ?2, last = ?3", params![day, delta, counter]);
        let _ = db.execute("DELETE FROM block_tally WHERE day < ?1", params![day - 31 * 86400]);
    }

    pub fn blocks_counted(&self, day: i64) -> Option<i64> {
        self.db().query_row("SELECT n FROM block_tally WHERE day = ?1", params![day], |r| r.get(0)).ok()
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn blocked_since(&self, since: i64) -> i64 {
        self.db().query_row("SELECT COALESCE(SUM(count),0) FROM events WHERE kind='block' AND last >= ?1", params![since], |r| r.get(0)).unwrap_or(0)
    }

    pub fn blocked_sums(&self, midnight: i64) -> (i64, i64, i64, i64) {
        self.db()
            .query_row(
                "SELECT COALESCE(SUM(CASE WHEN last >= ?1 THEN count END),0),
                        COALESCE(SUM(CASE WHEN last < ?1 THEN count END),0),
                        COALESCE(SUM(CASE WHEN last >= ?1 AND reason NOT IN ('telemetry','devlan','devblock') THEN count END),0),
                        COALESCE(SUM(CASE WHEN last < ?1 AND reason NOT IN ('telemetry','devlan','devblock') THEN count END),0)
                 FROM events WHERE kind='block' AND last >= ?2",
                params![midnight, midnight.saturating_sub(86400)],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap_or((0, 0, 0, 0))
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn blocked_alarm_between(&self, from: i64, to: i64) -> i64 {
        self.db().query_row(
            "SELECT COALESCE(SUM(count),0) FROM events WHERE kind='block' AND last >= ?1 AND last < ?2              AND reason NOT IN ('telemetry','devlan','devblock')",
            params![from, to],
            |r| r.get(0),
        ).unwrap_or(0)
    }
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn blocked_alarm_since(&self, since: i64) -> i64 {
        self.db().query_row(
            "SELECT COALESCE(SUM(count),0) FROM events WHERE kind='block' AND last >= ?1              AND reason NOT IN ('telemetry','devlan','devblock')",
            params![since],
            |r| r.get(0),
        ).unwrap_or(0)
    }

    pub fn handle_device(&self, device: &str) {
        let _ = self.db().execute("UPDATE events SET handled = 1 WHERE device = ?1 AND kind IN ('device','alert')", params![device]);
    }

    pub fn download_bytes(&self, kind: &str, search: &str, since: i64, until: i64) -> i64 {
        let (_, total) = self.page(kind, search, since, until, "old", 0, 0);
        total.saturating_mul(120)
    }

    pub fn count_older(&self, keep_days: i64) -> i64 {
        self.db().query_row("SELECT COUNT(*) FROM events WHERE last < ?1", params![now() - keep_days * 86400], |r| r.get(0)).unwrap_or(0)
    }

    fn added_one(&self) {
        use std::sync::atomic::Ordering;
        if self.added.fetch_add(1, Ordering::Relaxed) + 1 >= CHECK_EVERY {
            self.added.store(0, Ordering::Relaxed);
            self.cap_rows(MAX_ROWS);
        }
    }

    pub fn cap_rows(&self, max: i64) -> i64 {
        let db = self.db();
        let total: i64 = db.query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0)).unwrap_or(0);
        if total <= max {
            return 0;
        }
        let mut excess = total - max * 9 / 10;
        let mut removed = 0;
        for q in [
            "DELETE FROM events WHERE id IN (SELECT id FROM events WHERE kind = 'dhcp' ORDER BY last LIMIT ?1)",
            "DELETE FROM events WHERE id IN (SELECT id FROM events ORDER BY last LIMIT ?1)",
        ] {
            if excess <= 0 {
                break;
            }
            let n = db.execute(q, params![excess]).unwrap_or(0) as i64;
            excess -= n;
            removed += n;
        }
        let _ = db.execute_batch("DELETE FROM pattern_flows WHERE alert_id NOT IN (SELECT id FROM events); DELETE FROM pattern_support WHERE alert_id NOT IN (SELECT id FROM events);");
        drop(db);
        if removed > 0 {
            self.note("alert", &format!("The Capture Log reached its limit of {max} lines, so the oldest lines were removed early. Something on the network may be sending a flood of new log lines; check the newest lines."));
        }
        removed
    }

    pub fn prune(&self, keep_days: i64) {
        self.cap_rows(MAX_ROWS);
        let db = self.db();
        let _ = db.execute("DELETE FROM events WHERE last < ?1", params![now() - keep_days * 86400]);
        let _=db.execute_batch("DELETE FROM pattern_flows WHERE alert_id NOT IN (SELECT id FROM events); DELETE FROM pattern_support WHERE alert_id NOT IN (SELECT id FROM events);");
        let n = |q: &str| db.query_row(q, [], |r| r.get::<_, i64>(0)).unwrap_or(0);
        if n("PRAGMA auto_vacuum") == 2 {
            let _ = db.execute_batch("PRAGMA incremental_vacuum;");
        } else if n("PRAGMA freelist_count") * 2 > n("PRAGMA page_count") {
            let _ = db.execute_batch("VACUUM;");
        }
        let _ = db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolving_flows_without_an_open_alert_is_quick_and_open_ones_still_resolve() {
        let log = Log::open(":memory:").unwrap();
        {
            let db = log.db();
            db.execute_batch("BEGIN").unwrap();
            for i in 0..20000 {
                db.execute("INSERT INTO events(first,last,day,kind,device,text,key,count,reason) VALUES(1,1,'0','alert','m','t',?1,1,'tcp_failure')", params![format!("k{i}")]).unwrap();
            }
            db.execute_batch("COMMIT").unwrap();
            db.execute("INSERT INTO pattern_flows(alert_id,flow,port,dir) VALUES(7,'open-flow',443,'out')", []).unwrap();
        }
        let mut keys: Vec<String> = (0..2000).map(|i| format!("gone-{i}")).collect();
        let t = std::time::Instant::now();
        log.resolve_tcp(&keys).unwrap();
        let quiet = t.elapsed();
        keys.push("open-flow".into());
        log.resolve_tcp(&keys).unwrap();
        let db = log.db();
        let flow: i64 = db.query_row("SELECT handled FROM pattern_flows WHERE flow='open-flow'", [], |r| r.get(0)).unwrap();
        let alert: i64 = db.query_row("SELECT handled FROM events WHERE id=7", [], |r| r.get(0)).unwrap();
        let other: i64 = db.query_row("SELECT COUNT(*) FROM events WHERE handled=1", [], |r| r.get(0)).unwrap();
        assert_eq!((flow, alert, other), (1, 1, 1));
        assert!(quiet < std::time::Duration::from_millis(500), "2000 finished flows with no open alert took {quiet:?}");
    }

    #[test]
    fn moves_while_running_and_merges_back() {
        let dir = std::env::temp_dir().join(format!("fgw-move-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = |n: &str| dir.join(n).to_str().unwrap().to_string();
        let n = |l: &Log| l.db().query_row("SELECT COUNT(*) FROM events", [], |r| r.get::<_, i64>(0)).unwrap();
        let log = Log::open(&p("built-in.db")).unwrap();
        log.add("alert", "", "before the drive", 100, 0);
        log.switch_to(&p("drive.db"), true).unwrap();
        assert_eq!(n(&log), 1, "what was logged goes along");
        log.add("alert", "", "on the drive", 200, 0);
        log.switch_to(&p("built-in.db"), false).unwrap();
        assert_eq!(n(&log), 1);
        log.add("alert", "", "while the drive was gone", 300, 0);
        log.switch_to(&p("drive.db"), false).unwrap();
        assert_eq!(log.merge_from(&p("built-in.db"), 250).unwrap(), 1);
        assert_eq!(n(&log), 3);
        assert!(log.switch_to(&p("no-such-dir/x.db"), true).is_err());
        assert_eq!(n(&log), 3, "a failed move leaves the log where it was");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn block_sums_in_one_pass_match_the_separate_ones() {
        let log = Log::open(":memory:").unwrap();
        let mid = 100 * 86400;
        for (at, reason) in [(mid - 500, "wan"), (mid - 400, "telemetry"), (mid + 5, "wan"), (mid + 6, "devlan"), (mid - 90000, "wan")] {
            let m = Meta { reason: reason.into(), remote: format!("1.1.1.{}", at % 200), proto: "tcp".into(), port: 80, dir: "in".into(), ..Default::default() };
            log.add_block("block", "aa:bb", "x", at, 0, &m);
        }
        let want = (log.blocked_since(mid), log.blocked_between(mid - 86400, mid), log.blocked_alarm_since(mid), log.blocked_alarm_between(mid - 86400, mid));
        assert_eq!(log.blocked_sums(mid), want);
        assert_eq!(want, (2, 2, 1, 1));
    }

    #[test]
    fn kernel_block_count_survives_reloads_and_days() {
        let dir = std::env::temp_dir().join(format!("fgw-tally-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("t.db");
        let _ = std::fs::remove_file(&path);
        let log = Log::open(path.to_str().unwrap()).unwrap();
        assert_eq!(log.blocks_counted(86400), None);
        log.tally_blocks(86400, 500);
        log.tally_blocks(86400, 800);
        log.tally_blocks(86400, 800);
        assert_eq!(log.blocks_counted(86400), Some(800));
        log.tally_blocks(86400, 30);
        assert_eq!(log.blocks_counted(86400), Some(830));
        log.tally_blocks(2 * 86400, 100);
        assert_eq!((log.blocks_counted(86400), log.blocks_counted(2 * 86400)), (Some(830), Some(70)));
        drop(log);
        let log = Log::open(path.to_str().unwrap()).unwrap();
        assert_eq!(log.blocks_counted(2 * 86400), Some(70), "kept across a restart");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_log_is_held_under_its_line_ceiling() {
        let log = Log::open(":memory:").unwrap();
        for i in 0..120 {
            log.add("dhcp", &format!("02:00:00:00:00:{i:02x}"), "DHCP DISCOVER", 1000 + i, 0);
        }
        for i in 0..40 {
            log.add("setting", "", &format!("change {i}"), 2000 + i, 0);
        }
        assert_eq!(log.cap_rows(200), 0, "under the ceiling nothing goes");
        let removed = log.cap_rows(100);
        assert_eq!(removed, 70);
        assert_eq!(log.rows("setting", "", 0, 100).len(), 40, "other kinds kept while DHCP lines remain");
        assert_eq!(log.rows("alert", "", 0, 100).len(), 1);
        let removed = log.cap_rows(30);
        assert!(removed > 0);
        assert_eq!(log.rows("dhcp", "", 0, 1000).len(), 0);
        assert!(log.db().query_row("SELECT COUNT(*) FROM events", [], |r| r.get::<_, i64>(0)).unwrap() <= 30);
        log.cap_rows(30);
        log.add("setting", "", "x", 5000, 0);
        log.add("setting", "", "y", 5001, 0);
        log.add("setting", "", "z", 5002, 0);
        log.add("setting", "", "w", 5003, 0);
        log.cap_rows(30);
        assert_eq!(log.rows("alert", "", 0, 100).iter().filter(|r| r.text.contains("limit of 30")).count(), 1, "the same alert line, counted");
    }

    #[test]
    fn pruning_gives_the_space_back() {
        let dir = std::env::temp_dir().join(format!("caplog-vac-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("c.db");
        let size = || std::fs::metadata(&path).unwrap().len();
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch("PRAGMA auto_vacuum=NONE; CREATE TABLE t(x);").unwrap();
        }
        let log = Log::open(path.to_str().unwrap()).unwrap();
        for i in 0..3000 {
            let m = Meta { reason: "wan".into(), remote: format!("10.{}.{}.1", i / 250, i % 250), proto: "tcp".into(), port: 80, dir: "in".into(), ..Default::default() };
            log.add_block("block", "aa:bb", &"x".repeat(200), 1000 + i, 0, &m);
        }
        log.db().query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(())).unwrap();
        let big = size();
        assert_eq!(log.count_older(1), 3000);
        log.prune(1);
        assert_eq!(log.count_older(1), 0);
        let small = size();
        assert!(small * 4 < big, "{big} -> {small}");
        assert_eq!(log.db().query_row("PRAGMA auto_vacuum", [], |r| r.get::<_, i64>(0)).unwrap(), 2);
        drop(log);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[ignore]
    fn bench_block_flood() {
        let dir = std::env::temp_dir().join(format!("caplog-bench-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = Log::open(dir.join("c.db").to_str().unwrap()).unwrap();
        let t = std::time::Instant::now();
        for i in 0..2000u32 {
            let m = Meta { reason: "wan".into(), remote: format!("1.2.{}.{}", i % 7, i % 13), proto: "tcp".into(), port: (i % 50) as u16 + 1, dir: "in".into(), ..Default::default() };
            log.add_block("block", "aa:bb", "x", 1000 + i as i64, 0, &m);
        }
        println!("BENCH 2000 blocks: {:?}", t.elapsed());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn locked_out_sign_in_tries_bump_one_line_per_address() {
        let log = Log::open(":memory:").unwrap();
        for _ in 0..500 {
            log.auth_locked("10.0.0.9");
        }
        log.auth_locked("10.0.0.8");
        let rows = log.rows("alert", "", 0, 100);
        assert_eq!(rows.len(), 2);
        let r = rows.iter().find(|r| r.remote == "10.0.0.9").unwrap();
        assert_eq!(r.count, 500);
        assert_eq!(r.reason, "auth");
        assert!(r.text.len() < 200);
    }

    #[test]
    fn failed_sign_ins_with_unusable_names_share_one_line() {
        let log = Log::open(":memory:").unwrap();
        for i in 0..300 {
            let typed = format!("{}{i}", "x".repeat(10_000));
            let name = crate::auth::log_name(&typed);
            assert!(name.is_empty());
            log.auth_alert(&name, "10.0.0.5", "Failed sign-in for a name that can't be a user name from 10.0.0.5.");
        }
        let rows = log.rows("alert", "", 0, 100);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].count, 300);
    }

    #[test]fn handled_port_is_removed_from_alert_presentation_not_raw_history(){let log=Log::open(":memory:").unwrap();let a=pattern_alert("8.8.8.8");log.pattern(&a,1000,"unresolved sweep").unwrap();log.handle_stopped_alerts(&a.mac,&Meta{remote:a.remote.clone(),proto:"tcp".into(),port:80,dir:"out".into(),..Default::default()});assert_eq!(log.rows("alert","",0,10)[0].ports,"tcp 443");assert_eq!(log.rows("","",0,10)[0].ports,"tcp 80,tcp 443");}
    #[test]fn pruning_old_events_removes_orphan_pattern_support(){let log=Log::open(":memory:").unwrap();log.pattern(&pattern_alert("8.8.8.8"),1,"old").unwrap();log.prune(1);assert_eq!(log.db().query_row("SELECT COUNT(*) FROM pattern_support",[],|r|r.get::<_,i64>(0)).unwrap(),0);assert_eq!(log.db().query_row("SELECT COUNT(*) FROM pattern_flows",[],|r|r.get::<_,i64>(0)).unwrap(),0);}
    #[test]fn pattern_storage_errors_are_reported(){let log=Log::open(":memory:").unwrap();log.db().execute_batch("PRAGMA query_only=ON;").unwrap();assert!(log.pattern(&pattern_alert("8.8.8.8"),1000,"cannot write").is_err());}
    fn pattern_alert(remote:&str)->crate::detection::Alert{crate::detection::Alert{mac:"aa:bb".into(),remote:remote.into(),outbound:true,audit:false,reason:"port_sweep".into(),ports:vec![80,443],count:12,support:vec![]}}
    #[test]fn pattern_subjects_do_not_collide_in_same_second(){let log=Log::open(":memory:").unwrap();log.pattern(&pattern_alert("8.8.8.8"),1000,"a").unwrap();log.pattern(&pattern_alert("1.1.1.1"),1000,"b").unwrap();assert_eq!(log.rows("alert","",0,10).len(),2);}
    #[test]fn stored_pattern_cooldown_survives_observer_restart(){let log=Log::open(":memory:").unwrap();let a=pattern_alert("8.8.8.8");log.pattern(&a,1000,"first detector").unwrap();log.pattern(&a,1030,"restarted detector").unwrap();assert_eq!(log.rows("alert","",0,10).len(),1);log.pattern(&a,1300,"new window").unwrap();assert_eq!(log.rows("alert","",0,10).len(),2);}
    #[test]fn sweep_partial_handling_preserves_other_port_and_raw_history(){let log=Log::open(":memory:").unwrap();let a=pattern_alert("8.8.8.8");log.pattern(&a,1000,"unresolved sweep").unwrap();let mut m=Meta{reason:"country".into(),remote:a.remote.clone(),proto:"tcp".into(),port:80,dir:"out".into(),outcome:"dropped".into(),..Default::default()};log.add_block("block",&a.mac,"raw drop evidence",1001,0,&m);log.handle_stopped_alerts(&a.mac,&m);assert!(!log.rows("alert","",0,10)[0].handled);m.port=443;m.dir="in".into();log.handle_stopped_alerts(&a.mac,&m);assert!(!log.rows("alert","",0,10)[0].handled);m.dir="out".into();log.handle_stopped_alerts(&a.mac,&m);assert!(log.rows("alert","",0,10).is_empty());assert!(log.rows("","",0,10).iter().any(|r|r.kind=="alert"&&r.handled));assert_eq!(log.rows("block","",0,10).len(),1);}
    #[test]
    fn same_block_grouped_newest_first() {
        let log = Log::open(":memory:").unwrap();
        log.add("block", "cam", "to 1.2.3.4 tcp/443, Black list", 1000, 0);
        log.add("block", "cam", "to 1.2.3.4 tcp/443, Black list", 1005, 0);
        log.add("block", "tv", "to 5.6.7.8 udp/123, telemetry", 1003, 0);
        let rows = log.rows("block", "", 0, 10);
        assert_eq!(rows.len(), 2);
        assert_eq!((rows[0].device.as_str(), rows[0].count, rows[0].last), ("cam", 2, 1005));
        assert_eq!(log.blocked_since(0), 3);
        log.add("block", "cam", "to 1.2.3.4 tcp/443, Black list", 1000 + 86400, 0);
        assert_eq!(log.rows("block", "", 0, 10).len(), 3);
    }

    #[test]
    fn blocked_counts_retain_all_policy_evidence() {
        let log = Log::open(":memory:").unwrap();
        let m = |reason: &str, dir: &str| Meta {
            reason: reason.into(),
            remote: "1.2.3.4".into(),
            proto: "tcp".into(),
            port: 443,
            dir: dir.into(),
            ..Default::default()
        };
        log.add_block("block", "a", "telemetry", 100, 0, &m("telemetry", "out"));
        log.add_block("block", "a", "devlan", 101, 0, &m("devlan", "out"));
        log.add_block("block", "a", "devblock", 102, 0, &m("devblock", "out"));
        log.add_block("block", "a", "country", 103, 0, &m("country", "in"));
        log.add_block("block", "a", "wan", 104, 0, &m("wan", "in"));
        assert_eq!(log.blocked_since(0), 5);
    }

    #[test]
    fn handled_follows_the_device() {
        let log = Log::open(":memory:").unwrap();
        log.add("device", "aa:bb", "New device", 10, 0);
        log.handle_device("aa:bb");
        assert!(log.rows("", "", 0, 10)[0].handled);
    }

    #[test]
    fn audit_lines_group_and_get_dealt_with() {
        let log = Log::open(":memory:").unwrap();
        let m = |reason: &str, remote: &str, port: u16| Meta { reason: reason.into(), remote: remote.into(), proto: "tcp".into(), port, dir: "out".into(), ..Default::default() };
        log.add_block("audit", "aa:bb", "to 1.2.3.4 tcp/443, Black list", 100, 0, &m("black", "1.2.3.4", 443));
        log.add_block("audit", "aa:bb", "to 1.2.3.4 tcp/443, Black list", 110, 0, &m("black", "1.2.3.4", 443));
        log.add_block("audit", "aa:bb", "to 1.2.3.4 tcp/80, Black list", 120, 0, &m("black", "1.2.3.4", 80));
        log.add_block("audit", "cc:dd", "to 5.6.7.8 udp/53, country", 130, 0, &Meta { proto: "udp".into(), ..m("country", "5.6.7.8", 53) });
        log.add_block("block", "aa:bb", "to 9.9.9.9 tcp/443, Black list", 140, 0, &m("black", "9.9.9.9", 443));
        let (rows, total) = log.audit_list(0, 10);
        assert_eq!(total, 2);
        assert_eq!((rows[0].device.as_str(), rows[0].meta.reason.as_str()), ("cc:dd", "country"));
        let a = rows.iter().find(|r| r.meta.remote == "1.2.3.4").unwrap();
        assert_eq!((a.count, a.ports.as_str()), (3, "tcp 443,tcp 80"));
        assert_eq!(log.handle_audit("aa:bb", "1.2.3.4", "", 0, &["black", "threat"]), 1);
        assert_eq!(log.audit_list(0, 10).1, 1);
        assert_eq!(log.handle_audit("cc:dd", "5.6.7.8", "udp", 53, &["black"]), 0);
        log.add_block("audit", "aa:bb", "to 1.2.3.4 tcp/80, Black list", 150, 0, &m("black", "1.2.3.4", 80));
        assert_eq!(log.audit_list(0, 10).1, 2);
    }

    #[test]
    fn blocks_merge_per_device_and_address() {
        let log = Log::open(":memory:").unwrap();
        let m = |proto: &str, port: u16, domain: &str| Meta { reason: "telemetry".into(), remote: "51.132.193.107".into(), proto: proto.into(), port, dir: "out".into(), domain: domain.into(), outcome:"unknown".into() };
        let t = "Clunker to 51.132.193.107 (GB): telemetry";
        log.add_block("block", "aa", t, 100, 0, &m("tcp", 443, ""));
        log.add_block("block", "aa", t, 101, 0, &m("tcp", 443, "v10.events.data.microsoft.com"));
        log.add_block("block", "aa", t, 102, 0, &m("udp", 443, ""));
        log.add_block("block", "aa", t, 103, 0, &m("tcp", 80, ""));
        log.add_block("block", "bb", t, 104, 0, &m("tcp", 443, ""));
        log.add_block("block", "aa", t, 105, 0, &Meta { remote: "1.1.1.1".into(), ..m("tcp", 443, "") });
        let rows = log.rows("block", "", 0, 10);
        assert_eq!(rows.len(), 3);
        let r = rows.iter().find(|r| r.device == "aa" && r.remote == "51.132.193.107").unwrap();
        assert_eq!((r.count, r.ports.as_str(), r.domain.as_str()), (4, "tcp 443,udp 443,tcp 80", "v10.events.data.microsoft.com"));
        assert_eq!(port_list(&r.ports), vec![("tcp".into(), 443), ("udp".into(), 443), ("tcp".into(), 80)]);
        assert_eq!(log.blocked_since(0), 6);
        for p in 1000..1100 {
            log.add_block("block", "cc", t, 200, 0, &m("tcp", p, ""));
        }
        let r = log.rows("block", "", 0, 10).into_iter().find(|r| r.device == "cc").unwrap();
        assert_eq!((r.count, port_list(&r.ports).len()), (100, MAX_PORTS));
    }

    #[test]
    fn old_log_files_get_the_new_columns() {
        let path = std::env::temp_dir().join(format!("fgw-caplog-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        {
            let db = Connection::open(&path).unwrap();
            db.execute_batch("CREATE TABLE events (id INTEGER PRIMARY KEY, first INTEGER, last INTEGER, day TEXT, kind TEXT, device TEXT, text TEXT, key TEXT, count INTEGER, handled INTEGER DEFAULT 0);
                INSERT INTO events (first, last, day, kind, device, text, key, count) VALUES (1, 1, '0', 'block', 'aa', 'old', 'k', 3);").unwrap();
        }
        let log = Log::open(path.to_str().unwrap()).unwrap();
        let rows = log.rows("block", "", 0, 10);
        assert_eq!((rows[0].text.as_str(), rows[0].count, rows[0].reason.as_str()), ("old", 3, ""));
        drop(log);
        assert!(Log::open(path.to_str().unwrap()).is_ok());
        let _ = std::fs::remove_file(&path);
    }
}

#[cfg(test)]
mod handled_presentation {
    use super::*;
    #[test] fn needs_look_hides_stopped_and_resolved_but_preserves_raw_history() {
        let log=Log::open(":memory:").unwrap();
        log.add_block("alert","a","Stopped by enforcement.",1,0,&Meta{outcome:"dropped".into(),..Default::default()});
        log.add_block("alert","a","Blocked burst",2,0,&Meta{reason:"surge".into(),..Default::default()});
        log.add("device","a","WAN tried tcp 80. It's on the Ports list.",3,0);
        log.add("alert","a","Threat. Audit is on, so it was let through.",4,0);
        log.add("alert","","Bridged traffic isn't filtered",5,0);
        log.handle_id(log.rows("device","",0,20)[0].id);
        assert_eq!(log.rows("", "",0,20).len(),5);
        assert_eq!(log.rows("look", "",0,20).len(),2);
        assert_eq!(log.rows("alert", "",0,20).len(),2);
    }
    #[test] fn resolving_a_flow_is_exact_scoped_and_includes_legacy_text() {
        let log=Log::open(":memory:").unwrap();
        for (device,remote) in [("a","8.8.8.8"),("b","8.8.8.8"),("a","8.8.8.80")] {
            log.add_block("alert",device,&format!("Audit allowed {remote}"),1,0,&Meta{remote:remote.into(),..Default::default()});
        }
        log.add("alert","a","Camera reached to 8.8.8.8, which is on a threat list. Audit is on, so it was let through.",2,0);
        log.handle_resolved_alerts("a","8.8.8.8");
        let raw=log.rows("", "",0,20);assert_eq!(raw.len(),4);assert_eq!(raw.iter().filter(|r|r.handled).count(),2);
    }
}

#[cfg(test)]
mod legacy_port_evidence {
    use super::*;
    #[test] fn restart_uses_only_matching_inbound_drop_evidence_not_audit() {
        let p=std::env::temp_dir().join(format!("foilgw-legacy-port-{}",crate::auth::token()));
        {
            let log=Log::open(p.to_str().unwrap()).unwrap();
            for remote in ["8.8.8.8","8.8.4.4"] {log.add("device","a",&format!("{remote} on the router side tried tcp 80 on Camera. It's on the Ports list."),100,0);}
            for(kind,remote)in [("block","8.8.8.8"),("audit","8.8.4.4")] {log.add_block(kind,"a","Raw evidence",101,0,&Meta{remote:remote.into(),proto:"tcp".into(),port:80,dir:"in".into(),..Default::default()});}
            log.add("device","a","9.9.9.9 on the router side tried tcp 80 on Camera. It's on the Ports list.",100,0);
            log.add_block("block","a","Older stop",101,0,&Meta{remote:"9.9.9.9".into(),proto:"tcp".into(),port:80,dir:"in".into(),..Default::default()});
            log.add("device","a","9.9.9.9 on the router side tried tcp 80 on Camera. It's on the Ports list.",200,0);
            log.db().execute("UPDATE events SET handled=0 WHERE kind='device'",[]).unwrap();
        }
        {let log=Log::open(p.to_str().unwrap()).unwrap();let rows=log.rows("device","",0,10);assert_eq!(rows.len(),3);assert!(!rows.iter().find(|r|r.text.starts_with("9.9.9.9 ")).unwrap().handled);assert!(rows.iter().find(|r|r.text.starts_with("8.8.8.8 ")).unwrap().handled);assert!(!rows.iter().find(|r|r.text.starts_with("8.8.4.4 ")).unwrap().handled);assert_eq!(log.rows("","",0,10).len(),6);}
        let _=std::fs::remove_file(p);
    }
}

#[cfg(test)]
mod telemetry_rows_tests {
    use super::*;

    #[test]
    fn blocked_telemetry_is_listed_newest_first_with_device_name_address_and_port() {
        let log = Log::open(":memory:").unwrap();
        let m = |remote: &str, port: u16, domain: &str| Meta { reason: "telemetry".into(), remote: remote.into(), proto: "tcp".into(), port, dir: "out".into(), domain: domain.into(), outcome: "dropped".into() };
        log.add_block("block", "aa:bb:cc:dd:ee:01", "PC to 20.42.65.92: telemetry", 1000, 0, &m("20.42.65.92", 443, "vortex.data.microsoft.com"));
        log.add_block("block", "aa:bb:cc:dd:ee:01", "PC to 20.42.65.92: telemetry", 1010, 0, &m("20.42.65.92", 443, "vortex.data.microsoft.com"));
        log.add_block("block", "aa:bb:cc:dd:ee:02", "TV to 203.0.113.9: telemetry", 1200, 0, &m("203.0.113.9", 80, ""));
        log.add_block("block", "aa:bb:cc:dd:ee:02", "TV to 198.51.100.1: black list", 1300, 0, &Meta { reason: "black".into(), remote: "198.51.100.1".into(), proto: "tcp".into(), port: 443, dir: "out".into(), ..Default::default() });
        let rows = log.telemetry_since(0, 10);
        assert_eq!(rows.len(), 2, "only telemetry blocks: {rows:?}");
        assert_eq!((rows[0].device.as_str(), rows[0].remote.as_str(), rows[0].ports.as_str(), rows[0].last), ("aa:bb:cc:dd:ee:02", "203.0.113.9", "tcp 80", 1200));
        assert_eq!((rows[1].domain.as_str(), rows[1].count, rows[1].first, rows[1].last), ("vortex.data.microsoft.com", 2, 1000, 1010));
        assert_eq!(log.telemetry_since(1100, 10).len(), 1);
        assert_eq!(log.telemetry_since(0, 1).len(), 1);
    }
}
