use crate::locks::mutex;
use rusqlite::{params, Connection};
use std::sync::Mutex;

pub const ROWS_COUNT_CAP: i64 = 5001;

pub struct QLog {
    db: Mutex<Connection>,
    clients_ready: std::sync::atomic::AtomicBool,
    rollup_ready: std::sync::atomic::AtomicBool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    pub t: i64,
    pub ip: String,
    pub mac: String,
    pub domain: String,
    pub qtype: String,
    pub result: String,
    pub why: String,
    pub ms: i64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DnsTelemetryRow {
    pub last: i64,
    pub first: i64,
    pub ip: String,
    pub mac: String,
    pub domain: String,
    pub count: i64,
    pub why: String,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Totals {
    pub queries: i64,
    pub blocked: i64,
    pub cached: i64,
    pub ms_sum: i64,
    pub ms_n: i64,
}

impl QLog {
    pub fn switch_to(&self, path: &str, copy: bool) -> Result<(), String> {
        let g = mutex(&self.db);
        if copy && !std::path::Path::new(path).exists() {
            g.execute("VACUUM INTO ?1", [path]).map_err(|e| format!("copying the log: {e}"))?;
        }
        drop(g);
        let fresh = QLog::open(path)?;
        let new = fresh.db.into_inner().unwrap_or_else(|e| e.into_inner());
        *mutex(&self.db) = new;
        self.clients_ready.store(false, std::sync::atomic::Ordering::Release);
        self.rollup_ready.store(false, std::sync::atomic::Ordering::Release);
        Ok(())
    }

    pub fn merge_from(&self, path: &str, since: i64) -> Result<u64, String> {
        let g = mutex(&self.db);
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
        self.clients_ready.store(false, std::sync::atomic::Ordering::Release);
        self.rollup_ready.store(false, std::sync::atomic::Ordering::Release);
        r
    }
    pub fn checkpoint(&self) {
        let g = mutex(&self.db);
        let _ = g.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    }

    pub fn blocked_telemetry_since(&self, since: i64, limit: i64) -> Vec<DnsTelemetryRow> {
        let g = mutex(&self.db);
        let Ok(mut q) = g.prepare("SELECT MAX(t), MIN(t), COALESCE(ip,''), COALESCE(mac,''), COALESCE(domain,''), COUNT(*), MAX(COALESCE(why,'')) FROM q WHERE t >= ?1 AND result = 'blocked' AND COALESCE(domain,'') != '' GROUP BY ip, mac, domain ORDER BY COUNT(*) DESC, MAX(t) DESC LIMIT ?2") else { return vec![] };
        q.query_map(params![since, limit], |r| Ok(DnsTelemetryRow {
            last: r.get(0)?,
            first: r.get(1)?,
            ip: r.get(2)?,
            mac: r.get(3)?,
            domain: r.get(4)?,
            count: r.get(5)?,
            why: r.get(6)?,
        }))
        .map(|it| it.flatten().collect())
        .unwrap_or_default()
    }

    pub fn latest_rowid(&self) -> i64 {
        let g = mutex(&self.db);
        g.query_row("SELECT COALESCE(MAX(rowid), 0) FROM q", [], |r| r.get(0)).unwrap_or(0)
    }

    pub fn quick_check(&self) -> Result<String, String> {
        let g = mutex(&self.db);
        g.query_row("PRAGMA quick_check", [], |r| r.get::<_, String>(0))
            .map_err(|e| format!("queries.db quick_check failed: {e}"))
    }

    pub fn open(path: &str) -> Result<QLog, String> {
        let db = Connection::open(path).map_err(|e| format!("can't open the DNS log: {e}"))?;
        db.execute_batch(
            "PRAGMA auto_vacuum=INCREMENTAL;
             PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             PRAGMA wal_autocheckpoint=200;
             PRAGMA journal_size_limit=1048576;
             CREATE TABLE IF NOT EXISTS q(t INTEGER, ip TEXT, mac TEXT, domain TEXT, qtype TEXT, result TEXT, why TEXT, ms INTEGER);
             CREATE INDEX IF NOT EXISTS q_t ON q(t);
             CREATE TABLE IF NOT EXISTS hourly(hour INTEGER PRIMARY KEY, n INTEGER, blocked INTEGER, cached INTEGER, ms_sum INTEGER, ms_n INTEGER);
             CREATE TABLE IF NOT EXISTS clients(ip TEXT PRIMARY KEY, mac TEXT, last INTEGER);
             CREATE TABLE IF NOT EXISTS dom_hour(hour INTEGER, domain TEXT, n INTEGER, blocked INTEGER, PRIMARY KEY(hour, domain)) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS ip_hour(hour INTEGER, ip TEXT, mac TEXT, n INTEGER, PRIMARY KEY(hour, ip)) WITHOUT ROWID;",
        )
        .map_err(|e| e.to_string())?;
        let empty = db.query_row("SELECT NOT EXISTS(SELECT 1 FROM q)", [], |r| r.get::<_, bool>(0)).unwrap_or(false);
        if empty {
            let _ = db.execute_batch("DELETE FROM clients; DELETE FROM dom_hour; DELETE FROM ip_hour;");
        }
        Ok(QLog { db: Mutex::new(db), clients_ready: std::sync::atomic::AtomicBool::new(empty), rollup_ready: std::sync::atomic::AtomicBool::new(empty) })
    }

    pub fn add(&self, r: &Row) {
        insert(&mutex(&self.db), r);
    }

    pub fn add_all(&self, rows: &[Row]) {
        let db = mutex(&self.db);
        let _ = db.execute_batch("BEGIN");
        for r in rows {
            insert(&db, r);
        }
        if db.execute_batch("COMMIT").is_err() {
            let _ = db.execute_batch("ROLLBACK");
        }
    }

    #[cfg(test)]
    pub fn hold(&self, d: std::time::Duration) {
        let _db = mutex(&self.db);
        std::thread::sleep(d);
    }

    pub fn prune(&self, now: i64, keep_days: i64) {
        let db = mutex(&self.db);
        let cut = now - keep_days.max(1) * 86400;
        let _ = db.execute("DELETE FROM q WHERE t < ?1", params![cut]);
        let _ = db.execute("DELETE FROM clients WHERE last < ?1", params![cut]);
        trim_rollup(&db, cut);
        let _ = db.execute("DELETE FROM hourly WHERE hour < ?1", params![now - 31 * 86400]);
        let _ = db.execute_batch("PRAGMA incremental_vacuum(200);");
    }

    pub fn used_bytes(&self) -> i64 {
        let db = mutex(&self.db);
        let g = |q: &str| db.query_row(q, [], |r| r.get::<_, i64>(0)).unwrap_or(0);
        (g("PRAGMA page_count") - g("PRAGMA freelist_count")).max(0) * g("PRAGMA page_size")
    }

    pub fn cap(&self, max_bytes: i64, min_free: u64, free: &dyn Fn() -> u64) -> i64 {
        let mut gone = 0;
        for _ in 0..40 {
            if self.used_bytes() <= max_bytes && free() >= min_free {
                break;
            }
            let db = mutex(&self.db);
            let n: i64 = db.query_row("SELECT COUNT(*) FROM q", [], |r| r.get(0)).unwrap_or(0);
            if n == 0 {
                break;
            }
            let k = if n <= 64 { n } else { n / 4 };
            gone += db.execute("DELETE FROM q WHERE rowid IN (SELECT rowid FROM q ORDER BY t LIMIT ?1)", params![k]).unwrap_or(0) as i64;
            let _ = db.execute("DELETE FROM clients WHERE last < COALESCE((SELECT MIN(t) FROM q), 9223372036854775807)", []);
            let oldest: i64 = db.query_row("SELECT COALESCE(MIN(t), 9223372036854771200) FROM q", [], |r| r.get(0)).unwrap_or(i64::MAX - 3600);
            trim_rollup(&db, oldest);
            let _ = db.execute_batch("PRAGMA incremental_vacuum; PRAGMA wal_checkpoint(TRUNCATE);");
        }
        gone
    }

    pub fn clear(&self) {
        let db = mutex(&self.db);
        let _ = db.execute_batch("DELETE FROM q; DELETE FROM hourly; DELETE FROM clients; DELETE FROM dom_hour; DELETE FROM ip_hour;");
    }

    pub fn totals(&self, since: i64) -> Totals {
        let edge = (since + 3599) / 3600 * 3600;
        let db = mutex(&self.db);
        let mut t = db
            .query_row(
                "SELECT COALESCE(SUM(n),0),COALESCE(SUM(blocked),0),COALESCE(SUM(cached),0),COALESCE(SUM(ms_sum),0),COALESCE(SUM(ms_n),0) FROM hourly WHERE hour >= ?1",
                params![edge],
                |r| Ok(Totals { queries: r.get(0)?, blocked: r.get(1)?, cached: r.get(2)?, ms_sum: r.get(3)?, ms_n: r.get(4)? }),
            )
            .unwrap_or_default();
        if edge > since {
            let p = db
                .query_row(
                    "SELECT COUNT(*),COALESCE(SUM(result='blocked'),0),COALESCE(SUM(result='cached'),0),COALESCE(SUM(CASE WHEN result='allowed' THEN ms ELSE 0 END),0),COALESCE(SUM(result='allowed'),0) FROM q WHERE t >= ?1 AND t < ?2",
                    params![since, edge],
                    |r| Ok(Totals { queries: r.get(0)?, blocked: r.get(1)?, cached: r.get(2)?, ms_sum: r.get(3)?, ms_n: r.get(4)? }),
                )
                .unwrap_or_default();
            t.queries += p.queries;
            t.blocked += p.blocked;
            t.cached += p.cached;
            t.ms_sum += p.ms_sum;
            t.ms_n += p.ms_n;
        }
        t
    }

    pub fn chart(&self, since: i64, now: i64, buckets: usize) -> Vec<(i64, i64)> {
        let mut out = vec![(0i64, 0i64); buckets.max(1)];
        let span = ((now - since).max(1) as f64) / out.len() as f64;
        let db = mutex(&self.db);
        if let Ok(mut st) = db.prepare("SELECT hour,n,blocked FROM hourly WHERE hour >= ?1 AND hour <= ?2") {
            let edge = (since + 3599) / 3600 * 3600;
            let rows = st.query_map(params![edge, now], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)));
            if let Ok(rows) = rows {
                for (h, n, b) in rows.flatten() {
                    let i = (((h - since) as f64) / span) as usize;
                    let i = i.min(out.len() - 1);
                    out[i].0 += n - b;
                    out[i].1 += b;
                }
            }
        }
        let edge = (since + 3599) / 3600 * 3600;
        if edge > since {
            if let Ok((n, b)) = db.query_row("SELECT COUNT(*),COALESCE(SUM(result='blocked'),0) FROM q WHERE t >= ?1 AND t < ?2", params![since, edge], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))) {
                out[0].0 += n - b;
                out[0].1 += b;
            }
        }
        out
    }

    pub fn chart_fine(&self, since: i64, now: i64, buckets: usize) -> Vec<(i64, i64)> {
        let mut out = vec![(0i64, 0i64); buckets.max(1)];
        let span = ((now - since).max(1) as f64) / out.len() as f64;
        let db = mutex(&self.db);
        if let Ok(mut st) = db.prepare("SELECT t, result FROM q WHERE t >= ?1 AND t <= ?2") {
            let rows = st.query_map(params![since, now], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)));
            if let Ok(rows) = rows {
                for (t, res) in rows.flatten() {
                    let i = ((((t - since) as f64) / span) as usize).min(out.len() - 1);
                    if res == "blocked" { out[i].1 += 1 } else { out[i].0 += 1 }
                }
            }
        }
        out
    }

    pub fn build_rollup(&self) {
        use std::sync::atomic::Ordering;
        if self.rollup_ready.load(Ordering::Acquire) {
            return;
        }
        let (lo, top) = {
            let db = mutex(&self.db);
            let _ = db.execute_batch("DELETE FROM dom_hour; DELETE FROM ip_hour;");
            let lo: Option<i64> = db.query_row("SELECT MIN(t) FROM q", [], |r| r.get(0)).unwrap_or(None);
            (lo, std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0).div_euclid(3600) * 3600)
        };
        let mut h = lo.map(|t| t.div_euclid(3600) * 3600).unwrap_or(top);
        while h < top {
            let end = (h + 86400).min(top);
            let db = mutex(&self.db);
            if build_range(&db, h, end).is_err() {
                return;
            }
            let next: Option<i64> = db.query_row("SELECT MIN(t) FROM q WHERE t >= ?1", params![end], |r| r.get(0)).unwrap_or(None);
            drop(db);
            std::thread::sleep(std::time::Duration::from_millis(20));
            h = match next {
                Some(t) if t < top => t.div_euclid(3600) * 3600,
                _ => top,
            };
        }
        let db = mutex(&self.db);
        let _ = db.execute("DELETE FROM dom_hour WHERE hour >= ?1", params![top]);
        let _ = db.execute("DELETE FROM ip_hour WHERE hour >= ?1", params![top]);
        if build_range(&db, top, i64::MAX).is_ok() {
            self.rollup_ready.store(true, Ordering::Release);
        }
    }

    pub fn top_domains(&self, since: i64, blocked_only: bool, limit: i64) -> Vec<(String, i64)> {
        if !self.rollup_ready.load(std::sync::atomic::Ordering::Acquire) {
            let sql = if blocked_only {
                "SELECT domain,COUNT(*) c FROM q WHERE t >= ?1 AND result='blocked' AND ?3 = ?3 GROUP BY domain ORDER BY c DESC, domain LIMIT ?2"
            } else {
                "SELECT domain,COUNT(*) c FROM q WHERE t >= ?1 AND ?3 = ?3 GROUP BY domain ORDER BY c DESC, domain LIMIT ?2"
            };
            return self.pairs(sql, since, limit);
        }
        let sql = if blocked_only {
            "SELECT domain, SUM(c) s FROM (SELECT domain, blocked c FROM dom_hour WHERE hour >= ?3 AND blocked > 0
               UNION ALL SELECT domain, COUNT(*) FROM q WHERE t >= ?1 AND t < ?3 AND result='blocked' GROUP BY domain)
             GROUP BY domain ORDER BY s DESC, domain LIMIT ?2"
        } else {
            "SELECT domain, SUM(c) s FROM (SELECT domain, n c FROM dom_hour WHERE hour >= ?3
               UNION ALL SELECT domain, COUNT(*) FROM q WHERE t >= ?1 AND t < ?3 GROUP BY domain)
             GROUP BY domain ORDER BY s DESC, domain LIMIT ?2"
        };
        self.pairs(sql, since, limit)
    }

    pub fn top_clients(&self, since: i64, limit: i64) -> Vec<(String, String, i64)> {
        let ready = self.rollup_ready.load(std::sync::atomic::Ordering::Acquire);
        let db = mutex(&self.db);
        let mut out = vec![];
        if let Ok(mut st) = db.prepare(if !ready {
            "SELECT ip,MAX(mac),COUNT(*) c FROM q WHERE t >= ?1 AND ?3 = ?3 GROUP BY ip ORDER BY c DESC, ip LIMIT ?2"
        } else {
            "SELECT ip, MAX(mac), SUM(c) s FROM (SELECT ip, mac, n c FROM ip_hour WHERE hour >= ?3
               UNION ALL SELECT ip, MAX(mac), COUNT(*) FROM q WHERE t >= ?1 AND t < ?3 GROUP BY ip)
             GROUP BY ip ORDER BY s DESC, ip LIMIT ?2"
        }) {
            if let Ok(rows) = st.query_map(params![since, limit, next_hour(since)], |r| Ok((r.get(0)?, r.get::<_, Option<String>>(1)?.unwrap_or_default(), r.get(2)?))) {
                out.extend(rows.flatten());
            }
        }
        out
    }

    fn pairs(&self, sql: &str, since: i64, limit: i64) -> Vec<(String, i64)> {
        let db = mutex(&self.db);
        let mut out = vec![];
        if let Ok(mut st) = db.prepare(sql) {
            if let Ok(rows) = st.query_map(params![since, limit, next_hour(since)], |r| Ok((r.get(0)?, r.get(1)?))) {
                out.extend(rows.flatten());
            }
        }
        out
    }

    pub fn rows(&self, q: &str, ip: &str, result: &str, limit: i64) -> (Vec<Row>, i64) {
        self.rows_paged(q, ip, result, 0, limit)
    }

    pub fn rows_paged(&self, q: &str, ip: &str, result: &str, offset: i64, limit: i64) -> (Vec<Row>, i64) {
        let db = mutex(&self.db);
        let like = format!("%{}%", q.to_ascii_lowercase().replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"));
        let lim = limit.clamp(1, 5000);
        let off = offset.max(0);
        if off == 0 && !q.is_empty() && self.rollup_ready.load(std::sync::atomic::Ordering::Acquire) {
            if let Some(found) = rows_by_hour(&db, &like, ip, result, lim) {
                return found;
            }
        }
        let total: i64 = db
            .query_row("SELECT COUNT(*) FROM (SELECT 1 FROM q WHERE domain LIKE ?1 ESCAPE '\\' AND (?2 = '' OR ip = ?2) AND (?3 = '' OR result = ?3) ORDER BY t DESC LIMIT ?4)", params![like, ip, result, ROWS_COUNT_CAP], |r| r.get(0))
            .unwrap_or(0);
        let mut out = vec![];
        if let Ok(mut st) = db.prepare("SELECT t,ip,mac,domain,qtype,result,why,ms FROM q WHERE domain LIKE ?1 ESCAPE '\\' AND (?2 = '' OR ip = ?2) AND (?3 = '' OR result = ?3) ORDER BY t DESC, rowid DESC LIMIT ?4 OFFSET ?5") {
            if let Ok(rows) = st.query_map(params![like, ip, result, lim, off], |r| {
                Ok(Row { t: r.get(0)?, ip: r.get(1)?, mac: r.get(2)?, domain: r.get(3)?, qtype: r.get(4)?, result: r.get(5)?, why: r.get(6)?, ms: r.get(7)? })
            }) {
                out.extend(rows.flatten());
            }
        }
        (out, total)
    }

    pub fn count_since(&self, since: i64) -> i64 {
        let db = mutex(&self.db);
        db.query_row("SELECT COUNT(*) FROM q WHERE t >= ?1", params![since], |r| r.get(0)).unwrap_or(0)
    }

    pub fn ips(&self) -> Vec<(String, String)> {
        use std::sync::atomic::Ordering;
        let db = mutex(&self.db);
        if !self.clients_ready.load(Ordering::Acquire) {
            let ok = db
                .execute_batch("BEGIN; DELETE FROM clients; INSERT INTO clients(ip,mac,last) SELECT ip,MAX(mac),MAX(t) FROM q GROUP BY ip; COMMIT;")
                .is_ok();
            if ok {
                self.clients_ready.store(true, Ordering::Release);
            } else {
                let _ = db.execute_batch("ROLLBACK");
            }
        }
        let mut out = vec![];
        if let Ok(mut st) = db.prepare("SELECT ip,mac FROM clients ORDER BY ip") {
            if let Ok(rows) = st.query_map([], |r| Ok((r.get(0)?, r.get::<_, Option<String>>(1)?.unwrap_or_default()))) {
                out.extend(rows.flatten());
            }
        }
        out
    }
}

fn build_range(db: &Connection, from: i64, to: i64) -> rusqlite::Result<()> {
    db.execute("DELETE FROM dom_hour WHERE hour >= ?1 AND hour < ?2", params![from, to])?;
    db.execute("DELETE FROM ip_hour WHERE hour >= ?1 AND hour < ?2", params![from, to])?;
    db.execute("INSERT INTO dom_hour(hour,domain,n,blocked) SELECT t/3600*3600, domain, COUNT(*), SUM(result='blocked') FROM q WHERE t >= ?1 AND t < ?2 GROUP BY 1,2", params![from, to])?;
    db.execute("INSERT INTO ip_hour(hour,ip,mac,n) SELECT t/3600*3600, ip, MAX(mac), COUNT(*) FROM q WHERE t >= ?1 AND t < ?2 GROUP BY 1,2", params![from, to])?;
    Ok(())
}

fn rows_by_hour(db: &Connection, like: &str, ip: &str, result: &str, limit: i64) -> Option<(Vec<Row>, i64)> {
    let hours: Vec<i64> = db
        .prepare("SELECT hour FROM dom_hour WHERE domain LIKE ?1 ESCAPE '\\' GROUP BY hour ORDER BY hour DESC LIMIT 301")
        .and_then(|mut st| st.query_map(params![like], |r| r.get(0)).map(|m| m.flatten().collect()))
        .ok()?;
    if hours.len() > 300 {
        return None;
    }
    let mut count = db.prepare_cached("SELECT COUNT(*) FROM q WHERE t >= ?4 AND t < ?4 + 3600 AND domain LIKE ?1 ESCAPE '\\' AND (?2 = '' OR ip = ?2) AND (?3 = '' OR result = ?3)").ok()?;
    let mut total = 0i64;
    for h in &hours {
        total += count.query_row(params![like, ip, result, h], |r| r.get::<_, i64>(0)).unwrap_or(0);
        if total >= ROWS_COUNT_CAP {
            total = ROWS_COUNT_CAP;
            break;
        }
    }
    let mut st = db.prepare_cached("SELECT t,ip,mac,domain,qtype,result,why,ms FROM q WHERE t >= ?4 AND t < ?4 + 3600 AND domain LIKE ?1 ESCAPE '\\' AND (?2 = '' OR ip = ?2) AND (?3 = '' OR result = ?3) ORDER BY t DESC, rowid DESC LIMIT ?5").ok()?;
    let mut out = vec![];
    for h in &hours {
        let left = limit - out.len() as i64;
        if left <= 0 {
            break;
        }
        if let Ok(rows) = st.query_map(params![like, ip, result, h, left], |r| {
            Ok(Row { t: r.get(0)?, ip: r.get(1)?, mac: r.get(2)?, domain: r.get(3)?, qtype: r.get(4)?, result: r.get(5)?, why: r.get(6)?, ms: r.get(7)? })
        }) {
            out.extend(rows.flatten());
        }
    }
    Some((out, total))
}

fn next_hour(t: i64) -> i64 {
    t.div_euclid(3600) * 3600 + if t.rem_euclid(3600) == 0 { 0 } else { 3600 }
}

fn trim_rollup(db: &Connection, cut: i64) {
    let h = cut.div_euclid(3600) * 3600;
    let _ = db.execute("DELETE FROM dom_hour WHERE hour <= ?1", params![h]);
    let _ = db.execute("DELETE FROM ip_hour WHERE hour <= ?1", params![h]);
    let _ = db.execute("INSERT INTO dom_hour(hour,domain,n,blocked) SELECT ?1, domain, COUNT(*), SUM(result='blocked') FROM q WHERE t >= ?1 AND t < ?1 + 3600 GROUP BY domain", params![h]);
    let _ = db.execute("INSERT INTO ip_hour(hour,ip,mac,n) SELECT ?1, ip, MAX(mac), COUNT(*) FROM q WHERE t >= ?1 AND t < ?1 + 3600 GROUP BY ip", params![h]);
}

fn insert(db: &Connection, r: &Row) {
    let _ = db.execute(
        "INSERT INTO q(t,ip,mac,domain,qtype,result,why,ms) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        params![r.t, r.ip, r.mac, r.domain, r.qtype, r.result, r.why, r.ms],
    );
    let _ = db.execute(
        "INSERT INTO clients(ip,mac,last) VALUES(?1,?2,?3) ON CONFLICT(ip) DO UPDATE SET mac=MAX(COALESCE(mac,''),excluded.mac), last=MAX(last,excluded.last)",
        params![r.ip, r.mac, r.t],
    );
    let blocked = (r.result == "blocked") as i64;
    let cached = (r.result == "cached") as i64;
    let timed = (r.result == "allowed") as i64;
    let _ = db.execute(
        "INSERT INTO hourly(hour,n,blocked,cached,ms_sum,ms_n) VALUES(?1,1,?2,?3,?4,?5)
         ON CONFLICT(hour) DO UPDATE SET n=n+1, blocked=blocked+?2, cached=cached+?3, ms_sum=ms_sum+?4, ms_n=ms_n+?5",
        params![r.t / 3600 * 3600, blocked, cached, r.ms * timed, timed],
    );
    let h = r.t.div_euclid(3600) * 3600;
    let _ = db.execute(
        "INSERT INTO dom_hour(hour,domain,n,blocked) VALUES(?1,?2,1,?3) ON CONFLICT(hour,domain) DO UPDATE SET n=n+1, blocked=blocked+?3",
        params![h, r.domain, blocked],
    );
    let _ = db.execute(
        "INSERT INTO ip_hour(hour,ip,mac,n) VALUES(?1,?2,?3,1) ON CONFLICT(hour,ip) DO UPDATE SET n=n+1, mac=MAX(COALESCE(mac,''),excluded.mac)",
        params![h, r.ip, r.mac],
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_list_comes_from_the_summary_and_matches_the_log() {
        let dir = std::env::temp_dir().join(format!("qlog-clients-{}-{}", std::process::id(), crate::auth::token()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("q.db").display().to_string();
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch("CREATE TABLE q(t INTEGER, ip TEXT, mac TEXT, domain TEXT, qtype TEXT, result TEXT, why TEXT, ms INTEGER);
                INSERT INTO q VALUES(100,'10.0.0.9','aa:00','old.example','A','allowed','',1);
                INSERT INTO q VALUES(5000,'10.0.0.2','bb:00','a.example','A','allowed','',1);").unwrap();
        }
        let q = QLog::open(&path).unwrap();
        let old = |q: &QLog| -> Vec<(String, String)> {
            let db = mutex(&q.db);
            let mut st = db.prepare("SELECT ip,MAX(mac) FROM q GROUP BY ip ORDER BY ip").unwrap();
            let v = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().flatten().collect();
            v
        };
        q.add(&row(6000, "10.0.0.3", "x.example", "blocked", 0));
        assert_eq!(q.ips(), old(&q), "a log from an older build is counted on the first call");
        q.add(&row(7000, "10.0.0.4", "y.example", "allowed", 3));
        q.add(&row(7001, "10.0.0.2", "z.example", "cached", 0));
        assert_eq!(q.ips(), old(&q), "new devices show up without a rescan");
        assert_eq!(q.ips().len(), 4);
        q.prune(1000 + 86400, 1);
        assert_eq!(q.ips(), old(&q), "pruned-away devices leave the list");
        assert!(!q.ips().iter().any(|(ip, _)| ip == "10.0.0.9"));
        q.clear();
        assert!(q.ips().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn row(t: i64, ip: &str, d: &str, res: &str, ms: i64) -> Row {
        Row { t, ip: ip.into(), mac: "aa:bb:cc:dd:ee:ff".into(), domain: d.into(), qtype: "A".into(), result: res.into(), why: String::new(), ms }
    }

    #[test]
    fn totals_tops_rows_and_prune() {
        let dir = std::env::temp_dir().join(format!("qlog-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let p = dir.join("dns.db");
        let _ = std::fs::remove_file(&p);
        let l = QLog::open(p.to_str().unwrap()).unwrap();
        let now = 1_800_000_000 / 3600 * 3600 + 1800;
        l.add(&row(now - 10, "10.0.0.2", "a.com", "allowed", 20));
        l.add(&row(now - 9, "10.0.0.2", "a.com", "cached", 0));
        l.add(&row(now - 8, "10.0.0.3", "ads.x.com", "blocked", 0));
        l.add(&row(now - 7200, "10.0.0.3", "b_c.com", "allowed", 40));
        l.add(&row(now - 10 * 86400, "10.0.0.4", "old.com", "allowed", 5));
        let t = l.totals(now - 86400);
        assert_eq!(t, Totals { queries: 4, blocked: 1, cached: 1, ms_sum: 60, ms_n: 2 });
        assert_eq!(l.top_domains(now - 86400, false, 10)[0], ("a.com".to_string(), 2));
        assert_eq!(l.top_domains(now - 86400, true, 10), vec![("ads.x.com".to_string(), 1)]);
        assert_eq!(l.top_clients(now - 86400, 10).len(), 2);
        let (r, n) = l.rows("A.COM", "", "", 10);
        assert_eq!((r.len(), n), (2, 2));
        assert_eq!(r[0].result, "cached", "newest first");
        let (r, _) = l.rows("_", "", "", 10);
        assert_eq!(r.len(), 1, "underscore is literal");
        assert_eq!(l.rows("", "10.0.0.3", "blocked", 10).1, 1);
        let c = l.chart(now - 86400, now, 24);
        assert_eq!(c.iter().map(|x| x.0 + x.1).sum::<i64>(), 4);
        assert_eq!(c[23], (2, 1));
        l.prune(now, 7);
        assert_eq!(l.rows("old", "", "", 10).1, 0);
        assert_eq!(l.totals(0).queries, 5, "hourly kept 31 days");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn last_hour_counts_exactly_sixty_minutes() {
        let l = QLog::open(":memory:").unwrap();
        let now = 1_796_000_000 / 3600 * 3600 + 1800;
        l.add(&row(now - 3700, "10.0.0.2", "old.com", "allowed", 10));
        l.add(&row(now - 3500, "10.0.0.2", "a.com", "blocked", 0));
        l.add(&row(now - 10, "10.0.0.2", "b.com", "allowed", 30));
        let t = l.totals(now - 3600);
        assert_eq!(t, Totals { queries: 2, blocked: 1, cached: 0, ms_sum: 30, ms_n: 1 });
        let c = l.chart(now - 3600, now, 12);
        assert_eq!(c.iter().map(|x| x.0 + x.1).sum::<i64>(), 2);
        assert_eq!(c[0], (0, 1));
        let f = l.chart_fine(now - 3600, now, 12);
        assert_eq!(f.iter().map(|x| x.0 + x.1).sum::<i64>(), 2);
    }

    #[test]
    fn size_cap_drops_oldest_first() {
        let l = QLog::open(":memory:").unwrap();
        for i in 0..4000 {
            l.add(&row(1_000_000 + i, "10.0.0.2", &format!("name-{i}.example.com"), "allowed", 5));
        }
        let before = l.used_bytes();
        assert!(before > 100_000);
        let gone = l.cap(before / 2, 0, &|| u64::MAX);
        assert!(gone > 0 && l.used_bytes() <= before / 2, "shrank under the cap");
        let (r, _) = l.rows("", "", "", 1);
        assert_eq!(r[0].t, 1_000_000 + 3999, "newest kept");
        assert_eq!(l.totals(0).queries, 4000, "hourly totals stay");
        assert!(l.cap(i64::MAX, 10, &|| 0) > 0);
        assert_eq!(l.rows("", "", "", 1).1, 0);
        assert_eq!(l.cap(i64::MAX, 10, &|| 0), 0);
    }

    #[test]
    fn add_all_counts_like_add() {
        let dir = std::env::temp_dir().join(format!("qlog-all-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let open = |n: &str| {
            let p = dir.join(n);
            let _ = std::fs::remove_file(&p);
            QLog::open(p.to_str().unwrap()).unwrap()
        };
        let now = 1_800_000_000 / 3600 * 3600 + 1800;
        let rows = [row(now - 3, "10.0.0.2", "a.com", "allowed", 20), row(now - 2, "10.0.0.2", "a.com", "cached", 0), row(now - 1, "10.0.0.3", "ads.x.com", "blocked", 0)];
        let (one, all) = (open("one.db"), open("all.db"));
        for r in &rows {
            one.add(r);
        }
        all.add_all(&rows);
        assert_eq!(all.totals(0), one.totals(0));
        assert_eq!(all.rows("", "", "", 10).1, 3);
        all.add_all(&[]);
        all.add(&row(now, "10.0.0.4", "b.com", "allowed", 5));
        assert_eq!(all.rows("", "", "", 10).1, 4, "no transaction left open");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_log_page_count_stops_at_the_cap_on_a_big_log() {
        let l = QLog::open(":memory:").unwrap();
        {
            let db = mutex(&l.db);
            db.execute_batch("BEGIN; WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM n WHERE i < 599999) INSERT INTO q(t,ip,mac,domain,qtype,result,why,ms) SELECT 1000000+i, '10.0.0.'||(i%40), '', 'd'||(i%5000)||'.example', 'A', 'allowed', '', 1 FROM n; COMMIT;").unwrap();
        }
        l.rollup_ready.store(false, std::sync::atomic::Ordering::Release);
        let _ = l.rows("", "", "", 500);
        let s = std::time::Instant::now();
        let (r, n) = l.rows("", "", "", 500);
        let ms = s.elapsed().as_millis();
        assert_eq!((r.len(), n), (500, ROWS_COUNT_CAP));
        assert_eq!(r[0].t, 1_599_999);
        assert!(ms < 150, "log page took {ms} ms on 600000 rows");
        assert_eq!(l.rows("d7.example", "", "", 500).1, 120);
        l.clients_ready.store(false, std::sync::atomic::Ordering::Release);
        let s = std::time::Instant::now();
        assert_eq!(l.ips().len(), 40);
        let s2 = std::time::Instant::now();
        assert_eq!(l.ips().len(), 40);
        assert!(s2.elapsed().as_millis() < 20, "device list is cached after the first build, which took {} ms", (s2 - s).as_millis());
    }

    #[test]
    fn top_lists_from_the_hourly_rollup_match_the_raw_log_and_are_quick() {
        let l = QLog::open(":memory:").unwrap();
        let mut rows = vec![];
        let mut x: u64 = 7;
        for i in 0..40000i64 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let d = (x >> 33) % 300;
            let ip = (x >> 20) % 30;
            let res = if d % 7 == 0 { "blocked" } else { "allowed" };
            rows.push(Row { t: 1_000_000 + i * 13, ip: format!("10.0.0.{ip}"), mac: format!("m{ip}"), domain: format!("d{d}.example"), qtype: "A".into(), result: res.into(), why: String::new(), ms: 1 });
        }
        l.add_all(&rows[..20000]);
        let raw_dom = |l: &QLog, since: i64, b: bool| -> Vec<(String, i64)> {
            let db = mutex(&l.db);
            let sql = if b { "SELECT domain,COUNT(*) c FROM q WHERE t >= ?1 AND result='blocked' GROUP BY domain ORDER BY c DESC, domain LIMIT 10" } else { "SELECT domain,COUNT(*) c FROM q WHERE t >= ?1 GROUP BY domain ORDER BY c DESC, domain LIMIT 10" };
            let mut st = db.prepare(sql).unwrap();
            st.query_map(params![since], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().flatten().collect()
        };
        let raw_ip = |l: &QLog, since: i64| -> Vec<(String, String, i64)> {
            let db = mutex(&l.db);
            let mut st = db.prepare("SELECT ip,MAX(mac),COUNT(*) c FROM q WHERE t >= ?1 GROUP BY ip ORDER BY c DESC, ip LIMIT 10").unwrap();
            st.query_map(params![since], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap().flatten().collect()
        };
        let check = |l: &QLog, what: &str| {
            for since in [0, 1_000_000, 1_001_234, 1_003_600, 1_100_001, 1_250_000, 1_519_999, 2_000_000] {
                assert_eq!(l.top_domains(since, false, 10), raw_dom(l, since, false), "{what}: top domains since {since}");
                assert_eq!(l.top_domains(since, true, 10), raw_dom(l, since, true), "{what}: top blocked since {since}");
                assert_eq!(l.top_clients(since, 10), raw_ip(l, since), "{what}: top clients since {since}");
            }
        };
        check(&l, "first build");
        l.add_all(&rows[20000..30000]);
        for r in &rows[30000..] {
            l.add(r);
        }
        check(&l, "kept up by inserts");
        l.prune(1_000_000 + 86400 + 1234, 1);
        check(&l, "after prune");
        let before = l.used_bytes();
        l.cap(before * 3 / 4, 0, &|| u64::MAX);
        check(&l, "after cap");
        l.rollup_ready.store(false, std::sync::atomic::Ordering::Release);
        check(&l, "raw while the rollup is not ready");
        l.build_rollup();
        assert!(l.rollup_ready.load(std::sync::atomic::Ordering::Acquire));
        check(&l, "rebuilt day by day");
        l.clear();
        assert!(l.top_domains(0, false, 10).is_empty());
        let big = QLog::open(":memory:").unwrap();
        {
            let db = mutex(&big.db);
            db.execute_batch("BEGIN; WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM n WHERE i < 599999) INSERT INTO q(t,ip,mac,domain,qtype,result,why,ms) SELECT 1000000+i, '10.0.0.'||(i%40), '', 'd'||(i%300)||'.example', 'A', CASE WHEN i%9=0 THEN 'blocked' ELSE 'allowed' END, '', 1 FROM n; COMMIT;").unwrap();
        }
        big.rollup_ready.store(false, std::sync::atomic::Ordering::Release);
        big.build_rollup();
        let s = std::time::Instant::now();
        let a = big.top_domains(1_000_100, false, 10);
        let b = big.top_domains(1_000_100, true, 10);
        let c = big.top_clients(1_000_100, 10);
        let ms = s.elapsed().as_millis();
        assert_eq!((a.len(), b.len(), c.len()), (10, 10, 10));
        let s = std::time::Instant::now();
        let ra = raw_dom(&big, 1_000_100, false);
        let rb = raw_dom(&big, 1_000_100, true);
        let rc = raw_ip(&big, 1_000_100);
        let raw_ms = s.elapsed().as_millis();
        assert_eq!((a, b, c), (ra, rb, rc));
        assert!(ms * 4 < raw_ms, "the three top lists took {ms} ms from the rollup and {raw_ms} ms from the raw log");
    }

    #[test]
    fn the_rollup_build_lets_log_writes_in_between_days_and_counts_every_row() {
        let l = std::sync::Arc::new(QLog::open(":memory:").unwrap());
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        let start = now - 7 * 86400;
        {
            let db = mutex(&l.db);
            db.execute("WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM n WHERE i < 599999) INSERT INTO q(t,ip,mac,domain,qtype,result,why,ms) SELECT ?1 + i, '10.0.0.'||(i%40), '', 'd'||(i%300)||'.example', 'A', 'allowed', '', 1 FROM n", params![start]).unwrap();
        }
        l.rollup_ready.store(false, std::sync::atomic::Ordering::Release);
        let w = l.clone();
        let done = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let d2 = done.clone();
        let writer = std::thread::spawn(move || {
            let mut worst = std::time::Duration::ZERO;
            for i in 0..400i64 {
                d2.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let s = std::time::Instant::now();
                w.add(&Row { t: now - 3 * 86400 + i, ip: "10.0.0.250".into(), mac: String::new(), domain: "late.example".into(), qtype: "A".into(), result: "allowed".into(), why: String::new(), ms: 1 });
                worst = worst.max(s.elapsed());
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            worst
        });
        let s = std::time::Instant::now();
        l.build_rollup();
        let build = s.elapsed();
        let during = done.load(std::sync::atomic::Ordering::Relaxed);
        let worst = writer.join().unwrap();
        assert!(l.rollup_ready.load(std::sync::atomic::Ordering::Acquire));
        let db = mutex(&l.db);
        let q: i64 = db.query_row("SELECT COUNT(*) FROM q", [], |r| r.get(0)).unwrap();
        let rolled: i64 = db.query_row("SELECT SUM(n) FROM dom_hour", [], |r| r.get(0)).unwrap();
        let by_ip: i64 = db.query_row("SELECT SUM(n) FROM ip_hour", [], |r| r.get(0)).unwrap();
        let late: i64 = db.query_row("SELECT COALESCE(SUM(n),0) FROM dom_hour WHERE domain='late.example'", [], |r| r.get(0)).unwrap();
        drop(db);
        assert_eq!((q, rolled, by_ip, late), (600_400, 600_400, 600_400, 400), "every row counted once");
        assert!(during >= 8, "only {during} log writes got in during the {build:?} build (longest wait {worst:?})");
        eprintln!("rollup build {build:?}, longest log write wait {worst:?}");
    }

    #[test]
    fn a_rare_domain_search_reads_only_the_hours_it_appears_in() {
        let l = QLog::open(":memory:").unwrap();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        let start = now - 7 * 86400;
        {
            let db = mutex(&l.db);
            db.execute("WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM n WHERE i < 599999) INSERT INTO q(t,ip,mac,domain,qtype,result,why,ms) SELECT ?1 + i, '10.0.0.'||(i%40), '', CASE WHEN i IN (100, 100000, 100001, 400000) THEN 'zz-rare_one.example' ELSE 'd'||(i%300)||'.example' END, 'A', CASE WHEN i%2=0 THEN 'blocked' ELSE 'allowed' END, '', 1 FROM n", params![start]).unwrap();
        }
        let old = |l: &QLog, q: &str, ip: &str, res: &str| {
            let r = l.rollup_ready.swap(false, std::sync::atomic::Ordering::AcqRel);
            let s = std::time::Instant::now();
            let out = l.rows(q, ip, res, 500);
            let ms = s.elapsed();
            l.rollup_ready.store(r, std::sync::atomic::Ordering::Release);
            (out, ms)
        };
        l.rollup_ready.store(false, std::sync::atomic::Ordering::Release);
        l.build_rollup();
        for (q, ip, res) in [("rare_one", "", ""), ("RARE", "", ""), ("zz-rare", "", "blocked"), ("rare", "10.0.0.20", ""), ("_one", "", ""), ("d17.", "", ""), ("nothing-here", "", "")] {
            let s = std::time::Instant::now();
            let new = l.rows(q, ip, res, 500);
            let new_ms = s.elapsed();
            let (want, old_ms) = old(&l, q, ip, res);
            assert_eq!(new, want, "search {q:?} ip {ip:?} result {res:?}");
            if q == "rare_one" {
                assert_eq!(new.1, 4);
                assert_eq!(new.0[0].t, start + 400000);
                assert!(new_ms * 4 < old_ms, "rare search took {new_ms:?}, the full scan {old_ms:?}");
            }
        }
    }
}
