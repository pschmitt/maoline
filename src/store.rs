//! The state directory. Everything lives in one SQLite database,
//! `maoline.db` (WAL mode), shared by the watcher, `maoline web`, the TUI and
//! the CLI:
//!
//! - `events`: the event log (indexed by time, source, kind and severity).
//! - `acks`: acknowledged event ids.
//! - `maintenance_windows`: announced maintenance.
//! - `source_state`: what every source saw last, as JSON (the watcher).
//! - `source_status`: per-source poll status, as JSON (the watcher).
//! - `meta`: small values such as the guest clean-shutdown marker.
//! - `schema_version`: the migration level.
//!
//! Every call opens its own short-lived connection with a busy timeout, so
//! processes never hold the database between operations. State written by
//! older versions as plain files (`events.jsonl`, `acks.json`, `state.json`,
//! `status.json`, `expectations.json`, `guest-shutdown.json`) is imported in
//! one transaction when the database is first created, and the files are
//! renamed to `*.migrated`; they are never deleted.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use jiff::{SignedDuration, Timestamp};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::event::Event;
use crate::maintenance::MaintenanceWindow;

/// The database file inside the state directory.
pub const DB_FILE: &str = "maoline.db";

/// How long a connection waits for another process's write lock.
const BUSY_TIMEOUT: Duration = Duration::from_secs(10);

/// Schema migrations, applied in order. Index `i` brings the database to
/// version `i + 1`. Never edit a released entry; append a new one.
const MIGRATIONS: &[&str] = &["
    CREATE TABLE events (
        seq           INTEGER PRIMARY KEY AUTOINCREMENT,
        id            TEXT NOT NULL UNIQUE,
        observed_at   INTEGER NOT NULL,
        time          INTEGER NOT NULL,
        source        TEXT NOT NULL,
        kind          TEXT NOT NULL,
        severity      TEXT NOT NULL,
        resource_id   TEXT,
        resource_name TEXT,
        json          TEXT NOT NULL
    );
    CREATE INDEX events_time ON events (time);
    CREATE INDEX events_observed_at ON events (observed_at);
    CREATE INDEX events_source ON events (source);
    CREATE INDEX events_kind ON events (kind);
    CREATE INDEX events_severity ON events (severity);
    CREATE TABLE acks (
        event_id TEXT PRIMARY KEY,
        acked_at INTEGER NOT NULL
    );
    CREATE TABLE maintenance_windows (
        id       TEXT PRIMARY KEY,
        from_ts  INTEGER NOT NULL,
        until_ts INTEGER NOT NULL,
        resource TEXT,
        source   TEXT,
        kinds    TEXT NOT NULL DEFAULT '[]',
        reason   TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX maintenance_windows_until ON maintenance_windows (until_ts);
    CREATE TABLE source_state (
        source TEXT PRIMARY KEY,
        json   TEXT NOT NULL
    );
    CREATE TABLE source_status (
        source TEXT PRIMARY KEY,
        json   TEXT NOT NULL
    );
    CREATE TABLE meta (
        key   TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );
    "];

#[derive(Debug, Clone)]
pub struct Store {
    dir: PathBuf,
}

/// Poll status of one source.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SourceStatus {
    #[serde(default)]
    pub last_poll: Option<Timestamp>,
    #[serde(default)]
    pub last_ok: Option<Timestamp>,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub consecutive_failures: u32,
    /// The provider: `openstack`, `oci`, `wasabi` or `guest`.
    #[serde(default)]
    pub kind: String,
    /// What the source watches, for display (e.g. "4 servers").
    #[serde(default)]
    pub summary: Option<String>,
    /// The watched resources as of the last successful poll.
    #[serde(default)]
    pub resources: Vec<ResourceRow>,
}

/// One watched resource, for `maoline status` and the TUI.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ResourceRow {
    pub id: String,
    pub name: String,
    /// Lifecycle state (ACTIVE, RUNNING, ...).
    pub state: String,
    /// Where it runs, as far as the provider tells (host hash, fault domain).
    #[serde(default)]
    pub location: String,
    /// `server`, `volume`, `instance`, `guest`, `bucket` or `user`.
    #[serde(default)]
    pub kind: String,
    /// What the provider says about it (flavor, zone, addresses, ...), for
    /// display.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub facts: BTreeMap<String, String>,
    /// Ids of related resources: the servers a volume is attached to.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related: Vec<String>,
}

/// Written when the watcher is stopped, so the next boot can tell a clean
/// shutdown from a hard reset.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShutdownMarker {
    pub boot_id: String,
    pub at: Timestamp,
}

fn ms(t: Timestamp) -> i64 {
    t.as_millisecond()
}

fn from_ms(v: i64) -> Result<Timestamp> {
    Timestamp::from_millisecond(v).with_context(|| format!("bad timestamp {v}"))
}

fn insert_event(tx: &Transaction, ev: &Event) -> Result<usize> {
    Ok(tx.execute(
        "INSERT OR IGNORE INTO events
         (id, observed_at, time, source, kind, severity, resource_id, resource_name, json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            ev.id,
            ms(ev.observed_at),
            ms(ev.time()),
            ev.source,
            ev.kind,
            ev.severity.as_str(),
            ev.resource_id,
            ev.resource_name,
            serde_json::to_string(ev)?,
        ],
    )?)
}

fn insert_window(tx: &Transaction, w: &MaintenanceWindow) -> Result<()> {
    tx.execute(
        "INSERT OR REPLACE INTO maintenance_windows
         (id, from_ts, until_ts, resource, source, kinds, reason)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            w.id,
            ms(w.from),
            ms(w.until),
            w.resource,
            w.source,
            serde_json::to_string(&w.kinds)?,
            w.reason,
        ],
    )?;
    Ok(())
}

/// A legacy file, if it exists and is not empty.
fn read_legacy<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match fs::read(path) {
        Ok(b) if b.iter().all(u8::is_ascii_whitespace) => Ok(None),
        Ok(b) => serde_json::from_slice(&b)
            .map(Some)
            .with_context(|| format!("parsing {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// The plain files older versions kept in the state directory.
const LEGACY_FILES: [&str; 6] = [
    "events.jsonl",
    "acks.json",
    "state.json",
    "status.json",
    "expectations.json",
    "guest-shutdown.json",
];

impl Store {
    /// Open (and create or migrate) the database in `dir`.
    pub fn open(dir: &Path) -> Result<Self> {
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        // Events name resources and actors: keep them private.
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        let store = Store {
            dir: dir.to_path_buf(),
        };
        // Create the file private; SQLite gives -wal and -shm the same mode.
        let db = store.db_path();
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&db)
            .with_context(|| format!("creating {}", db.display()))?;
        let mut conn = store.conn()?;
        conn.query_row("PRAGMA journal_mode = WAL", [], |_| Ok(()))
            .context("enabling WAL")?;
        let imported = store.migrate(&mut conn)?;
        for name in imported {
            let from = dir.join(name);
            let mut to = dir.join(format!("{name}.migrated"));
            if to.exists() {
                to = dir.join(format!("{name}.{}.migrated", Timestamp::now().as_second()));
            }
            fs::rename(&from, &to)
                .with_context(|| format!("renaming {} to {}", from.display(), to.display()))?;
        }
        Ok(store)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn db_path(&self) -> PathBuf {
        self.dir.join(DB_FILE)
    }

    fn conn(&self) -> Result<Connection> {
        let p = self.db_path();
        let conn = Connection::open(&p).with_context(|| format!("opening {}", p.display()))?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        Ok(conn)
    }

    fn write<T>(&self, f: impl FnOnce(&Transaction) -> Result<T>) -> Result<T> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let out = f(&tx)?;
        tx.commit()?;
        Ok(out)
    }

    /// Bring the schema up to date. A database created just now also imports
    /// the legacy files; the names of the files that were imported are
    /// returned, to be renamed once the transaction is committed.
    fn migrate(&self, conn: &mut Connection) -> Result<Vec<&'static str>> {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)",
            [],
        )?;
        let version: Option<i64> = tx
            .query_row("SELECT version FROM schema_version", [], |r| r.get(0))
            .optional()?;
        let current = usize::try_from(version.unwrap_or(0))?;
        if current > MIGRATIONS.len() {
            anyhow::bail!(
                "{} is from a newer maoline (schema {current}, this one knows {})",
                self.db_path().display(),
                MIGRATIONS.len()
            );
        }
        for sql in &MIGRATIONS[current..] {
            tx.execute_batch(sql)?;
        }
        let imported = if version.is_none() {
            self.import_legacy(&tx)?
        } else {
            Vec::new()
        };
        if current < MIGRATIONS.len() {
            tx.execute("DELETE FROM schema_version", [])?;
            tx.execute(
                "INSERT INTO schema_version (version) VALUES (?1)",
                [MIGRATIONS.len() as i64],
            )?;
        }
        tx.commit()?;
        Ok(imported)
    }

    /// Import the plain files of older versions. Unparsable event lines are
    /// skipped (as they always were); any other unreadable file aborts, so
    /// nothing is half-imported and the files stay where they are.
    fn import_legacy(&self, tx: &Transaction) -> Result<Vec<&'static str>> {
        let mut imported = Vec::new();
        for name in LEGACY_FILES {
            let p = self.dir.join(name);
            if !p.exists() {
                continue;
            }
            match name {
                "events.jsonl" => {
                    let text = fs::read_to_string(&p)
                        .with_context(|| format!("reading {}", p.display()))?;
                    for ev in text
                        .lines()
                        .filter_map(|l| serde_json::from_str::<Event>(l).ok())
                    {
                        insert_event(tx, &ev)?;
                    }
                }
                "acks.json" => {
                    let ids: BTreeSet<String> = read_legacy(&p)?.unwrap_or_default();
                    for id in ids {
                        tx.execute(
                            "INSERT OR IGNORE INTO acks (event_id, acked_at) VALUES (?1, ?2)",
                            params![id, ms(Timestamp::now())],
                        )?;
                    }
                }
                "state.json" => {
                    let m: BTreeMap<String, serde_json::Value> =
                        read_legacy(&p)?.unwrap_or_default();
                    for (k, v) in m {
                        tx.execute(
                            "INSERT OR REPLACE INTO source_state (source, json) VALUES (?1, ?2)",
                            params![k, serde_json::to_string(&v)?],
                        )?;
                    }
                }
                "status.json" => {
                    let m: BTreeMap<String, SourceStatus> = read_legacy(&p)?.unwrap_or_default();
                    for (k, v) in m {
                        tx.execute(
                            "INSERT OR REPLACE INTO source_status (source, json) VALUES (?1, ?2)",
                            params![k, serde_json::to_string(&v)?],
                        )?;
                    }
                }
                "expectations.json" => {
                    let all: Vec<MaintenanceWindow> = read_legacy(&p)?.unwrap_or_default();
                    for w in &all {
                        insert_window(tx, w)?;
                    }
                }
                "guest-shutdown.json" => {
                    let m: Option<ShutdownMarker> = read_legacy(&p)?.flatten();
                    if let Some(m) = m {
                        tx.execute(
                            "INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)",
                            params![SHUTDOWN_KEY, serde_json::to_string(&m)?],
                        )?;
                    }
                }
                _ => unreachable!(),
            }
            imported.push(name);
        }
        Ok(imported)
    }

    // --- per-source state -------------------------------------------------

    fn load_json_map<T: DeserializeOwned>(&self, table: &str) -> Result<BTreeMap<String, T>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(&format!("SELECT source, json FROM {table}"))?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        let mut out = BTreeMap::new();
        for row in rows {
            let (k, v) = row?;
            out.insert(
                k.clone(),
                serde_json::from_str(&v).with_context(|| format!("parsing {table} of {k}"))?,
            );
        }
        Ok(out)
    }

    fn save_json_map<T: Serialize>(&self, table: &str, map: &BTreeMap<String, T>) -> Result<()> {
        self.write(|tx| {
            tx.execute(&format!("DELETE FROM {table}"), [])?;
            let mut stmt = tx.prepare(&format!(
                "INSERT INTO {table} (source, json) VALUES (?1, ?2)"
            ))?;
            for (k, v) in map {
                stmt.execute(params![k, serde_json::to_string(v)?])?;
            }
            Ok(())
        })
    }

    pub fn load_state(&self) -> Result<BTreeMap<String, serde_json::Value>> {
        self.load_json_map("source_state")
    }

    pub fn save_state(&self, state: &BTreeMap<String, serde_json::Value>) -> Result<()> {
        self.save_json_map("source_state", state)
    }

    pub fn load_status(&self) -> Result<BTreeMap<String, SourceStatus>> {
        self.load_json_map("source_status")
    }

    pub fn save_status(&self, status: &BTreeMap<String, SourceStatus>) -> Result<()> {
        self.save_json_map("source_status", status)
    }

    // --- events -----------------------------------------------------------

    /// Log events. An id that is already logged is kept as it is.
    pub fn append_events(&self, events: &[Event]) -> Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        self.write(|tx| {
            for ev in events {
                insert_event(tx, ev)?;
            }
            Ok(())
        })
    }

    /// All events, oldest first. Rows that do not parse are skipped.
    pub fn load_events(&self) -> Result<Vec<Event>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare("SELECT json FROM events ORDER BY seq")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            if let Ok(ev) = serde_json::from_str::<Event>(&row?) {
                out.push(ev);
            }
        }
        Ok(out)
    }

    /// Up to `limit` events, newest first, logged before the event `before`
    /// (from the newest when `None`). An unknown `before` gives none.
    pub fn events_page(&self, before: Option<&str>, limit: usize) -> Result<Vec<Event>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT json FROM events
             WHERE ?1 IS NULL OR seq < (SELECT seq FROM events WHERE id = ?1)
             ORDER BY seq DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(rusqlite::params![before, limit as i64], |r| {
            r.get::<_, String>(0)
        })?;
        let mut out = Vec::new();
        for row in rows {
            if let Ok(ev) = serde_json::from_str::<Event>(&row?) {
                out.push(ev);
            }
        }
        Ok(out)
    }

    /// Ids of every event already logged.
    pub fn known_event_ids(&self) -> Result<BTreeSet<String>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare("SELECT id FROM events")?;
        let ids = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(ids)
    }

    /// Drop events older than `days` days (and the acknowledgements of events
    /// that are gone).
    pub fn prune_events(&self, days: u64) -> Result<usize> {
        let cutoff = Timestamp::now() - SignedDuration::from_hours(24 * days as i64);
        self.write(|tx| {
            let n = tx.execute("DELETE FROM events WHERE observed_at < ?1", [ms(cutoff)])?;
            if n > 0 {
                tx.execute(
                    "DELETE FROM acks WHERE event_id NOT IN (SELECT id FROM events)",
                    [],
                )?;
            }
            Ok(n)
        })
    }

    // --- acknowledgements -------------------------------------------------

    pub fn load_acks(&self) -> Result<BTreeSet<String>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare("SELECT event_id FROM acks")?;
        let ids = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(ids)
    }

    /// Acknowledge events; returns how many were not acknowledged before.
    pub fn ack(&self, ids: &[String]) -> Result<usize> {
        self.write(|tx| {
            let now = ms(Timestamp::now());
            let mut n = 0;
            for id in ids {
                n += tx.execute(
                    "INSERT OR IGNORE INTO acks (event_id, acked_at) VALUES (?1, ?2)",
                    params![id, now],
                )?;
            }
            Ok(n)
        })
    }

    pub fn unack(&self, ids: &[String]) -> Result<()> {
        self.write(|tx| {
            for id in ids {
                tx.execute("DELETE FROM acks WHERE event_id = ?1", [id])?;
            }
            Ok(())
        })
    }

    // --- maintenance windows ----------------------------------------------

    pub fn load_windows(&self) -> Result<Vec<MaintenanceWindow>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, from_ts, until_ts, resource, source, kinds, reason
             FROM maintenance_windows ORDER BY from_ts, rowid",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, from, until, resource, source, kinds, reason) = row?;
            out.push(MaintenanceWindow {
                id,
                from: from_ms(from)?,
                until: from_ms(until)?,
                resource,
                source,
                kinds: serde_json::from_str(&kinds).context("parsing window kinds")?,
                reason,
            });
        }
        Ok(out)
    }

    pub fn add_window(&self, w: MaintenanceWindow) -> Result<()> {
        // Forget windows that ended more than a week ago.
        let stale = ms(Timestamp::now() - SignedDuration::from_hours(24 * 7));
        self.write(|tx| {
            tx.execute(
                "DELETE FROM maintenance_windows WHERE until_ts <= ?1",
                [stale],
            )?;
            insert_window(tx, &w)
        })
    }

    pub fn remove_window(&self, id: &str) -> Result<bool> {
        self.write(|tx| Ok(tx.execute("DELETE FROM maintenance_windows WHERE id = ?1", [id])? > 0))
    }

    // --- guest shutdown marker -------------------------------------------

    pub fn load_shutdown_marker(&self) -> Result<Option<ShutdownMarker>> {
        let conn = self.conn()?;
        let v: Option<String> = conn
            .query_row(
                "SELECT value FROM meta WHERE key = ?1",
                [SHUTDOWN_KEY],
                |r| r.get(0),
            )
            .optional()?;
        v.map(|v| serde_json::from_str(&v).context("parsing the shutdown marker"))
            .transpose()
    }

    pub fn save_shutdown_marker(&self, m: &ShutdownMarker) -> Result<()> {
        self.write(|tx| {
            tx.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)",
                params![SHUTDOWN_KEY, serde_json::to_string(m)?],
            )?;
            Ok(())
        })
    }

    pub fn clear_shutdown_marker(&self) -> Result<()> {
        self.write(|tx| {
            tx.execute("DELETE FROM meta WHERE key = ?1", [SHUTDOWN_KEY])?;
            Ok(())
        })
    }
}

const SHUTDOWN_KEY: &str = "guest_shutdown";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Severity;

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("maoline-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    fn window(id: &str, until: Timestamp) -> MaintenanceWindow {
        MaintenanceWindow {
            id: id.into(),
            from: until - SignedDuration::from_hours(1),
            until,
            resource: Some("web-*".into()),
            source: None,
            kinds: vec!["guest.*".into()],
            reason: "r".into(),
        }
    }

    #[test]
    fn events_roundtrip_and_prune() {
        let d = tmpdir("events");
        let s = Store::open(&d).unwrap();
        let mut old = Event::new("s", "k", Severity::Info, "1", "old".into());
        old.observed_at = Timestamp::now() - SignedDuration::from_hours(24 * 10);
        let new = Event::new("s", "k", Severity::Warning, "2", "new".into());
        s.append_events(&[old, new.clone()]).unwrap();
        // The same id twice is logged once.
        s.append_events(std::slice::from_ref(&new)).unwrap();
        assert_eq!(s.load_events().unwrap().len(), 2);
        assert_eq!(s.known_event_ids().unwrap().len(), 2);
        assert_eq!(s.prune_events(5).unwrap(), 1);
        assert_eq!(s.load_events().unwrap(), vec![new]);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn events_page_walks_back() {
        let d = tmpdir("page");
        let s = Store::open(&d).unwrap();
        let evs: Vec<Event> = (0..5)
            .map(|i| Event::new("s", "k", Severity::Info, &i.to_string(), i.to_string()))
            .collect();
        s.append_events(&evs).unwrap();
        let first = s.events_page(None, 2).unwrap();
        assert_eq!(first, vec![evs[4].clone(), evs[3].clone()]);
        let next = s.events_page(Some(&first[1].id), 2).unwrap();
        assert_eq!(next, vec![evs[2].clone(), evs[1].clone()]);
        let last = s.events_page(Some(&next[1].id), 2).unwrap();
        assert_eq!(last, vec![evs[0].clone()]);
        assert!(s.events_page(Some(&evs[0].id), 2).unwrap().is_empty());
        assert!(s.events_page(Some("gone"), 2).unwrap().is_empty());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn acks() {
        let d = tmpdir("acks");
        let s = Store::open(&d).unwrap();
        assert_eq!(s.ack(&["a".into(), "b".into()]).unwrap(), 2);
        assert_eq!(s.ack(&["a".into()]).unwrap(), 0);
        s.unack(&["a".into()]).unwrap();
        assert_eq!(s.load_acks().unwrap().len(), 1);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn windows_roundtrip() {
        let d = tmpdir("windows");
        let s = Store::open(&d).unwrap();
        let now = Timestamp::now();
        let w = window("a", now + SignedDuration::from_hours(1));
        s.add_window(w.clone()).unwrap();
        // A window that ended long ago is dropped on the next add.
        s.add_window(window("old", now - SignedDuration::from_hours(24 * 8)))
            .unwrap();
        s.add_window(window("b", now + SignedDuration::from_hours(2)))
            .unwrap();
        let all = s.load_windows().unwrap();
        assert_eq!(all.len(), 2);
        // Millisecond precision is kept, nothing else is lost.
        assert_eq!(all[0].id, "a");
        assert_eq!(all[0].kinds, w.kinds);
        assert_eq!(all[0].resource, w.resource);
        assert_eq!(all[0].until.as_millisecond(), w.until.as_millisecond());
        assert!(s.remove_window("a").unwrap());
        assert!(!s.remove_window("a").unwrap());
        assert_eq!(s.load_windows().unwrap().len(), 1);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn state_status_and_marker() {
        let d = tmpdir("state");
        let s = Store::open(&d).unwrap();
        let mut state = BTreeMap::new();
        state.insert("a".to_string(), serde_json::json!({"seen": [1, 2]}));
        state.insert("b".to_string(), serde_json::json!(null));
        s.save_state(&state).unwrap();
        assert_eq!(s.load_state().unwrap(), state);
        state.remove("b");
        s.save_state(&state).unwrap();
        assert_eq!(s.load_state().unwrap(), state);

        let mut status = BTreeMap::new();
        status.insert(
            "a".to_string(),
            SourceStatus {
                kind: "guest".into(),
                consecutive_failures: 2,
                ..Default::default()
            },
        );
        s.save_status(&status).unwrap();
        assert_eq!(s.load_status().unwrap()["a"].consecutive_failures, 2);

        assert!(s.load_shutdown_marker().unwrap().is_none());
        let m = ShutdownMarker {
            boot_id: "boot".into(),
            at: Timestamp::now(),
        };
        s.save_shutdown_marker(&m).unwrap();
        assert_eq!(s.load_shutdown_marker().unwrap(), Some(m));
        s.clear_shutdown_marker().unwrap();
        assert!(s.load_shutdown_marker().unwrap().is_none());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn reopening_keeps_data_and_the_version() {
        let d = tmpdir("reopen");
        let s = Store::open(&d).unwrap();
        s.ack(&["x".into()]).unwrap();
        drop(s);
        let s = Store::open(&d).unwrap();
        assert_eq!(s.load_acks().unwrap().len(), 1);
        let v: i64 = s
            .conn()
            .unwrap()
            .query_row("SELECT version FROM schema_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, MIGRATIONS.len() as i64);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn two_stores_share_one_database() {
        let d = tmpdir("shared");
        let a = Store::open(&d).unwrap();
        let b = Store::open(&d).unwrap();
        a.ack(&["x".into()]).unwrap();
        assert_eq!(b.load_acks().unwrap().len(), 1);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn imports_the_legacy_files_once() {
        let d = tmpdir("legacy");
        fs::create_dir_all(&d).unwrap();
        let ev1 = Event::new("s", "k", Severity::Warning, "1", "one".into());
        let ev2 = Event::new("s", "k", Severity::Info, "2", "two".into());
        // The old field name `expected` still loads, and a broken line is skipped.
        let mut v2 = serde_json::to_value(&ev2).unwrap();
        v2.as_object_mut().unwrap().remove("in_maintenance");
        v2["expected"] = true.into();
        fs::write(
            d.join("events.jsonl"),
            format!(
                "{}\nnot json\n{}\n",
                serde_json::to_string(&ev1).unwrap(),
                v2
            ),
        )
        .unwrap();
        fs::write(d.join("acks.json"), format!("[{:?}]", ev1.id)).unwrap();
        fs::write(d.join("state.json"), r#"{"src": {"seen": ["a"]}}"#).unwrap();
        fs::write(
            d.join("status.json"),
            r#"{"src": {"kind": "oci", "consecutive_failures": 3}}"#,
        )
        .unwrap();
        let w = window("w1", Timestamp::now() + SignedDuration::from_hours(1));
        fs::write(
            d.join("expectations.json"),
            serde_json::to_string(&[&w]).unwrap(),
        )
        .unwrap();
        let m = ShutdownMarker {
            boot_id: "b".into(),
            at: Timestamp::now(),
        };
        fs::write(
            d.join("guest-shutdown.json"),
            serde_json::to_string(&Some(&m)).unwrap(),
        )
        .unwrap();

        let s = Store::open(&d).unwrap();
        let events = s.load_events().unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0], ev1);
        assert!(events[1].in_maintenance);
        assert!(s.load_acks().unwrap().contains(&ev1.id));
        assert_eq!(s.load_state().unwrap()["src"]["seen"][0], "a");
        assert_eq!(s.load_status().unwrap()["src"].consecutive_failures, 3);
        assert_eq!(s.load_windows().unwrap()[0].id, "w1");
        assert_eq!(s.load_shutdown_marker().unwrap(), Some(m));

        // Renamed, not deleted.
        for name in LEGACY_FILES {
            assert!(!d.join(name).exists(), "{name} still there");
            assert!(d.join(format!("{name}.migrated")).exists(), "{name}");
        }

        // A later open does not import again: a stale file written by an old
        // process does not overwrite what the database knows.
        s.unack(std::slice::from_ref(&ev1.id)).unwrap();
        fs::write(d.join("acks.json"), format!("[{:?}]", ev1.id)).unwrap();
        let s = Store::open(&d).unwrap();
        assert!(s.load_acks().unwrap().is_empty());
        assert!(d.join("acks.json").exists());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn broken_legacy_file_aborts_and_stays() {
        let d = tmpdir("legacy-broken");
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("acks.json"), "{not json").unwrap();
        fs::write(d.join("events.jsonl"), "").unwrap();
        assert!(Store::open(&d).is_err());
        assert!(d.join("acks.json").exists());
        assert!(d.join("events.jsonl").exists());
        // Fix the file and it imports.
        fs::write(d.join("acks.json"), r#"["a"]"#).unwrap();
        let s = Store::open(&d).unwrap();
        assert_eq!(s.load_acks().unwrap().len(), 1);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn database_is_private() {
        let d = tmpdir("mode");
        let s = Store::open(&d).unwrap();
        let mode = fs::metadata(s.db_path()).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0);
        fs::remove_dir_all(&d).unwrap();
    }
}
