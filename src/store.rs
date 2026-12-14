//! Files in the state directory. Each file has one writer:
//!
//! - `state.json`: what every source saw last (the watcher).
//! - `status.json`: per-source poll status (the watcher).
//! - `events.jsonl`: the event log, one JSON object per line (the watcher).
//! - `acks.json`: acknowledged event ids (the CLI and the TUI).
//! - `expectations.json`: announced maintenance (the CLI and the TUI).
//! - `guest-shutdown.json`: the clean-shutdown marker (the watcher).
//!
//! Writes go to a temporary file that is renamed into place, so readers
//! never see a partial file.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::event::Event;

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

/// Announced maintenance: events that match are marked expected and
/// lowered to `info`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Expectation {
    pub id: String,
    pub from: Timestamp,
    pub until: Timestamp,
    /// Resource id or name the expectation is limited to (glob allowed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// Source name it is limited to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Event kinds (globs) it is limited to. Empty: all kinds.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kinds: Vec<String>,
    #[serde(default)]
    pub reason: String,
}

impl Expectation {
    pub fn is_active(&self, at: Timestamp) -> bool {
        self.from <= at && at <= self.until
    }

    pub fn matches(&self, ev: &Event) -> bool {
        // Match on when it happened if the provider told us, else when we saw
        // it: a reboot is only noticed after it is over.
        let at = ev.time();
        let seen = ev.observed_at;
        if !(self.is_active(at) || self.is_active(seen)) {
            return false;
        }
        if let Some(src) = &self.source
            && src != &ev.source
        {
            return false;
        }
        if let Some(res) = &self.resource {
            let hit = [ev.resource_id.as_deref(), ev.resource_name.as_deref()]
                .into_iter()
                .flatten()
                .any(|v| glob_match::glob_match(res, v));
            if !hit {
                return false;
            }
        }
        self.kinds.is_empty()
            || self
                .kinds
                .iter()
                .any(|k| glob_match::glob_match(k, &ev.kind))
    }
}

impl Store {
    pub fn open(dir: &Path) -> Result<Self> {
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        // Events name resources and actors: keep them private.
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        Ok(Store {
            dir: dir.to_path_buf(),
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn read_json<T: DeserializeOwned + Default>(&self, name: &str) -> Result<T> {
        let p = self.path(name);
        match fs::read(&p) {
            Ok(b) if b.is_empty() => Ok(T::default()),
            Ok(b) => serde_json::from_slice(&b).with_context(|| format!("parsing {}", p.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(T::default()),
            Err(e) => Err(e).with_context(|| format!("reading {}", p.display())),
        }
    }

    fn write_json<T: Serialize>(&self, name: &str, value: &T) -> Result<()> {
        let p = self.path(name);
        let tmp = self.path(&format!(".{name}.tmp"));
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .with_context(|| format!("writing {}", tmp.display()))?;
        serde_json::to_writer_pretty(&mut f, value)?;
        f.write_all(b"\n")?;
        f.sync_all()?;
        fs::rename(&tmp, &p).with_context(|| format!("replacing {}", p.display()))?;
        Ok(())
    }

    // --- per-source state -------------------------------------------------

    pub fn load_state(&self) -> Result<BTreeMap<String, serde_json::Value>> {
        self.read_json("state.json")
    }

    pub fn save_state(&self, state: &BTreeMap<String, serde_json::Value>) -> Result<()> {
        self.write_json("state.json", state)
    }

    pub fn load_status(&self) -> Result<BTreeMap<String, SourceStatus>> {
        self.read_json("status.json")
    }

    pub fn save_status(&self, status: &BTreeMap<String, SourceStatus>) -> Result<()> {
        self.write_json("status.json", status)
    }

    // --- events -----------------------------------------------------------

    pub fn append_events(&self, events: &[Event]) -> Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        let p = self.path("events.jsonl");
        let mut f = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(&p)
            .with_context(|| format!("opening {}", p.display()))?;
        let mut buf = Vec::new();
        for ev in events {
            serde_json::to_writer(&mut buf, ev)?;
            buf.push(b'\n');
        }
        f.write_all(&buf)?;
        f.sync_data()?;
        Ok(())
    }

    /// All events, oldest first. Lines that do not parse are skipped.
    pub fn load_events(&self) -> Result<Vec<Event>> {
        let p = self.path("events.jsonl");
        let f = match fs::File::open(&p) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e).with_context(|| format!("reading {}", p.display())),
        };
        let mut out = Vec::new();
        for line in BufReader::new(f).lines() {
            let line = line?;
            if let Ok(ev) = serde_json::from_str::<Event>(&line) {
                out.push(ev);
            }
        }
        Ok(out)
    }

    /// Ids of every event already logged.
    pub fn known_event_ids(&self) -> Result<BTreeSet<String>> {
        Ok(self.load_events()?.into_iter().map(|e| e.id).collect())
    }

    /// Drop events older than `days` days.
    pub fn prune_events(&self, days: u64) -> Result<usize> {
        let events = self.load_events()?;
        let cutoff = Timestamp::now() - SignedDuration::from_hours(24 * days as i64);
        let keep: Vec<_> = events
            .iter()
            .filter(|e| e.observed_at >= cutoff)
            .cloned()
            .collect();
        let dropped = events.len() - keep.len();
        if dropped > 0 {
            let tmp = self.path(".events.jsonl.tmp");
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            for ev in &keep {
                serde_json::to_writer(&mut f, ev)?;
                f.write_all(b"\n")?;
            }
            f.sync_all()?;
            fs::rename(&tmp, self.path("events.jsonl"))?;
        }
        Ok(dropped)
    }

    // --- acknowledgements -------------------------------------------------

    pub fn load_acks(&self) -> Result<BTreeSet<String>> {
        self.read_json("acks.json")
    }

    pub fn ack(&self, ids: &[String]) -> Result<usize> {
        let mut acks = self.load_acks()?;
        let before = acks.len();
        acks.extend(ids.iter().cloned());
        self.write_json("acks.json", &acks)?;
        Ok(acks.len() - before)
    }

    pub fn unack(&self, ids: &[String]) -> Result<()> {
        let mut acks = self.load_acks()?;
        for id in ids {
            acks.remove(id);
        }
        self.write_json("acks.json", &acks)
    }

    // --- expectations -----------------------------------------------------

    pub fn load_expectations(&self) -> Result<Vec<Expectation>> {
        self.read_json("expectations.json")
    }

    pub fn add_expectation(&self, exp: Expectation) -> Result<()> {
        let now = Timestamp::now();
        let mut all = self.load_expectations()?;
        // Forget expectations that ended more than a week ago.
        all.retain(|e| e.until > now - SignedDuration::from_hours(24 * 7));
        all.push(exp);
        self.write_json("expectations.json", &all)
    }

    pub fn remove_expectation(&self, id: &str) -> Result<bool> {
        let mut all = self.load_expectations()?;
        let before = all.len();
        all.retain(|e| e.id != id);
        self.write_json("expectations.json", &all)?;
        Ok(all.len() != before)
    }

    // --- guest shutdown marker -------------------------------------------

    pub fn load_shutdown_marker(&self) -> Result<Option<ShutdownMarker>> {
        self.read_json("guest-shutdown.json")
    }

    pub fn save_shutdown_marker(&self, m: &ShutdownMarker) -> Result<()> {
        self.write_json("guest-shutdown.json", &Some(m))
    }

    pub fn clear_shutdown_marker(&self) -> Result<()> {
        self.write_json("guest-shutdown.json", &None::<ShutdownMarker>)
    }
}

/// Written when the watcher is stopped, so the next boot can tell a clean
/// shutdown from a hard reset.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShutdownMarker {
    pub boot_id: String,
    pub at: Timestamp,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Severity;

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("maoline-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn events_roundtrip_and_prune() {
        let d = tmpdir("events");
        let s = Store::open(&d).unwrap();
        let mut old = Event::new("s", "k", Severity::Info, "1", "old".into());
        old.observed_at = Timestamp::now() - SignedDuration::from_hours(24 * 10);
        let new = Event::new("s", "k", Severity::Warning, "2", "new".into());
        s.append_events(&[old, new.clone()]).unwrap();
        assert_eq!(s.load_events().unwrap().len(), 2);
        assert_eq!(s.prune_events(5).unwrap(), 1);
        assert_eq!(s.load_events().unwrap(), vec![new]);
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
    fn expectation_matching() {
        let now = Timestamp::now();
        let exp = Expectation {
            id: "x".into(),
            from: now - SignedDuration::from_mins(5),
            until: now + SignedDuration::from_mins(5),
            resource: Some("web-*".into()),
            source: None,
            kinds: vec!["instance.*".into()],
            reason: "test".into(),
        };
        let ev = Event::new(
            "prod",
            "instance.action",
            Severity::Warning,
            "k",
            "s".into(),
        )
        .resource("id-1", Some("web-01"));
        assert!(exp.matches(&ev));
        let other = ev.clone().resource("id-2", Some("db-01"));
        assert!(!exp.matches(&other));
        let guest = Event::new("guest", "guest.reboot", Severity::Warning, "k", "s".into())
            .resource("id-1", Some("web-01"));
        assert!(!exp.matches(&guest));
        let mut late = ev.clone();
        late.observed_at = now + SignedDuration::from_hours(1);
        late.occurred_at = Some(now + SignedDuration::from_hours(1));
        assert!(!exp.matches(&late));
    }
}
