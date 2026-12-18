//! The watcher: poll every source, log and notify new events.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::Result;
use jiff::Timestamp;

use crate::config::Config;
use crate::event::{Event, Severity};
use crate::notify;
use crate::push::Wake;
use crate::rules;
use crate::sources::{Source, guest, oci::Oci, openstack::OpenStack, wasabi::Wasabi};
use crate::store::{ShutdownMarker, SourceStatus, Store};

pub struct Watcher {
    cfg: Config,
    store: Store,
    sources: Vec<Box<dyn Source>>,
    /// Sources that could not even be set up (bad config file, key, ...).
    broken: Vec<(String, String)>,
    known: BTreeSet<String>,
    /// Early poll requests from push notifications.
    wake: Option<Arc<Wake>>,
}

impl Watcher {
    pub fn new(cfg: Config, store: Store) -> Result<Self> {
        let mut sources: Vec<Box<dyn Source>> = Vec::new();
        let mut broken = Vec::new();
        for o in &cfg.openstack {
            match OpenStack::new(o.clone()) {
                Ok(s) => sources.push(Box::new(s)),
                Err(e) => broken.push((o.name.clone(), format!("{e:#}"))),
            }
        }
        for o in &cfg.oci {
            match Oci::new(o.clone()) {
                Ok(s) => sources.push(Box::new(s)),
                Err(e) => broken.push((o.name.clone(), format!("{e:#}"))),
            }
        }
        for w in &cfg.wasabi {
            match Wasabi::new(w.clone()) {
                Ok(s) => sources.push(Box::new(s)),
                Err(e) => broken.push((w.name.clone(), format!("{e:#}"))),
            }
        }
        if let Some(g) = cfg.guest.clone().filter(|g| g.enable) {
            sources.push(Box::new(guest::Guest::new(g, store.clone())));
        }
        let known = store.known_event_ids()?;
        Ok(Watcher {
            cfg,
            store,
            sources,
            broken,
            known,
            wake: None,
        })
    }

    /// Poll a source early when a push asks for it (see `push`).
    pub fn with_wake(mut self, wake: Arc<Wake>) -> Self {
        self.wake = Some(wake);
        self
    }

    /// Poll every source once. Returns the new events (after rules).
    pub fn poll_once(&mut self) -> Result<Vec<Event>> {
        self.poll(None)
    }

    /// Poll the sources in `only` (all when `None`).
    fn poll(&mut self, only: Option<&BTreeSet<String>>) -> Result<Vec<Event>> {
        let mut state = self.store.load_state()?;
        let mut status = self.store.load_status()?;
        let windows = self.store.load_windows()?;
        let mut raw = Vec::new();
        let threshold = self.cfg.source_failure_threshold;

        type Outcome = (String, &'static str, Result<crate::sources::Poll, String>);
        let mut outcomes: Vec<Outcome> = Vec::new();
        for src in &mut self.sources {
            let name = src.name().to_string();
            if only.is_some_and(|o| !o.contains(&name)) {
                continue;
            }
            let prev = state.get(&name).cloned().unwrap_or(serde_json::Value::Null);
            let polled = src.poll(&prev).map_err(|e| format!("{e:#}"));
            outcomes.push((name, src.kind(), polled));
        }
        for (name, err) in &self.broken {
            if only.is_some_and(|o| !o.contains(name)) {
                continue;
            }
            outcomes.push((name.clone(), "", Err(err.clone())));
        }

        let now = Timestamp::now();
        for (name, kind, outcome) in outcomes {
            let st = status
                .entry(name.clone())
                .or_insert_with(SourceStatus::default);
            st.last_poll = Some(now);
            if !kind.is_empty() {
                st.kind = kind.to_string();
            }
            match outcome {
                Ok(p) => {
                    if st.consecutive_failures >= threshold {
                        raw.push(
                            Event::new(
                                "maoline",
                                "source.recovered",
                                Severity::Info,
                                &format!("{name}/{now}"),
                                format!(
                                    "{name} answers again after {} failed polls",
                                    st.consecutive_failures
                                ),
                            )
                            .resource(&name, Some(&name)),
                        );
                    }
                    st.last_ok = Some(now);
                    st.last_error = None;
                    st.consecutive_failures = 0;
                    st.summary = p.summary;
                    st.resources = p.resources;
                    raw.extend(p.events);
                    state.insert(name, p.state);
                }
                Err(msg) => {
                    eprintln!("maoline: {name}: {msg}");
                    st.consecutive_failures += 1;
                    st.last_error = Some(msg.clone());
                    if st.consecutive_failures == threshold {
                        raw.push(
                            Event::new(
                                "maoline",
                                "source.error",
                                Severity::Warning,
                                &format!("{name}/{now}"),
                                format!("{name} failed {threshold} polls in a row: {msg}"),
                            )
                            .resource(&name, Some(&name)),
                        );
                    }
                }
            }
        }

        let mut fresh = Vec::new();
        let mut outcomes = Vec::new();
        // Failed rule actions raise `rule.failed` events, which go through
        // the same rules and notifiers.
        let mut queue: std::collections::VecDeque<Event> = raw.into();
        while let Some(ev) = queue.pop_front() {
            let Some(ev) = rules::apply(&self.cfg, &windows, ev) else {
                continue;
            };
            if self.known.contains(&ev.id) {
                continue;
            }
            let Some((mut ev, out)) = rules::evaluate(&self.cfg.rule, ev) else {
                continue;
            };
            self.known.insert(ev.id.clone());
            // Protective actions (a hold on an unlock, ...) first: they
            // matter more than the record of them.
            rules::run_commands(&mut ev, &out);
            queue.extend(rules::failures(&ev));
            fresh.push(ev);
            outcomes.push(out);
        }
        // Log first, then notify: a crash in between loses a notification,
        // never an event.
        self.store.append_events(&fresh)?;
        // Forget sources that are no longer configured (removed or renamed),
        // so they do not linger as stale rows.
        let configured: std::collections::BTreeSet<String> = self
            .sources
            .iter()
            .map(|s| s.name().to_string())
            .chain(self.broken.iter().map(|(n, _)| n.clone()))
            .collect();
        status.retain(|name, _| configured.contains(name));
        state.retain(|name, _| configured.contains(name));
        self.store.save_state(&state)?;
        self.store.save_status(&status)?;
        for (ev, out) in fresh.iter().zip(&outcomes) {
            notify::deliver(&self.cfg.notify, ev, out.silenced, &out.notify);
        }
        Ok(fresh)
    }

    /// Poll until SIGTERM or SIGINT.
    pub fn run(&mut self) -> Result<()> {
        let stop = Arc::new(AtomicBool::new(false));
        signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&stop))?;
        signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&stop))?;
        self.clear_stale_shutdown_marker();
        if let Ok(n) = self.store.prune_events(self.cfg.retention_days)
            && n > 0
        {
            eprintln!(
                "maoline: pruned {n} events older than {} days",
                self.cfg.retention_days
            );
        }
        eprintln!(
            "maoline: watching {} sources every {}s, state in {}",
            self.sources.len() + self.broken.len(),
            self.cfg.interval,
            self.store.dir().display()
        );
        let min_push = Duration::from_secs(
            self.cfg
                .push
                .as_ref()
                .map_or(30, |p| p.min_interval_seconds),
        );
        let mut last_push: BTreeMap<String, Instant> = BTreeMap::new();
        let mut requested: BTreeSet<String> = BTreeSet::new();
        while !stop.load(Ordering::Relaxed) {
            let started = Instant::now();
            self.poll_and_log(None);
            let wait = self.cfg.interval().saturating_sub(started.elapsed());
            let until = Instant::now() + wait;
            while Instant::now() < until && !stop.load(Ordering::Relaxed) {
                let slice = until
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(250));
                match &self.wake {
                    Some(w) => requested.extend(w.wait(slice)),
                    None => std::thread::sleep(slice),
                }
                // Requests inside the minimum interval wait for its end.
                let due: BTreeSet<String> = requested
                    .iter()
                    .filter(|s| last_push.get(*s).is_none_or(|t| t.elapsed() >= min_push))
                    .cloned()
                    .collect();
                if !due.is_empty() {
                    eprintln!(
                        "maoline: push: polling {}",
                        due.iter().cloned().collect::<Vec<_>>().join(", ")
                    );
                    for s in &due {
                        requested.remove(s);
                        last_push.insert(s.clone(), Instant::now());
                    }
                    self.poll_and_log(Some(&due));
                }
            }
        }
        self.write_shutdown_marker();
        eprintln!("maoline: stopped");
        Ok(())
    }

    fn poll_and_log(&mut self, only: Option<&BTreeSet<String>>) {
        match self.poll(only) {
            Ok(events) => {
                for ev in &events {
                    eprintln!(
                        "maoline: [{}] {} {}: {}",
                        ev.severity,
                        ev.kind,
                        ev.resource_label(),
                        ev.summary
                    );
                }
            }
            Err(e) => eprintln!("maoline: poll failed: {e:#}"),
        }
    }

    /// A marker for the running boot was written by an earlier stop of the
    /// watcher (a restart), not by a shutdown: drop it, or a later hard
    /// reset would look clean.
    fn clear_stale_shutdown_marker(&self) {
        let Ok(boot_id) = std::fs::read_to_string("/proc/sys/kernel/random/boot_id") else {
            return;
        };
        if let Ok(Some(m)) = self.store.load_shutdown_marker()
            && m.boot_id == boot_id.trim()
        {
            let _ = self.store.clear_shutdown_marker();
        }
    }

    /// Tell the next boot that this one shut down cleanly.
    fn write_shutdown_marker(&self) {
        if !self.cfg.guest_enabled() {
            return;
        }
        if let Ok(boot_id) = std::fs::read_to_string("/proc/sys/kernel/random/boot_id") {
            let m = ShutdownMarker {
                boot_id: boot_id.trim().to_string(),
                at: Timestamp::now(),
            };
            if let Err(e) = self.store.save_shutdown_marker(&m) {
                eprintln!("maoline: writing the shutdown marker: {e:#}");
            }
        }
    }
}
