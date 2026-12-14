//! Dynamic shell completions: the shell asks maoline itself (`COMPLETE=zsh
//! maoline -- ...`), so event ids, maintenance window ids, sources and kinds come
//! from the state directory. They read the state directory that
//! `MAOLINE_STATE_DIR` or the configuration names, and stay silent when there
//! is none.

use std::collections::BTreeSet;

use clap_complete::engine::CompletionCandidate;

use crate::config::{self, Config};
use crate::store::Store;

/// How many of the newest events are offered.
const MAX_EVENTS: usize = 200;

fn store() -> Option<Store> {
    let dir = std::env::var_os("MAOLINE_STATE_DIR")
        .map(Into::into)
        .or_else(|| {
            let path = std::env::var_os("MAOLINE_CONFIG")
                .map(Into::into)
                .unwrap_or_else(config::default_config_path);
            Config::load(&path).ok().map(|c| c.state_dir())
        })
        .unwrap_or_else(config::default_state_dir);
    dir.is_dir().then(|| Store::open(&dir).ok()).flatten()
}

fn events(open_only: bool) -> Vec<CompletionCandidate> {
    let Some(store) = store() else {
        return Vec::new();
    };
    let acks = store.load_acks().unwrap_or_default();
    let mut evs = store.load_events().unwrap_or_default();
    evs.sort_by_key(|e| std::cmp::Reverse(e.observed_at));
    evs.into_iter()
        .filter(|e| !open_only || !acks.contains(&e.id))
        .take(MAX_EVENTS)
        .map(|e| {
            let mark = if acks.contains(&e.id) { " (acked)" } else { "" };
            CompletionCandidate::new(e.id.clone()).help(Some(
                format!("{} {}: {}{mark}", e.severity, e.kind, e.summary).into(),
            ))
        })
        .collect()
}

/// Every recent event, for `show`.
pub fn event_ids() -> Vec<CompletionCandidate> {
    events(false)
}

/// Open events, for `ack`.
pub fn open_event_ids() -> Vec<CompletionCandidate> {
    events(true)
}

/// Maintenance window ids with what they cover, for `maintenance rm`.
pub fn window_ids() -> Vec<CompletionCandidate> {
    store()
        .and_then(|s| s.load_windows().ok())
        .unwrap_or_default()
        .into_iter()
        .map(|e| {
            let what = if e.reason.is_empty() {
                format!("until {}", e.until)
            } else {
                format!("{} (until {})", e.reason, e.until)
            };
            CompletionCandidate::new(e.id).help(Some(what.into()))
        })
        .collect()
}

/// Source names, from the status the watcher records.
pub fn sources() -> Vec<CompletionCandidate> {
    store()
        .and_then(|s| s.load_status().ok())
        .unwrap_or_default()
        .into_iter()
        .map(|(name, st)| {
            let help = [st.kind, st.summary.unwrap_or_default()]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(": ");
            CompletionCandidate::new(name).help((!help.is_empty()).then(|| help.into()))
        })
        .collect()
}

/// Event kinds seen so far, for `maintenance add --kind`.
pub fn kinds() -> Vec<CompletionCandidate> {
    let kinds: BTreeSet<String> = store()
        .and_then(|s| s.load_events().ok())
        .unwrap_or_default()
        .into_iter()
        .map(|e| e.kind)
        .collect();
    kinds.into_iter().map(CompletionCandidate::new).collect()
}

/// Resource names and ids the sources watch, for `maintenance add --resource`.
pub fn resources() -> Vec<CompletionCandidate> {
    store()
        .and_then(|s| s.load_status().ok())
        .unwrap_or_default()
        .into_values()
        .flat_map(|st| st.resources)
        .flat_map(|r| {
            let help = format!("{} {}", r.kind, r.state);
            [
                CompletionCandidate::new(r.name.clone()).help(Some(help.clone().into())),
                CompletionCandidate::new(r.id).help(Some(format!("{} ({help})", r.name).into())),
            ]
        })
        .collect()
}
