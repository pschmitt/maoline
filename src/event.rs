//! The event model: everything maoline reports is an [`Event`].

use std::fmt;
use std::str::FromStr;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// How much an event matters. Ordered: `Info < Warning < Critical`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Critical => "critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

impl FromStr for Severity {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> anyhow::Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "info" => Ok(Severity::Info),
            "warn" | "warning" => Ok(Severity::Warning),
            "crit" | "critical" => Ok(Severity::Critical),
            other => anyhow::bail!("unknown severity {other:?} (info, warning, critical)"),
        }
    }
}

/// One observation. The `kind` is a stable dotted name (see
/// `docs/events.md`); `details` carries the raw provider data.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    /// Stable id derived from the source and what was observed, so the same
    /// observation never produces two events.
    pub id: String,
    /// When maoline saw it.
    pub observed_at: Timestamp,
    /// When it happened, if the provider says so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub occurred_at: Option<Timestamp>,
    /// The configured source name (`[[openstack]] name`, `guest`, ...).
    pub source: String,
    pub kind: String,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_name: Option<String>,
    /// Who did it (user id, principal), when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    /// Whether the actor is one of the configured trusted identities.
    #[serde(default)]
    pub trusted_actor: bool,
    /// Whether the request carried a valid signature (OCI consoles opened
    /// with `console` and the shared key).
    #[serde(default)]
    pub signed: bool,
    /// Whether a maintenance window (`maoline maintenance add`) covered it.
    /// Logs written before the rename call it `expected`.
    #[serde(default, alias = "expected")]
    pub in_maintenance: bool,
    pub summary: String,
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub details: serde_json::Value,
    /// The `[[rule]]`s that matched, and what their command actions did.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<ActionRecord>,
}

/// One action a rule took on an event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionRecord {
    pub rule: String,
    /// `severity`, `silence`, `notify` or `command`.
    pub action: String,
    /// What it did, e.g. the command line or the notifiers.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Event {
    /// A new event. `key` identifies the observation within the source
    /// (for example a request id); the event id is a hash of both.
    pub fn new(source: &str, kind: &str, severity: Severity, key: &str, summary: String) -> Self {
        Event {
            id: event_id(source, kind, key),
            observed_at: Timestamp::now(),
            occurred_at: None,
            source: source.to_string(),
            kind: kind.to_string(),
            severity,
            resource_id: None,
            resource_name: None,
            actor: None,
            trusted_actor: false,
            signed: false,
            in_maintenance: false,
            summary,
            details: serde_json::Value::Null,
            actions: Vec::new(),
        }
    }

    pub fn resource(mut self, id: &str, name: Option<&str>) -> Self {
        self.resource_id = Some(id.to_string());
        self.resource_name = name.filter(|n| !n.is_empty()).map(str::to_string);
        self
    }

    pub fn actor(mut self, actor: Option<&str>, trusted: bool) -> Self {
        self.actor = actor.filter(|a| !a.is_empty()).map(str::to_string);
        self.trusted_actor = trusted;
        self
    }

    pub fn signed(mut self, signed: bool) -> Self {
        self.signed = signed;
        self
    }

    pub fn occurred(mut self, at: Option<Timestamp>) -> Self {
        self.occurred_at = at;
        self
    }

    pub fn details(mut self, details: serde_json::Value) -> Self {
        self.details = details;
        self
    }

    /// The resource name if known, else its id, else `-`.
    pub fn resource_label(&self) -> &str {
        self.resource_name
            .as_deref()
            .or(self.resource_id.as_deref())
            .unwrap_or("-")
    }

    /// `occurred_at`, falling back to `observed_at`.
    pub fn time(&self) -> Timestamp {
        self.occurred_at.unwrap_or(self.observed_at)
    }
}

/// A short, stable id: 16 hex digits of SHA-256 over source, kind and key.
pub fn event_id(source: &str, kind: &str, key: &str) -> String {
    let mut h = Sha256::new();
    for part in [source, kind, key] {
        h.update(part.as_bytes());
        h.update([0]);
    }
    h.finalize()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Parse a timestamp the way providers write them: RFC 3339, with or
/// without an offset (OpenStack often omits it; it is UTC).
pub fn parse_time(s: &str) -> Option<Timestamp> {
    if let Ok(t) = s.parse::<Timestamp>() {
        return Some(t);
    }
    let trimmed = s.trim_end_matches('Z');
    format!("{trimmed}Z").parse::<Timestamp>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_order_and_parse() {
        assert!(Severity::Info < Severity::Warning);
        assert!(Severity::Warning < Severity::Critical);
        assert_eq!("WARN".parse::<Severity>().unwrap(), Severity::Warning);
        assert!("loud".parse::<Severity>().is_err());
    }

    #[test]
    fn ids_are_stable_and_distinct() {
        assert_eq!(event_id("a", "b", "c"), event_id("a", "b", "c"));
        assert_ne!(event_id("a", "b", "c"), event_id("a", "bc", ""));
        assert_eq!(event_id("a", "b", "c").len(), 16);
    }

    #[test]
    fn parses_provider_times() {
        assert!(parse_time("2026-01-02T03:04:05Z").is_some());
        assert!(parse_time("2026-01-02T03:04:05.123456").is_some());
        assert!(parse_time("2026-01-02T03:04:05+00:00").is_some());
        assert!(parse_time("yesterday").is_none());
    }

    #[test]
    fn old_expected_field_still_parses() {
        let ev = Event::new("s", "k", Severity::Info, "1", "x".into());
        let mut v = serde_json::to_value(&ev).unwrap();
        let obj = v.as_object_mut().unwrap();
        obj.remove("in_maintenance");
        obj.insert("expected".into(), true.into());
        let old: Event = serde_json::from_value(v).unwrap();
        assert!(old.in_maintenance);
    }
}
