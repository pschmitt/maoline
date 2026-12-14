//! Maintenance windows: announced maintenance. Events that match one are
//! marked as in maintenance and lowered to `info`.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::event::Event;

/// Announced maintenance: events that match are marked as in maintenance and
/// lowered to `info`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MaintenanceWindow {
    pub id: String,
    pub from: Timestamp,
    pub until: Timestamp,
    /// Resource id or name the window is limited to (glob allowed).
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

impl MaintenanceWindow {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Severity;
    use jiff::SignedDuration;

    #[test]
    fn window_matching() {
        let now = Timestamp::now();
        let exp = MaintenanceWindow {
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
