//! What happens to an event between its source and the log: ignore rules,
//! severity overrides and maintenance windows.

use crate::config::Config;
use crate::event::{Event, Severity};
use crate::maintenance::MaintenanceWindow;

/// Apply the configuration and the active maintenance windows. Returns `None` for
/// an ignored event.
pub fn apply(cfg: &Config, windows: &[MaintenanceWindow], mut ev: Event) -> Option<Event> {
    if cfg
        .ignore
        .iter()
        .any(|p| glob_match::glob_match(p, &ev.kind))
    {
        return None;
    }
    if let Some(sev) = severity_override(cfg, &ev.kind) {
        ev.severity = sev;
    }
    if windows.iter().any(|x| x.matches(&ev)) {
        ev.in_maintenance = true;
        ev.severity = Severity::Info;
    }
    Some(ev)
}

/// An exact key wins over a glob; among globs, the longest pattern wins.
fn severity_override(cfg: &Config, kind: &str) -> Option<Severity> {
    if let Some(s) = cfg.severity.get(kind) {
        return Some(*s);
    }
    cfg.severity
        .iter()
        .filter(|(p, _)| glob_match::glob_match(p, kind))
        .max_by_key(|(p, _)| p.len())
        .map(|(_, s)| *s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::{SignedDuration, Timestamp};

    #[test]
    fn overrides_ignores_and_windows() {
        let cfg = Config::parse(
            r#"
ignore = ["instance.new"]
[severity]
"guest.*" = "warning"
"guest.reboot" = "critical"
"#,
        )
        .unwrap();
        let ev = |kind: &str| Event::new("guest", kind, Severity::Info, "k", "s".into());
        assert!(apply(&cfg, &[], ev("instance.new")).is_none());
        assert_eq!(
            apply(&cfg, &[], ev("guest.reboot")).unwrap().severity,
            Severity::Critical
        );
        assert_eq!(
            apply(&cfg, &[], ev("guest.clock_jump")).unwrap().severity,
            Severity::Warning
        );
        let now = Timestamp::now();
        let exp = MaintenanceWindow {
            id: "x".into(),
            from: now - SignedDuration::from_mins(1),
            until: now + SignedDuration::from_mins(1),
            resource: None,
            source: None,
            kinds: vec![],
            reason: "maintenance".into(),
        };
        let e = apply(&cfg, &[exp], ev("guest.reboot")).unwrap();
        assert!(e.in_maintenance);
        assert_eq!(e.severity, Severity::Info);
    }
}
