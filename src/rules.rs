//! What happens to an event between its source and the log: ignore rules,
//! severity overrides, maintenance windows, then the `[[rule]]`s and
//! their actions.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use jiff::Timestamp;
use jiff::civil::Time;
use jiff::tz::TimeZone;

use crate::config::{ActionConfig, Config, RuleConfig};
use crate::event::{ActionRecord, Event, Severity};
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

/// What the `[[rule]]`s decided for one event.
#[derive(Debug, Default)]
pub struct Outcome {
    /// Do not send it to the notifiers that would get it by severity.
    pub silenced: bool,
    /// Notifiers (by name) that get it whatever their minimum severity.
    pub notify: Vec<String>,
    /// Commands to run: rule name, arguments (placeholders filled in),
    /// timeout.
    pub commands: Vec<(String, Vec<String>, Duration)>,
}

fn any_glob(patterns: &[String], value: &str) -> bool {
    patterns.is_empty() || patterns.iter().any(|p| glob_match::glob_match(p, value))
}

/// A daily window `HH:MM-HH:MM`; the end is exclusive and may be before
/// the start (the window wraps midnight).
pub fn parse_hours(s: &str) -> Result<(Time, Time)> {
    let (a, b) = s
        .split_once('-')
        .with_context(|| format!("hours {s:?}: expected HH:MM-HH:MM"))?;
    let t = |x: &str| {
        Time::strptime("%H:%M", x.trim()).with_context(|| format!("hours {s:?}: bad time {x:?}"))
    };
    let (from, to) = (t(a)?, t(b)?);
    if from == to {
        bail!("hours {s:?}: empty window");
    }
    Ok((from, to))
}

/// A time zone by IANA name. UTC needs no time zone database (a Nix build
/// sandbox, a minimal container has none).
pub fn time_zone(name: &str) -> Result<TimeZone> {
    if matches!(name, "UTC" | "Etc/UTC") {
        return Ok(TimeZone::UTC);
    }
    TimeZone::get(name).with_context(|| format!("time zone {name:?}"))
}

/// Whether `at` falls into one of the rule's daily windows.
fn in_hours(r: &RuleConfig, at: Timestamp) -> bool {
    if r.hours.is_empty() {
        return true;
    }
    // Checked when the configuration is loaded.
    let tz = r
        .timezone
        .as_deref()
        .and_then(|n| time_zone(n).ok())
        .unwrap_or_else(TimeZone::system);
    let now = at.to_zoned_datetime(tz).time();
    r.hours
        .iter()
        .filter_map(|h| parse_hours(h).ok())
        .any(|(from, to)| {
            if from < to {
                from <= now && now < to
            } else {
                now >= from || now < to
            }
        })
}

fn matches(r: &RuleConfig, ev: &Event) -> bool {
    any_glob(&r.kinds, &ev.kind)
        && any_glob(&r.sources, &ev.source)
        && (r.events.is_empty()
            || ev.details["event_name"]
                .as_str()
                .is_some_and(|n| any_glob(&r.events, n)))
        && (r.resources.is_empty()
            || [ev.resource_id.as_deref(), ev.resource_name.as_deref()]
                .into_iter()
                .flatten()
                .any(|v| any_glob(&r.resources, v)))
        && r.min_severity.is_none_or(|m| ev.severity >= m)
        && r.in_maintenance.is_none_or(|m| ev.in_maintenance == m)
        && r.trusted_actor.is_none_or(|t| ev.trusted_actor == t)
        && r.signed.is_none_or(|s| ev.signed == s)
        && (r.actors.is_empty() || ev.actor.as_deref().is_some_and(|a| any_glob(&r.actors, a)))
        && in_hours(r, ev.occurred_at.unwrap_or(ev.observed_at))
}

/// Fill `{kind}`, `{resource_name}`, ... into one argument.
pub fn fill(template: &str, ev: &Event) -> String {
    let resource_id = ev.resource_id.as_deref().unwrap_or("");
    let resource_name = ev.resource_name.as_deref().unwrap_or(resource_id);
    [
        ("{id}", ev.id.as_str()),
        ("{kind}", ev.kind.as_str()),
        ("{severity}", ev.severity.as_str()),
        ("{source}", ev.source.as_str()),
        ("{resource}", ev.resource_label()),
        ("{resource_id}", resource_id),
        ("{resource_name}", resource_name),
        ("{summary}", ev.summary.as_str()),
        ("{actor}", ev.actor.as_deref().unwrap_or("")),
    ]
    .into_iter()
    .fold(template.to_string(), |s, (k, v)| s.replace(k, v))
}

/// Run the `[[rule]]`s over an event, in order. Severity changes apply to
/// the event at once (later rules see them); `None` when a rule ignores
/// it. What was decided is recorded on the event.
pub fn evaluate(rules: &[RuleConfig], mut ev: Event) -> Option<(Event, Outcome)> {
    let mut out = Outcome::default();
    for r in rules {
        if !matches(r, &ev) {
            continue;
        }
        for a in &r.actions {
            let (action, detail) = match a {
                ActionConfig::Ignore => return None,
                ActionConfig::Trust => {
                    ev.trusted_actor = true;
                    ("trust", ev.actor.clone().unwrap_or_default())
                }
                ActionConfig::Severity { severity } => {
                    let d = format!("{} → {severity}", ev.severity);
                    ev.severity = *severity;
                    ("severity", d)
                }
                ActionConfig::Silence => {
                    out.silenced = true;
                    ("silence", String::new())
                }
                ActionConfig::Notify { notifiers } => {
                    for n in notifiers {
                        if !out.notify.contains(n) {
                            out.notify.push(n.clone());
                        }
                    }
                    ("notify", notifiers.join(", "))
                }
                ActionConfig::Command {
                    command,
                    timeout_seconds,
                } => {
                    let args: Vec<String> = command.iter().map(|c| fill(c, &ev)).collect();
                    out.commands.push((
                        r.name.clone(),
                        args,
                        Duration::from_secs(*timeout_seconds),
                    ));
                    // Recorded once it ran.
                    continue;
                }
            };
            ev.actions.push(ActionRecord {
                rule: r.name.clone(),
                action: action.into(),
                detail,
                ok: true,
                error: None,
            });
        }
        if r.stop {
            break;
        }
    }
    Some((ev, out))
}

/// Run the commands an outcome asks for and record each on the event.
pub fn run_commands(ev: &mut Event, out: &Outcome) {
    for (rule, args, timeout) in &out.commands {
        let res = crate::notify::run_command(args, ev, *timeout);
        if let Err(e) = &res {
            eprintln!("maoline: rule {rule:?}: {} failed: {e:#}", args[0]);
        }
        ev.actions.push(ActionRecord {
            rule: rule.clone(),
            action: "command".into(),
            detail: args.join(" "),
            ok: res.is_ok(),
            error: res.err().map(|e| format!("{e:#}")),
        });
    }
}

/// A `rule.failed` event (critical) for every action of `ev` that failed,
/// so that a protective command that did not run is noticed, not just
/// recorded on the event that asked for it. Failures of `rule.failed`
/// events raise nothing more.
pub fn failures(ev: &Event) -> Vec<Event> {
    if ev.kind == "rule.failed" {
        return Vec::new();
    }
    ev.actions
        .iter()
        .filter(|a| !a.ok)
        .map(|a| {
            let error = a.error.as_deref().unwrap_or("failed");
            let mut f = Event::new(
                "maoline",
                "rule.failed",
                Severity::Critical,
                &format!("{}/{}/{}", ev.id, a.rule, a.action),
                format!(
                    "rule {:?} could not {} for {} ({}): {error}",
                    a.rule, a.action, ev.kind, ev.id
                ),
            )
            .details(serde_json::json!({
                "event": ev.id,
                "event_kind": ev.kind,
                "event_source": ev.source,
                "event_summary": ev.summary,
                "rule": a.rule,
                "action": a.action,
                "detail": a.detail,
                "error": error,
            }));
            if let Some(id) = &ev.resource_id {
                f = f.resource(id, ev.resource_name.as_deref());
            }
            f
        })
        .collect()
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

    #[test]
    fn rules_match_and_act() {
        let cfg = Config::parse(
            r#"
[[notify]]
name = "pager"
type = "command"
command = ["true"]
min_severity = "critical"

[[rule]]
name = "noise"
kinds = ["guest.reboot"]
actions = [{ type = "ignore" }]

[[rule]]
name = "compromise"
kinds = ["guest.clone_*"]
min_severity = "critical"
in_maintenance = false
actions = [
  { type = "notify", notifiers = ["pager"] },
  { type = "command", command = ["hold", "{resource_name}", "--reason", "maoline: {kind}"] },
]

[[rule]]
name = "quiet buckets"
sources = ["wasabi"]
resources = ["restic-*"]
stop = true
actions = [{ type = "severity", severity = "info" }, { type = "silence" }]

[[rule]]
name = "never reached"
actions = [{ type = "severity", severity = "critical" }]
"#,
        )
        .unwrap();
        let ev = |src: &str, kind: &str, sev| {
            Event::new(src, kind, sev, "k", "s".into()).resource("id-1", Some("web-01"))
        };
        assert!(evaluate(&cfg.rule, ev("g", "guest.reboot", Severity::Info)).is_none());

        let (e, out) = evaluate(
            &cfg.rule,
            ev("g", "guest.clone_suspected", Severity::Critical),
        )
        .unwrap();
        assert_eq!(out.notify, ["pager"]);
        assert_eq!(
            out.commands[0].1,
            [
                "hold",
                "web-01",
                "--reason",
                "maoline: guest.clone_suspected"
            ]
        );
        // "never reached" still applies: no stop in "compromise".
        assert_eq!(e.severity, Severity::Critical);
        assert_eq!(e.actions.len(), 2);

        let mut w = ev("g", "guest.clone_suspected", Severity::Critical);
        w.in_maintenance = true;
        let (_, out) = evaluate(&cfg.rule, w).unwrap();
        assert!(out.commands.is_empty());

        let b = Event::new(
            "wasabi",
            "bucket.shrunk",
            Severity::Critical,
            "k",
            "s".into(),
        )
        .resource("restic-x", Some("restic-x"));
        let (e, out) = evaluate(&cfg.rule, b).unwrap();
        assert!(out.silenced);
        assert_eq!(e.severity, Severity::Info, "stop keeps later rules out");
    }

    #[test]
    fn rules_match_actors_and_hours() {
        let cfg = Config::parse(
            r#"
[[rule]]
name = "nightly backups"
kinds = ["audit.event"]
resources = ["Auto-backup for *"]
actors = ["Oracle (no principal)"]
hours = ["22:45-00:30"]
timezone = "UTC"
actions = [{ type = "ignore" }]
"#,
        )
        .unwrap();
        let ev = |actor: Option<&str>, at: &str| {
            let mut e = Event::new("oci", "audit.event", Severity::Warning, "k", "s".into())
                .resource("ocid1.volumebackup.x", Some("Auto-backup for data"))
                .occurred(Some(at.parse().unwrap()));
            e.actor = actor.map(str::to_string);
            e
        };
        let oracle = Some("Oracle (no principal)");
        assert!(evaluate(&cfg.rule, ev(oracle, "2026-12-17T23:06:00Z")).is_none());
        assert!(evaluate(&cfg.rule, ev(oracle, "2026-12-18T00:10:00Z")).is_none());
        assert!(evaluate(&cfg.rule, ev(oracle, "2026-12-18T00:30:00Z")).is_some());
        assert!(evaluate(&cfg.rule, ev(oracle, "2026-12-17T14:00:00Z")).is_some());
        assert!(evaluate(&cfg.rule, ev(Some("mallory"), "2026-12-17T23:06:00Z")).is_some());
        assert!(evaluate(&cfg.rule, ev(None, "2026-12-17T23:06:00Z")).is_some());
    }

    #[test]
    fn a_rule_can_match_the_operation() {
        let cfg = Config::parse(
            r#"
[[rule]]
name = "backup upkeep"
events = ["GetVolumeBackup", "Delete*"]
actions = [{ type = "ignore" }]
"#,
        )
        .unwrap();
        let ev = |name: Option<&str>| {
            let ev = Event::new("oci", "audit.event", Severity::Warning, "k", "s".into());
            match name {
                Some(n) => ev.details(serde_json::json!({ "event_name": n })),
                None => ev,
            }
        };
        assert!(evaluate(&cfg.rule, ev(Some("GetVolumeBackup"))).is_none());
        assert!(evaluate(&cfg.rule, ev(Some("DeleteVolumeBackup"))).is_none());
        assert!(evaluate(&cfg.rule, ev(Some("CreateVolumeBackup"))).is_some());
        assert!(evaluate(&cfg.rule, ev(None)).is_some());
    }

    #[test]
    fn a_rule_can_require_both_the_actor_and_a_signature() {
        let cfg = Config::parse(
            r#"
[[rule]]
name = "my own consoles"
actors = ["alice"]
signed = true
actions = [{ type = "ignore" }]
"#,
        )
        .unwrap();
        let ev = |actor: &str, signed: bool| {
            Event::new("oci", "audit.event", Severity::Critical, actor, "s".into())
                .actor(Some(actor), false)
                .signed(signed)
        };
        assert!(evaluate(&cfg.rule, ev("alice", true)).is_none());
        assert!(evaluate(&cfg.rule, ev("alice", false)).is_some());
        assert!(evaluate(&cfg.rule, ev("mallory", true)).is_some());
    }

    #[test]
    fn trust_action_marks_actor_trusted() {
        let cfg = Config::parse(
            r#"
[[rule]]
name = "my own console sessions"
actors = ["alice"]
actions = [{ type = "trust" }, { type = "severity", severity = "info" }]

[[rule]]
name = "hold"
trusted_actor = false
actions = [{ type = "command", command = ["hold", "{resource_name}"] }]
"#,
        )
        .unwrap();
        let ev = |actor: &str| {
            Event::new("oci", "audit.event", Severity::Critical, actor, "s".into())
                .resource("i1", Some("web-01"))
                .actor(Some(actor), false)
        };
        let (e, out) = evaluate(&cfg.rule, ev("alice")).unwrap();
        assert!(e.trusted_actor);
        assert_eq!(e.severity, Severity::Info);
        assert!(out.commands.is_empty(), "trusted: no hold");
        let (e, out) = evaluate(&cfg.rule, ev("mallory")).unwrap();
        assert!(!e.trusted_actor);
        assert_eq!(out.commands.len(), 1);
    }

    #[test]
    fn rules_reject_bad_hours() {
        for bad in [
            r#"hours = ["23:00"]"#,
            r#"hours = ["25:00-01:00"]"#,
            r#"hours = ["01:00-01:00"]"#,
            r#"hours = ["01:00-02:00"]
timezone = "Nowhere/Atlantis""#,
        ] {
            let cfg =
                format!("[[rule]]\nname = \"x\"\n{bad}\nactions = [{{ type = \"ignore\" }}]\n");
            assert!(Config::parse(&cfg).is_err(), "{bad}");
        }
    }

    #[test]
    fn failed_actions_raise_rule_failed() {
        let mut ev = Event::new("oci", "audit.event", Severity::Critical, "k", "s".into())
            .resource("ocid1.instance.x", Some("web-01"));
        assert!(failures(&ev).is_empty());
        for ok in [true, false] {
            ev.actions.push(ActionRecord {
                rule: "hold".into(),
                action: "command".into(),
                detail: "hold web-01".into(),
                ok,
                error: (!ok).then(|| "exit status: 1".into()),
            });
        }
        let f = failures(&ev);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].kind, "rule.failed");
        assert_eq!(f[0].severity, Severity::Critical);
        assert_eq!(f[0].resource_name.as_deref(), Some("web-01"));
        assert!(f[0].summary.contains("exit status: 1"), "{}", f[0].summary);
        // Stable id: the same failure is one event.
        assert_eq!(f[0].id, failures(&ev)[0].id);

        let mut again = f[0].clone();
        again.actions = ev.actions.clone();
        assert!(failures(&again).is_empty(), "no failure of a failure");
    }

    #[test]
    fn rules_reject_unknown_notifiers() {
        let bad = r#"
[[rule]]
name = "x"
actions = [{ type = "notify", notifiers = ["nope"] }]
"#;
        assert!(Config::parse(bad).is_err());
    }
}
