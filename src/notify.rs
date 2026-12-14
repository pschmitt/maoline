//! Notifications: a command, a webhook or an ntfy topic.

use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};

use crate::config::{NotifyConfig, read_secret};
use crate::event::{Event, Severity};
use crate::sources::{excerpt, http_client};

/// The one-line title of a notification.
pub fn title(ev: &Event) -> String {
    format!(
        "maoline [{}] {} on {}",
        ev.severity,
        ev.kind,
        ev.resource_label()
    )
}

/// The plain-text body of a notification.
pub fn body(ev: &Event) -> String {
    let mut s = ev.summary.clone();
    s.push_str(&format!("\n\nsource: {}", ev.source));
    if let Some(id) = &ev.resource_id {
        s.push_str(&format!("\nresource: {id}"));
    }
    if let Some(a) = &ev.actor {
        s.push_str(&format!(
            "\nactor: {a}{}",
            if ev.trusted_actor { " (trusted)" } else { "" }
        ));
    }
    s.push_str(&format!("\ntime: {}", ev.time()));
    if ev.in_maintenance {
        s.push_str("\nmaintenance: yes (covered by a maintenance window)");
    }
    s.push_str(&format!("\nevent: {}", ev.id));
    s
}

pub fn send(n: &NotifyConfig, ev: &Event) -> Result<()> {
    match n {
        NotifyConfig::Command { command, .. } => run_command(command, ev),
        NotifyConfig::Webhook {
            url,
            headers,
            token_file,
            ..
        } => {
            let client = http_client(Duration::from_secs(20))?;
            let mut req = client.post(url).json(ev);
            for (k, v) in headers {
                req = req.header(k, v);
            }
            if let Some(f) = token_file {
                req = req.bearer_auth(read_secret(f)?);
            }
            check(req.send().context("sending the webhook")?)
        }
        NotifyConfig::Ntfy {
            url, token_file, ..
        } => {
            let client = http_client(Duration::from_secs(20))?;
            let (priority, tags) = match ev.severity {
                Severity::Critical => ("urgent", "rotating_light"),
                Severity::Warning => ("high", "warning"),
                Severity::Info => ("default", "information_source"),
            };
            let mut req = client
                .post(url)
                .header("Title", title(ev))
                .header("Priority", priority)
                .header("Tags", tags)
                .body(body(ev));
            if let Some(f) = token_file {
                req = req.bearer_auth(read_secret(f)?);
            }
            check(req.send().context("publishing to ntfy")?)
        }
    }
}

fn check(resp: reqwest::blocking::Response) -> Result<()> {
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().unwrap_or_default();
        bail!("{status}: {}", excerpt(&body));
    }
    Ok(())
}

fn run_command(command: &[String], ev: &Event) -> Result<()> {
    let mut child = Command::new(&command[0])
        .args(&command[1..])
        .env("MAOLINE_EVENT_ID", &ev.id)
        .env("MAOLINE_SEVERITY", ev.severity.as_str())
        .env("MAOLINE_KIND", &ev.kind)
        .env("MAOLINE_SOURCE", &ev.source)
        .env("MAOLINE_RESOURCE", ev.resource_label())
        .env("MAOLINE_SUMMARY", &ev.summary)
        .env("MAOLINE_TITLE", title(ev))
        .env("MAOLINE_BODY", body(ev))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .with_context(|| format!("starting {}", command[0]))?;
    if let Some(mut stdin) = child.stdin.take() {
        // A command that does not read stdin closes it early: not an error.
        let _ = serde_json::to_writer(&mut stdin, ev);
        let _ = stdin.write_all(b"\n");
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = child.try_wait()? {
            if !status.success() {
                bail!("{} exited with {status}", command[0]);
            }
            return Ok(());
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            bail!("{} took longer than 60 seconds", command[0]);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Send an event to every notifier whose minimum severity it reaches.
/// Failures are reported on stderr; they do not stop the others.
pub fn dispatch(notifiers: &[NotifyConfig], ev: &Event) -> usize {
    let mut failed = 0;
    for n in notifiers {
        if ev.severity < n.min_severity() {
            continue;
        }
        if let Err(e) = send(n, ev) {
            failed += 1;
            eprintln!("maoline: notification via {} failed: {e:#}", n.label());
        }
    }
    failed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_gets_the_event() {
        let dir = std::env::temp_dir().join(format!("maoline-notify-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("out");
        let script = format!(
            "cat > {0}.json; printf '%s' \"$MAOLINE_KIND\" > {0}.kind",
            out.display()
        );
        let n = NotifyConfig::Command {
            command: vec!["sh".into(), "-c".into(), script],
            min_severity: Severity::Info,
        };
        let ev = Event::new("s", "guest.reboot", Severity::Warning, "k", "hello".into());
        assert_eq!(dispatch(&[n], &ev), 0);
        let got: Event =
            serde_json::from_str(&std::fs::read_to_string(out.with_extension("json")).unwrap())
                .unwrap();
        assert_eq!(got, ev);
        assert_eq!(
            std::fs::read_to_string(out.with_extension("kind")).unwrap(),
            "guest.reboot"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn below_minimum_is_skipped_and_failures_counted() {
        let n = NotifyConfig::Command {
            command: vec!["false".into()],
            min_severity: Severity::Critical,
        };
        let ev = Event::new("s", "k", Severity::Warning, "k", "x".into());
        assert_eq!(dispatch(std::slice::from_ref(&n), &ev), 0);
        let crit = Event::new("s", "k", Severity::Critical, "k", "x".into());
        assert_eq!(dispatch(&[n], &crit), 1);
    }
}
