//! Checks from inside the VM. They do not depend on the provider telling
//! the truth: reboots, hard resets, a disk booted in another VM (a clone or
//! a restored snapshot), different hardware after a reboot, and jumps of the
//! wall clock (a paused, snapshotted or live-migrated VM).

use std::time::Duration;

use anyhow::Result;
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::config::GuestConfig;
use crate::event::{Event, Severity};
use crate::sources::{Poll, Source, http_client, load_state};
use crate::store::{ResourceRow, ShutdownMarker, Store};

pub const SOURCE: &str = "guest";

/// What the VM looks like right now.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Facts {
    pub boot_id: String,
    pub machine_id: String,
    pub hostname: String,
    /// SMBIOS system UUID (root only). Nova sets it to the instance id.
    #[serde(default)]
    pub dmi_uuid: Option<String>,
    #[serde(default)]
    pub dmi_serial: Option<String>,
    #[serde(default)]
    pub product: String,
    /// Instance id from the metadata service.
    #[serde(default)]
    pub instance_id: Option<String>,
    #[serde(default)]
    pub cpu_model: String,
    #[serde(default)]
    pub microcode: String,
    /// SHA-256 of the CPU flags (they are long).
    #[serde(default)]
    pub cpu_flags: String,
    /// When the system booted, from the wall clock.
    pub boot_time: Timestamp,
    /// CLOCK_REALTIME minus CLOCK_BOOTTIME, in seconds.
    pub clock_offset: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GuestState {
    #[serde(default)]
    pub facts: Option<Facts>,
    #[serde(default)]
    pub last_seen: Option<Timestamp>,
}

/// Compare the current facts with the last poll. `marker` is the clean
/// shutdown marker written by the watcher when it was stopped.
pub fn evaluate(
    prev: &GuestState,
    now: &Facts,
    marker: Option<&ShutdownMarker>,
    clock_threshold: f64,
    at: Timestamp,
) -> Vec<Event> {
    let Some(old) = &prev.facts else {
        return Vec::new();
    };
    let mut ev = Vec::new();
    let host = now.hostname.as_str();
    let mk = |kind: &str, sev: Severity, key: &str, summary: String| {
        Event::new(SOURCE, kind, sev, key, summary).resource(&now.machine_id, Some(host))
    };

    // The disk is the same (machine-id), the VM around it is not.
    if old.machine_id == now.machine_id {
        let changed =
            |a: &Option<String>, b: &Option<String>| matches!((a, b), (Some(x), Some(y)) if x != y);
        let mut what = Vec::new();
        if changed(&old.dmi_uuid, &now.dmi_uuid) {
            what.push("SMBIOS system UUID");
        }
        if changed(&old.instance_id, &now.instance_id) {
            what.push("instance id");
        }
        if changed(&old.dmi_serial, &now.dmi_serial) {
            what.push("SMBIOS serial");
        }
        if !what.is_empty() {
            ev.push(
                mk(
                    "guest.clone_suspected",
                    Severity::Critical,
                    &format!(
                        "{}>{}/{}",
                        old.instance_id.as_deref().or(old.dmi_uuid.as_deref()).unwrap_or("?"),
                        now.instance_id.as_deref().or(now.dmi_uuid.as_deref()).unwrap_or("?"),
                        now.boot_id
                    ),
                    format!(
                        "this disk now runs in a different VM ({} changed): a clone, a restored snapshot or a rebuilt instance",
                        what.join(", ")
                    ),
                )
                .details(json!({
                    "old": {"dmi_uuid": old.dmi_uuid, "instance_id": old.instance_id, "dmi_serial": old.dmi_serial},
                    "new": {"dmi_uuid": now.dmi_uuid, "instance_id": now.instance_id, "dmi_serial": now.dmi_serial},
                })),
            );
        }
    } else {
        ev.push(
            mk(
                "guest.identity_changed",
                Severity::Warning,
                &format!("{}>{}", old.machine_id, now.machine_id),
                "the machine-id changed (reinstalled, or state restored from elsewhere)".into(),
            )
            .details(json!({"old": old.machine_id, "new": now.machine_id})),
        );
    }

    if old.boot_id != now.boot_id {
        let clean = marker.is_some_and(|m| m.boot_id == old.boot_id);
        // Last sign of life of the previous boot: the marker, else the last poll.
        let last_alive = marker
            .filter(|m| m.boot_id == old.boot_id)
            .map(|m| m.at)
            .or(prev.last_seen);
        let down = last_alive.map(|t| now.boot_time.duration_since(t).as_secs_f64().max(0.0));
        let down_txt = down.map_or(String::new(), |d| format!(", down about {}", human_secs(d)));
        let (kind, sev, summary) = if clean {
            (
                "guest.reboot",
                Severity::Info,
                format!("rebooted after a clean shutdown{down_txt}"),
            )
        } else {
            (
                "guest.unclean_reboot",
                Severity::Critical,
                format!(
                    "rebooted without a clean shutdown (hard reset, crash or host failure){down_txt}"
                ),
            )
        };
        ev.push(
            mk(kind, sev, &now.boot_id, summary)
                .occurred(Some(now.boot_time))
                .details(json!({
                    "previous_boot_id": old.boot_id,
                    "boot_id": now.boot_id,
                    "last_alive": last_alive,
                    "boot_time": now.boot_time,
                    "downtime_seconds": down,
                })),
        );

        let mut hw = Vec::new();
        if old.cpu_model != now.cpu_model {
            hw.push(format!("CPU {:?} → {:?}", old.cpu_model, now.cpu_model));
        }
        if old.microcode != now.microcode {
            hw.push(format!("microcode {} → {}", old.microcode, now.microcode));
        }
        if old.cpu_flags != now.cpu_flags {
            hw.push("CPU flags".into());
        }
        if old.product != now.product {
            hw.push(format!("product {:?} → {:?}", old.product, now.product));
        }
        if !hw.is_empty() {
            ev.push(
                mk(
                    "guest.hardware_changed",
                    Severity::Warning,
                    &format!("{}/hw", now.boot_id),
                    format!("different hardware after the reboot: {}", hw.join(", ")),
                )
                .details(json!({"changes": hw})),
            );
        }
    } else {
        let jump = now.clock_offset - old.clock_offset;
        if jump.abs() > clock_threshold {
            ev.push(
                mk(
                    "guest.clock_jump",
                    Severity::Warning,
                    &format!("{}/{at}", now.boot_id),
                    format!(
                        "the wall clock jumped {}{} against the boot clock (VM paused, snapshotted with memory or migrated, or a large NTP step)",
                        if jump > 0.0 { "+" } else { "-" },
                        human_secs(jump.abs())
                    ),
                )
                .details(json!({"jump_seconds": jump})),
            );
        }
    }
    ev
}

fn human_secs(s: f64) -> String {
    let s = s.round() as i64;
    match s {
        ..60 => format!("{s}s"),
        60..3600 => format!("{}m{}s", s / 60, s % 60),
        _ => format!("{}h{}m", s / 3600, (s % 3600) / 60),
    }
}

pub struct Guest {
    cfg: GuestConfig,
    store: Store,
}

impl Guest {
    pub fn new(cfg: GuestConfig, store: Store) -> Self {
        Guest { cfg, store }
    }
}

impl Source for Guest {
    fn name(&self) -> &str {
        SOURCE
    }

    fn kind(&self) -> &'static str {
        "guest"
    }

    fn poll(&mut self, state: &Value) -> Result<Poll> {
        let prev: GuestState = load_state(state);
        let facts = collect(&self.cfg.metadata)?;
        let marker = self.store.load_shutdown_marker().ok().flatten();
        let now = Timestamp::now();
        let events = evaluate(
            &prev,
            &facts,
            marker.as_ref(),
            self.cfg.clock_jump_threshold,
            now,
        );
        let resources = vec![ResourceRow {
            id: facts
                .instance_id
                .clone()
                .unwrap_or_else(|| facts.machine_id.clone()),
            name: facts.hostname.clone(),
            state: format!("up since {}", facts.boot_time.strftime("%Y-%m-%d %H:%M")),
            location: facts.product.clone(),
            kind: "guest".into(),
            facts: [
                ("boot id", facts.boot_id.clone()),
                ("machine id", facts.machine_id.clone()),
                ("product", facts.product.clone()),
                ("cpu", facts.cpu_model.clone()),
                ("microcode", facts.microcode.clone()),
                ("booted", facts.boot_time.to_string()),
                ("dmi uuid", facts.dmi_uuid.clone().unwrap_or_default()),
                ("instance id", facts.instance_id.clone().unwrap_or_default()),
            ]
            .into_iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
            related: Vec::new(),
        }];
        let next = GuestState {
            facts: Some(facts),
            last_seen: Some(now),
        };
        Ok(Poll {
            events,
            state: serde_json::to_value(next)?,
            summary: Some("this VM".into()),
            resources,
        })
    }
}

fn read_trim(p: &str) -> Option<String> {
    std::fs::read_to_string(p)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn clock(id: libc::clockid_t) -> f64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts is a valid, writable timespec.
    unsafe { libc::clock_gettime(id, &mut ts) };
    ts.tv_sec as f64 + ts.tv_nsec as f64 / 1e9
}

/// Gather the facts of the running system.
pub fn collect(metadata: &str) -> Result<Facts> {
    let boot_id = read_trim("/proc/sys/kernel/random/boot_id")
        .ok_or_else(|| anyhow::anyhow!("cannot read the boot id (not Linux?)"))?;
    let realtime = clock(libc::CLOCK_REALTIME);
    let boottime = clock(libc::CLOCK_BOOTTIME);
    let offset = realtime - boottime;
    let boot_time = Timestamp::from_duration(SignedDuration::from_secs_f64(offset))
        .unwrap_or_else(|_| Timestamp::now());
    let cpuinfo = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let field = |name: &str| {
        cpuinfo
            .lines()
            .find(|l| l.split(':').next().is_some_and(|k| k.trim() == name))
            .and_then(|l| l.split_once(':'))
            .map(|(_, v)| v.trim().to_string())
            .unwrap_or_default()
    };
    let flags = field("flags");
    let flags_hash = if flags.is_empty() {
        String::new()
    } else {
        Sha256::digest(flags.as_bytes())[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    let product = [
        read_trim("/sys/class/dmi/id/sys_vendor"),
        read_trim("/sys/class/dmi/id/product_name"),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join(" ");
    Ok(Facts {
        boot_id,
        machine_id: read_trim("/etc/machine-id").unwrap_or_default(),
        hostname: read_trim("/proc/sys/kernel/hostname").unwrap_or_default(),
        dmi_uuid: read_trim("/sys/class/dmi/id/product_uuid").map(|s| s.to_lowercase()),
        dmi_serial: read_trim("/sys/class/dmi/id/product_serial"),
        product,
        instance_id: instance_id(metadata),
        cpu_model: field("model name"),
        microcode: field("microcode"),
        cpu_flags: flags_hash,
        boot_time,
        clock_offset: offset,
    })
}

/// Ask the link-local metadata service for the instance id.
fn instance_id(kind: &str) -> Option<String> {
    let client = http_client(Duration::from_secs(2)).ok()?;
    let oci = || -> Option<String> {
        let v: Value = client
            .get("http://169.254.169.254/opc/v2/instance/")
            .header("Authorization", "Bearer Oracle")
            .send()
            .ok()
            .filter(|r| r.status().is_success())?
            .json()
            .ok()?;
        v["id"].as_str().map(str::to_string)
    };
    let openstack = || -> Option<String> {
        let v: Value = client
            .get("http://169.254.169.254/openstack/latest/meta_data.json")
            .send()
            .ok()
            .filter(|r| r.status().is_success())?
            .json()
            .ok()?;
        v["uuid"].as_str().map(str::to_string)
    };
    match kind {
        "off" => None,
        "oci" => oci(),
        "openstack" => openstack(),
        _ => oci().or_else(openstack),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> Facts {
        Facts {
            boot_id: "b1".into(),
            machine_id: "m1".into(),
            hostname: "web".into(),
            dmi_uuid: Some("u1".into()),
            instance_id: Some("i1".into()),
            cpu_model: "EPYC".into(),
            microcode: "0x1".into(),
            boot_time: "2026-01-01T00:00:00Z".parse().unwrap(),
            clock_offset: 1000.0,
            ..Default::default()
        }
    }

    fn state(f: Facts) -> GuestState {
        GuestState {
            last_seen: Some("2026-01-02T00:00:00Z".parse().unwrap()),
            facts: Some(f),
        }
    }

    fn kinds(ev: &[Event]) -> Vec<(&str, Severity)> {
        ev.iter().map(|e| (e.kind.as_str(), e.severity)).collect()
    }

    #[test]
    fn first_poll_is_silent() {
        assert!(
            evaluate(
                &GuestState::default(),
                &facts(),
                None,
                5.0,
                Timestamp::now()
            )
            .is_empty()
        );
    }

    #[test]
    fn nothing_changed() {
        assert!(evaluate(&state(facts()), &facts(), None, 5.0, Timestamp::now()).is_empty());
    }

    #[test]
    fn clean_and_unclean_reboots() {
        let mut now = facts();
        now.boot_id = "b2".into();
        now.boot_time = "2026-01-02T00:05:00Z".parse().unwrap();
        let marker = ShutdownMarker {
            boot_id: "b1".into(),
            at: "2026-01-02T00:04:00Z".parse().unwrap(),
        };
        let ev = evaluate(&state(facts()), &now, Some(&marker), 5.0, Timestamp::now());
        assert_eq!(kinds(&ev), vec![("guest.reboot", Severity::Info)]);
        assert_eq!(ev[0].details["downtime_seconds"], 60.0);
        let ev = evaluate(&state(facts()), &now, None, 5.0, Timestamp::now());
        assert_eq!(
            kinds(&ev),
            vec![("guest.unclean_reboot", Severity::Critical)]
        );
        // A marker from an older boot does not count.
        let stale = ShutdownMarker {
            boot_id: "b0".into(),
            ..marker
        };
        let ev = evaluate(&state(facts()), &now, Some(&stale), 5.0, Timestamp::now());
        assert_eq!(ev[0].kind, "guest.unclean_reboot");
    }

    #[test]
    fn clone_detection() {
        let mut now = facts();
        now.boot_id = "b2".into();
        now.instance_id = Some("i2".into());
        now.dmi_uuid = Some("u2".into());
        now.cpu_model = "Xeon".into();
        let ev = evaluate(&state(facts()), &now, None, 5.0, Timestamp::now());
        let k = kinds(&ev);
        assert!(k.contains(&("guest.clone_suspected", Severity::Critical)));
        assert!(k.contains(&("guest.hardware_changed", Severity::Warning)));
        // Unknown before (no root, no metadata): no false alarm.
        let mut prev = facts();
        prev.dmi_uuid = None;
        prev.instance_id = None;
        let ev = evaluate(&state(prev), &now, None, 5.0, Timestamp::now());
        assert!(
            kinds(&ev)
                .iter()
                .all(|(k, _)| *k != "guest.clone_suspected")
        );
    }

    #[test]
    fn clock_jump() {
        let mut now = facts();
        now.clock_offset += 42.0;
        let ev = evaluate(&state(facts()), &now, None, 5.0, Timestamp::now());
        assert_eq!(kinds(&ev), vec![("guest.clock_jump", Severity::Warning)]);
        now.clock_offset = facts().clock_offset + 0.5;
        assert!(evaluate(&state(facts()), &now, None, 5.0, Timestamp::now()).is_empty());
    }

    #[test]
    fn human() {
        assert_eq!(human_secs(5.0), "5s");
        assert_eq!(human_secs(125.0), "2m5s");
        assert_eq!(human_secs(7300.0), "2h1m");
    }
}
