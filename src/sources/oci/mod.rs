//! Oracle Cloud Infrastructure: the Audit log, compute instances and
//! instance maintenance events, read with an API key.

mod console_sig;
mod sign;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::config::{OciConfig, expand_home, home};
use crate::event::{Event, Severity, parse_time};
use crate::sources::{Poll, Source, excerpt, http_client, load_state, str_field};
use crate::store::ResourceRow;

/// Audit event names that copy, expose, move or take apart an instance or
/// its disks.
/// Default for `sensitive_events`.
pub const SENSITIVE_EVENTS: &[&str] = &[
    "InstanceAction",
    "TerminateInstance",
    "UpdateInstance",
    "ChangeInstanceCompartment",
    "CreateImage",
    "ExportImage",
    "CreateBootVolumeBackup",
    "CopyBootVolumeBackup",
    "CreateVolumeBackup",
    "CopyVolumeBackup",
    "CreateVolumeGroupBackup",
    "CreateBootVolume",
    "CreateVolume",
    "AttachVolume",
    "DetachVolume",
    "AttachBootVolume",
    "DetachBootVolume",
    "CreateInstanceConsoleConnection",
    "CreateConsoleHistory",
    "CaptureConsoleHistory",
    "AttachVnic",
    "DetachVnic",
];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OciState {
    #[serde(default)]
    pub initialized: bool,
    #[serde(default)]
    pub instances: BTreeMap<String, InstanceSnap>,
    /// Maintenance event id to its lifecycle state.
    #[serde(default)]
    pub maintenance: BTreeMap<String, String>,
    /// End of the last audit window read.
    #[serde(default)]
    pub audit_checkpoint: Option<Timestamp>,
    /// Audit event ids seen inside the overlap window, with their time.
    #[serde(default)]
    pub seen_audit: BTreeMap<String, Timestamp>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct InstanceSnap {
    pub name: String,
    pub state: String,
    #[serde(default)]
    pub fault_domain: String,
    #[serde(default)]
    pub maintenance_due: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct InstanceObs {
    pub id: String,
    pub snap: InstanceSnap,
    /// For display only.
    pub facts: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default)]
pub struct Observed {
    pub instances: Vec<InstanceObs>,
    /// `None` when the maintenance API could not be read.
    pub maintenance: Option<Vec<Value>>,
    /// Instances skipped by `exclude_names`/`exclude_tags`.
    pub excluded: BTreeSet<String>,
    pub audit: Vec<Value>,
    pub audit_window_end: Option<Timestamp>,
}

pub struct Ctx<'a> {
    pub source: &'a str,
    pub trusted_ids: &'a BTreeSet<String>,
    pub trusted_names: &'a [String],
    pub ignore_event_types: &'a [String],
    pub include_reads: bool,
    /// Watched instance ids; empty: every resource in the compartments.
    pub watched_ids: &'a BTreeSet<String>,
    /// Instances skipped by `exclude_names`/`exclude_tags`.
    pub excluded_ids: &'a BTreeSet<String>,
    /// Audit event names (globs) that copy, expose or take apart an
    /// instance.
    pub sensitive: &'a [String],
    /// Routine audit event names (globs): info regardless of the principal.
    pub info: &'a [String],
    pub overlap: SignedDuration,
    /// Checks the signature of console requests; `None`: none counts.
    pub console_key: Option<&'a ring::hmac::Key>,
}

impl Ctx<'_> {
    fn trusted(&self, id: Option<&str>, name: Option<&str>) -> bool {
        id.is_some_and(|i| self.trusted_ids.contains(i))
            || name.is_some_and(|n| {
                self.trusted_names
                    .iter()
                    .any(|p| glob_match::glob_match(p, n))
            })
    }

    /// Was this console request made by `console` with our key? Only when
    /// maoline knows the instance: that is what the signature is for.
    fn console_signed(&self, ev: &Value, name: &str, instance: Option<&str>) -> bool {
        let agent = str_field(&ev["data"]["identity"], "userAgent");
        let at = str_field(ev, "eventTime").and_then(parse_time);
        match (self.console_key, agent, instance, at) {
            (Some(key), Some(agent), Some(instance), Some(at)) => {
                console_sig::verify(key, name, agent, instance, at)
            }
            _ => false,
        }
    }

    fn audit_event(&self, ev: &Value) -> Option<Event> {
        let id = str_field(ev, "eventId")?;
        let data = &ev["data"];
        let event_type = str_field(ev, "eventType").unwrap_or("?");
        if self
            .ignore_event_types
            .iter()
            .any(|p| glob_match::glob_match(p, event_type))
        {
            return None;
        }
        let method = data["request"]["action"].as_str().unwrap_or("");
        if !self.include_reads && matches!(method, "GET" | "HEAD" | "OPTIONS") {
            return None;
        }
        // A console connection or history counts as its instance (noted by
        // `Oci::resolve_consoles`).
        let instance = &ev["maolineInstance"];
        let console = str_field(instance, "id").and(str_field(data, "resourceId"));
        let resource_id = str_field(instance, "id").or(str_field(data, "resourceId"));
        if resource_id.is_some_and(|r| self.excluded_ids.contains(r)) {
            return None;
        }
        if !self.watched_ids.is_empty()
            && !resource_id.is_some_and(|r| self.watched_ids.contains(r))
        {
            return None;
        }
        let name = str_field(data, "eventName").unwrap_or(event_type);
        let principal_id = str_field(&data["identity"], "principalId");
        let principal_name = str_field(&data["identity"], "principalName");
        let trusted = self.trusted(principal_id, principal_name);
        let failed = data["response"]["status"]
            .as_str()
            .and_then(|s| s.parse::<u16>().ok())
            .is_some_and(|s| s >= 400);
        let severity = if trusted || self.info.iter().any(|p| glob_match::glob_match(p, name)) {
            Severity::Info
        } else if principal_id.is_none() && principal_name.is_none() {
            // No principal: Oracle's own services.
            Severity::Warning
        } else if !failed
            && self
                .sensitive
                .iter()
                .any(|p| glob_match::glob_match(p, name))
        {
            Severity::Critical
        } else {
            Severity::Warning
        };
        let actor = principal_name
            .or(principal_id)
            .unwrap_or("Oracle (no principal)");
        let resource_name = if console.is_some() {
            str_field(instance, "name")
        } else {
            str_field(data, "resourceName")
        };
        Some(
            Event::new(
                self.source,
                "audit.event",
                severity,
                id,
                format!(
                    "{name}{} on {} by {actor}",
                    if failed { " (failed)" } else { "" },
                    resource_name.or(resource_id).unwrap_or("?")
                ),
            )
            .resource(resource_id.unwrap_or("-"), resource_name)
            .actor(Some(actor), trusted)
            .signed(self.console_signed(ev, name, str_field(instance, "id")))
            .occurred(str_field(ev, "eventTime").and_then(parse_time))
            .details(json!({
                "event_type": event_type,
                "event_name": name,
                "method": method,
                "identity": data["identity"],
                "request": data["request"],
                "response_status": data["response"]["status"],
                "compartment": data["compartmentName"],
                "console": console,
            })),
        )
    }
}

pub fn diff(prev: &OciState, obs: &Observed, ctx: &Ctx, now: Timestamp) -> (Vec<Event>, OciState) {
    let report = prev.initialized;
    let mut events = Vec::new();
    let mut next = OciState {
        initialized: true,
        ..Default::default()
    };

    for i in &obs.instances {
        let s = &i.snap;
        if report {
            match prev.instances.get(&i.id) {
                None => events.push(
                    Event::new(
                        ctx.source,
                        "instance.new",
                        Severity::Info,
                        &i.id,
                        format!("new instance {} ({})", s.name, s.state),
                    )
                    .resource(&i.id, Some(&s.name)),
                ),
                Some(o) => {
                    if o.state != s.state {
                        let sev = if s.state == "TERMINATED" || s.state == "TERMINATING" {
                            Severity::Critical
                        } else {
                            Severity::Warning
                        };
                        events.push(
                            Event::new(
                                ctx.source,
                                "instance.state_changed",
                                sev,
                                &format!("{}/{}>{}@{now}", i.id, o.state, s.state),
                                format!("{}: {} → {}", s.name, o.state, s.state),
                            )
                            .resource(&i.id, Some(&s.name))
                            .details(json!({"old": o.state, "new": s.state})),
                        );
                    }
                    if !o.fault_domain.is_empty()
                        && !s.fault_domain.is_empty()
                        && o.fault_domain != s.fault_domain
                    {
                        events.push(
                            Event::new(
                                ctx.source,
                                "instance.host_changed",
                                Severity::Warning,
                                &format!("{}/{}>{}", i.id, o.fault_domain, s.fault_domain),
                                format!(
                                    "{} moved from {} to {}",
                                    s.name, o.fault_domain, s.fault_domain
                                ),
                            )
                            .resource(&i.id, Some(&s.name)),
                        );
                    }
                    if s.maintenance_due.is_some() && s.maintenance_due != o.maintenance_due {
                        let due = s.maintenance_due.as_deref().unwrap_or("?");
                        events.push(
                            Event::new(
                                ctx.source,
                                "instance.maintenance",
                                Severity::Warning,
                                &format!("{}/due/{due}", i.id),
                                format!("{}: maintenance reboot due {due}", s.name),
                            )
                            .resource(&i.id, Some(&s.name)),
                        );
                    }
                }
            }
        }
        next.instances.insert(i.id.clone(), s.clone());
    }
    if report {
        for (id, o) in &prev.instances {
            if !next.instances.contains_key(id)
                && o.state != "TERMINATED"
                && !obs.excluded.contains(id)
            {
                events.push(
                    Event::new(
                        ctx.source,
                        "instance.gone",
                        Severity::Critical,
                        id,
                        format!("instance {} disappeared", o.name),
                    )
                    .resource(id, Some(&o.name)),
                );
            }
        }
    }

    match &obs.maintenance {
        Some(list) => {
            for m in list {
                let Some(id) = str_field(m, "id") else {
                    continue;
                };
                let inst = str_field(m, "instanceId").unwrap_or("-");
                if (!ctx.watched_ids.is_empty() && !ctx.watched_ids.contains(inst))
                    || ctx.excluded_ids.contains(inst)
                {
                    continue;
                }
                let state = str_field(m, "lifecycleState").unwrap_or("?").to_string();
                let name = next
                    .instances
                    .get(inst)
                    .map_or(inst.to_string(), |i| i.name.clone());
                if report && prev.maintenance.get(id) != Some(&state) {
                    let is_new = !prev.maintenance.contains_key(id);
                    let sev = if is_new {
                        Severity::Warning
                    } else {
                        Severity::Info
                    };
                    events.push(
                        Event::new(
                            ctx.source,
                            "instance.maintenance",
                            sev,
                            &format!("{id}/{state}"),
                            format!(
                                "{name}: maintenance {} {} ({})",
                                str_field(m, "maintenanceCategory").unwrap_or(""),
                                str_field(m, "instanceAction").unwrap_or(""),
                                state
                            ),
                        )
                        .resource(inst, Some(&name))
                        .occurred(str_field(m, "timeWindowStart").and_then(parse_time))
                        .details(m.clone()),
                    );
                }
                next.maintenance.insert(id.to_string(), state);
            }
        }
        None => next.maintenance = prev.maintenance.clone(),
    }

    // Audit: dedupe by event id inside the overlap window.
    next.seen_audit = prev.seen_audit.clone();
    for ev in &obs.audit {
        let Some(id) = str_field(ev, "eventId") else {
            continue;
        };
        if next.seen_audit.contains_key(id) {
            continue;
        }
        // Remember when we saw it, not when it happened: a late event is
        // fetched again for as long as the overlap window covers it.
        next.seen_audit.insert(id.to_string(), now);
        if report && let Some(e) = ctx.audit_event(ev) {
            events.push(e);
        }
    }
    let horizon = now - ctx.overlap - SignedDuration::from_hours(2);
    next.seen_audit.retain(|_, t| *t >= horizon);
    next.audit_checkpoint = obs.audit_window_end.or(prev.audit_checkpoint);

    (events, next)
}

pub struct Oci {
    cfg: OciConfig,
    exclude: crate::sources::Exclude,
    client: reqwest::blocking::Client,
    profile: sign::Profile,
    signer: sign::Signer,
    console_key: Option<ring::hmac::Key>,
}

impl Oci {
    pub fn new(cfg: OciConfig) -> Result<Self> {
        let path = cfg
            .config_file
            .as_deref()
            .map_or_else(|| home().join(".oci/config"), expand_home);
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        let mut profile = sign::parse_profile(&text, &cfg.profile)
            .with_context(|| format!("in {}", path.display()))?;
        if let Some(r) = &cfg.region {
            profile.region = r.clone();
        }
        let key_file: Option<PathBuf> = cfg.key_file.clone();
        let signer = sign::Signer::new(&profile, key_file.as_deref())?;
        let console_key = cfg
            .console_key_file
            .as_deref()
            .map(|f| {
                let key = crate::config::read_secret(f)?;
                let key = key.trim();
                anyhow::ensure!(
                    key.len() >= console_sig::MIN_KEY,
                    "{}: the console key needs at least {} characters",
                    f.display(),
                    console_sig::MIN_KEY
                );
                Ok(ring::hmac::Key::new(
                    ring::hmac::HMAC_SHA256,
                    key.as_bytes(),
                ))
            })
            .transpose()?;
        Ok(Oci {
            exclude: crate::sources::Exclude::new(&cfg.exclude_names, &cfg.exclude_tags),
            client: http_client(Duration::from_secs(60))?,
            cfg,
            profile,
            signer,
            console_key,
        })
    }

    fn get(&self, url: &url::Url) -> Result<(Value, Option<String>)> {
        let host = url.host_str().context("URL without host")?;
        let target = match url.query() {
            Some(q) => format!("{}?{q}", url.path()),
            None => url.path().to_string(),
        };
        let date = sign::http_date(Timestamp::now());
        let auth = self.signer.sign_get(host, &target, &date)?;
        let resp = self
            .client
            .get(url.clone())
            .header("date", &date)
            .header("authorization", auth)
            .header("accept", "application/json")
            .send()
            .with_context(|| format!("GET {}", url.path()))?;
        let status = resp.status();
        let next = resp
            .headers()
            .get("opc-next-page")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let body = resp.text()?;
        if !status.is_success() {
            bail!("GET {} returned {status}: {}", url.path(), excerpt(&body));
        }
        Ok((serde_json::from_str(&body)?, next))
    }

    fn list(&self, base: &str, params: &[(&str, String)]) -> Result<Vec<Value>> {
        let mut out = Vec::new();
        let mut page: Option<String> = None;
        for _ in 0..200 {
            let mut url = url::Url::parse(base)?;
            {
                let mut q = url.query_pairs_mut();
                for (k, v) in params {
                    q.append_pair(k, v);
                }
                if let Some(p) = &page {
                    q.append_pair("page", p);
                }
            }
            let (v, next) = self.get(&url)?;
            match v {
                Value::Array(a) => out.extend(a),
                Value::Object(ref o) if o.contains_key("items") => {
                    out.extend(v["items"].as_array().cloned().unwrap_or_default());
                }
                _ => {}
            }
            match next {
                Some(n) => page = Some(n),
                None => return Ok(out),
            }
        }
        bail!("more than 200 pages from {base}")
    }

    fn compartments(&self) -> Vec<String> {
        if self.cfg.compartments.is_empty() {
            vec![self.profile.tenancy.clone()]
        } else {
            self.cfg.compartments.clone()
        }
    }

    fn watched(&self, id: &str, name: &str) -> bool {
        self.cfg.instances.is_empty() || self.cfg.instances.iter().any(|s| s == id || s == name)
    }

    fn fetch(&self, prev: &OciState) -> Result<Observed> {
        let region = &self.profile.region;
        let iaas = format!("https://iaas.{region}.oraclecloud.com/20160918");
        let audit = format!("https://audit.{region}.oraclecloud.com/20190901/auditEvents");
        let now = Timestamp::now();
        let mut obs = Observed {
            maintenance: Some(Vec::new()),
            ..Default::default()
        };
        let overlap = SignedDuration::from_mins(self.cfg.audit_overlap_minutes as i64);
        let fmt = |t: Timestamp| t.strftime("%Y-%m-%dT%H:%M:%SZ").to_string();
        for c in self.compartments() {
            for i in self.list(
                &format!("{iaas}/instances"),
                &[("compartmentId", c.clone())],
            )? {
                let id = str_field(&i, "id").unwrap_or_default().to_string();
                let name = str_field(&i, "displayName").unwrap_or_default().to_string();
                if id.is_empty() || !self.watched(&id, &name) {
                    continue;
                }
                let mut tags = BTreeMap::new();
                crate::sources::json_tags(&i["freeformTags"], &mut tags);
                crate::sources::json_tags(&i["definedTags"], &mut tags);
                if self.exclude.matches(&name, &tags) {
                    obs.excluded.insert(id);
                    continue;
                }
                let mut facts = BTreeMap::new();
                for (k, v) in [
                    ("shape", str_field(&i, "shape").map(str::to_string)),
                    (
                        "ocpus",
                        i["shapeConfig"]["ocpus"].as_f64().map(|n| n.to_string()),
                    ),
                    (
                        "memory",
                        i["shapeConfig"]["memoryInGBs"]
                            .as_f64()
                            .map(|n| format!("{n} GB")),
                    ),
                    (
                        "availability domain",
                        str_field(&i, "availabilityDomain").map(str::to_string),
                    ),
                    (
                        "fault domain",
                        str_field(&i, "faultDomain").map(str::to_string),
                    ),
                    ("region", str_field(&i, "region").map(str::to_string)),
                    ("created", str_field(&i, "timeCreated").map(str::to_string)),
                    (
                        "maintenance due",
                        str_field(&i, "timeMaintenanceRebootDue").map(str::to_string),
                    ),
                ] {
                    if let Some(v) = v.filter(|v| !v.is_empty()) {
                        facts.insert(k.to_string(), v);
                    }
                }
                obs.instances.push(InstanceObs {
                    facts,
                    id,
                    snap: InstanceSnap {
                        name,
                        state: str_field(&i, "lifecycleState").unwrap_or("?").to_string(),
                        fault_domain: str_field(&i, "faultDomain").unwrap_or_default().to_string(),
                        maintenance_due: str_field(&i, "timeMaintenanceRebootDue")
                            .map(str::to_string),
                    },
                });
            }
            // Not every realm has this API; losing it only loses one signal.
            match self.list(
                &format!("{iaas}/instanceMaintenanceEvents"),
                &[("compartmentId", c.clone())],
            ) {
                Ok(m) => {
                    if let Some(all) = obs.maintenance.as_mut() {
                        all.extend(m);
                    }
                }
                Err(_) => obs.maintenance = None,
            }
            // The first poll only sets the checkpoint.
            if let Some(cp) = prev.audit_checkpoint.filter(|_| prev.initialized) {
                let start = (cp - overlap).max(now - SignedDuration::from_hours(24 * 7));
                obs.audit.extend(self.list(
                    &audit,
                    &[
                        ("compartmentId", c.clone()),
                        ("startTime", fmt(start)),
                        ("endTime", fmt(now)),
                    ],
                )?);
            }
        }
        self.resolve_consoles(&iaas, prev, &mut obs);
        obs.audit_window_end = Some(now);
        Ok(obs)
    }

    /// Console connections and console histories are resources of their
    /// own; note on their audit events which instance they belong to
    /// (`maolineInstance`), so rules act on the instance. Only for events
    /// not seen before; a lookup that fails leaves the event as it is.
    fn resolve_consoles(&self, iaas: &str, prev: &OciState, obs: &mut Observed) {
        let names: BTreeMap<&str, &str> = prev
            .instances
            .iter()
            .map(|(id, s)| (id.as_str(), s.name.as_str()))
            .chain(
                obs.instances
                    .iter()
                    .map(|i| (i.id.as_str(), i.snap.name.as_str())),
            )
            .collect();
        let mut found: BTreeMap<String, Option<String>> = BTreeMap::new();
        let mut notes = Vec::new();
        for (n, ev) in obs.audit.iter().enumerate() {
            if str_field(ev, "eventId").is_some_and(|id| prev.seen_audit.contains_key(id)) {
                continue;
            }
            let Some(rid) = str_field(&ev["data"], "resourceId") else {
                continue;
            };
            let Some(path) = console_path(rid) else {
                continue;
            };
            let instance = found
                .entry(rid.to_string())
                .or_insert_with(|| {
                    let url = url::Url::parse(&format!("{iaas}/{path}/{rid}")).ok()?;
                    let (v, _) = self.get(&url).ok()?;
                    str_field(&v, "instanceId").map(str::to_string)
                })
                .clone();
            if let Some(id) = instance {
                let name = names.get(id.as_str()).map(|s| (*s).to_string());
                notes.push((n, json!({"id": id, "name": name})));
            }
        }
        for (n, note) in notes {
            obs.audit[n]["maolineInstance"] = note;
        }
    }
}

/// The API path of a console resource that belongs to an instance.
fn console_path(resource_id: &str) -> Option<&'static str> {
    if resource_id.starts_with("ocid1.instanceconsoleconnection.") {
        Some("instanceConsoleConnections")
    } else if resource_id.starts_with("ocid1.consolehistory.") {
        Some("instanceConsoleHistories")
    } else {
        None
    }
}

impl Source for Oci {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn kind(&self) -> &'static str {
        "oci"
    }

    fn poll(&mut self, state: &Value) -> Result<Poll> {
        let prev: OciState = load_state(state);
        let obs = self.fetch(&prev)?;
        let mut trusted_ids: BTreeSet<String> =
            self.cfg.trusted_principal_ids.iter().cloned().collect();
        trusted_ids.insert(self.profile.user.clone());
        let watched_ids: BTreeSet<String> = if self.cfg.instances.is_empty() {
            BTreeSet::new()
        } else {
            obs.instances.iter().map(|i| i.id.clone()).collect()
        };
        let ctx = Ctx {
            source: &self.cfg.name,
            trusted_ids: &trusted_ids,
            trusted_names: &self.cfg.trusted_principal_names,
            ignore_event_types: &self.cfg.ignore_event_types,
            include_reads: self.cfg.include_reads,
            watched_ids: &watched_ids,
            excluded_ids: &obs.excluded,
            sensitive: &self.cfg.sensitive_events,
            info: &self.cfg.info_events,
            overlap: SignedDuration::from_mins(self.cfg.audit_overlap_minutes as i64),
            console_key: self.console_key.as_ref(),
        };
        let (events, next) = diff(&prev, &obs, &ctx, Timestamp::now());
        let resources = obs
            .instances
            .iter()
            .map(|i| ResourceRow {
                id: i.id.clone(),
                name: i.snap.name.clone(),
                state: i.snap.state.clone(),
                location: i.snap.fault_domain.clone(),
                kind: "instance".into(),
                facts: i.facts.clone(),
                related: Vec::new(),
            })
            .collect();
        Ok(Poll {
            events,
            summary: Some(format!(
                "{} instance{} in {} compartment{}",
                next.instances.len(),
                if next.instances.len() == 1 { "" } else { "s" },
                self.compartments().len(),
                if self.compartments().len() == 1 {
                    ""
                } else {
                    "s"
                },
            )),
            state: serde_json::to_value(next)?,
            resources,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inst(id: &str, state: &str, fd: &str) -> InstanceObs {
        InstanceObs {
            id: id.into(),
            facts: BTreeMap::new(),
            snap: InstanceSnap {
                name: format!("{id}-name"),
                state: state.into(),
                fault_domain: fd.into(),
                maintenance_due: None,
            },
        }
    }

    fn audit(id: &str, name: &str, principal: Option<&str>, method: &str) -> Value {
        json!({
            "eventId": id,
            "eventType": format!("com.oraclecloud.computeApi.{name}"),
            "eventTime": "2026-01-01T00:00:00Z",
            "data": {
                "eventName": name,
                "resourceId": "i1",
                "resourceName": "web",
                "identity": {"principalId": principal, "principalName": principal},
                "request": {"action": method},
                "response": {"status": "200"},
            }
        })
    }

    fn run(prev: &OciState, obs: &Observed) -> (Vec<Event>, OciState) {
        let trusted: BTreeSet<String> = ["me".to_string()].into();
        let none = BTreeSet::new();
        let sensitive: Vec<String> = SENSITIVE_EVENTS.iter().map(|s| s.to_string()).collect();
        let ctx = Ctx {
            source: "oci",
            trusted_ids: &trusted,
            trusted_names: &["ci-*".to_string()],
            ignore_event_types: &["*.ignored*".to_string()],
            include_reads: false,
            watched_ids: &none,
            excluded_ids: &obs.excluded,
            sensitive: &sensitive,
            info: &["SummarizeMetricsData".to_string()],
            overlap: SignedDuration::from_mins(30),
            console_key: None,
        };
        diff(prev, obs, &ctx, Timestamp::now())
    }

    #[test]
    fn baseline_then_changes() {
        let (ev, st) = run(
            &OciState::default(),
            &Observed {
                instances: vec![inst("i1", "RUNNING", "FAULT-DOMAIN-1")],
                maintenance: Some(vec![]),
                audit_window_end: Some(Timestamp::now()),
                ..Default::default()
            },
        );
        assert!(ev.is_empty());
        let obs = Observed {
            instances: vec![inst("i1", "STOPPED", "FAULT-DOMAIN-2")],
            maintenance: Some(vec![json!({"id": "m1", "instanceId": "i1",
                "lifecycleState": "SCHEDULED", "maintenanceCategory": "FLEXIBLE",
                "instanceAction": "REBOOT_MIGRATION"})]),
            audit: vec![
                audit("a1", "InstanceAction", Some("stranger"), "POST"),
                audit("a2", "InstanceAction", Some("me"), "POST"),
                audit("a3", "GetInstance", Some("stranger"), "GET"),
                audit("a4", "UpdateInstance", Some("ci-bot"), "PUT"),
                audit("a5", "ExportImage", None, "POST"),
                // A routine call in `info`: info despite an untrusted,
                // rotating resource principal.
                audit("a6", "SummarizeMetricsData", Some("rotating"), "POST"),
            ],
            audit_window_end: Some(Timestamp::now()),
            excluded: BTreeSet::new(),
        };
        let (ev, st2) = run(&st, &obs);
        let find = |k: &str| ev.iter().filter(|e| e.kind == k).collect::<Vec<_>>();
        assert_eq!(find("instance.state_changed").len(), 1);
        assert_eq!(find("instance.host_changed").len(), 1);
        assert_eq!(find("instance.maintenance")[0].severity, Severity::Warning);
        let audits = find("audit.event");
        assert_eq!(audits.len(), 5, "the GET is dropped");
        let sev = |id: &str| {
            audits
                .iter()
                .find(|e| e.id == crate::event::event_id("oci", "audit.event", id))
                .unwrap()
                .severity
        };
        assert_eq!(sev("a1"), Severity::Critical);
        assert_eq!(sev("a2"), Severity::Info);
        assert_eq!(sev("a4"), Severity::Info);
        assert_eq!(sev("a5"), Severity::Warning);
        assert_eq!(sev("a6"), Severity::Info);
        // The overlap window returns the same events again: no duplicates.
        let (again, _) = run(&st2, &obs);
        assert!(again.iter().all(|e| e.kind != "audit.event"));
    }

    #[test]
    fn vanished_instance_is_critical() {
        let (_, st) = run(
            &OciState::default(),
            &Observed {
                instances: vec![inst("i1", "RUNNING", "")],
                ..Default::default()
            },
        );
        let (ev, _) = run(&st, &Observed::default());
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].kind, "instance.gone");
        assert_eq!(ev[0].severity, Severity::Critical);
    }

    #[test]
    fn excluded_instance_is_silent() {
        let (_, st) = run(
            &OciState::default(),
            &Observed {
                instances: vec![inst("i1", "RUNNING", "")],
                ..Default::default()
            },
        );
        let (ev, _) = run(
            &st,
            &Observed {
                excluded: ["i1".to_string()].into(),
                audit: vec![audit("a1", "InstanceAction", Some("stranger"), "POST")],
                ..Default::default()
            },
        );
        assert!(ev.is_empty(), "{ev:?}");
    }

    #[test]
    fn console_connection_counts_as_its_instance() {
        let (_, st) = run(
            &OciState::default(),
            &Observed {
                instances: vec![inst("i1", "RUNNING", "")],
                ..Default::default()
            },
        );
        let mut a = audit(
            "a1",
            "CreateInstanceConsoleConnection",
            Some("stranger"),
            "POST",
        );
        a["data"]["resourceId"] = json!("ocid1.instanceconsoleconnection.oc1..x");
        a["data"]["resourceName"] = Value::Null;
        a["maolineInstance"] = json!({"id": "i1", "name": "i1-name"});
        let mut unresolved = audit(
            "a2",
            "CreateInstanceConsoleConnection",
            Some("stranger"),
            "POST",
        );
        unresolved["data"]["resourceId"] = json!("ocid1.instanceconsoleconnection.oc1..y");
        unresolved["data"]["resourceName"] = Value::Null;
        let (ev, _) = run(
            &st,
            &Observed {
                instances: vec![inst("i1", "RUNNING", "")],
                audit: vec![a, unresolved],
                ..Default::default()
            },
        );
        assert_eq!(ev.len(), 2, "{ev:?}");
        assert_eq!(ev[0].resource_id.as_deref(), Some("i1"));
        assert_eq!(ev[0].resource_name.as_deref(), Some("i1-name"));
        assert_eq!(ev[0].severity, Severity::Critical);
        assert_eq!(
            ev[0].details["console"],
            "ocid1.instanceconsoleconnection.oc1..x"
        );
        assert!(ev[0].summary.contains("on i1-name"), "{}", ev[0].summary);
        assert_eq!(
            ev[1].resource_id.as_deref(),
            Some("ocid1.instanceconsoleconnection.oc1..y")
        );
        assert!(ev[1].details["console"].is_null());
        assert_eq!(
            console_path("ocid1.consolehistory.oc1..z"),
            Some("instanceConsoleHistories")
        );
        assert_eq!(console_path("ocid1.instance.oc1..z"), None);
    }
}
