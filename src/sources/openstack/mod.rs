//! OpenStack: Nova servers and instance actions, Cinder snapshots and
//! attachments, seen with ordinary project credentials.

mod auth;

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::config::OpenStackConfig;
use crate::event::{Event, Severity, parse_time};
use crate::sources::{Poll, Source, excerpt, http_client, load_state, str_field};
use crate::store::ResourceRow;

pub use auth::Credentials;

/// Request ids remembered per server.
const KEEP_ACTIONS: usize = 300;

/// Actions that copy, expose or move a server, or take it apart.
/// Default for `sensitive_actions`.
pub const SENSITIVE_ACTIONS: &[&str] = &[
    "createImage",
    "createBackup",
    "rescue",
    "unrescue",
    "rebuild",
    "migrate",
    "live-migration",
    "live_migration",
    "evacuate",
    "resize",
    "confirmResize",
    "revertResize",
    "shelve",
    "shelveOffload",
    "unshelve",
    "changePassword",
    "attach_volume",
    "detach_volume",
    "swap_volume",
    "attach_interface",
    "detach_interface",
    "trigger_crash_dump",
    "lock",
    "delete",
    "forceDelete",
    "restore",
];

/// Actions after which a server may run on another host.
const MOVING_ACTIONS: &[&str] = &[
    "migrate",
    "live-migration",
    "live_migration",
    "evacuate",
    "resize",
    "confirmResize",
    "revertResize",
    "unshelve",
    "rebuild",
];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OsState {
    #[serde(default)]
    pub initialized: bool,
    #[serde(default)]
    pub last_poll: Option<Timestamp>,
    #[serde(default)]
    pub servers: BTreeMap<String, ServerSnap>,
    #[serde(default)]
    pub snapshots: BTreeSet<String>,
    /// Volume id to the servers it is attached to.
    #[serde(default)]
    pub attachments: BTreeMap<String, BTreeSet<String>>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ServerSnap {
    pub name: String,
    pub status: String,
    #[serde(default)]
    pub host_id: String,
    /// Request ids of the instance actions already seen, newest last.
    #[serde(default)]
    pub actions: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ServerObs {
    pub id: String,
    pub name: String,
    pub status: String,
    pub host_id: String,
    pub actions: Vec<Action>,
    /// For display only.
    pub facts: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default)]
pub struct Action {
    pub request_id: String,
    pub action: String,
    pub user_id: Option<String>,
    pub project_id: Option<String>,
    pub start_time: Option<Timestamp>,
    pub raw: Value,
}

impl Action {
    fn from_json(v: &Value) -> Option<Self> {
        Some(Action {
            request_id: str_field(v, "request_id")?.to_string(),
            action: str_field(v, "action").unwrap_or("?").to_string(),
            user_id: str_field(v, "user_id").map(str::to_string),
            project_id: str_field(v, "project_id").map(str::to_string),
            start_time: str_field(v, "start_time").and_then(parse_time),
            raw: v.clone(),
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct VolumeObs {
    pub id: String,
    pub name: String,
    pub attached_to: BTreeSet<String>,
    pub status: String,
    /// For display only.
    pub facts: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default)]
pub struct SnapshotObs {
    pub id: String,
    pub name: String,
    pub volume_id: String,
    pub user_id: Option<String>,
    pub created_at: Option<Timestamp>,
    pub raw: Value,
}

/// Everything one poll fetched.
#[derive(Debug, Default)]
pub struct Observed {
    pub servers: Vec<ServerObs>,
    /// Instance actions of servers that disappeared since the last poll.
    pub gone_actions: BTreeMap<String, Vec<Action>>,
    pub volumes: Option<Vec<VolumeObs>>,
    pub snapshots: Option<Vec<SnapshotObs>>,
    /// Servers skipped by `exclude_names`/`exclude_tags`: never reported,
    /// not even when they go away.
    pub excluded: BTreeSet<String>,
}

/// Who we are, for classifying actions.
pub struct Ctx<'a> {
    pub source: &'a str,
    pub own_project: &'a str,
    pub trusted: &'a BTreeSet<String>,
    /// Instance actions (globs) that copy or expose a server.
    pub sensitive: &'a [String],
}

impl Ctx<'_> {
    fn trusted(&self, user: Option<&str>) -> bool {
        user.is_some_and(|u| self.trusted.contains(u))
    }

    fn action_event(&self, server_id: &str, server_name: &str, a: &Action) -> Event {
        let trusted = self.trusted(a.user_id.as_deref());
        let foreign = a
            .project_id
            .as_deref()
            .is_some_and(|p| !p.is_empty() && p != self.own_project);
        let sensitive = self
            .sensitive
            .iter()
            .any(|p| glob_match::glob_match(p, &a.action));
        let (severity, why) = if foreign {
            (
                Severity::Critical,
                " from another project (likely the operator)",
            )
        } else if trusted {
            (Severity::Info, "")
        } else if sensitive {
            (Severity::Critical, " by an untrusted user")
        } else {
            (Severity::Warning, " by an untrusted user")
        };
        let by = a.user_id.as_deref().unwrap_or("unknown user");
        Event::new(
            self.source,
            "instance.action",
            severity,
            &format!("{server_id}/{}", a.request_id),
            format!("{} on {server_name}{why} ({by})", a.action),
        )
        .resource(server_id, Some(server_name))
        .actor(a.user_id.as_deref(), trusted)
        .occurred(a.start_time)
        .details(json!({
            "action": a.action,
            "foreign_project": foreign,
            "instance_action": a.raw,
        }))
    }
}

/// Compare what we saw with the previous state. Returns the events and the
/// new state. The first call (state not initialized) only records.
pub fn diff(prev: &OsState, obs: &Observed, ctx: &Ctx, now: Timestamp) -> (Vec<Event>, OsState) {
    let report = prev.initialized;
    let mut events = Vec::new();
    let mut next = OsState {
        initialized: true,
        last_poll: Some(now),
        ..Default::default()
    };

    for s in &obs.servers {
        let old = prev.servers.get(&s.id);
        let mut known: Vec<String> = old.map(|o| o.actions.clone()).unwrap_or_default();
        let mut new_actions = Vec::new();
        for a in &s.actions {
            if !known.contains(&a.request_id) {
                known.push(a.request_id.clone());
                new_actions.push(a);
            }
        }
        if known.len() > KEEP_ACTIONS {
            known.drain(..known.len() - KEEP_ACTIONS);
        }

        if report {
            match old {
                None => events.push(
                    Event::new(
                        ctx.source,
                        "instance.new",
                        Severity::Info,
                        &s.id,
                        format!("new server {} ({})", s.name, s.status),
                    )
                    .resource(&s.id, Some(&s.name))
                    .details(json!({"status": s.status, "host_id": s.host_id})),
                ),
                Some(o) => {
                    let explained_by_trusted = new_actions
                        .iter()
                        .any(|a| ctx.trusted(a.user_id.as_deref()));
                    if !o.host_id.is_empty() && !s.host_id.is_empty() && o.host_id != s.host_id {
                        let mover = new_actions
                            .iter()
                            .find(|a| MOVING_ACTIONS.contains(&a.action.as_str()));
                        let (sev, why) = match mover {
                            Some(a) if ctx.trusted(a.user_id.as_deref()) => {
                                (Severity::Info, format!(" after {} (trusted)", a.action))
                            }
                            Some(a) => (Severity::Warning, format!(" after {}", a.action)),
                            None => (
                                Severity::Critical,
                                " without a recorded instance action".to_string(),
                            ),
                        };
                        events.push(
                            Event::new(
                                ctx.source,
                                "instance.host_changed",
                                sev,
                                &format!("{}/{}>{}", s.id, o.host_id, s.host_id),
                                format!("{} moved to another compute host{why}", s.name),
                            )
                            .resource(&s.id, Some(&s.name))
                            .details(json!({"old_host_id": o.host_id, "new_host_id": s.host_id})),
                        );
                    }
                    if o.status != s.status {
                        let sev = if explained_by_trusted {
                            Severity::Info
                        } else {
                            Severity::Warning
                        };
                        events.push(
                            Event::new(
                                ctx.source,
                                "instance.state_changed",
                                sev,
                                &format!("{}/{}>{}@{}", s.id, o.status, s.status, now),
                                format!("{}: {} → {}", s.name, o.status, s.status),
                            )
                            .resource(&s.id, Some(&s.name))
                            .details(json!({"old": o.status, "new": s.status})),
                        );
                    }
                }
            }
            for a in &new_actions {
                events.push(ctx.action_event(&s.id, &s.name, a));
            }
        }

        next.servers.insert(
            s.id.clone(),
            ServerSnap {
                name: s.name.clone(),
                status: s.status.clone(),
                host_id: s.host_id.clone(),
                actions: known,
            },
        );
    }

    if report {
        for (id, old) in &prev.servers {
            if next.servers.contains_key(id) || obs.excluded.contains(id) {
                continue;
            }
            let actions = obs.gone_actions.get(id).map(Vec::as_slice).unwrap_or(&[]);
            let fresh: Vec<&Action> = actions
                .iter()
                .filter(|a| !old.actions.contains(&a.request_id))
                .collect();
            for a in &fresh {
                events.push(ctx.action_event(id, &old.name, a));
            }
            let deleter = fresh
                .iter()
                .find(|a| a.action == "delete" || a.action == "forceDelete");
            let (sev, actor, trusted) = match deleter {
                Some(a) if ctx.trusted(a.user_id.as_deref()) => {
                    (Severity::Info, a.user_id.as_deref(), true)
                }
                Some(a) => (Severity::Critical, a.user_id.as_deref(), false),
                None => (Severity::Critical, None, false),
            };
            events.push(
                Event::new(
                    ctx.source,
                    "instance.gone",
                    sev,
                    id,
                    format!("server {} disappeared", old.name),
                )
                .resource(id, Some(&old.name))
                .actor(actor, trusted),
            );
        }
    }

    // Volumes: attachments and snapshots.
    match &obs.volumes {
        Some(vols) => {
            for v in vols {
                if report
                    && let Some(old) = prev.attachments.get(&v.id)
                    && old != &v.attached_to
                {
                    {
                        let added: Vec<_> = v.attached_to.difference(old).cloned().collect();
                        let removed: Vec<_> = old.difference(&v.attached_to).cloned().collect();
                        let unknown_target = added
                            .iter()
                            .any(|s| !next.servers.contains_key(s) && !obs.excluded.contains(s));
                        let sev = if unknown_target {
                            Severity::Critical
                        } else {
                            Severity::Warning
                        };
                        events.push(
                            Event::new(
                                ctx.source,
                                "volume.attachment_changed",
                                sev,
                                &format!("{}/{:?}>{:?}", v.id, old, v.attached_to),
                                format!(
                                    "volume {} attachments changed (+{} -{}){}",
                                    v.name,
                                    added.len(),
                                    removed.len(),
                                    if unknown_target {
                                        ", attached to a server outside the watch list"
                                    } else {
                                        ""
                                    }
                                ),
                            )
                            .resource(&v.id, Some(&v.name))
                            .details(json!({"attached": added, "detached": removed})),
                        );
                    }
                }
                next.attachments.insert(v.id.clone(), v.attached_to.clone());
            }
        }
        None => next.attachments = prev.attachments.clone(),
    }

    match &obs.snapshots {
        Some(snaps) => {
            let names: BTreeMap<&str, &str> = obs
                .volumes
                .iter()
                .flatten()
                .map(|v| (v.id.as_str(), v.name.as_str()))
                .collect();
            for s in snaps {
                if !next.attachments.contains_key(&s.volume_id) {
                    continue; // not a watched volume
                }
                if report && !prev.snapshots.contains(&s.id) {
                    let trusted = ctx.trusted(s.user_id.as_deref());
                    let vol_name = names.get(s.volume_id.as_str()).copied().unwrap_or("?");
                    events.push(
                        Event::new(
                            ctx.source,
                            "volume.snapshot_created",
                            if trusted {
                                Severity::Info
                            } else {
                                Severity::Critical
                            },
                            &s.id,
                            format!("snapshot {:?} of volume {vol_name}", s.name),
                        )
                        .resource(&s.volume_id, Some(vol_name))
                        .actor(s.user_id.as_deref(), trusted)
                        .occurred(s.created_at)
                        .details(s.raw.clone()),
                    );
                }
                next.snapshots.insert(s.id.clone());
            }
        }
        None => next.snapshots = prev.snapshots.clone(),
    }

    (events, next)
}

/// A server's tags (no value) and metadata, for `exclude_tags`.
fn server_tags(s: &Value) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for t in s["tags"].as_array().into_iter().flatten() {
        if let Some(t) = t.as_str() {
            out.insert(t.to_string(), String::new());
        }
    }
    crate::sources::json_tags(&s["metadata"], &mut out);
    out
}

pub struct OpenStack {
    cfg: OpenStackConfig,
    exclude: crate::sources::Exclude,
    client: reqwest::blocking::Client,
    token: Option<auth::Token>,
}

impl OpenStack {
    pub fn new(cfg: OpenStackConfig) -> Result<Self> {
        Ok(OpenStack {
            exclude: crate::sources::Exclude::new(&cfg.exclude_names, &cfg.exclude_tags),
            cfg,
            client: http_client(Duration::from_secs(30))?,
            token: None,
        })
    }

    fn token(&mut self) -> Result<auth::Token> {
        if let Some(t) = &self.token
            && t.fresh()
        {
            return Ok(t.clone());
        }
        let creds = Credentials::resolve(&self.cfg)?;
        let t = auth::authenticate(&self.client, &creds)
            .with_context(|| format!("authenticating {}", self.cfg.name))?;
        self.token = Some(t.clone());
        Ok(t)
    }

    fn get(
        &self,
        token: &auth::Token,
        url: &str,
        microversion: Option<(&str, &str)>,
    ) -> Result<Value> {
        let mut req = self
            .client
            .get(url)
            .header("X-Auth-Token", &token.value)
            .header("Accept", "application/json");
        if let Some((service, v)) = microversion {
            req = req.header("OpenStack-API-Version", format!("{service} {v}"));
            if service == "compute" {
                req = req.header("X-OpenStack-Nova-API-Version", v);
            }
        }
        let resp = req
            .send()
            .with_context(|| format!("GET {}", strip_query(url)))?;
        let status = resp.status();
        let body = resp.text()?;
        if !status.is_success() {
            bail!(
                "GET {} returned {status}: {}",
                strip_query(url),
                excerpt(&body)
            );
        }
        serde_json::from_str(&body).with_context(|| format!("parsing {}", strip_query(url)))
    }

    /// Follow `<key>_links` `next` pages.
    fn get_all(
        &self,
        token: &auth::Token,
        url: &str,
        key: &str,
        mv: Option<(&str, &str)>,
    ) -> Result<Vec<Value>> {
        let mut out = Vec::new();
        let mut next = Some(url.to_string());
        let mut pages = 0;
        while let Some(u) = next.take() {
            let v = self.get(token, &u, mv)?;
            out.extend(v[key].as_array().cloned().unwrap_or_default());
            next = v[format!("{key}_links")]
                .as_array()
                .and_then(|l| l.iter().find(|x| x["rel"] == "next"))
                .and_then(|x| x["href"].as_str())
                .map(str::to_string);
            pages += 1;
            if pages > 100 {
                bail!("more than 100 pages of {key}");
            }
        }
        Ok(out)
    }

    fn watched(&self, id: &str, name: &str) -> bool {
        self.cfg.servers.is_empty() || self.cfg.servers.iter().any(|s| s == id || s == name)
    }

    fn fetch(&mut self, prev: &OsState) -> Result<(Observed, auth::Token)> {
        let token = self.token()?;
        let creds = Credentials::resolve(&self.cfg)?;
        let region = creds.region;
        let interface = creds.interface;
        let compute = token
            .endpoint(&["compute"], &interface, region.as_deref())
            .context("no compute endpoint in the service catalog")?;
        let mv = self.cfg.compute_microversion.clone();
        let cmv = Some(("compute", mv.as_str()));

        let mut obs = Observed::default();
        let servers = self.get_all(&token, &format!("{compute}/servers/detail"), "servers", cmv)?;
        // Re-read a margin before the last poll: actions are stamped with
        // their start time, and a long one can show up late.
        let since = prev
            .last_poll
            .filter(|_| prev.initialized)
            .map(|t| t - SignedDuration::from_hours(1));
        for s in &servers {
            let id = str_field(s, "id").unwrap_or_default().to_string();
            let name = str_field(s, "name").unwrap_or_default().to_string();
            if id.is_empty() || !self.watched(&id, &name) {
                continue;
            }
            if self.exclude.matches(&name, &server_tags(s)) {
                obs.excluded.insert(id);
                continue;
            }
            let fetch_since = if prev.servers.contains_key(&id) {
                since
            } else {
                None
            };
            let actions = self.actions(&token, &compute, &id, fetch_since, cmv)?;
            obs.servers.push(ServerObs {
                facts: server_facts(s),
                status: str_field(s, "status").unwrap_or("?").to_string(),
                host_id: str_field(s, "hostId").unwrap_or_default().to_string(),
                id,
                name,
                actions,
            });
        }
        if prev.initialized {
            for id in prev.servers.keys() {
                if obs.servers.iter().any(|s| &s.id == id) {
                    continue;
                }
                // Nova keeps the actions of deleted servers (microversion
                // 2.21+); a failure here only loses the "who".
                if let Ok(a) = self.actions(&token, &compute, id, None, cmv) {
                    obs.gone_actions.insert(id.clone(), a);
                }
            }
        }

        if self.cfg.volumes
            && let Some(volume) = token.endpoint(
                &["volumev3", "block-storage", "volume"],
                &interface,
                region.as_deref(),
            )
        {
            let vmv = Some(("volume", "3.41"));
            let watched: BTreeSet<&str> = obs.servers.iter().map(|s| s.id.as_str()).collect();
            let vols = self.get_all(&token, &format!("{volume}/volumes/detail"), "volumes", vmv)?;
            let mut out = Vec::new();
            for v in &vols {
                let attached_to: BTreeSet<String> = v["attachments"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|a| str_field(a, "server_id").map(str::to_string))
                    .collect();
                let id = str_field(v, "id").unwrap_or_default().to_string();
                let relevant = self.cfg.servers.is_empty()
                    || attached_to.iter().any(|s| watched.contains(s.as_str()))
                    || prev.attachments.contains_key(&id);
                // A disk of excluded servers only (an ephemeral build VM's
                // boot volume) is theirs, not ours.
                let excluded =
                    !attached_to.is_empty() && attached_to.iter().all(|s| obs.excluded.contains(s));
                if id.is_empty() || !relevant || excluded {
                    continue;
                }
                out.push(VolumeObs {
                    name: str_field(v, "name")
                        .filter(|n| !n.is_empty())
                        .unwrap_or(&id)
                        .to_string(),
                    status: str_field(v, "status").unwrap_or("?").to_string(),
                    facts: volume_facts(v),
                    id,
                    attached_to,
                });
            }
            obs.volumes = Some(out);
            let snaps = self.get_all(
                &token,
                &format!("{volume}/snapshots/detail"),
                "snapshots",
                vmv,
            )?;
            obs.snapshots = Some(
                snaps
                    .iter()
                    .filter_map(|s| {
                        Some(SnapshotObs {
                            id: str_field(s, "id")?.to_string(),
                            name: str_field(s, "name").unwrap_or("").to_string(),
                            volume_id: str_field(s, "volume_id")?.to_string(),
                            user_id: str_field(s, "user_id").map(str::to_string),
                            created_at: str_field(s, "created_at").and_then(parse_time),
                            raw: s.clone(),
                        })
                    })
                    .collect(),
            );
        }
        Ok((obs, token))
    }

    fn actions(
        &self,
        token: &auth::Token,
        compute: &str,
        server: &str,
        since: Option<Timestamp>,
        mv: Option<(&str, &str)>,
    ) -> Result<Vec<Action>> {
        let mut url = url::Url::parse(&format!("{compute}/servers/{server}/os-instance-actions"))?;
        if let Some(t) = since {
            url.query_pairs_mut().append_pair(
                "changes-since",
                &t.strftime("%Y-%m-%dT%H:%M:%SZ").to_string(),
            );
        }
        let v = self.get_all(token, url.as_str(), "instanceActions", mv)?;
        Ok(v.iter().filter_map(Action::from_json).collect())
    }
}

/// What a server's detail says that is worth showing.
fn server_facts(s: &Value) -> BTreeMap<String, String> {
    let mut f = BTreeMap::new();
    let mut put = |k: &str, v: Option<String>| {
        if let Some(v) = v.filter(|v| !v.is_empty()) {
            f.insert(k.to_string(), v);
        }
    };
    let st = |k: &str| str_field(s, k).map(str::to_string);
    put(
        "flavor",
        s["flavor"]["original_name"]
            .as_str()
            .or_else(|| s["flavor"]["id"].as_str())
            .map(str::to_string),
    );
    put("zone", st("OS-EXT-AZ:availability_zone"));
    put(
        "power",
        s["OS-EXT-STS:power_state"].as_i64().map(|p| {
            match p {
                0 => "no state",
                1 => "running",
                3 => "paused",
                4 => "shut down",
                6 => "crashed",
                7 => "suspended",
                _ => "unknown",
            }
            .to_string()
        }),
    );
    put("task", st("OS-EXT-STS:task_state"));
    put("vm state", st("OS-EXT-STS:vm_state"));
    put("launched", st("OS-SRV-USG:launched_at"));
    put("created", st("created"));
    put("updated", st("updated"));
    put("host id", st("hostId"));
    put("image", s["image"]["id"].as_str().map(str::to_string));
    put("key", st("key_name"));
    put(
        "locked",
        s["locked"].as_bool().filter(|l| *l).map(|_| "yes".into()),
    );
    let addrs: Vec<String> = s["addresses"]
        .as_object()
        .into_iter()
        .flatten()
        .flat_map(|(net, list)| {
            list.as_array().into_iter().flatten().filter_map(move |a| {
                let ip = a["addr"].as_str()?;
                let kind = a["OS-EXT-IPS:type"].as_str().unwrap_or("");
                Some(if kind == "floating" {
                    format!("{ip} (floating, {net})")
                } else {
                    format!("{ip} ({net})")
                })
            })
        })
        .collect();
    put("addresses", Some(addrs.join(", ")));
    put(
        "security groups",
        s["security_groups"].as_array().map(|g| {
            let mut names: Vec<&str> = g.iter().filter_map(|x| x["name"].as_str()).collect();
            names.sort_unstable();
            names.dedup();
            names.join(", ")
        }),
    );
    f
}

/// What a volume's detail says that is worth showing.
fn volume_facts(v: &Value) -> BTreeMap<String, String> {
    let mut f = BTreeMap::new();
    let mut put = |k: &str, val: Option<String>| {
        if let Some(val) = val.filter(|x| !x.is_empty()) {
            f.insert(k.to_string(), val);
        }
    };
    put("size", v["size"].as_u64().map(|g| format!("{g} GiB")));
    put("type", str_field(v, "volume_type").map(str::to_string));
    put(
        "zone",
        str_field(v, "availability_zone").map(str::to_string),
    );
    put("bootable", str_field(v, "bootable").map(str::to_string));
    put("created", str_field(v, "created_at").map(str::to_string));
    put("updated", str_field(v, "updated_at").map(str::to_string));
    put(
        "devices",
        v["attachments"].as_array().map(|a| {
            a.iter()
                .filter_map(|x| x["device"].as_str())
                .collect::<Vec<_>>()
                .join(", ")
        }),
    );
    f
}

fn strip_query(u: &str) -> &str {
    u.split('?').next().unwrap_or(u)
}

impl Source for OpenStack {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn kind(&self) -> &'static str {
        "openstack"
    }

    fn poll(&mut self, state: &Value) -> Result<Poll> {
        let prev: OsState = load_state(state);
        let (obs, token) = match self.fetch(&prev) {
            Ok(x) => x,
            Err(e) => {
                // A revoked token shows up as 401 on the first call: drop it
                // so the next poll authenticates again.
                self.token = None;
                return Err(e);
            }
        };
        let mut trusted: BTreeSet<String> = self.cfg.trusted_user_ids.iter().cloned().collect();
        if !token.user_id.is_empty() {
            trusted.insert(token.user_id.clone());
        }
        let ctx = Ctx {
            source: &self.cfg.name,
            own_project: &token.project_id,
            trusted: &trusted,
            sensitive: &self.cfg.sensitive_actions,
        };
        let (events, next) = diff(&prev, &obs, &ctx, Timestamp::now());
        let mut resources: Vec<ResourceRow> = obs
            .servers
            .iter()
            .map(|s| ResourceRow {
                id: s.id.clone(),
                name: s.name.clone(),
                state: s.status.clone(),
                location: if s.host_id.is_empty() {
                    String::new()
                } else {
                    format!("host {}", &s.host_id[..s.host_id.len().min(12)])
                },
                kind: "server".into(),
                facts: s.facts.clone(),
                related: Vec::new(),
            })
            .collect();
        for v in obs.volumes.iter().flatten() {
            resources.push(ResourceRow {
                id: v.id.clone(),
                name: v.name.clone(),
                state: v.status.clone(),
                location: String::new(),
                kind: "volume".into(),
                facts: v.facts.clone(),
                related: v.attached_to.iter().cloned().collect(),
            });
        }
        Ok(Poll {
            events,
            summary: Some(format!(
                "{} servers, {} volumes",
                next.servers.len(),
                next.attachments.len()
            )),
            state: serde_json::to_value(next)?,
            resources,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn action(req: &str, action: &str, user: &str, project: &str) -> Action {
        Action {
            request_id: req.into(),
            action: action.into(),
            user_id: Some(user.into()),
            project_id: Some(project.into()),
            start_time: None,
            raw: Value::Null,
        }
    }

    fn defaults() -> Vec<String> {
        SENSITIVE_ACTIONS.iter().map(|s| s.to_string()).collect()
    }

    fn server(id: &str, status: &str, host: &str, actions: Vec<Action>) -> ServerObs {
        ServerObs {
            id: id.into(),
            name: format!("{id}-name"),
            status: status.into(),
            host_id: host.into(),
            actions,
            facts: BTreeMap::new(),
        }
    }

    fn run(prev: &OsState, obs: &Observed) -> (Vec<Event>, OsState) {
        let trusted: BTreeSet<String> = ["me".to_string()].into();
        let ctx = Ctx {
            source: "test",
            own_project: "proj",
            trusted: &trusted,
            sensitive: &defaults(),
        };
        diff(prev, obs, &ctx, Timestamp::now())
    }

    fn baseline() -> OsState {
        let obs = Observed {
            servers: vec![server(
                "s1",
                "ACTIVE",
                "h1",
                vec![action("r0", "create", "me", "proj")],
            )],
            volumes: Some(vec![VolumeObs {
                id: "v1".into(),
                name: "data".into(),
                attached_to: ["s1".to_string()].into(),
                ..Default::default()
            }]),
            snapshots: Some(vec![]),
            ..Default::default()
        };
        let (ev, st) = run(&OsState::default(), &obs);
        assert!(ev.is_empty(), "the baseline reports nothing");
        st
    }

    #[test]
    fn operator_migration_is_critical() {
        let st = baseline();
        let obs = Observed {
            servers: vec![server(
                "s1",
                "ACTIVE",
                "h2",
                vec![
                    action("r0", "create", "me", "proj"),
                    action("r1", "live-migration", "admin", "admin-proj"),
                ],
            )],
            ..Default::default()
        };
        let (ev, st2) = run(&st, &obs);
        let kinds: Vec<_> = ev.iter().map(|e| (e.kind.as_str(), e.severity)).collect();
        assert!(kinds.contains(&("instance.action", Severity::Critical)));
        assert!(kinds.contains(&("instance.host_changed", Severity::Warning)));
        // Unknown volumes/snapshots keep their previous state.
        assert_eq!(st2.attachments, st.attachments);
        // Seen again: nothing new.
        let (again, _) = run(&st2, &obs);
        assert!(again.is_empty());
    }

    #[test]
    fn silent_move_and_trusted_reboot() {
        let st = baseline();
        let obs = Observed {
            servers: vec![server(
                "s1",
                "ACTIVE",
                "h3",
                vec![action("r2", "reboot", "me", "proj")],
            )],
            ..Default::default()
        };
        let (ev, _) = run(&st, &obs);
        let reboot = ev.iter().find(|e| e.kind == "instance.action").unwrap();
        assert_eq!(reboot.severity, Severity::Info);
        assert!(reboot.trusted_actor);
        let moved = ev
            .iter()
            .find(|e| e.kind == "instance.host_changed")
            .unwrap();
        assert_eq!(moved.severity, Severity::Critical);
    }

    #[test]
    fn untrusted_snapshot_and_foreign_attachment() {
        let st = baseline();
        let obs = Observed {
            servers: vec![server("s1", "ACTIVE", "h1", vec![])],
            volumes: Some(vec![VolumeObs {
                id: "v1".into(),
                name: "data".into(),
                attached_to: ["s1".to_string(), "stranger".to_string()].into(),
                ..Default::default()
            }]),
            snapshots: Some(vec![SnapshotObs {
                id: "snap1".into(),
                name: "x".into(),
                volume_id: "v1".into(),
                user_id: Some("someone".into()),
                created_at: None,
                raw: Value::Null,
            }]),
            ..Default::default()
        };
        let (ev, _) = run(&st, &obs);
        let snap = ev
            .iter()
            .find(|e| e.kind == "volume.snapshot_created")
            .unwrap();
        assert_eq!(snap.severity, Severity::Critical);
        let att = ev
            .iter()
            .find(|e| e.kind == "volume.attachment_changed")
            .unwrap();
        assert_eq!(att.severity, Severity::Critical);
    }

    #[test]
    fn deletion_by_trusted_user_is_info() {
        let st = baseline();
        let mut obs = Observed::default();
        obs.gone_actions
            .insert("s1".into(), vec![action("r9", "delete", "me", "proj")]);
        let (ev, st2) = run(&st, &obs);
        let gone = ev.iter().find(|e| e.kind == "instance.gone").unwrap();
        assert_eq!(gone.severity, Severity::Info);
        assert!(st2.servers.is_empty());
    }

    #[test]
    fn state_change_without_action_warns() {
        let st = baseline();
        let obs = Observed {
            servers: vec![server("s1", "SHUTOFF", "h1", vec![])],
            ..Default::default()
        };
        let (ev, _) = run(&st, &obs);
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].kind, "instance.state_changed");
        assert_eq!(ev[0].severity, Severity::Warning);
    }

    #[test]
    fn excluded_servers_are_silent() {
        let ctx_trusted = BTreeSet::new();
        let ctx = Ctx {
            source: "os",
            own_project: "p",
            trusted: &ctx_trusted,
            sensitive: &defaults(),
        };
        let (_, st) = diff(
            &OsState::default(),
            &Observed {
                servers: vec![server("s1", "ACTIVE", "h1", vec![])],
                volumes: Some(vec![]),
                snapshots: Some(vec![]),
                ..Default::default()
            },
            &ctx,
            Timestamp::now(),
        );
        // s1 now matches an exclusion: it is skipped and not "gone".
        let (ev, _) = diff(
            &st,
            &Observed {
                excluded: ["s1".to_string(), "w1".to_string()].into(),
                volumes: Some(vec![]),
                snapshots: Some(vec![]),
                ..Default::default()
            },
            &ctx,
            Timestamp::now(),
        );
        assert!(ev.is_empty(), "{ev:?}");
        assert_eq!(
            server_tags(&json!({"tags": ["a"], "metadata": {"rworker-kind": "adhoc"}})).len(),
            2
        );
    }
}
