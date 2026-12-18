//! Wasabi object storage: buckets (protection, policy, ACL, size) and the
//! IAM users and access keys of the account, read with an access key.
//!
//! Wasabi keeps no audit log a tenant can read, so this source compares
//! snapshots: it sees that something changed, not who changed it.

mod sign;
mod xml;

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::config::{WasabiConfig, expand_home, home};
use crate::event::{Event, Severity, parse_time};
use crate::sources::{Poll, Source, excerpt, http_client, load_state};
use crate::store::ResourceRow;

use sign::{Credentials, EMPTY_SHA256, mask_key};
use xml::Node;

/// Pauses before the retries of a request that failed on the way.
const RETRY_PAUSES: [Duration; 2] = [Duration::from_secs(2), Duration::from_secs(5)];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WasabiState {
    #[serde(default)]
    pub initialized: bool,
    #[serde(default)]
    pub buckets: BTreeMap<String, BucketSnap>,
    /// `None` until IAM could be read once.
    #[serde(default)]
    pub users: Option<BTreeMap<String, UserSnap>>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct BucketSnap {
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub created: String,
    /// `Enabled`, `Suspended` or empty (never enabled).
    #[serde(default)]
    pub versioning: String,
    /// `GOVERNANCE 30d`, `enabled` (no default retention) or empty.
    #[serde(default)]
    pub object_lock: String,
    /// SHA-256 prefix of the bucket policy; empty without one.
    #[serde(default)]
    pub policy: String,
    /// `grantee=permission`, sorted.
    #[serde(default)]
    pub acl: Vec<String>,
    #[serde(default)]
    pub public: bool,
    #[serde(default)]
    pub usage: Option<Usage>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Usage {
    pub objects: u64,
    pub bytes: u64,
    pub at: Option<Timestamp>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct UserSnap {
    #[serde(default)]
    pub created: String,
    /// Access key id to `Active`/`Inactive`.
    #[serde(default)]
    pub keys: BTreeMap<String, String>,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub policies: Vec<String>,
}

/// One bucket as read now. `None` fields could not be read this time and
/// keep their previous value.
#[derive(Debug, Clone, Default)]
pub struct BucketObs {
    pub name: String,
    pub region: String,
    pub created: String,
    pub versioning: Option<String>,
    pub object_lock: Option<String>,
    /// `Some(None)`: no policy.
    pub policy: Option<Option<String>>,
    pub acl: Option<Vec<String>>,
    pub usage: Option<Usage>,
}

#[derive(Debug, Clone, Default)]
pub struct Observed {
    pub buckets: Vec<BucketObs>,
    /// Buckets skipped by `exclude_names`/`exclude_tags`.
    pub excluded: BTreeSet<String>,
    /// `None` when IAM is off or could not be read.
    pub users: Option<BTreeMap<String, UserSnap>>,
}

pub struct Ctx<'a> {
    pub source: &'a str,
    /// Shrinking by more than this (percent) is reported.
    pub shrink_percent: f64,
    /// ... and by more than this, critical.
    pub shrink_critical_percent: f64,
}

fn hash(s: &str) -> String {
    Sha256::digest(s.as_bytes())
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect()
}

const PUBLIC_GRANTEES: &[&str] = &["AllUsers", "AuthenticatedUsers"];

fn acl_public(acl: &[String]) -> bool {
    acl.iter()
        .any(|g| PUBLIC_GRANTEES.iter().any(|p| g.contains(p)))
}

/// Whether a bucket policy allows anything to everyone.
fn policy_public(policy: &str) -> bool {
    let Ok(v) = serde_json::from_str::<Value>(policy) else {
        return false;
    };
    let stmts = match &v["Statement"] {
        Value::Array(a) => a.clone(),
        s @ Value::Object(_) => vec![s.clone()],
        _ => return false,
    };
    stmts.iter().any(|s| {
        s["Effect"] == "Allow"
            && match &s["Principal"] {
                Value::String(p) => p == "*",
                Value::Object(o) => o
                    .values()
                    .any(|p| p == "*" || p.as_array().is_some_and(|a| a.iter().any(|x| x == "*"))),
                _ => false,
            }
    })
}

fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

fn or_none(s: &str) -> &str {
    if s.is_empty() { "off" } else { s }
}

pub fn diff(
    prev: &WasabiState,
    obs: &Observed,
    ctx: &Ctx,
    now: Timestamp,
) -> (Vec<Event>, WasabiState) {
    let report = prev.initialized;
    let mut events = Vec::new();
    let mut next = WasabiState {
        initialized: true,
        ..Default::default()
    };
    let src = ctx.source;

    for b in &obs.buckets {
        let old = prev.buckets.get(&b.name);
        let base = old.cloned().unwrap_or_default();
        let (policy_hash, policy_text) = match &b.policy {
            Some(Some(p)) => (hash(p), Some(p.as_str())),
            Some(None) => (String::new(), None),
            None => (base.policy.clone(), None),
        };
        let acl = b.acl.clone().unwrap_or_else(|| base.acl.clone());
        let public = match (&b.policy, &b.acl) {
            (None, None) => base.public,
            _ => acl_public(&acl) || policy_text.is_some_and(policy_public),
        };
        let snap = BucketSnap {
            region: b.region.clone(),
            created: b.created.clone(),
            versioning: b.versioning.clone().unwrap_or(base.versioning.clone()),
            object_lock: b.object_lock.clone().unwrap_or(base.object_lock.clone()),
            policy: policy_hash,
            acl,
            public,
            usage: b.usage.or(base.usage),
        };
        let ev = |kind: &str, sev: Severity, key: &str, summary: String| {
            Event::new(src, kind, sev, &format!("{}/{key}", b.name), summary)
                .resource(&b.name, Some(&b.name))
        };
        if report {
            match old {
                None => events.push(
                    ev(
                        "bucket.new",
                        Severity::Info,
                        &format!("new/{}", b.created),
                        format!("new bucket {} in {}", b.name, b.region),
                    )
                    .occurred(parse_time(&b.created)),
                ),
                Some(o) => {
                    if o.versioning != snap.versioning {
                        let sev = if o.versioning == "Enabled" {
                            Severity::Critical
                        } else {
                            Severity::Warning
                        };
                        events.push(
                            ev(
                                "bucket.versioning_changed",
                                sev,
                                &format!("versioning/{}>{}@{now}", o.versioning, snap.versioning),
                                format!(
                                    "{}: versioning {} → {}",
                                    b.name,
                                    or_none(&o.versioning),
                                    or_none(&snap.versioning)
                                ),
                            )
                            .details(json!({"old": o.versioning, "new": snap.versioning})),
                        );
                    }
                    if o.object_lock != snap.object_lock {
                        let sev = if snap.object_lock.is_empty() {
                            Severity::Critical
                        } else {
                            Severity::Warning
                        };
                        events.push(
                            ev(
                                "bucket.object_lock_changed",
                                sev,
                                &format!("lock/{}>{}@{now}", o.object_lock, snap.object_lock),
                                format!(
                                    "{}: object lock {} → {}",
                                    b.name,
                                    or_none(&o.object_lock),
                                    or_none(&snap.object_lock)
                                ),
                            )
                            .details(json!({"old": o.object_lock, "new": snap.object_lock})),
                        );
                    }
                    if o.policy != snap.policy {
                        let what = match (o.policy.is_empty(), snap.policy.is_empty()) {
                            (true, _) => "added",
                            (_, true) => "removed",
                            _ => "changed",
                        };
                        events.push(
                            ev(
                                "bucket.policy_changed",
                                Severity::Warning,
                                &format!("policy/{}>{}", o.policy, snap.policy),
                                format!("{}: bucket policy {what}", b.name),
                            )
                            .details(json!({
                                "policy": policy_text
                                    .and_then(|p| serde_json::from_str::<Value>(p).ok()),
                            })),
                        );
                    }
                    if o.acl != snap.acl {
                        events.push(
                            ev(
                                "bucket.acl_changed",
                                Severity::Warning,
                                &format!(
                                    "acl/{}>{}",
                                    hash(&o.acl.join(",")),
                                    hash(&snap.acl.join(","))
                                ),
                                format!("{}: ACL changed", b.name),
                            )
                            .details(json!({"old": o.acl, "new": snap.acl})),
                        );
                    }
                    if !o.public && snap.public {
                        events.push(ev(
                            "bucket.public",
                            Severity::Critical,
                            &format!("public@{now}"),
                            format!("{} is now readable by everyone", b.name),
                        ));
                    }
                    if let (Some(ou), Some(nu)) = (o.usage, b.usage)
                        && ou.bytes > 0
                        && (nu.bytes as f64) < ou.bytes as f64 * (1.0 - ctx.shrink_percent / 100.0)
                    {
                        let lost = 100.0 * (1.0 - nu.bytes as f64 / ou.bytes as f64);
                        let sev = if lost > ctx.shrink_critical_percent {
                            Severity::Critical
                        } else {
                            Severity::Warning
                        };
                        events.push(
                            ev(
                                "bucket.shrunk",
                                sev,
                                &format!("shrunk/{}>{}", ou.bytes, nu.bytes),
                                format!(
                                    "{} shrank by {lost:.0}%: {} → {} ({} → {} objects)",
                                    b.name,
                                    human_bytes(ou.bytes),
                                    human_bytes(nu.bytes),
                                    ou.objects,
                                    nu.objects
                                ),
                            )
                            .details(json!({"old": ou, "new": nu})),
                        );
                    }
                }
            }
        }
        next.buckets.insert(b.name.clone(), snap);
    }
    if report {
        for (name, o) in &prev.buckets {
            if !next.buckets.contains_key(name) && !obs.excluded.contains(name) {
                events.push(
                    Event::new(
                        src,
                        "bucket.gone",
                        Severity::Critical,
                        &format!("{name}/gone/{}", o.created),
                        format!("bucket {name} disappeared"),
                    )
                    .resource(name, Some(name)),
                );
            }
        }
    }

    match &obs.users {
        None => next.users = prev.users.clone(),
        Some(users) => {
            // The first successful IAM read is a baseline too.
            if let Some(old_users) = prev.users.as_ref().filter(|_| report) {
                diff_users(src, old_users, users, now, &mut events);
            }
            next.users = Some(users.clone());
        }
    }
    (events, next)
}

fn diff_users(
    src: &str,
    old: &BTreeMap<String, UserSnap>,
    new: &BTreeMap<String, UserSnap>,
    now: Timestamp,
    events: &mut Vec<Event>,
) {
    let ev = |user: &str, kind: &str, sev: Severity, key: &str, summary: String| {
        Event::new(src, kind, sev, &format!("iam/{user}/{key}"), summary)
            .resource(&format!("iam:{user}"), Some(user))
    };
    for (user, u) in new {
        let Some(o) = old.get(user) else {
            events.push(
                ev(
                    user,
                    "iam.user_new",
                    Severity::Warning,
                    &format!("new/{}", u.created),
                    format!(
                        "new IAM user {user} ({} key{})",
                        u.keys.len(),
                        if u.keys.len() == 1 { "" } else { "s" }
                    ),
                )
                .occurred(parse_time(&u.created))
                .details(json!({"groups": u.groups, "policies": u.policies})),
            );
            continue;
        };
        for (key, status) in &u.keys {
            match o.keys.get(key) {
                None => events.push(
                    ev(
                        user,
                        "iam.key_new",
                        Severity::Warning,
                        &format!("key/{key}/new"),
                        format!("new access key {} for {user}", mask_key(key)),
                    )
                    .details(json!({"status": status})),
                ),
                Some(s) if s != status => events.push(ev(
                    user,
                    "iam.key_status_changed",
                    if status == "Active" {
                        Severity::Warning
                    } else {
                        Severity::Info
                    },
                    &format!("key/{key}/{s}>{status}@{now}"),
                    format!("access key {} of {user}: {s} → {status}", mask_key(key)),
                )),
                Some(_) => {}
            }
        }
        for key in o.keys.keys().filter(|k| !u.keys.contains_key(*k)) {
            events.push(ev(
                user,
                "iam.key_gone",
                Severity::Info,
                &format!("key/{key}/gone"),
                format!("access key {} of {user} deleted", mask_key(key)),
            ));
        }
        if o.groups != u.groups || o.policies != u.policies {
            events.push(
                ev(
                    user,
                    "iam.user_changed",
                    Severity::Warning,
                    &format!(
                        "perm/{}>{}",
                        hash(&format!("{:?}{:?}", o.groups, o.policies)),
                        hash(&format!("{:?}{:?}", u.groups, u.policies))
                    ),
                    format!("{user}: groups or policies changed"),
                )
                .details(json!({
                    "old": {"groups": o.groups, "policies": o.policies},
                    "new": {"groups": u.groups, "policies": u.policies},
                })),
            );
        }
    }
    for (user, o) in old.iter().filter(|(u, _)| !new.contains_key(*u)) {
        events.push(ev(
            user,
            "iam.user_gone",
            Severity::Warning,
            &format!("gone/{}", o.created),
            format!("IAM user {user} deleted"),
        ));
    }
}

/// A response that is not 2xx: its status and S3/IAM error code.
#[derive(Debug)]
struct ApiError {
    status: u16,
    code: String,
}

pub struct Wasabi {
    cfg: WasabiConfig,
    exclude: crate::sources::Exclude,
    client: reqwest::blocking::Client,
    creds: Credentials,
}

impl Wasabi {
    pub fn new(cfg: WasabiConfig) -> Result<Self> {
        let creds = match (&cfg.access_key_id, &cfg.secret_access_key_file) {
            (Some(id), Some(f)) => {
                let path = expand_home(f);
                let secret = std::fs::read_to_string(&path)
                    .with_context(|| format!("reading {}", path.display()))?;
                Credentials::new(id, &secret)?
            }
            (Some(_), None) | (None, Some(_)) => {
                bail!("access_key_id and secret_access_key_file go together")
            }
            (None, None) => {
                let path = cfg
                    .credentials_file
                    .as_deref()
                    .map_or_else(|| home().join(".aws/credentials"), expand_home);
                Credentials::from_shared_file(&path, &cfg.profile)?
            }
        };
        Ok(Wasabi {
            exclude: crate::sources::Exclude::new(&cfg.exclude_names, &cfg.exclude_tags),
            client: http_client(Duration::from_secs(60))?,
            cfg,
            creds,
        })
    }

    /// GET with SigV4. Returns the body, or the error code for non-2xx.
    fn get(
        &self,
        host: &str,
        region: &str,
        service: &str,
        path: &str,
        query: &[(&str, &str)],
    ) -> Result<std::result::Result<String, ApiError>> {
        let query: Vec<(String, String)> = query
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        let qs = query
            .iter()
            .map(|(k, v)| format!("{}={}", sign::uri_encode(k), sign::uri_encode(v)))
            .collect::<Vec<_>>()
            .join("&");
        let url = if qs.is_empty() {
            format!("https://{host}{path}")
        } else {
            format!("https://{host}{path}?{qs}")
        };
        // Wasabi drops connections now and then; a request that failed on
        // the way (not with an HTTP error) is tried again, after a pause.
        let mut attempt = 0;
        let (status, body) = loop {
            match self.send(&url, host, region, service, path, &query) {
                Ok(r) => break r,
                Err(_) if attempt < RETRY_PAUSES.len() => {
                    std::thread::sleep(RETRY_PAUSES[attempt]);
                    attempt += 1;
                }
                Err(e) => return Err(e).with_context(|| format!("GET {host}{path}")),
            }
        };
        if status.is_success() {
            return Ok(Ok(body));
        }
        let code = xml::parse(&body)
            .ok()
            .and_then(|n| n.find("Code").map(|c| c.text.clone()))
            .unwrap_or_default();
        if status.as_u16() == 403 && code == "SignatureDoesNotMatch" || status.as_u16() == 401 {
            bail!("GET {host}{path} returned {status}: {}", excerpt(&body));
        }
        Ok(Err(ApiError {
            status: status.as_u16(),
            code,
        }))
    }

    /// One signed GET: status and body, or a transport error.
    fn send(
        &self,
        url: &str,
        host: &str,
        region: &str,
        service: &str,
        path: &str,
        query: &[(String, String)],
    ) -> std::result::Result<(reqwest::StatusCode, String), reqwest::Error> {
        let date = sign::amz_date(Timestamp::now());
        let auth = sign::authorization(
            &self.creds,
            &sign::Request {
                method: "GET",
                path,
                query,
                headers: &[
                    ("host", host),
                    ("x-amz-content-sha256", EMPTY_SHA256),
                    ("x-amz-date", &date),
                ],
                payload_sha256: EMPTY_SHA256,
            },
            &date,
            region,
            service,
        );
        let resp = self
            .client
            .get(url)
            .header("x-amz-date", &date)
            .header("x-amz-content-sha256", EMPTY_SHA256)
            .header("authorization", auth)
            .send()?;
        let status = resp.status();
        Ok((status, resp.text()?))
    }

    fn s3_host(&self, region: &str) -> String {
        self.cfg.endpoint.replace("{region}", region)
    }

    /// GET on S3; non-2xx is an error.
    fn s3(&self, region: &str, path: &str, query: &[(&str, &str)]) -> Result<Node> {
        match self.get(&self.s3_host(region), region, "s3", path, query)? {
            Ok(body) => xml::parse(&body),
            Err(e) => bail!("GET {path} returned {} {}", e.status, e.code),
        }
    }

    /// GET on S3 where some error codes mean "not configured".
    fn s3_optional(
        &self,
        region: &str,
        path: &str,
        query: &[(&str, &str)],
        absent: &[&str],
    ) -> Result<Option<String>> {
        match self.get(&self.s3_host(region), region, "s3", path, query)? {
            Ok(body) => Ok(Some(body)),
            Err(e) if absent.contains(&e.code.as_str()) || e.status == 404 => Ok(None),
            Err(e) => bail!("GET {path}?{} returned {} {}", query[0].0, e.status, e.code),
        }
    }

    fn watched(&self, bucket: &str) -> bool {
        self.cfg.buckets.is_empty()
            || self
                .cfg
                .buckets
                .iter()
                .any(|p| glob_match::glob_match(p, bucket))
    }

    /// A bucket's region: the home region's endpoint answers for all.
    fn region(&self, path: &str, prev: Option<&BucketSnap>) -> String {
        let home_region = &self.cfg.region;
        match self.s3(home_region, path, &[("location", "")]) {
            Ok(n) if !n.text.is_empty() => n.text,
            // An empty constraint is S3's original region.
            Ok(_) => "us-east-1".to_string(),
            Err(_) => prev.map_or(home_region.clone(), |p| p.region.clone()),
        }
    }

    /// A bucket's tags; none when it has no tag set.
    fn tags(&self, region: &str, path: &str) -> Result<BTreeMap<String, String>> {
        let body = self.s3_optional(region, path, &[("tagging", "")], &["NoSuchTagSet"])?;
        let mut out = BTreeMap::new();
        if let Some(b) = body {
            for t in xml::parse(&b)?.path(&["TagSet", "Tag"]) {
                out.insert(t.text_of("Key").to_string(), t.text_of("Value").to_string());
            }
        }
        Ok(out)
    }

    fn bucket(
        &self,
        name: &str,
        created: &str,
        region: String,
        prev: Option<&BucketSnap>,
    ) -> Result<BucketObs> {
        let path = format!("/{}", sign::uri_encode(name));
        let mut b = BucketObs {
            name: name.to_string(),
            region: region.clone(),
            created: created.to_string(),
            ..Default::default()
        };
        // Each of these may be denied to a narrow key; losing one loses
        // only its signal.
        b.versioning = self
            .s3(&region, &path, &[("versioning", "")])
            .ok()
            .map(|n| n.text_of("Status").to_string());
        b.object_lock = self
            .s3_optional(
                &region,
                &path,
                &[("object-lock", "")],
                &[
                    "ObjectLockConfigurationNotFoundError",
                    "InvalidRequest",
                    "NoSuchObjectLockConfiguration",
                ],
            )
            .ok()
            .map(|body| {
                body.and_then(|b| xml::parse(&b).ok())
                    .map_or_else(String::new, |n| lock_text(&n))
            });
        b.policy = self
            .s3_optional(&region, &path, &[("policy", "")], &["NoSuchBucketPolicy"])
            .ok();
        b.acl = self
            .s3(&region, &path, &[("acl", "")])
            .ok()
            .map(|n| acl_list(&n));
        if self.cfg.usage {
            let due = prev
                .and_then(|p| p.usage)
                .and_then(|u| u.at)
                .is_none_or(|at| {
                    Timestamp::now().duration_since(at)
                        >= SignedDuration::from_mins(self.cfg.usage_interval_minutes as i64)
                });
            if due {
                // Listing a big bucket takes many requests; when one of them
                // fails, the last known size stands and the next poll tries
                // again.
                match self.usage(&region, &path) {
                    Ok(u) => b.usage = u,
                    Err(e) => eprintln!("maoline: {}: counting {name}: {e:#}", self.cfg.name),
                }
            }
        }
        Ok(b)
    }

    /// Count objects and bytes. `None` past `max_objects`.
    fn usage(&self, region: &str, path: &str) -> Result<Option<Usage>> {
        let mut u = Usage {
            at: Some(Timestamp::now()),
            ..Default::default()
        };
        let mut token: Option<String> = None;
        loop {
            let mut q = vec![("list-type", "2"), ("max-keys", "1000")];
            if let Some(t) = &token {
                q.push(("continuation-token", t));
            }
            let page = self.s3(region, path, &q)?;
            for c in page.all("Contents") {
                u.objects += 1;
                u.bytes += c.text_of("Size").parse::<u64>().unwrap_or(0);
            }
            if u.objects > self.cfg.max_objects {
                return Ok(None);
            }
            if page.text_of("IsTruncated") != "true" {
                return Ok(Some(u));
            }
            let next = page.text_of("NextContinuationToken");
            if next.is_empty() {
                return Ok(Some(u));
            }
            token = Some(next.to_string());
        }
    }

    fn iam(&self, action: &str, params: &[(&str, &str)]) -> Result<Node> {
        let mut q = vec![("Action", action), ("Version", "2010-05-08")];
        q.extend_from_slice(params);
        match self.get(&self.cfg.iam_endpoint, &self.cfg.iam_region, "iam", "/", &q)? {
            Ok(body) => xml::parse(&body),
            Err(e) => bail!("IAM {action} returned {} {}", e.status, e.code),
        }
    }

    /// Every `member` of `list` across pages.
    fn iam_list(&self, action: &str, params: &[(&str, &str)], list: &str) -> Result<Vec<Node>> {
        let mut out = Vec::new();
        let mut marker: Option<String> = None;
        for _ in 0..100 {
            let mut p = params.to_vec();
            if let Some(m) = &marker {
                p.push(("Marker", m));
            }
            let doc = self.iam(action, &p)?;
            let result = doc
                .child(&format!("{action}Result"))
                .context("IAM response without result")?;
            if let Some(l) = result.child(list) {
                out.extend(l.all("member").cloned());
            }
            if result.text_of("IsTruncated") != "true" {
                return Ok(out);
            }
            marker = Some(result.text_of("Marker").to_string());
        }
        bail!("IAM {action}: more than 100 pages")
    }

    fn users(&self) -> Result<BTreeMap<String, UserSnap>> {
        let mut out = BTreeMap::new();
        for u in self.iam_list("ListUsers", &[], "Users")? {
            let name = u.text_of("UserName").to_string();
            if name.is_empty() {
                continue;
            }
            let p = [("UserName", name.as_str())];
            let keys = self
                .iam_list("ListAccessKeys", &p, "AccessKeyMetadata")?
                .iter()
                .map(|k| {
                    (
                        k.text_of("AccessKeyId").to_string(),
                        k.text_of("Status").to_string(),
                    )
                })
                .collect();
            let mut groups: Vec<String> = self
                .iam_list("ListGroupsForUser", &p, "Groups")?
                .iter()
                .map(|g| g.text_of("GroupName").to_string())
                .collect();
            groups.sort();
            let mut policies: Vec<String> = self
                .iam_list("ListAttachedUserPolicies", &p, "AttachedPolicies")?
                .iter()
                .map(|g| g.text_of("PolicyName").to_string())
                .collect();
            policies.sort();
            out.insert(
                name,
                UserSnap {
                    created: u.text_of("CreateDate").to_string(),
                    keys,
                    groups,
                    policies,
                },
            );
        }
        Ok(out)
    }

    fn fetch(&self, prev: &WasabiState) -> Result<Observed> {
        let list = self.s3(&self.cfg.region, "/", &[])?;
        let mut obs = Observed::default();
        for b in list.path(&["Buckets", "Bucket"]) {
            let name = b.text_of("Name");
            if name.is_empty() || !self.watched(name) {
                continue;
            }
            let path = format!("/{}", sign::uri_encode(name));
            let old = prev.buckets.get(name);
            let region = self.region(&path, old);
            let tags = if self.exclude.by_tags() {
                self.tags(&region, &path)?
            } else {
                BTreeMap::new()
            };
            if self.exclude.matches(name, &tags) {
                obs.excluded.insert(name.to_string());
                continue;
            }
            obs.buckets
                .push(self.bucket(name, b.text_of("CreationDate"), region, old)?);
        }
        if self.cfg.iam {
            // A key without IAM rights still watches the buckets.
            obs.users = self.users().ok();
        }
        Ok(obs)
    }
}

fn lock_text(n: &Node) -> String {
    if n.text_of("ObjectLockEnabled") != "Enabled" {
        return String::new();
    }
    match n.find("DefaultRetention") {
        Some(r) => {
            let (days, years) = (r.text_of("Days"), r.text_of("Years"));
            let span = if !days.is_empty() {
                format!("{days}d")
            } else if !years.is_empty() {
                format!("{years}y")
            } else {
                String::new()
            };
            format!("{} {span}", r.text_of("Mode")).trim().to_string()
        }
        None => "enabled".into(),
    }
}

fn acl_list(n: &Node) -> Vec<String> {
    let mut out: Vec<String> = n
        .path(&["AccessControlList", "Grant"])
        .iter()
        .map(|g| {
            let who = g.child("Grantee").map_or(String::new(), |e| {
                [e.text_of("URI"), e.text_of("ID"), e.text_of("EmailAddress")]
                    .into_iter()
                    .find(|s| !s.is_empty())
                    .unwrap_or("?")
                    .to_string()
            });
            format!("{who}={}", g.text_of("Permission"))
        })
        .collect();
    out.sort();
    out
}

impl Source for Wasabi {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn kind(&self) -> &'static str {
        "wasabi"
    }

    fn poll(&mut self, state: &Value) -> Result<Poll> {
        let prev: WasabiState = load_state(state);
        let obs = self.fetch(&prev)?;
        let ctx = Ctx {
            source: &self.cfg.name,
            shrink_percent: self.cfg.shrink_percent,
            shrink_critical_percent: self.cfg.shrink_critical_percent,
        };
        let (events, next) = diff(&prev, &obs, &ctx, Timestamp::now());
        let mut resources: Vec<ResourceRow> = next
            .buckets
            .iter()
            .map(|(name, b)| {
                let mut facts = BTreeMap::new();
                facts.insert("created".into(), b.created.clone());
                facts.insert("versioning".into(), or_none(&b.versioning).to_string());
                facts.insert("object lock".into(), or_none(&b.object_lock).to_string());
                facts.insert(
                    "policy".into(),
                    if b.policy.is_empty() { "none" } else { "set" }.into(),
                );
                if b.public {
                    facts.insert("public".into(), "yes".into());
                }
                if let Some(u) = b.usage {
                    facts.insert("objects".into(), u.objects.to_string());
                    facts.insert("size".into(), human_bytes(u.bytes));
                } else if self.cfg.usage {
                    facts.insert(
                        "size".into(),
                        format!("over {} objects", self.cfg.max_objects),
                    );
                }
                ResourceRow {
                    id: name.clone(),
                    name: name.clone(),
                    state: if b.public {
                        "PUBLIC".into()
                    } else if b.versioning == "Enabled" || !b.object_lock.is_empty() {
                        "protected".into()
                    } else {
                        "unprotected".into()
                    },
                    location: b.region.clone(),
                    kind: "bucket".into(),
                    facts,
                    related: Vec::new(),
                }
            })
            .collect();
        let users: BTreeSet<&String> = next.users.iter().flat_map(|u| u.keys()).collect();
        if let Some(all) = &next.users {
            for (name, u) in all {
                let active = u.keys.values().filter(|s| *s == "Active").count();
                let mut facts = BTreeMap::new();
                facts.insert("created".into(), u.created.clone());
                facts.insert(
                    "keys".into(),
                    u.keys
                        .iter()
                        .map(|(k, s)| format!("{} {s}", mask_key(k)))
                        .collect::<Vec<_>>()
                        .join(", "),
                );
                facts.insert("groups".into(), u.groups.join(", "));
                facts.insert("policies".into(), u.policies.join(", "));
                resources.push(ResourceRow {
                    id: format!("iam:{name}"),
                    name: name.clone(),
                    state: format!("{active} active key{}", if active == 1 { "" } else { "s" }),
                    location: "iam".into(),
                    kind: "user".into(),
                    facts,
                    related: Vec::new(),
                });
            }
        }
        Ok(Poll {
            events,
            summary: Some(format!(
                "{} bucket{}{}",
                next.buckets.len(),
                if next.buckets.len() == 1 { "" } else { "s" },
                if next.users.is_some() {
                    format!(
                        ", {} IAM user{}",
                        users.len(),
                        if users.len() == 1 { "" } else { "s" }
                    )
                } else {
                    String::new()
                }
            )),
            state: serde_json::to_value(next)?,
            resources,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bucket(name: &str) -> BucketObs {
        BucketObs {
            name: name.into(),
            region: "eu-central-2".into(),
            created: "2026-01-01T00:00:00.000Z".into(),
            versioning: Some("Enabled".into()),
            object_lock: Some(String::new()),
            policy: Some(None),
            acl: Some(vec!["owner=FULL_CONTROL".into()]),
            usage: Some(Usage {
                objects: 100,
                bytes: 1000,
                at: None,
            }),
        }
    }

    fn user(keys: &[(&str, &str)]) -> UserSnap {
        UserSnap {
            created: "2026-01-01T00:00:00Z".into(),
            keys: keys
                .iter()
                .map(|(k, s)| ((*k).to_string(), (*s).to_string()))
                .collect(),
            groups: vec!["restic".into()],
            policies: vec![],
        }
    }

    fn run(prev: &WasabiState, obs: &Observed) -> (Vec<Event>, WasabiState) {
        let ctx = Ctx {
            source: "wasabi",
            shrink_percent: 20.0,
            shrink_critical_percent: 50.0,
        };
        diff(prev, obs, &ctx, Timestamp::now())
    }

    fn kinds(ev: &[Event]) -> Vec<(&str, Severity)> {
        let mut k: Vec<_> = ev.iter().map(|e| (e.kind.as_str(), e.severity)).collect();
        k.sort();
        k
    }

    #[test]
    fn baseline_then_changes() {
        let first = Observed {
            excluded: BTreeSet::new(),
            buckets: vec![bucket("a"), bucket("b")],
            users: Some(
                [(
                    "restic-a".to_string(),
                    user(&[("AKIAEXAMPLE0001", "Active")]),
                )]
                .into(),
            ),
        };
        let (ev, st) = run(&WasabiState::default(), &first);
        assert!(ev.is_empty());

        let mut a = bucket("a");
        a.versioning = Some("Suspended".into());
        a.policy = Some(Some(
            r#"{"Statement":[{"Effect":"Allow","Principal":{"AWS":["*"]},"Action":"s3:GetObject"}]}"#
                .into(),
        ));
        a.usage = Some(Usage {
            objects: 10,
            bytes: 100,
            at: None,
        });
        let mut c = bucket("c");
        c.created = "2026-02-01T00:00:00.000Z".into();
        let mut u = user(&[
            ("AKIAEXAMPLE0001", "Inactive"),
            ("AKIAEXAMPLE0002", "Active"),
        ]);
        u.policies = vec!["admin".into()];
        let obs = Observed {
            excluded: BTreeSet::new(),
            buckets: vec![a, c],
            users: Some(
                [
                    ("restic-a".to_string(), u),
                    ("intruder".to_string(), user(&[])),
                ]
                .into(),
            ),
        };
        let (ev, st2) = run(&st, &obs);
        assert_eq!(
            kinds(&ev),
            [
                ("bucket.gone", Severity::Critical),
                ("bucket.new", Severity::Info),
                ("bucket.policy_changed", Severity::Warning),
                ("bucket.public", Severity::Critical),
                ("bucket.shrunk", Severity::Critical),
                ("bucket.versioning_changed", Severity::Critical),
                ("iam.key_new", Severity::Warning),
                ("iam.key_status_changed", Severity::Info),
                ("iam.user_changed", Severity::Warning),
                ("iam.user_new", Severity::Warning),
            ]
        );
        // The same observation again reports nothing new.
        let (again, _) = run(&st2, &obs);
        let fresh: Vec<_> = again
            .iter()
            .filter(|e| !ev.iter().any(|o| o.id == e.id))
            .collect();
        assert!(fresh.is_empty(), "{fresh:?}");
    }

    #[test]
    fn unreadable_parts_keep_their_value() {
        let (_, st) = run(
            &WasabiState::default(),
            &Observed {
                excluded: BTreeSet::new(),
                buckets: vec![bucket("a")],
                users: Some(BTreeMap::new()),
            },
        );
        let mut a = bucket("a");
        a.versioning = None;
        a.policy = None;
        a.acl = None;
        a.usage = None;
        let (ev, st2) = run(
            &st,
            &Observed {
                excluded: BTreeSet::new(),
                buckets: vec![a],
                users: None,
            },
        );
        assert!(ev.is_empty(), "{ev:?}");
        assert_eq!(st2.buckets["a"].versioning, "Enabled");
        assert!(st2.users.is_some());
    }

    #[test]
    fn small_shrink_is_quiet() {
        let (_, st) = run(
            &WasabiState::default(),
            &Observed {
                excluded: BTreeSet::new(),
                buckets: vec![bucket("a")],
                users: None,
            },
        );
        let mut a = bucket("a");
        a.usage = Some(Usage {
            objects: 95,
            bytes: 900,
            at: None,
        });
        let (ev, _) = run(
            &st,
            &Observed {
                excluded: BTreeSet::new(),
                buckets: vec![a],
                users: None,
            },
        );
        assert!(ev.is_empty());
    }

    #[test]
    fn parses_lock_and_acl() {
        let lock = xml::parse(
            "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled>\
             <Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>30</Days></DefaultRetention></Rule>\
             </ObjectLockConfiguration>",
        )
        .unwrap();
        assert_eq!(lock_text(&lock), "COMPLIANCE 30d");
        let acl = xml::parse(
            "<AccessControlPolicy><AccessControlList>\
             <Grant><Grantee><ID>abc</ID></Grantee><Permission>FULL_CONTROL</Permission></Grant>\
             <Grant><Grantee><URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grantee><Permission>READ</Permission></Grant>\
             </AccessControlList></AccessControlPolicy>",
        )
        .unwrap();
        let l = acl_list(&acl);
        assert_eq!(l[0], "abc=FULL_CONTROL");
        assert!(acl_public(&l));
        assert!(!policy_public(
            r#"{"Statement":{"Effect":"Deny","Principal":"*"}}"#
        ));
    }

    #[test]
    fn excluded_bucket_is_not_gone() {
        let (_, st) = run(
            &WasabiState::default(),
            &Observed {
                buckets: vec![bucket("a")],
                ..Default::default()
            },
        );
        let (ev, st2) = run(
            &st,
            &Observed {
                excluded: ["a".to_string()].into(),
                ..Default::default()
            },
        );
        assert!(ev.is_empty(), "{ev:?}");
        assert!(st2.buckets.is_empty());
    }
}
