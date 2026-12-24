//! The configuration file (TOML). See `docs/configuration.md`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use crate::event::Severity;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Where state, events, acknowledgements and expectations live.
    #[serde(default)]
    pub state_dir: Option<PathBuf>,
    /// Seconds between two polls of every source.
    #[serde(default = "default_interval")]
    pub interval: u64,
    /// Days of events kept in the event log.
    #[serde(default = "default_retention")]
    pub retention_days: u64,
    /// Consecutive failed polls of a source before it raises `source.error`.
    #[serde(default = "default_failures")]
    pub source_failure_threshold: u32,
    /// Override the severity of an event kind (glob patterns allowed),
    /// e.g. `"guest.reboot" = "warning"`.
    #[serde(default)]
    pub severity: BTreeMap<String, Severity>,
    /// Event kinds (glob patterns) that are dropped entirely.
    #[serde(default)]
    pub ignore: Vec<String>,
    #[serde(default)]
    pub openstack: Vec<OpenStackConfig>,
    #[serde(default)]
    pub oci: Vec<OciConfig>,
    #[serde(default)]
    pub wasabi: Vec<WasabiConfig>,
    #[serde(default)]
    pub guest: Option<GuestConfig>,
    #[serde(default)]
    pub notify: Vec<NotifyConfig>,
    /// What to do with matching events, in order. See `docs/rules.md`.
    #[serde(default)]
    pub rule: Vec<RuleConfig>,
    #[serde(default)]
    pub web: Option<WebConfig>,
    /// Early polls on a provider's notification. See `docs/push.md`.
    #[serde(default)]
    pub push: Option<PushConfig>,
}

/// `POST /push/<source>/<token>` on the dashboard polls that source at once.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushConfig {
    /// File with the token that must be the last path segment.
    pub token_file: PathBuf,
    /// At most one early poll per source in this many seconds.
    #[serde(default = "default_push_interval")]
    pub min_interval_seconds: u64,
    /// Hosts (globs) whose subscription confirmation URLs maoline visits.
    #[serde(default = "default_confirm_hosts")]
    pub confirm_hosts: Vec<String>,
}

fn default_push_interval() -> u64 {
    30
}

fn default_confirm_hosts() -> Vec<String> {
    vec!["*.oraclecloud.com".into()]
}

/// A rule: which events it matches and what it does with them.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleConfig {
    pub name: String,
    /// Event kinds (globs); empty: every kind.
    #[serde(default)]
    pub kinds: Vec<String>,
    /// Source names (globs); empty: every source.
    #[serde(default)]
    pub sources: Vec<String>,
    /// Operation names (globs) of OCI audit events; empty: any event. An
    /// event without an operation does not match a list.
    #[serde(default)]
    pub events: Vec<String>,
    /// Resource ids or names (globs); empty: any resource.
    #[serde(default)]
    pub resources: Vec<String>,
    /// Only events at least this severe (after earlier rules).
    #[serde(default)]
    pub min_severity: Option<Severity>,
    /// Only events inside (`true`) or outside (`false`) a maintenance
    /// window.
    #[serde(default)]
    pub in_maintenance: Option<bool>,
    /// Only events by a trusted (`true`) or untrusted (`false`) actor.
    #[serde(default)]
    pub trusted_actor: Option<bool>,
    /// Only events whose request was (`true`) or was not (`false`) signed.
    #[serde(default)]
    pub signed: Option<bool>,
    /// Actors (globs); empty: any actor. An event without an actor does
    /// not match a list.
    #[serde(default)]
    pub actors: Vec<String>,
    /// Daily time windows (`HH:MM-HH:MM`, may wrap midnight) the event
    /// happened in; empty: any time.
    #[serde(default)]
    pub hours: Vec<String>,
    /// Time zone of `hours` (IANA name); the system's when not set.
    #[serde(default)]
    pub timezone: Option<String>,
    /// Do not look at later rules once this one matched.
    #[serde(default)]
    pub stop: bool,
    pub actions: Vec<ActionConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum ActionConfig {
    /// Set the severity.
    Severity { severity: Severity },
    /// Drop the event: it is neither logged nor notified.
    Ignore,
    /// Count the event's actor as trusted (`trusted_actor`): later rules
    /// see it as a trusted action.
    Trust,
    /// Log the event, but do not send it to the notifiers that would get
    /// it by their `min_severity`.
    Silence,
    /// Send it to these notifiers (by `name`), whatever their
    /// `min_severity`.
    Notify { notifiers: Vec<String> },
    /// Run a command (no shell). `{kind}`, `{severity}`, `{source}`,
    /// `{resource}`, `{resource_id}`, `{resource_name}`, `{summary}`,
    /// `{actor}` and `{id}` in its arguments are replaced; the event is on
    /// stdin as JSON and in `MAOLINE_*` variables.
    Command {
        command: Vec<String>,
        #[serde(default = "default_action_timeout")]
        timeout_seconds: u64,
    },
}

fn default_action_timeout() -> u64 {
    60
}

/// The web dashboard (`maoline web`, or inside `maoline watch`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebConfig {
    /// Address to listen on; also serve it from `maoline watch` when set.
    #[serde(default = "default_listen")]
    pub listen: String,
    /// File with a bearer token for the API (scripts, or access without
    /// OIDC).
    #[serde(default)]
    pub token_file: Option<PathBuf>,
    #[serde(default)]
    pub oidc: Option<OidcConfig>,
}

fn default_listen() -> String {
    "127.0.0.1:8080".into()
}

/// Sign-in with OpenID Connect (authorization code flow with PKCE).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcConfig {
    /// Issuer URL; `/.well-known/openid-configuration` is appended.
    pub issuer: String,
    pub client_id: String,
    /// Omit for a public client.
    #[serde(default)]
    pub client_secret_file: Option<PathBuf>,
    /// The dashboard's callback as the browser sees it, ending in
    /// `/auth/callback`.
    pub redirect_url: String,
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,
    /// Only members of these groups (from the `groups` claim; `name` also
    /// matches `name@domain`). Empty: anyone the provider lets through.
    #[serde(default)]
    pub allowed_groups: Vec<String>,
    /// Only these users (`preferred_username`, `email` or `sub`).
    #[serde(default)]
    pub allowed_users: Vec<String>,
    #[serde(default = "default_session_hours")]
    pub session_hours: u64,
}

fn default_scopes() -> Vec<String> {
    ["openid", "profile", "email"].map(String::from).to_vec()
}
fn default_session_hours() -> u64 {
    12
}

fn default_interval() -> u64 {
    300
}
fn default_retention() -> u64 {
    180
}
fn default_failures() -> u32 {
    3
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenStackConfig {
    pub name: String,
    /// A cloud from clouds.yaml. Explicit fields below override it.
    #[serde(default)]
    pub cloud: Option<String>,
    /// clouds.yaml location; default: the usual search path.
    #[serde(default)]
    pub clouds_yaml: Option<PathBuf>,
    #[serde(default)]
    pub auth_url: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub interface: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub password_file: Option<PathBuf>,
    #[serde(default)]
    pub user_domain_name: Option<String>,
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub project_name: Option<String>,
    #[serde(default)]
    pub project_domain_name: Option<String>,
    #[serde(default)]
    pub application_credential_id: Option<String>,
    #[serde(default)]
    pub application_credential_secret_file: Option<PathBuf>,
    /// Keystone user ids whose actions are expected. The user maoline
    /// authenticates as is always trusted.
    #[serde(default)]
    pub trusted_user_ids: Vec<String>,
    /// Only watch these servers (ids or names). Empty: every server.
    #[serde(default)]
    pub servers: Vec<String>,
    /// Watch Cinder snapshots and attachments.
    #[serde(default = "yes")]
    pub volumes: bool,
    /// Skip resources by name (globs).
    #[serde(default)]
    pub exclude_names: Vec<String>,
    /// Skip resources by tag: `key` or `key=value` (globs).
    #[serde(default)]
    pub exclude_tags: Vec<String>,
    /// Instance actions (globs) that copy or expose a server: critical when
    /// someone else does them.
    #[serde(default = "default_sensitive_actions")]
    pub sensitive_actions: Vec<String>,
    /// Nova API microversion (2.58 adds `changes-since` to instance actions).
    #[serde(default = "default_compute_microversion")]
    pub compute_microversion: String,
}

fn yes() -> bool {
    true
}
fn default_compute_microversion() -> String {
    "2.58".into()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OciConfig {
    pub name: String,
    /// The OCI CLI config file; default `~/.oci/config`.
    #[serde(default)]
    pub config_file: Option<PathBuf>,
    #[serde(default = "default_oci_profile")]
    pub profile: String,
    /// Overrides of the profile's values.
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub key_file: Option<PathBuf>,
    /// Compartments to watch (the Audit API is not recursive). Default: the
    /// tenancy's root compartment.
    #[serde(default)]
    pub compartments: Vec<String>,
    /// Principal OCIDs whose actions are expected. The API key's user is
    /// always trusted.
    #[serde(default)]
    pub trusted_principal_ids: Vec<String>,
    /// Principal names whose actions are expected (glob patterns).
    #[serde(default)]
    pub trusted_principal_names: Vec<String>,
    /// Key shared with `console`, which signs its console requests with it.
    #[serde(default)]
    pub console_key_file: Option<PathBuf>,
    /// Only watch these instances (OCIDs or display names). Empty: all.
    #[serde(default)]
    pub instances: Vec<String>,
    /// Audit event types (glob) that are dropped, e.g. noisy services.
    #[serde(default)]
    pub ignore_event_types: Vec<String>,
    /// Skip resources by name (globs).
    #[serde(default)]
    pub exclude_names: Vec<String>,
    /// Skip resources by tag: `key` or `key=value` (globs).
    #[serde(default)]
    pub exclude_tags: Vec<String>,
    /// Audit event names (globs) that copy, expose or take apart an
    /// instance: critical when someone else does them.
    #[serde(default = "default_sensitive_events")]
    pub sensitive_events: Vec<String>,
    /// Routine audit event names (globs), e.g. provider-internal calls by
    /// rotating resource principals: info instead of warning.
    #[serde(default)]
    pub info_events: Vec<String>,
    /// Report read-only (GET/HEAD) audit events too.
    #[serde(default)]
    pub include_reads: bool,
    /// Minutes re-read on every poll, since audit events can arrive late.
    #[serde(default = "default_audit_overlap")]
    pub audit_overlap_minutes: u64,
}

fn default_sensitive_actions() -> Vec<String> {
    crate::sources::openstack::SENSITIVE_ACTIONS
        .iter()
        .map(|s| s.to_string())
        .collect()
}
fn default_sensitive_events() -> Vec<String> {
    crate::sources::oci::SENSITIVE_EVENTS
        .iter()
        .map(|s| s.to_string())
        .collect()
}

fn default_oci_profile() -> String {
    "DEFAULT".into()
}
fn default_audit_overlap() -> u64 {
    30
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WasabiConfig {
    pub name: String,
    /// The account's home region, used to list buckets.
    #[serde(default = "default_wasabi_region")]
    pub region: String,
    /// An access key given directly; goes with `secret_access_key_file`.
    #[serde(default)]
    pub access_key_id: Option<String>,
    #[serde(default)]
    pub secret_access_key_file: Option<PathBuf>,
    /// Otherwise an AWS shared credentials file; default
    /// `~/.aws/credentials`.
    #[serde(default)]
    pub credentials_file: Option<PathBuf>,
    #[serde(default = "default_wasabi_profile")]
    pub profile: String,
    /// Only these buckets (glob patterns). Empty: every bucket.
    #[serde(default)]
    pub buckets: Vec<String>,
    /// Skip buckets by name (globs).
    #[serde(default)]
    pub exclude_names: Vec<String>,
    /// Skip buckets by tag: `key` or `key=value` (globs).
    #[serde(default)]
    pub exclude_tags: Vec<String>,
    /// Count each bucket's objects and bytes to notice mass deletion.
    #[serde(default = "yes")]
    pub usage: bool,
    /// Minutes between two counts of the same bucket.
    #[serde(default = "default_usage_interval")]
    pub usage_interval_minutes: u64,
    /// Buckets with more objects are not counted.
    #[serde(default = "default_max_objects")]
    pub max_objects: u64,
    /// Report a bucket that shrank by more than this many percent.
    #[serde(default = "default_shrink_percent")]
    pub shrink_percent: f64,
    /// Shrinking by more than this many percent is critical.
    #[serde(default = "default_shrink_critical_percent")]
    pub shrink_critical_percent: f64,
    /// S3 endpoint host; `{region}` is replaced by a bucket's region.
    #[serde(default = "default_wasabi_endpoint")]
    pub endpoint: String,
    /// IAM endpoint host and the region it signs as.
    #[serde(default = "default_wasabi_iam_endpoint")]
    pub iam_endpoint: String,
    #[serde(default = "default_wasabi_region")]
    pub iam_region: String,
    /// Watch IAM users, their access keys, groups and policies.
    #[serde(default = "yes")]
    pub iam: bool,
}

fn default_wasabi_region() -> String {
    "us-east-1".into()
}
fn default_wasabi_profile() -> String {
    "wasabi".into()
}
fn default_usage_interval() -> u64 {
    60
}
fn default_max_objects() -> u64 {
    1_000_000
}
fn default_shrink_percent() -> f64 {
    20.0
}
fn default_shrink_critical_percent() -> f64 {
    50.0
}
fn default_wasabi_endpoint() -> String {
    "s3.{region}.wasabisys.com".into()
}
fn default_wasabi_iam_endpoint() -> String {
    "iam.wasabisys.com".into()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestConfig {
    #[serde(default = "yes")]
    pub enable: bool,
    /// Instance metadata service to ask for the instance id:
    /// `auto`, `openstack`, `oci` or `off`.
    #[serde(default = "default_metadata")]
    pub metadata: String,
    /// Seconds the wall clock may jump against the boot clock between two
    /// polls before `guest.clock_jump` is raised.
    #[serde(default = "default_clock_threshold")]
    pub clock_jump_threshold: f64,
}

impl Default for GuestConfig {
    fn default() -> Self {
        GuestConfig {
            enable: true,
            metadata: default_metadata(),
            clock_jump_threshold: default_clock_threshold(),
        }
    }
}

fn default_metadata() -> String {
    "auto".into()
}
fn default_clock_threshold() -> f64 {
    5.0
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum NotifyConfig {
    /// Run a command with the event as JSON on stdin.
    Command {
        /// For `notify` actions of rules.
        #[serde(default)]
        name: Option<String>,
        command: Vec<String>,
        #[serde(default = "default_min")]
        min_severity: Severity,
    },
    /// POST the event as JSON.
    Webhook {
        #[serde(default)]
        name: Option<String>,
        url: String,
        #[serde(default)]
        headers: BTreeMap<String, String>,
        /// File holding a bearer token.
        #[serde(default)]
        token_file: Option<PathBuf>,
        #[serde(default = "default_min")]
        min_severity: Severity,
    },
    /// Publish to an ntfy topic.
    Ntfy {
        #[serde(default)]
        name: Option<String>,
        url: String,
        #[serde(default)]
        token_file: Option<PathBuf>,
        #[serde(default = "default_min")]
        min_severity: Severity,
    },
}

fn default_min() -> Severity {
    Severity::Warning
}

impl NotifyConfig {
    pub fn name(&self) -> Option<&str> {
        match self {
            NotifyConfig::Command { name, .. }
            | NotifyConfig::Webhook { name, .. }
            | NotifyConfig::Ntfy { name, .. } => name.as_deref(),
        }
    }

    pub fn min_severity(&self) -> Severity {
        match self {
            NotifyConfig::Command { min_severity, .. }
            | NotifyConfig::Webhook { min_severity, .. }
            | NotifyConfig::Ntfy { min_severity, .. } => *min_severity,
        }
    }

    pub fn label(&self) -> String {
        match self {
            NotifyConfig::Command { command, .. } => {
                format!("command {}", command.first().map_or("?", String::as_str))
            }
            NotifyConfig::Webhook { url, .. } => format!("webhook {}", redact_url(url)),
            NotifyConfig::Ntfy { url, .. } => format!("ntfy {}", redact_url(url)),
        }
    }
}

/// Scheme and host only: URLs may carry tokens in their path or query.
fn redact_url(u: &str) -> String {
    match url::Url::parse(u) {
        Ok(p) => format!("{}://{}/…", p.scheme(), p.host_str().unwrap_or("?")),
        Err(_) => "<invalid url>".into(),
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("in {}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Self> {
        let cfg: Config = toml::from_str(text)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// The names of the configured cloud sources.
    pub fn source_names(&self) -> impl Iterator<Item = &str> {
        self.openstack
            .iter()
            .map(|o| o.name.as_str())
            .chain(self.oci.iter().map(|o| o.name.as_str()))
            .chain(self.wasabi.iter().map(|o| o.name.as_str()))
    }

    fn validate(&self) -> Result<()> {
        let mut names = std::collections::BTreeSet::new();
        for n in self.source_names() {
            if n == "guest" || n == "maoline" {
                bail!("source name {n:?} is reserved");
            }
            if !names.insert(n) {
                bail!("source name {n:?} is used twice");
            }
        }
        if self.interval < 30 {
            bail!("interval must be at least 30 seconds");
        }
        for w in &self.wasabi {
            for (key, v) in [
                ("shrink_percent", w.shrink_percent),
                ("shrink_critical_percent", w.shrink_critical_percent),
            ] {
                if !(0.0..=100.0).contains(&v) {
                    bail!("wasabi {:?}: {key} must be between 0 and 100", w.name);
                }
            }
        }
        if let Some(w) = &self.web {
            w.listen
                .parse::<std::net::SocketAddr>()
                .map_err(|e| anyhow::anyhow!("web.listen {:?}: {e}", w.listen))?;
            if let Some(o) = &w.oidc {
                if !o.redirect_url.ends_with("/auth/callback") {
                    bail!("web.oidc.redirect_url must end in /auth/callback");
                }
                if !o.scopes.iter().any(|s| s == "openid") {
                    bail!("web.oidc.scopes must include openid");
                }
            }
        }
        let mut notifiers = std::collections::BTreeSet::new();
        for n in &self.notify {
            if let NotifyConfig::Command { command, .. } = n
                && command.is_empty()
            {
                bail!("notify command must not be empty");
            }
            if let Some(name) = n.name()
                && !notifiers.insert(name)
            {
                bail!("notifier name {name:?} is used twice");
            }
        }
        if self.push.is_some() && self.web.is_none() {
            bail!("[push] needs [web]: pushes arrive on the dashboard's listener");
        }
        let mut rules = std::collections::BTreeSet::new();
        for r in &self.rule {
            if !rules.insert(&r.name) {
                bail!("rule name {:?} is used twice", r.name);
            }
            if r.actions.is_empty() {
                bail!("rule {:?} has no actions", r.name);
            }
            for h in &r.hours {
                crate::rules::parse_hours(h).with_context(|| format!("rule {:?}", r.name))?;
            }
            if let Some(tz) = &r.timezone {
                crate::rules::time_zone(tz).with_context(|| format!("rule {:?}", r.name))?;
            }
            for a in &r.actions {
                match a {
                    ActionConfig::Notify { notifiers: names } => {
                        for n in names {
                            if !notifiers.contains(n.as_str()) {
                                bail!("rule {:?}: no notifier named {n:?}", r.name);
                            }
                        }
                    }
                    ActionConfig::Command { command, .. } if command.is_empty() => {
                        bail!("rule {:?}: command must not be empty", r.name);
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    pub fn interval(&self) -> Duration {
        Duration::from_secs(self.interval)
    }

    pub fn state_dir(&self) -> PathBuf {
        if let Some(d) = &self.state_dir {
            return expand_home(d);
        }
        default_state_dir()
    }

    pub fn guest_enabled(&self) -> bool {
        self.guest.as_ref().is_some_and(|g| g.enable)
    }
}

pub fn default_config_path() -> PathBuf {
    if let Some(p) = std::env::var_os("MAOLINE_CONFIG") {
        return PathBuf::from(p);
    }
    if is_root() {
        return PathBuf::from("/etc/maoline/config.toml");
    }
    xdg_dir("XDG_CONFIG_HOME", ".config").join("maoline/config.toml")
}

pub fn default_state_dir() -> PathBuf {
    if let Some(p) = std::env::var_os("STATE_DIRECTORY") {
        // systemd's StateDirectory=; may list several, colon separated.
        let s = p.to_string_lossy();
        return PathBuf::from(s.split(':').next().unwrap_or("/var/lib/maoline"));
    }
    if is_root() {
        return PathBuf::from("/var/lib/maoline");
    }
    xdg_dir("XDG_STATE_HOME", ".local/state").join("maoline")
}

fn xdg_dir(var: &str, fallback: &str) -> PathBuf {
    match std::env::var_os(var) {
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => home().join(fallback),
    }
}

pub fn home() -> PathBuf {
    std::env::var_os("HOME").map_or_else(|| PathBuf::from("/"), PathBuf::from)
}

fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

/// Expand a leading `~/`.
pub fn expand_home(p: &Path) -> PathBuf {
    match p.strip_prefix("~") {
        Ok(rest) => home().join(rest),
        Err(_) => p.to_path_buf(),
    }
}

/// Read a secret from a file, trimming the trailing newline.
pub fn read_secret(p: &Path) -> Result<String> {
    let p = expand_home(p);
    let s = std::fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?;
    Ok(s.trim_end_matches(['\n', '\r']).to_string())
}

pub const EXAMPLE: &str = include_str!("../examples/config.toml");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_config_parses() {
        let cfg = Config::parse(EXAMPLE).unwrap();
        assert_eq!(cfg.openstack.len(), 1);
        assert_eq!(cfg.oci.len(), 1);
        assert!(cfg.guest_enabled());
        assert!(!cfg.notify.is_empty());
    }

    #[test]
    fn minimal_config() {
        let cfg = Config::parse("").unwrap();
        assert_eq!(cfg.interval, 300);
        assert!(!cfg.guest_enabled());
    }

    #[test]
    fn rejects_duplicate_and_reserved_names() {
        let dup = "[[openstack]]\nname='a'\n[[oci]]\nname='a'\n";
        assert!(Config::parse(dup).is_err());
        assert!(Config::parse("[[oci]]\nname='guest'\n").is_err());
    }

    #[test]
    fn web_config() {
        let ok = "[web]\nlisten = '127.0.0.1:9000'\n[web.oidc]\nissuer = 'https://id.example.com/oauth2/openid/maoline'\nclient_id = 'maoline'\nredirect_url = 'https://maoline.example.com/auth/callback'\n";
        let cfg = Config::parse(ok).unwrap();
        assert_eq!(cfg.web.unwrap().oidc.unwrap().scopes.len(), 3);
        assert!(Config::parse("[web]\nlisten = 'nope'\n").is_err());
        assert!(Config::parse(&ok.replace("/auth/callback", "/cb")).is_err());
    }

    #[test]
    fn rejects_unknown_keys() {
        assert!(Config::parse("intervall = 60").is_err());
    }

    #[test]
    fn redacts_urls() {
        assert_eq!(
            redact_url("https://ntfy.example.com/secret-topic?auth=x"),
            "https://ntfy.example.com/…"
        );
    }
}
