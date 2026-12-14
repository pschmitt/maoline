//! Keystone v3 authentication from clouds.yaml or explicit settings.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use jiff::{SignedDuration, Timestamp};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::config::{OpenStackConfig, expand_home, home, read_secret};
use crate::sources::excerpt;

/// Resolved credentials. `Debug` is implemented by hand to keep secrets out
/// of logs.
#[derive(Clone, Default)]
pub struct Credentials {
    pub auth_url: String,
    pub region: Option<String>,
    pub interface: String,
    pub username: Option<String>,
    pub user_id: Option<String>,
    pub password: Option<String>,
    pub user_domain_name: Option<String>,
    pub user_domain_id: Option<String>,
    pub project_id: Option<String>,
    pub project_name: Option<String>,
    pub project_domain_name: Option<String>,
    pub project_domain_id: Option<String>,
    pub application_credential_id: Option<String>,
    pub application_credential_name: Option<String>,
    pub application_credential_secret: Option<String>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("auth_url", &self.auth_url)
            .field("region", &self.region)
            .field("username", &self.username)
            .field(
                "project",
                &self.project_name.as_ref().or(self.project_id.as_ref()),
            )
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Default, Deserialize)]
struct CloudsFile {
    #[serde(default)]
    clouds: std::collections::BTreeMap<String, CloudEntry>,
}

#[derive(Debug, Default, Deserialize)]
struct CloudEntry {
    #[serde(default)]
    auth: CloudAuth,
    #[serde(default)]
    region_name: Option<String>,
    #[serde(default)]
    interface: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct CloudAuth {
    auth_url: Option<String>,
    username: Option<String>,
    user_id: Option<String>,
    password: Option<String>,
    user_domain_name: Option<String>,
    user_domain_id: Option<String>,
    project_id: Option<String>,
    #[serde(alias = "tenant_name")]
    project_name: Option<String>,
    project_domain_name: Option<String>,
    project_domain_id: Option<String>,
    domain_name: Option<String>,
    application_credential_id: Option<String>,
    application_credential_name: Option<String>,
    application_credential_secret: Option<String>,
}

/// The clouds.yaml search path of openstacksdk.
fn clouds_yaml_candidates() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(p) = std::env::var_os("OS_CLIENT_CONFIG_FILE") {
        v.push(PathBuf::from(p));
    }
    v.push(PathBuf::from("clouds.yaml"));
    v.push(home().join(".config/openstack/clouds.yaml"));
    v.push(PathBuf::from("/etc/openstack/clouds.yaml"));
    v
}

fn load_cloud(name: &str, path: Option<&Path>) -> Result<CloudEntry> {
    let candidates = match path {
        Some(p) => vec![expand_home(p)],
        None => clouds_yaml_candidates(),
    };
    for p in &candidates {
        let text = match std::fs::read_to_string(p) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e).with_context(|| format!("reading {}", p.display())),
        };
        let mut file: CloudsFile =
            serde_norway::from_str(&text).with_context(|| format!("parsing {}", p.display()))?;
        if let Some(c) = file.clouds.remove(name) {
            return Ok(c);
        }
    }
    bail!(
        "cloud {name:?} not found in {}",
        candidates
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    )
}

impl Credentials {
    pub fn resolve(cfg: &OpenStackConfig) -> Result<Self> {
        let mut c = Credentials {
            interface: "public".into(),
            ..Default::default()
        };
        if let Some(cloud) = &cfg.cloud {
            let e = load_cloud(cloud, cfg.clouds_yaml.as_deref())?;
            let a = e.auth;
            c.auth_url = a.auth_url.unwrap_or_default();
            c.region = e.region_name;
            if let Some(i) = e.interface {
                c.interface = i;
            }
            c.username = a.username;
            c.user_id = a.user_id;
            c.password = a.password;
            c.user_domain_name = a.user_domain_name.or(a.domain_name.clone());
            c.user_domain_id = a.user_domain_id;
            c.project_id = a.project_id;
            c.project_name = a.project_name;
            c.project_domain_name = a.project_domain_name.or(a.domain_name);
            c.project_domain_id = a.project_domain_id;
            c.application_credential_id = a.application_credential_id;
            c.application_credential_name = a.application_credential_name;
            c.application_credential_secret = a.application_credential_secret;
        }
        macro_rules! over {
            ($field:ident) => {
                if let Some(v) = &cfg.$field {
                    c.$field = Some(v.clone());
                }
            };
        }
        if let Some(u) = &cfg.auth_url {
            c.auth_url = u.clone();
        }
        if let Some(i) = &cfg.interface {
            c.interface = i.clone();
        }
        over!(region);
        over!(username);
        over!(user_id);
        over!(user_domain_name);
        over!(project_id);
        over!(project_name);
        over!(project_domain_name);
        over!(application_credential_id);
        if let Some(p) = &cfg.password_file {
            c.password = Some(read_secret(p)?);
        }
        if let Some(p) = &cfg.application_credential_secret_file {
            c.application_credential_secret = Some(read_secret(p)?);
        }
        if c.auth_url.is_empty() {
            bail!("no auth_url (set `cloud` or `auth_url`)");
        }
        Ok(c)
    }

    /// The `/v3/auth/tokens` URL.
    pub fn tokens_url(&self) -> String {
        let base = self.auth_url.trim_end_matches('/');
        if base.ends_with("/v3") {
            format!("{base}/auth/tokens")
        } else {
            format!("{base}/v3/auth/tokens")
        }
    }

    /// The request body for a token.
    pub fn token_request(&self) -> Result<Value> {
        if let Some(secret) = &self.application_credential_secret {
            let cred = if let Some(id) = &self.application_credential_id {
                json!({"id": id, "secret": secret})
            } else if let Some(name) = &self.application_credential_name {
                json!({"name": name, "secret": secret, "user": self.user_ref()?})
            } else {
                bail!("an application credential needs an id or a name");
            };
            return Ok(json!({"auth": {"identity": {
                "methods": ["application_credential"],
                "application_credential": cred,
            }}}));
        }
        let password = self
            .password
            .as_ref()
            .ok_or_else(|| anyhow!("no password and no application credential"))?;
        let mut user = self.user_ref()?;
        user["password"] = json!(password);
        let mut body = json!({"auth": {"identity": {
            "methods": ["password"],
            "password": {"user": user},
        }}});
        body["auth"]["scope"] = self.project_scope()?;
        Ok(body)
    }

    fn user_ref(&self) -> Result<Value> {
        if let Some(id) = &self.user_id {
            return Ok(json!({"id": id}));
        }
        let name = self
            .username
            .as_ref()
            .ok_or_else(|| anyhow!("no username or user_id"))?;
        Ok(json!({"name": name, "domain": domain(&self.user_domain_id, &self.user_domain_name)}))
    }

    fn project_scope(&self) -> Result<Value> {
        if let Some(id) = &self.project_id {
            return Ok(json!({"project": {"id": id}}));
        }
        let name = self
            .project_name
            .as_ref()
            .ok_or_else(|| anyhow!("no project_id or project_name"))?;
        Ok(json!({"project": {
            "name": name,
            "domain": domain(&self.project_domain_id, &self.project_domain_name),
        }}))
    }
}

fn domain(id: &Option<String>, name: &Option<String>) -> Value {
    match (id, name) {
        (Some(id), _) => json!({"id": id}),
        (None, Some(n)) => json!({"name": n}),
        (None, None) => json!({"name": "Default"}),
    }
}

/// A Keystone token and what it tells about us.
#[derive(Clone)]
pub struct Token {
    pub value: String,
    pub expires_at: Timestamp,
    pub user_id: String,
    pub project_id: String,
    catalog: Vec<Value>,
}

impl Token {
    pub fn fresh(&self) -> bool {
        self.expires_at - SignedDuration::from_mins(5) > Timestamp::now()
    }

    /// The endpoint of the first service of these types.
    pub fn endpoint(
        &self,
        types: &[&str],
        interface: &str,
        region: Option<&str>,
    ) -> Option<String> {
        for t in types {
            for svc in &self.catalog {
                if svc.get("type").and_then(Value::as_str) != Some(t) {
                    continue;
                }
                let eps = svc.get("endpoints").and_then(Value::as_array)?;
                for ep in eps {
                    if ep.get("interface").and_then(Value::as_str) != Some(interface) {
                        continue;
                    }
                    if let Some(r) = region {
                        let er = ep
                            .get("region_id")
                            .or_else(|| ep.get("region"))
                            .and_then(Value::as_str);
                        if er != Some(r) {
                            continue;
                        }
                    }
                    if let Some(u) = ep.get("url").and_then(Value::as_str) {
                        return Some(u.trim_end_matches('/').to_string());
                    }
                }
            }
        }
        None
    }
}

pub fn authenticate(client: &reqwest::blocking::Client, creds: &Credentials) -> Result<Token> {
    let resp = client
        .post(creds.tokens_url())
        .json(&creds.token_request()?)
        .send()
        .with_context(|| format!("contacting Keystone at {}", creds.auth_url))?;
    let status = resp.status();
    let header = resp
        .headers()
        .get("X-Subject-Token")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let body = resp.text()?;
    if !status.is_success() {
        bail!(
            "Keystone refused the credentials ({status}): {}",
            excerpt(&body)
        );
    }
    let value = header.ok_or_else(|| anyhow!("Keystone sent no X-Subject-Token"))?;
    parse_token(value, &body)
}

fn parse_token(value: String, body: &str) -> Result<Token> {
    let v: Value = serde_json::from_str(body).context("parsing the Keystone token")?;
    let t = &v["token"];
    let expires_at = t["expires_at"]
        .as_str()
        .and_then(crate::event::parse_time)
        .unwrap_or_else(|| Timestamp::now() + SignedDuration::from_hours(1));
    let user_id = t["user"]["id"].as_str().unwrap_or_default().to_string();
    let project_id = t["project"]["id"]
        .as_str()
        .or_else(|| t["application_credential"]["project_id"].as_str())
        .unwrap_or_default()
        .to_string();
    if project_id.is_empty() {
        bail!("the token is not scoped to a project");
    }
    let catalog = t["catalog"].as_array().cloned().unwrap_or_default();
    Ok(Token {
        value,
        expires_at,
        user_id,
        project_id,
        catalog,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_url() {
        let mut c = Credentials {
            auth_url: "https://keystone.example.com:5000".into(),
            ..Default::default()
        };
        assert_eq!(
            c.tokens_url(),
            "https://keystone.example.com:5000/v3/auth/tokens"
        );
        c.auth_url = "https://keystone.example.com/v3/".into();
        assert_eq!(
            c.tokens_url(),
            "https://keystone.example.com/v3/auth/tokens"
        );
    }

    #[test]
    fn password_request() {
        let c = Credentials {
            auth_url: "x".into(),
            username: Some("me".into()),
            password: Some("pw".into()),
            project_name: Some("proj".into()),
            project_domain_name: Some("dom".into()),
            ..Default::default()
        };
        let b = c.token_request().unwrap();
        assert_eq!(b["auth"]["identity"]["password"]["user"]["name"], "me");
        assert_eq!(
            b["auth"]["identity"]["password"]["user"]["domain"]["name"],
            "Default"
        );
        assert_eq!(b["auth"]["scope"]["project"]["domain"]["name"], "dom");
    }

    #[test]
    fn app_credential_request() {
        let c = Credentials {
            auth_url: "x".into(),
            application_credential_id: Some("id".into()),
            application_credential_secret: Some("s".into()),
            ..Default::default()
        };
        let b = c.token_request().unwrap();
        assert_eq!(
            b["auth"]["identity"]["methods"][0],
            "application_credential"
        );
        assert!(b["auth"].get("scope").is_none());
    }

    #[test]
    fn debug_hides_secrets() {
        let c = Credentials {
            password: Some("hunter2".into()),
            ..Default::default()
        };
        assert!(!format!("{c:?}").contains("hunter2"));
    }

    #[test]
    fn catalog_lookup() {
        let body = r#"{"token":{"expires_at":"2099-01-01T00:00:00.000000Z",
          "user":{"id":"u1"},"project":{"id":"p1"},
          "catalog":[{"type":"compute","endpoints":[
            {"interface":"internal","region_id":"r1","url":"http://int/"},
            {"interface":"public","region_id":"r2","url":"https://r2/"},
            {"interface":"public","region_id":"r1","url":"https://r1/v2.1/"}]}]}}"#;
        let t = parse_token("tok".into(), body).unwrap();
        assert!(t.fresh());
        assert_eq!(t.user_id, "u1");
        assert_eq!(
            t.endpoint(&["compute"], "public", Some("r1")).as_deref(),
            Some("https://r1/v2.1")
        );
        assert_eq!(t.endpoint(&["volumev3"], "public", None), None);
    }
}
