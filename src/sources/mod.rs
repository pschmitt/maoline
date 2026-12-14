//! Sources: everything maoline polls.
//!
//! A source keeps its own state between polls (stored in the state database).
//! The first poll of a source only records a baseline and reports nothing,
//! so starting maoline on an old project does not replay its history.

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::Result;

use crate::event::Event;
use crate::store::ResourceRow;

pub mod guest;
pub mod oci;
pub mod openstack;
pub mod wasabi;

/// What one poll produced.
#[derive(Debug, Default)]
pub struct Poll {
    pub events: Vec<Event>,
    /// The state to hand to the next poll.
    pub state: serde_json::Value,
    /// Short description for `maoline status`, e.g. "3 servers".
    pub summary: Option<String>,
    pub resources: Vec<ResourceRow>,
}

pub trait Source {
    fn name(&self) -> &str;
    /// The provider: `openstack`, `oci`, `wasabi` or `guest`.
    fn kind(&self) -> &'static str;
    /// Poll once. `state` is what the previous poll returned (`Null` on the
    /// first poll).
    fn poll(&mut self, state: &serde_json::Value) -> Result<Poll>;
}

/// A blocking HTTP client with sane timeouts and a user agent.
pub fn http_client(timeout: Duration) -> Result<reqwest::blocking::Client> {
    Ok(reqwest::blocking::Client::builder()
        .user_agent(concat!("maoline/", env!("CARGO_PKG_VERSION")))
        .timeout(timeout)
        .connect_timeout(timeout.min(Duration::from_secs(10)))
        .build()?)
}

/// Deserialize a source's state, falling back to the default on `Null`
/// or a state written by an incompatible version.
pub fn load_state<T: serde::de::DeserializeOwned + Default>(v: &serde_json::Value) -> T {
    if v.is_null() {
        return T::default();
    }
    serde_json::from_value(v.clone()).unwrap_or_default()
}

/// A string field of a JSON object, if present and not empty.
pub fn str_field<'a>(v: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    v.get(key)
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
}

/// Shorten an error body for messages.
pub fn excerpt(s: &str) -> String {
    let s = s.trim();
    if s.chars().count() <= 300 {
        return s.to_string();
    }
    let cut: String = s.chars().take(300).collect();
    format!("{cut}…")
}

/// Resources a source skips: by name (globs) or by tag (`key` or
/// `key=value`, both globs). Tags are whatever the provider attaches:
/// OpenStack tags and metadata, OCI freeform and defined tags
/// (`namespace.key`), bucket tags.
#[derive(Debug, Clone, Default)]
pub struct Exclude {
    names: Vec<String>,
    tags: Vec<String>,
}

impl Exclude {
    pub fn new(names: &[String], tags: &[String]) -> Self {
        Exclude {
            names: names.to_vec(),
            tags: tags.to_vec(),
        }
    }

    /// Whether tags matter at all (fetching them may cost a request).
    pub fn by_tags(&self) -> bool {
        !self.tags.is_empty()
    }

    pub fn matches(&self, name: &str, tags: &BTreeMap<String, String>) -> bool {
        self.names.iter().any(|p| glob_match::glob_match(p, name))
            || self.tags.iter().any(|p| match p.split_once('=') {
                Some((k, v)) => tags
                    .iter()
                    .any(|(tk, tv)| glob_match::glob_match(k, tk) && glob_match::glob_match(v, tv)),
                None => tags.keys().any(|tk| glob_match::glob_match(p, tk)),
            })
    }
}

/// A JSON object of strings as tags; nested objects (OCI defined tags)
/// become `outer.inner`.
pub fn json_tags(v: &serde_json::Value, out: &mut BTreeMap<String, String>) {
    fn walk(prefix: &str, v: &serde_json::Value, out: &mut BTreeMap<String, String>) {
        if let Some(o) = v.as_object() {
            for (k, v) in o {
                let key = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                match v {
                    serde_json::Value::Object(_) => walk(&key, v, out),
                    serde_json::Value::String(s) => {
                        out.insert(key, s.clone());
                    }
                    serde_json::Value::Null => {
                        out.insert(key, String::new());
                    }
                    other => {
                        out.insert(key, other.to_string());
                    }
                }
            }
        }
    }
    walk("", v, out);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclude_by_name_and_tag() {
        let ex = Exclude::new(
            &["adhoc-*".into()],
            &["rworker-kind".into(), "env=test*".into()],
        );
        let none = BTreeMap::new();
        assert!(ex.matches("adhoc-1234", &none));
        assert!(!ex.matches("web-01", &none));
        let mut tags = BTreeMap::new();
        json_tags(
            &serde_json::json!({"rworker-kind": "adhoc", "ns": {"env": "testing"}}),
            &mut tags,
        );
        assert!(ex.matches("web-01", &tags));
        let mut t2 = BTreeMap::new();
        t2.insert("env".to_string(), "testing".to_string());
        assert!(ex.matches("web-01", &t2));
        t2.insert("env".to_string(), "prod".to_string());
        assert!(!ex.matches("web-01", &t2));
        assert_eq!(tags.get("ns.env").map(String::as_str), Some("testing"));
    }
}
