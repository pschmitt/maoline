//! Sources: everything maoline polls.
//!
//! A source keeps its own state between polls (stored in `state.json`).
//! The first poll of a source only records a baseline and reports nothing,
//! so starting maoline on an old project does not replay its history.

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
