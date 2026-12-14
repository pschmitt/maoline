//! Push: a provider tells maoline that something happened, and the source
//! it belongs to is polled at once instead of at the next interval. The
//! poll stays the only way events are made, so a broken or missing push
//! only costs latency.

use std::collections::BTreeSet;
use std::sync::{Condvar, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};

use crate::config::PushConfig;
use crate::sources::{excerpt, http_client};

/// Sources asked to be polled early, shared by the dashboard and the
/// watcher.
#[derive(Default)]
pub struct Wake {
    pending: Mutex<BTreeSet<String>>,
    cv: Condvar,
}

impl Wake {
    pub fn request(&self, source: &str) {
        let mut p = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        p.insert(source.to_string());
        self.cv.notify_all();
    }

    /// Wait up to `timeout` for requests; returns (and clears) them.
    pub fn wait(&self, timeout: Duration) -> BTreeSet<String> {
        let p = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        let (mut p, _) = self
            .cv
            .wait_timeout_while(p, timeout, |p| p.is_empty())
            .unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *p)
    }
}

/// The subscription confirmation URL of an OCI Notifications message:
/// the `X-OCI-NS-ConfirmationURL` header, or `ConfirmationURL` in the body.
pub fn confirmation_url(header: Option<&str>, body: &str) -> Option<String> {
    header.map(str::to_string).or_else(|| {
        serde_json::from_str::<serde_json::Value>(body)
            .ok()?
            .get("ConfirmationURL")?
            .as_str()
            .map(str::to_string)
    })
}

/// Visit a confirmation URL, if its host is one of `confirm_hosts`.
pub fn confirm(cfg: &PushConfig, url: &str) -> Result<()> {
    let u = reqwest::Url::parse(url).context("parsing the confirmation URL")?;
    let host = u.host_str().unwrap_or_default();
    if u.scheme() != "https"
        || !cfg
            .confirm_hosts
            .iter()
            .any(|p| glob_match::glob_match(p, host))
    {
        bail!("not confirming a subscription at {host}: not in push.confirm_hosts");
    }
    let resp = http_client(Duration::from_secs(20))?
        .get(u)
        .send()
        .context("confirming the subscription")?;
    if !resp.status().is_success() {
        let status = resp.status();
        bail!("{status}: {}", excerpt(&resp.text().unwrap_or_default()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_and_confirmation() {
        assert_eq!(
            confirmation_url(None, r#"{"ConfirmationURL":"https://x/y"}"#).as_deref(),
            Some("https://x/y")
        );
        assert_eq!(confirmation_url(None, "not json"), None);
        let cfg = PushConfig {
            token_file: "/dev/null".into(),
            min_interval_seconds: 30,
            confirm_hosts: vec!["*.oraclecloud.com".into()],
        };
        let e = confirm(&cfg, "https://evil.example.com/confirm").unwrap_err();
        assert!(e.to_string().contains("push.confirm_hosts"));
        assert!(
            confirm(
                &cfg,
                "http://cell1.notification.eu-frankfurt-1.oci.oraclecloud.com/x"
            )
            .is_err()
        );
    }

    #[test]
    fn wake_collects_requests() {
        let w = Wake::default();
        assert!(w.wait(Duration::from_millis(1)).is_empty());
        w.request("oci");
        w.request("oci");
        assert_eq!(w.wait(Duration::from_millis(1)).len(), 1);
        assert!(w.wait(Duration::from_millis(1)).is_empty());
    }
}
