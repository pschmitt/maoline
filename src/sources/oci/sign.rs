//! OCI API keys: the CLI config file and request signing (draft-cavage
//! HTTP signatures, RSA-SHA256), as described in Oracle's "Request
//! Signatures" documentation.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ring::rand::SystemRandom;
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};

use crate::config::expand_home;

/// One profile of `~/.oci/config`, with `DEFAULT` values filled in.
#[derive(Clone, Default)]
pub struct Profile {
    pub user: String,
    pub fingerprint: String,
    pub key_file: String,
    pub tenancy: String,
    pub region: String,
}

impl std::fmt::Debug for Profile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Profile")
            .field("user", &self.user)
            .field("tenancy", &self.tenancy)
            .field("region", &self.region)
            .finish_non_exhaustive()
    }
}

/// Parse the INI-style OCI config and return one profile.
pub fn parse_profile(text: &str, name: &str) -> Result<Profile> {
    let mut sections: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut current: Option<String> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(sec) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            current = Some(sec.trim().to_string());
            sections.entry(sec.trim().to_string()).or_default();
            continue;
        }
        if let (Some(sec), Some((k, v))) = (&current, line.split_once('=')) {
            sections
                .entry(sec.clone())
                .or_default()
                .insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    if !sections.contains_key(name) {
        bail!("profile [{name}] not found");
    }
    let get = |k: &str| -> Option<String> {
        sections
            .get(name)
            .and_then(|s| s.get(k))
            .or_else(|| sections.get("DEFAULT").and_then(|s| s.get(k)))
            .cloned()
    };
    let need = |k: &str| get(k).ok_or_else(|| anyhow!("profile [{name}] has no {k}"));
    if get("pass_phrase").is_some() {
        bail!(
            "encrypted API keys (pass_phrase) are not supported; use an unencrypted key file with mode 0600"
        );
    }
    if get("security_token_file").is_some() && get("user").is_none() {
        bail!("session-token profiles are not supported; use an API key");
    }
    Ok(Profile {
        user: need("user")?,
        fingerprint: need("fingerprint")?,
        // May be left out when the maoline config names the key file.
        key_file: get("key_file").unwrap_or_default(),
        tenancy: need("tenancy")?,
        region: need("region")?,
    })
}

pub struct Signer {
    key_id: String,
    key: RsaKeyPair,
    rng: SystemRandom,
}

impl Signer {
    pub fn new(profile: &Profile, key_file: Option<&Path>) -> Result<Self> {
        let path = match key_file {
            Some(p) => expand_home(p),
            None if profile.key_file.is_empty() => {
                bail!("the OCI profile has no key_file and the config sets none")
            }
            None => expand_home(Path::new(&profile.key_file)),
        };
        let pem = std::fs::read_to_string(&path)
            .with_context(|| format!("reading API key {}", path.display()))?;
        let key = load_key(&pem).with_context(|| format!("loading API key {}", path.display()))?;
        Ok(Signer {
            key_id: format!(
                "{}/{}/{}",
                profile.tenancy, profile.user, profile.fingerprint
            ),
            key,
            rng: SystemRandom::new(),
        })
    }

    /// The headers to add to a GET request: `date` and `authorization`.
    /// `target` is the path and query exactly as sent.
    pub fn sign_get(&self, host: &str, target: &str, date: &str) -> Result<String> {
        let signing_string = format!("date: {date}\n(request-target): get {target}\nhost: {host}");
        let mut sig = vec![0u8; self.key.public().modulus_len()];
        self.key
            .sign(
                &RSA_PKCS1_SHA256,
                &self.rng,
                signing_string.as_bytes(),
                &mut sig,
            )
            .map_err(|_| anyhow!("signing failed"))?;
        Ok(format!(
            "Signature version=\"1\",keyId=\"{}\",algorithm=\"rsa-sha256\",headers=\"date (request-target) host\",signature=\"{}\"",
            self.key_id,
            B64.encode(sig)
        ))
    }
}

/// Load an unencrypted PKCS#8 or PKCS#1 RSA key in PEM form.
fn load_key(pem: &str) -> Result<RsaKeyPair> {
    let (label, der) = pem_body(pem)?;
    match label.as_str() {
        "PRIVATE KEY" => {
            RsaKeyPair::from_pkcs8(&der).map_err(|e| anyhow!("not an RSA PKCS#8 key: {e}"))
        }
        "RSA PRIVATE KEY" => {
            RsaKeyPair::from_der(&der).map_err(|e| anyhow!("not an RSA PKCS#1 key: {e}"))
        }
        "ENCRYPTED PRIVATE KEY" => bail!("encrypted API keys are not supported"),
        other => bail!("unexpected PEM block {other:?}"),
    }
}

fn pem_body(pem: &str) -> Result<(String, Vec<u8>)> {
    let mut label = None;
    let mut b64 = String::new();
    for line in pem.lines() {
        let line = line.trim();
        if let Some(l) = line
            .strip_prefix("-----BEGIN ")
            .and_then(|l| l.strip_suffix("-----"))
        {
            label = Some(l.to_string());
            continue;
        }
        if line.starts_with("-----END ") {
            break;
        }
        if label.is_some() && !line.contains(':') {
            b64.push_str(line);
        }
    }
    let label = label.ok_or_else(|| anyhow!("no PEM block found"))?;
    let der = B64
        .decode(b64.as_bytes())
        .context("invalid base64 in PEM")?;
    Ok((label, der))
}

/// An HTTP date (RFC 7231), as the `date` header wants it.
pub fn http_date(t: jiff::Timestamp) -> String {
    t.strftime("%a, %d %b %Y %H:%M:%S GMT").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &str = "
[DEFAULT]
user=ocid1.user.oc1..aaa
fingerprint=aa:bb
key_file=~/.oci/key.pem
tenancy=ocid1.tenancy.oc1..ttt
region=eu-frankfurt-1

[OTHER]
region = us-ashburn-1
";

    #[test]
    fn profiles_inherit_default() {
        let p = parse_profile(CONFIG, "OTHER").unwrap();
        assert_eq!(p.region, "us-ashburn-1");
        assert_eq!(p.user, "ocid1.user.oc1..aaa");
        assert!(parse_profile(CONFIG, "MISSING").is_err());
    }

    #[test]
    fn key_file_may_come_from_the_config() {
        let c = "[DEFAULT]\nuser=u\nfingerprint=f\ntenancy=t\nregion=r\n";
        let p = parse_profile(c, "DEFAULT").unwrap();
        assert!(p.key_file.is_empty());
        let err = Signer::new(&p, None).err().unwrap().to_string();
        assert!(err.contains("no key_file"), "{err}");
    }

    #[test]
    fn rejects_pass_phrase() {
        let c = format!("{CONFIG}pass_phrase=x\n");
        assert!(parse_profile(&c, "OTHER").is_err());
    }

    #[test]
    fn http_date_format() {
        let t: jiff::Timestamp = "2026-01-02T03:04:05Z".parse().unwrap();
        assert_eq!(http_date(t), "Fri, 02 Jan 2026 03:04:05 GMT");
    }

    #[test]
    fn pem_parsing() {
        let pem = "-----BEGIN PRIVATE KEY-----\nAAEC\n-----END PRIVATE KEY-----\n";
        let (label, der) = pem_body(pem).unwrap();
        assert_eq!(label, "PRIVATE KEY");
        assert_eq!(der, vec![0, 1, 2]);
        assert!(
            load_key(
                "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAA==\n-----END ENCRYPTED PRIVATE KEY-----"
            )
            .is_err()
        );
    }
}
