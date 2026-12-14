//! AWS Signature Version 4, as Wasabi's S3 and IAM APIs expect it.

use std::fmt;
use std::path::Path;

use anyhow::{Context, Result, bail};
use jiff::Timestamp;
use ring::hmac;
use sha2::{Digest, Sha256};

/// SHA-256 of an empty body.
pub const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// An access key. `Debug` never shows the secret.
#[derive(Clone)]
pub struct Credentials {
    pub access_key_id: String,
    secret: String,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("access_key_id", &mask_key(&self.access_key_id))
            .field("secret", &"…")
            .finish()
    }
}

impl Credentials {
    pub fn new(access_key_id: &str, secret: &str) -> Result<Self> {
        let (id, secret) = (access_key_id.trim(), secret.trim());
        if id.is_empty() || secret.is_empty() {
            bail!("empty access key id or secret");
        }
        Ok(Credentials {
            access_key_id: id.to_string(),
            secret: secret.to_string(),
        })
    }

    /// Read a profile from an AWS shared credentials file (INI).
    pub fn from_shared_file(path: &Path, profile: &str) -> Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        parse_shared(&text, profile).with_context(|| format!("in {}", path.display()))
    }
}

fn parse_shared(text: &str, profile: &str) -> Result<Credentials> {
    let mut section = String::new();
    let (mut id, mut secret) = (None, None);
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(s) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = s.trim().to_string();
            continue;
        }
        if section != profile {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "aws_access_key_id" => id = Some(v.trim().to_string()),
                "aws_secret_access_key" => secret = Some(v.trim().to_string()),
                _ => {}
            }
        }
    }
    match (id, secret) {
        (Some(i), Some(s)) => Credentials::new(&i, &s),
        _ => bail!("profile [{profile}] lacks aws_access_key_id or aws_secret_access_key"),
    }
}

/// `AKIA…WXYZ`: enough to tell keys apart, not to use one.
pub fn mask_key(id: &str) -> String {
    let n = id.chars().count();
    if n <= 8 {
        return "…".into();
    }
    let head: String = id.chars().take(4).collect();
    let tail: String = id.chars().skip(n - 4).collect();
    format!("{head}…{tail}")
}

/// Percent-encode as SigV4 wants it: everything but `A-Za-z0-9-_.~`.
pub fn uri_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hmac_sha256(key: &[u8], data: &str) -> Vec<u8> {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&k, data.as_bytes()).as_ref().to_vec()
}

fn signing_key(secret: &str, day: &str, region: &str, service: &str) -> Vec<u8> {
    let k = hmac_sha256(format!("AWS4{secret}").as_bytes(), day);
    let k = hmac_sha256(&k, region);
    let k = hmac_sha256(&k, service);
    hmac_sha256(&k, "aws4_request")
}

/// What to sign. `headers` must hold `host` and `x-amz-date`, lower-case.
pub struct Request<'a> {
    pub method: &'a str,
    /// The path, already encoded.
    pub path: &'a str,
    /// Decoded query pairs.
    pub query: &'a [(String, String)],
    pub headers: &'a [(&'a str, &'a str)],
    pub payload_sha256: &'a str,
}

/// The value of the `Authorization` header.
pub fn authorization(
    creds: &Credentials,
    req: &Request,
    amz_date: &str,
    region: &str,
    service: &str,
) -> String {
    let mut query: Vec<(String, String)> = req
        .query
        .iter()
        .map(|(k, v)| (uri_encode(k), uri_encode(v)))
        .collect();
    query.sort();
    let query = query
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    let mut headers: Vec<(String, String)> = req
        .headers
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    headers.sort();
    let canonical_headers: String = headers.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed = headers
        .iter()
        .map(|(k, _)| k.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let path = if req.path.is_empty() { "/" } else { req.path };
    let canonical = format!(
        "{}\n{path}\n{query}\n{canonical_headers}\n{signed}\n{}",
        req.method, req.payload_sha256
    );
    let day = &amz_date[..8];
    let scope = format!("{day}/{region}/{service}/aws4_request");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex(&Sha256::digest(canonical.as_bytes()))
    );
    let sig = hex(&hmac_sha256(
        &signing_key(&creds.secret, day, region, service),
        &to_sign,
    ));
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={sig}",
        creds.access_key_id
    )
}

/// `20150830T123600Z`.
pub fn amz_date(t: Timestamp) -> String {
    t.strftime("%Y%m%dT%H%M%SZ").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    // The example from the AWS SigV4 documentation (IAM ListUsers).
    const SECRET: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";

    #[test]
    fn signing_key_matches_aws_example() {
        assert_eq!(
            hex(&signing_key(SECRET, "20150830", "us-east-1", "iam")),
            "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9"
        );
    }

    #[test]
    fn signature_matches_aws_example() {
        let creds = Credentials::new("AKIDEXAMPLE", SECRET).unwrap();
        let query = [
            ("Action".to_string(), "ListUsers".to_string()),
            ("Version".to_string(), "2010-05-08".to_string()),
        ];
        let auth = authorization(
            &creds,
            &Request {
                method: "GET",
                path: "/",
                query: &query,
                headers: &[
                    (
                        "content-type",
                        "application/x-www-form-urlencoded; charset=utf-8",
                    ),
                    ("host", "iam.amazonaws.com"),
                    ("x-amz-date", "20150830T123600Z"),
                ],
                payload_sha256: EMPTY_SHA256,
            },
            "20150830T123600Z",
            "us-east-1",
            "iam",
        );
        assert_eq!(
            auth,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, \
             SignedHeaders=content-type;host;x-amz-date, \
             Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
        );
    }

    #[test]
    fn shared_credentials() {
        let text = "[default]\naws_access_key_id = A\naws_secret_access_key = B\n\
                    [wasabi]\naws_access_key_id=AKIAEXAMPLEWASABI\naws_secret_access_key=s3cret\n";
        let c = parse_shared(text, "wasabi").unwrap();
        assert_eq!(c.access_key_id, "AKIAEXAMPLEWASABI");
        assert!(!format!("{c:?}").contains("s3cret"));
        assert!(parse_shared(text, "nope").is_err());
    }

    #[test]
    fn encoding() {
        assert_eq!(uri_encode("a b/c~"), "a%20b%2Fc~");
        assert_eq!(mask_key("AKIAEXAMPLEWXYZ"), "AKIA…WXYZ");
    }
}
