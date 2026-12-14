//! OpenID Connect sign-in for the dashboard: the authorization code flow
//! with PKCE (S256), a `state` bound to the browser by a cookie, a `nonce`
//! in the ID token, and the ID token's signature (ES256 or RS256, from the
//! provider's JWKS), issuer, audience and expiry checked before a session
//! starts. Sessions live in memory: a restart signs everyone out.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use jiff::{SignedDuration, Timestamp};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::config::OidcConfig;

/// How long a started sign-in may take.
const LOGIN_TTL: SignedDuration = SignedDuration::from_secs(600);
/// Clock skew allowed on `exp` and `iat`.
const LEEWAY: i64 = 120;
/// How long fetched provider keys are trusted before they are fetched again.
const JWKS_TTL: SignedDuration = SignedDuration::from_secs(3600);

#[derive(Debug, Clone, Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
}

#[derive(Debug, Clone, Deserialize)]
struct Jwk {
    #[serde(default)]
    kid: Option<String>,
    kty: String,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default, rename = "use")]
    use_: Option<String>,
    // EC
    #[serde(default)]
    crv: Option<String>,
    #[serde(default)]
    x: Option<String>,
    #[serde(default)]
    y: Option<String>,
    // RSA
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
}

struct Pending {
    verifier: String,
    nonce: String,
    return_to: String,
    started: Timestamp,
}

#[derive(Debug, Clone)]
pub struct Session {
    pub user: String,
    pub expires: Timestamp,
}

/// A started sign-in: send the browser to `url` and set `state` as the
/// login cookie.
pub struct Login {
    pub url: String,
    pub state: String,
}

pub struct Oidc {
    cfg: OidcConfig,
    secret: Option<String>,
    client: reqwest::blocking::Client,
    rng: SystemRandom,
    discovery: Mutex<Option<Discovery>>,
    jwks: Mutex<Option<(Vec<Jwk>, Timestamp)>>,
    pending: Mutex<HashMap<String, Pending>>,
    /// Keyed by the SHA-256 of the session cookie, so a memory dump does
    /// not hand out live cookies.
    sessions: Mutex<HashMap<String, Session>>,
}

impl Oidc {
    pub fn new(mut cfg: OidcConfig) -> Result<Self> {
        let secret = match &cfg.client_secret_file {
            Some(p) => Some(crate::config::read_secret(p)?),
            None => None,
        };
        // Kanidm (and most providers) put groups in the token only when
        // they are asked for.
        if !cfg.allowed_groups.is_empty()
            && !cfg
                .scopes
                .iter()
                .any(|s| s == "groups" || s == "groups_name")
        {
            cfg.scopes.push("groups".into());
        }
        Ok(Oidc {
            cfg,
            secret,
            client: crate::sources::http_client(Duration::from_secs(15))?,
            rng: SystemRandom::new(),
            discovery: Mutex::new(None),
            jwks: Mutex::new(None),
            pending: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
        })
    }

    /// Whether cookies must be `Secure` (the dashboard is served over https).
    pub fn secure_cookies(&self) -> bool {
        self.cfg.redirect_url.starts_with("https://")
    }

    pub fn session_max_age(&self) -> u64 {
        self.cfg.session_hours * 3600
    }

    fn random(&self, n: usize) -> Result<String> {
        let mut buf = vec![0u8; n];
        self.rng
            .fill(&mut buf)
            .map_err(|_| anyhow!("no randomness"))?;
        Ok(B64.encode(buf))
    }

    fn discovery(&self) -> Result<Discovery> {
        let mut d = self.discovery.lock().unwrap();
        if let Some(d) = &*d {
            return Ok(d.clone());
        }
        let issuer = self.cfg.issuer.trim_end_matches('/');
        let url = format!("{issuer}/.well-known/openid-configuration");
        let found: Discovery = self
            .client
            .get(&url)
            .send()
            .and_then(|r| r.error_for_status())
            .with_context(|| format!("fetching {url}"))?
            .json()
            .context("reading the OIDC discovery document")?;
        if found.issuer.trim_end_matches('/') != issuer {
            bail!(
                "the provider names its issuer {:?}, configured is {issuer:?}",
                found.issuer
            );
        }
        *d = Some(found.clone());
        Ok(found)
    }

    fn keys(&self, refresh: bool) -> Result<Vec<Jwk>> {
        let mut cache = self.jwks.lock().unwrap();
        if !refresh
            && let Some((keys, at)) = &*cache
            && Timestamp::now().duration_since(*at) < JWKS_TTL
        {
            return Ok(keys.clone());
        }
        #[derive(Deserialize)]
        struct Set {
            keys: Vec<Jwk>,
        }
        let uri = self.discovery()?.jwks_uri;
        let set: Set = self
            .client
            .get(&uri)
            .send()
            .and_then(|r| r.error_for_status())
            .with_context(|| format!("fetching {uri}"))?
            .json()
            .context("reading the provider's keys")?;
        *cache = Some((set.keys.clone(), Timestamp::now()));
        Ok(set.keys)
    }

    /// Start a sign-in. `return_to` is where the browser goes afterwards
    /// (a path on this dashboard).
    pub fn begin(&self, return_to: &str) -> Result<Login> {
        let d = self.discovery()?;
        let state = self.random(24)?;
        let nonce = self.random(24)?;
        let verifier = self.random(48)?;
        let challenge = B64.encode(Sha256::digest(verifier.as_bytes()));
        let mut url = url::Url::parse(&d.authorization_endpoint)
            .context("the provider's authorization endpoint")?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.cfg.client_id)
            .append_pair("redirect_uri", &self.cfg.redirect_url)
            .append_pair("scope", &self.cfg.scopes.join(" "))
            .append_pair("state", &state)
            .append_pair("nonce", &nonce)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
        let now = Timestamp::now();
        let mut pending = self.pending.lock().unwrap();
        pending.retain(|_, p| now.duration_since(p.started) < LOGIN_TTL);
        if pending.len() > 1000 {
            bail!("too many sign-ins in progress");
        }
        pending.insert(
            state.clone(),
            Pending {
                verifier,
                nonce,
                return_to: safe_return(return_to),
                started: now,
            },
        );
        Ok(Login {
            url: url.to_string(),
            state,
        })
    }

    /// Finish a sign-in from the callback's `code` and `state` and the
    /// browser's login cookie. Returns the session cookie value, the
    /// session and where to send the browser.
    pub fn finish(
        &self,
        code: &str,
        state: &str,
        login_cookie: Option<&str>,
    ) -> Result<(String, Session, String)> {
        let p = self
            .pending
            .lock()
            .unwrap()
            .remove(state)
            .ok_or_else(|| anyhow!("unknown or used sign-in state"))?;
        if login_cookie.is_none_or(|c| !constant_time_eq(c.as_bytes(), state.as_bytes())) {
            bail!("the sign-in was started in another browser");
        }
        if Timestamp::now().duration_since(p.started) >= LOGIN_TTL {
            bail!("the sign-in took too long");
        }
        let d = self.discovery()?;
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", self.cfg.redirect_url.as_str()),
            ("code_verifier", p.verifier.as_str()),
        ];
        let mut req = self.client.post(&d.token_endpoint);
        match &self.secret {
            Some(s) => req = req.basic_auth(&self.cfg.client_id, Some(s)),
            None => form.push(("client_id", self.cfg.client_id.as_str())),
        }
        let resp = req
            .form(&form)
            .send()
            .context("calling the token endpoint")?;
        let status = resp.status();
        let body: Value = resp.json().context("reading the token response")?;
        if !status.is_success() {
            bail!(
                "the token endpoint refused the code ({status}: {})",
                body.get("error").and_then(Value::as_str).unwrap_or("?")
            );
        }
        let id_token = body
            .get("id_token")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("the token response has no id_token"))?;
        let claims = self.verify(id_token, &d.issuer, &p.nonce)?;
        let user = self.authorize(&claims)?;
        let token = self.random(32)?;
        let session = Session {
            user,
            expires: Timestamp::now() + SignedDuration::from_secs(self.session_max_age() as i64),
        };
        let mut sessions = self.sessions.lock().unwrap();
        let now = Timestamp::now();
        sessions.retain(|_, s| s.expires > now);
        sessions.insert(hash(&token), session.clone());
        Ok((token, session, p.return_to))
    }

    pub fn session(&self, cookie: &str) -> Option<Session> {
        let mut sessions = self.sessions.lock().unwrap();
        let key = hash(cookie);
        match sessions.get(&key) {
            Some(s) if s.expires > Timestamp::now() => Some(s.clone()),
            Some(_) => {
                sessions.remove(&key);
                None
            }
            None => None,
        }
    }

    pub fn logout(&self, cookie: &str) {
        self.sessions.lock().unwrap().remove(&hash(cookie));
    }

    /// Check the ID token's signature and claims; return the claims.
    fn verify(&self, jwt: &str, issuer: &str, nonce: &str) -> Result<Value> {
        let mut parts = jwt.split('.');
        let (Some(h), Some(c), Some(s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            bail!("the ID token is not a JWS");
        };
        let header: Value = serde_json::from_slice(&B64.decode(h)?)?;
        let alg = header.get("alg").and_then(Value::as_str).unwrap_or("");
        let kid = header.get("kid").and_then(Value::as_str);
        let sig = B64.decode(s)?;
        let signed = &jwt.as_bytes()[..h.len() + 1 + c.len()];
        let mut ok = false;
        for refresh in [false, true] {
            let keys = self.keys(refresh)?;
            let candidates: Vec<&Jwk> = keys
                .iter()
                .filter(|k| kid.is_none() || k.kid.as_deref() == kid)
                .filter(|k| k.use_.as_deref().is_none_or(|u| u == "sig"))
                .collect();
            if candidates.is_empty() {
                continue; // a rotated key: fetch the set again
            }
            ok = candidates
                .iter()
                .any(|k| verify_sig(k, alg, signed, &sig).unwrap_or(false));
            break;
        }
        if !ok {
            bail!("the ID token's signature does not verify ({alg})");
        }
        let claims: Value = serde_json::from_slice(&B64.decode(c)?)?;
        check_claims(
            &claims,
            issuer,
            &self.cfg.client_id,
            nonce,
            Timestamp::now(),
        )?;
        Ok(claims)
    }

    /// The user's name, if `allowed_users` and `allowed_groups` let them in.
    fn authorize(&self, claims: &Value) -> Result<String> {
        let str_claim = |k: &str| claims.get(k).and_then(Value::as_str);
        let user = str_claim("preferred_username")
            .or_else(|| str_claim("email"))
            .or_else(|| str_claim("sub"))
            .ok_or_else(|| anyhow!("the ID token names no user"))?
            .to_string();
        if !self.cfg.allowed_users.is_empty() {
            let ids = ["preferred_username", "email", "sub"].map(str_claim);
            if !self
                .cfg
                .allowed_users
                .iter()
                .any(|a| ids.contains(&Some(a.as_str())))
            {
                bail!("{user} is not in web.oidc.allowed_users");
            }
        }
        if !self.cfg.allowed_groups.is_empty() {
            let groups: Vec<&str> = claims
                .get("groups")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            if !in_groups(&groups, &self.cfg.allowed_groups) {
                bail!("{user} is in none of web.oidc.allowed_groups");
            }
        }
        Ok(user)
    }
}

fn verify_sig(k: &Jwk, alg: &str, signed: &[u8], sig: &[u8]) -> Result<bool> {
    if k.alg.as_deref().is_some_and(|a| a != alg) {
        return Ok(false);
    }
    let d = |v: &Option<String>| -> Result<Vec<u8>> {
        Ok(B64.decode(v.as_deref().ok_or_else(|| anyhow!("incomplete key"))?)?)
    };
    match (alg, k.kty.as_str()) {
        ("ES256", "EC") if k.crv.as_deref() == Some("P-256") => {
            let mut point = vec![4u8];
            point.extend(d(&k.x)?);
            point.extend(d(&k.y)?);
            Ok(
                signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point)
                    .verify(signed, sig)
                    .is_ok(),
            )
        }
        ("RS256", "RSA") => {
            let key = signature::RsaPublicKeyComponents {
                n: d(&k.n)?,
                e: d(&k.e)?,
            };
            Ok(key
                .verify(&signature::RSA_PKCS1_2048_8192_SHA256, signed, sig)
                .is_ok())
        }
        // `none`, HMAC and anything else are refused.
        _ => Ok(false),
    }
}

fn check_claims(
    c: &Value,
    issuer: &str,
    client_id: &str,
    nonce: &str,
    now: Timestamp,
) -> Result<()> {
    let s = |k: &str| c.get(k).and_then(Value::as_str);
    let n = |k: &str| c.get(k).and_then(Value::as_i64);
    if s("iss").map(|i| i.trim_end_matches('/')) != Some(issuer.trim_end_matches('/')) {
        bail!("the ID token comes from another issuer");
    }
    let aud_ok = match c.get("aud") {
        Some(Value::String(a)) => a == client_id,
        Some(Value::Array(a)) => {
            a.iter().any(|v| v.as_str() == Some(client_id))
                && (a.len() == 1 || s("azp") == Some(client_id))
        }
        _ => false,
    };
    if !aud_ok {
        bail!("the ID token is meant for another client");
    }
    let now = now.as_second();
    match n("exp") {
        Some(exp) if exp + LEEWAY > now => {}
        _ => bail!("the ID token has expired"),
    }
    if n("iat").is_some_and(|iat| iat > now + LEEWAY) {
        bail!("the ID token was issued in the future");
    }
    match s("nonce") {
        Some(v) if constant_time_eq(v.as_bytes(), nonce.as_bytes()) => Ok(()),
        _ => bail!("the ID token's nonce does not match the sign-in"),
    }
}

/// Group names match exactly or as `name@domain` (Kanidm's SPNs).
fn in_groups(groups: &[&str], allowed: &[String]) -> bool {
    groups.iter().any(|g| {
        allowed.iter().any(|a| {
            *g == a
                || g.strip_prefix(a.as_str())
                    .is_some_and(|rest| rest.starts_with('@'))
        })
    })
}

/// Only a local absolute path, so the sign-in cannot redirect elsewhere.
fn safe_return(r: &str) -> String {
    if r.starts_with('/') && !r.starts_with("//") && !r.contains('\\') && !r.contains("://") {
        r.to_string()
    } else {
        "/".to_string()
    }
}

fn hash(token: &str) -> String {
    B64.encode(Sha256::digest(token.as_bytes()))
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
    use serde_json::json;
    use std::sync::Arc;

    struct Idp {
        key: EcdsaKeyPair,
        rng: SystemRandom,
    }

    impl Idp {
        fn new() -> Self {
            let rng = SystemRandom::new();
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
            let key =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
                    .unwrap();
            Idp { key, rng }
        }
        fn jwk(&self) -> Value {
            let p = self.key.public_key().as_ref();
            json!({"kty":"EC","crv":"P-256","kid":"k1","use":"sig","alg":"ES256",
                   "x": B64.encode(&p[1..33]), "y": B64.encode(&p[33..65])})
        }
        fn sign(&self, header: Value, claims: Value) -> String {
            let input = format!(
                "{}.{}",
                B64.encode(header.to_string()),
                B64.encode(claims.to_string())
            );
            let sig = self.key.sign(&self.rng, input.as_bytes()).unwrap();
            format!("{input}.{}", B64.encode(sig.as_ref()))
        }
    }

    fn claims(iss: &str, nonce: &str) -> Value {
        let now = Timestamp::now().as_second();
        json!({"iss": iss, "aud": "maoline", "sub": "u-1", "preferred_username": "alice",
               "groups": ["maoline-users@id.example.com"], "nonce": nonce,
               "iat": now, "exp": now + 300})
    }

    fn cfg(issuer: &str) -> OidcConfig {
        OidcConfig {
            issuer: issuer.into(),
            client_id: "maoline".into(),
            client_secret_file: None,
            redirect_url: "https://maoline.example.com/auth/callback".into(),
            scopes: vec!["openid".into()],
            allowed_groups: vec!["maoline-users".into()],
            allowed_users: vec![],
            session_hours: 1,
        }
    }

    /// A provider on localhost: discovery, keys and a token endpoint that
    /// checks the PKCE verifier and hands out an ID token with the nonce
    /// it was given at the authorization step.
    fn serve_idp(idp: Arc<Idp>, tamper: fn(&mut Value)) -> String {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let base = format!("http://{}", server.server_addr().to_ip().unwrap());
        let iss = base.clone();
        std::thread::spawn(move || {
            let mut challenge = String::new();
            let mut nonce = String::new();
            for mut req in server.incoming_requests() {
                let url = req.url().to_string();
                let body = if url.starts_with("/.well-known") {
                    json!({"issuer": iss, "authorization_endpoint": format!("{iss}/authorize"),
                           "token_endpoint": format!("{iss}/token"), "jwks_uri": format!("{iss}/jwks")})
                } else if url == "/jwks" {
                    json!({"keys": [idp.jwk()]})
                } else if let Some(q) = url.strip_prefix("/authorize?") {
                    for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
                        match &*k {
                            "code_challenge" => challenge = v.into_owned(),
                            "nonce" => nonce = v.into_owned(),
                            _ => {}
                        }
                    }
                    json!({})
                } else {
                    let mut form = String::new();
                    req.as_reader().read_to_string(&mut form).unwrap();
                    let verifier = url::form_urlencoded::parse(form.as_bytes())
                        .find(|(k, _)| k == "code_verifier")
                        .map(|(_, v)| v.into_owned())
                        .unwrap_or_default();
                    if B64.encode(Sha256::digest(verifier.as_bytes())) != challenge {
                        let _ = req.respond(
                            tiny_http::Response::from_string(
                                json!({"error":"invalid_grant"}).to_string(),
                            )
                            .with_status_code(400),
                        );
                        continue;
                    }
                    let mut c = claims(&iss, &nonce);
                    tamper(&mut c);
                    json!({"id_token": idp.sign(json!({"alg":"ES256","kid":"k1"}), c)})
                };
                let _ = req.respond(tiny_http::Response::from_string(body.to_string()));
            }
        });
        base
    }

    fn sign_in(oidc: &Oidc) -> Result<(String, Session, String)> {
        let login = oidc.begin("/events?x=1")?;
        // The "browser" visits the authorization endpoint, which records
        // the challenge and nonce.
        reqwest::blocking::get(&login.url)?;
        oidc.finish("the-code", &login.state, Some(&login.state))
    }

    #[test]
    fn full_flow() {
        let idp = Arc::new(Idp::new());
        let oidc = Oidc::new(cfg(&serve_idp(idp, |_| {}))).unwrap();
        let (cookie, session, ret) = sign_in(&oidc).unwrap();
        assert_eq!(session.user, "alice");
        assert_eq!(ret, "/events?x=1");
        assert!(oidc.session(&cookie).is_some());
        oidc.logout(&cookie);
        assert!(oidc.session(&cookie).is_none());
    }

    #[test]
    fn refuses_bad_tokens() {
        for (what, tamper) in [
            (
                "aud",
                (|c: &mut Value| c["aud"] = json!("other")) as fn(&mut Value),
            ),
            ("exp", |c| c["exp"] = json!(1)),
            ("nonce", |c| c["nonce"] = json!("forged")),
            ("iss", |c| c["iss"] = json!("https://evil.example.com")),
            ("groups", |c| c["groups"] = json!(["maoline-users-not@x"])),
        ] {
            let idp = Arc::new(Idp::new());
            let oidc = Oidc::new(cfg(&serve_idp(idp, tamper))).unwrap();
            assert!(
                sign_in(&oidc).is_err(),
                "accepted a token with a bad {what}"
            );
        }
    }

    #[test]
    fn state_is_bound_to_the_browser_and_single_use() {
        let idp = Arc::new(Idp::new());
        let oidc = Oidc::new(cfg(&serve_idp(idp, |_| {}))).unwrap();
        let login = oidc.begin("/").unwrap();
        reqwest::blocking::get(&login.url).unwrap();
        assert!(oidc.finish("c", &login.state, Some("another")).is_err());
        // The failed attempt used the state up.
        assert!(oidc.finish("c", &login.state, Some(&login.state)).is_err());
    }

    #[test]
    fn signature_checks() {
        let idp = Idp::new();
        let other = Idp::new();
        let jwk: Jwk = serde_json::from_value(idp.jwk()).unwrap();
        let jwt = other.sign(json!({"alg":"ES256"}), json!({}));
        let (signed, sig) = jwt.rsplit_once('.').unwrap();
        assert!(!verify_sig(&jwk, "ES256", signed.as_bytes(), &B64.decode(sig).unwrap()).unwrap());
        let jwt = idp.sign(json!({"alg":"ES256"}), json!({}));
        let (signed, sig) = jwt.rsplit_once('.').unwrap();
        let sig = B64.decode(sig).unwrap();
        assert!(verify_sig(&jwk, "ES256", signed.as_bytes(), &sig).unwrap());
        assert!(!verify_sig(&jwk, "none", signed.as_bytes(), &sig).unwrap());
        assert!(!verify_sig(&jwk, "HS256", signed.as_bytes(), &sig).unwrap());
    }

    #[test]
    fn groups_and_returns() {
        let allowed = vec!["admins".to_string()];
        assert!(in_groups(&["admins"], &allowed));
        assert!(in_groups(&["admins@id.example.com"], &allowed));
        assert!(!in_groups(&["admins2@id.example.com", "xadmins"], &allowed));
        assert_eq!(safe_return("/a?b"), "/a?b");
        assert_eq!(safe_return("//evil.example.com"), "/");
        assert_eq!(safe_return("https://evil.example.com"), "/");
        assert_eq!(safe_return("/\\evil"), "/");
    }
}
