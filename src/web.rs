//! The web dashboard: a small HTTP server with one embedded page and a JSON
//! API over the state directory. Like the TUI, it reads what the watcher
//! records and writes acknowledgements and maintenance windows.
//!
//! Access: with `[web.oidc]`, browsers sign in with OpenID Connect (see
//! `oidc`); with `token_file`, scripts send `Authorization: Bearer <token>`.
//! Either is enough. Without both, the dashboard is open and may only
//! listen on a loopback address.
//!
//! Write requests need the `X-Maoline: 1` header: a custom header makes a
//! browser send a CORS preflight, which this server never approves, so
//! another web page cannot act through a visitor's browser.

use std::collections::BTreeSet;
use std::io::Read;
use std::net::SocketAddr;

use anyhow::{Result, anyhow};
use jiff::Timestamp;
use serde::Deserialize;
use serde_json::{Value, json};
use tiny_http::{Header, Method, Request, Response, Server};

use crate::event::{Event, Severity};
use crate::maintenance::MaintenanceWindow;
use crate::store::Store;

pub mod oidc;
use oidc::{Oidc, constant_time_eq};

const SESSION_COOKIE: &str = "maoline_session";
const LOGIN_COOKIE: &str = "maoline_login";

const INDEX: &str = include_str!("web/index.html");
const LOGO: &str = include_str!("../.github/logo.svg");
const MANIFEST: &str = include_str!("web/manifest.webmanifest");
const SERVICE_WORKER: &str = include_str!("web/sw.js");

/// PNG assets: the app icons and the OCI mark (Oracle's favicon).
fn png(path: &str) -> Option<&'static [u8]> {
    Some(match path {
        "/icons/icon-192.png" => include_bytes!("web/icons/icon-192.png"),
        "/icons/icon-512.png" => include_bytes!("web/icons/icon-512.png"),
        "/icons/icon-maskable-512.png" => include_bytes!("web/icons/icon-maskable-512.png"),
        "/icons/apple-touch-icon.png" | "/apple-touch-icon.png" => {
            include_bytes!("web/icons/apple-touch-icon.png")
        }
        "/icons/oci.png" => include_bytes!("web/icons/oci.png"),
        _ => return None,
    })
}

type Resp = Response<std::io::Cursor<Vec<u8>>>;

pub struct Web {
    store: Store,
    token: Option<String>,
    oidc: Option<Oidc>,
    push: Option<Push>,
}

/// What `POST /push/<source>/<token>` needs.
struct Push {
    cfg: crate::config::PushConfig,
    token: String,
    sources: std::collections::BTreeSet<String>,
    wake: std::sync::Arc<crate::push::Wake>,
}

impl Web {
    pub fn new(store: Store, token: Option<String>, oidc: Option<Oidc>) -> Self {
        Web {
            store,
            token,
            oidc,
            push: None,
        }
    }

    /// Accept pushes for these sources and hand them to the watcher.
    pub fn with_push(
        mut self,
        cfg: &crate::config::PushConfig,
        sources: std::collections::BTreeSet<String>,
        wake: std::sync::Arc<crate::push::Wake>,
    ) -> Result<Self> {
        let token = crate::config::read_secret(&cfg.token_file)?;
        if token.len() < 16 {
            anyhow::bail!("push.token_file: the token must have at least 16 characters");
        }
        self.push = Some(Push {
            cfg: cfg.clone(),
            token,
            sources,
            wake,
        });
        Ok(self)
    }

    /// `POST /push/<source>/<token>`: confirm a subscription or poll early.
    fn push(&self, req: &mut Request, path: &str) -> Resp {
        let not_found = || json_resp(404, &json!({"error": "not found"}));
        let Some(p) = &self.push else {
            return not_found();
        };
        let Some((source, token)) = path.strip_prefix("/push/").and_then(|r| r.split_once('/'))
        else {
            return not_found();
        };
        if !constant_time_eq(token.as_bytes(), p.token.as_bytes()) || !p.sources.contains(source) {
            return not_found();
        }
        let mut body = String::new();
        let _ = std::io::Read::read_to_string(
            &mut std::io::Read::take(req.as_reader(), 256 * 1024),
            &mut body,
        );
        let confirm_header = header(req, "X-OCI-NS-ConfirmationURL").map(str::to_string);
        if let Some(url) = crate::push::confirmation_url(confirm_header.as_deref(), &body) {
            return match crate::push::confirm(&p.cfg, &url) {
                Ok(()) => {
                    eprintln!("maoline: push: confirmed the subscription for {source}");
                    json_resp(200, &json!({"ok": true, "confirmed": true}))
                }
                Err(e) => {
                    eprintln!("maoline: push: {e:#}");
                    json_resp(400, &json!({"error": "confirmation failed"}))
                }
            };
        }
        p.wake.request(source);
        json_resp(202, &json!({"ok": true}))
    }

    /// Build the dashboard from the `[web]` configuration.
    pub fn from_config(store: Store, cfg: &crate::config::WebConfig) -> Result<(Self, SocketAddr)> {
        let addr: SocketAddr = cfg.listen.parse()?;
        let token = cfg
            .token_file
            .as_deref()
            .map(crate::config::read_secret)
            .transpose()?;
        let oidc = cfg.oidc.clone().map(Oidc::new).transpose()?;
        if token.is_none() && oidc.is_none() && !addr.ip().is_loopback() {
            anyhow::bail!(
                "web.listen {addr} is not a loopback address: configure web.oidc or web.token_file"
            );
        }
        Ok((Web::new(store, token, oidc), addr))
    }

    /// Serve until the process ends.
    pub fn serve(self, addr: SocketAddr) -> Result<()> {
        let server = Server::http(addr).map_err(|e| anyhow!("listening on {addr}: {e}"))?;
        self.serve_on(server)
    }

    pub fn serve_on(self, server: Server) -> Result<()> {
        let addr = server.server_addr();
        eprintln!("maoline: dashboard on http://{addr}/");
        for req in server.incoming_requests() {
            self.handle(req);
        }
        Ok(())
    }

    fn handle(&self, mut req: Request) {
        let url = req.url().to_string();
        let (path, query) = url.split_once('?').unwrap_or((&url, ""));
        let method = req.method().clone();
        let user = self.user(&req);
        let resp = match (&method, path) {
            (Method::Post, p) if p.starts_with("/push/") => self.push(&mut req, p),
            (Method::Get, "/") => match (&user, &self.oidc) {
                (None, Some(_)) => redirect("/auth/login"),
                _ => text(200, "text/html; charset=utf-8", INDEX),
            },
            (Method::Get, "/logo.svg" | "/favicon.svg" | "/favicon.ico") => {
                text(200, "image/svg+xml", LOGO)
            }
            (Method::Get, "/manifest.webmanifest") => {
                text(200, "application/manifest+json", MANIFEST)
            }
            (Method::Get, "/sw.js") => text(200, "text/javascript", SERVICE_WORKER),
            (Method::Get, p) if png(p).is_some() => {
                bytes(200, "image/png", png(p).unwrap_or_default())
            }
            (Method::Get, "/auth/login") => self.login(query),
            (Method::Get, "/auth/callback") => self.callback(&req, query),
            (_, p) if p.starts_with("/api/") || p == "/auth/logout" => {
                if user.is_none() {
                    json_resp(
                        401,
                        &json!({"error": "unauthorized", "login": self.oidc.is_some()}),
                    )
                } else if method != Method::Get && header(&req, "X-Maoline") != Some("1") {
                    json_resp(403, &json!({"error": "missing X-Maoline header"}))
                } else if p == "/auth/logout" {
                    if let (Some(o), Some(c)) = (&self.oidc, cookie(&req, SESSION_COOKIE)) {
                        o.logout(c);
                    }
                    json_resp(200, &json!({"ok": true})).with_header(self.set_cookie(
                        SESSION_COOKIE,
                        "",
                        "/",
                        0,
                    ))
                } else {
                    let mut body = String::new();
                    if method != Method::Get {
                        let _ = req.as_reader().take(64 * 1024).read_to_string(&mut body);
                    }
                    let user = user.unwrap_or_default();
                    match self.api(&method, p, query, &body, &user) {
                        Ok((code, v)) => json_resp(code, &v),
                        Err(e) => json_resp(400, &json!({"error": format!("{e:#}")})),
                    }
                }
            }
            _ => text(404, "text/plain", "not found"),
        };
        let _ = req.respond(resp);
    }

    /// Who is asking: the signed-in user, `token` for the bearer token,
    /// `anonymous` on an open dashboard, or `None`.
    fn user(&self, req: &Request) -> Option<String> {
        if let Some(token) = &self.token
            && header(req, "Authorization")
                .and_then(|h| h.strip_prefix("Bearer "))
                .is_some_and(|t| constant_time_eq(t.as_bytes(), token.as_bytes()))
        {
            return Some("token".into());
        }
        if let Some(o) = &self.oidc
            && let Some(s) = cookie(req, SESSION_COOKIE).and_then(|c| o.session(c))
        {
            return Some(s.user);
        }
        (self.token.is_none() && self.oidc.is_none()).then(|| "anonymous".into())
    }

    fn login(&self, query: &str) -> Resp {
        let Some(o) = &self.oidc else {
            return text(404, "text/plain", "sign-in is not configured");
        };
        let ret = param(query, "return").unwrap_or_else(|| "/".into());
        match o.begin(&ret) {
            Ok(l) => {
                redirect(&l.url).with_header(self.set_cookie(LOGIN_COOKIE, &l.state, "/auth", 600))
            }
            Err(e) => {
                eprintln!("maoline: sign-in: {e:#}");
                error_page(502, "The identity provider cannot be reached.")
            }
        }
    }

    fn callback(&self, req: &Request, query: &str) -> Resp {
        let Some(o) = &self.oidc else {
            return text(404, "text/plain", "sign-in is not configured");
        };
        if let Some(err) = param(query, "error") {
            eprintln!("maoline: sign-in refused by the provider: {err}");
            return error_page(403, "The identity provider refused the sign-in.");
        }
        let (Some(code), Some(state)) = (param(query, "code"), param(query, "state")) else {
            return error_page(400, "The sign-in answer is incomplete.");
        };
        let clear = self.set_cookie(LOGIN_COOKIE, "", "/auth", 0);
        match o.finish(&code, &state, cookie(req, LOGIN_COOKIE)) {
            Ok((token, s, ret)) => {
                eprintln!("maoline: {} signed in", s.user);
                redirect(&ret)
                    .with_header(clear)
                    .with_header(self.set_cookie(SESSION_COOKIE, &token, "/", o.session_max_age()))
            }
            Err(e) => {
                eprintln!("maoline: sign-in failed: {e:#}");
                error_page(403, &format!("Sign-in failed: {e}")).with_header(clear)
            }
        }
    }

    fn set_cookie(&self, name: &str, value: &str, path: &str, max_age: u64) -> Header {
        let secure = if self.oidc.as_ref().is_some_and(Oidc::secure_cookies) {
            "; Secure"
        } else {
            ""
        };
        hdr(
            "Set-Cookie",
            &format!(
                "{name}={value}; Path={path}; Max-Age={max_age}; HttpOnly; SameSite=Lax{secure}"
            ),
        )
    }

    fn api(
        &self,
        method: &Method,
        path: &str,
        query: &str,
        body: &str,
        user: &str,
    ) -> Result<(u16, Value)> {
        match (method, path) {
            (Method::Get, "/api/state") => {
                let mut v = self.state(query)?;
                v["user"] = json!(user);
                v["oidc"] = json!(self.oidc.is_some());
                Ok((200, v))
            }
            (Method::Get, "/api/events") => Ok((200, self.events(query)?)),
            (Method::Post, "/api/ack") => {
                let r: Ids = serde_json::from_str(body)?;
                let n = self.store.ack(&r.ids)?;
                Ok((200, json!({"acknowledged": n})))
            }
            (Method::Post, "/api/unack") => {
                let r: Ids = serde_json::from_str(body)?;
                self.store.unack(&r.ids)?;
                Ok((200, json!({"ok": true})))
            }
            (Method::Post, "/api/maintenance" | "/api/expectations") => {
                let r: NewWindow = serde_json::from_str(body)?;
                let now = Timestamp::now();
                let win = MaintenanceWindow {
                    id: crate::event::event_id("window", &now.to_string(), &r.reason)[..8]
                        .to_string(),
                    from: now,
                    until: now + crate::parse_duration(&r.duration)?,
                    resource: r.resource.filter(|s| !s.is_empty()),
                    source: r.source.filter(|s| !s.is_empty()),
                    kinds: r.kinds.into_iter().filter(|k| !k.is_empty()).collect(),
                    reason: if r.reason.is_empty() {
                        format!("set by {user} in the dashboard")
                    } else {
                        format!("{} ({user})", r.reason)
                    },
                };
                self.store.add_window(win.clone())?;
                Ok((201, serde_json::to_value(win)?))
            }
            (Method::Delete, p)
                if p.starts_with("/api/maintenance/") || p.starts_with("/api/expectations/") =>
            {
                let id = p.rsplit('/').next().unwrap_or_default();
                if self.store.remove_window(id)? {
                    Ok((200, json!({"ok": true})))
                } else {
                    Ok((404, json!({"error": "no such maintenance window"})))
                }
            }
            _ => Ok((404, json!({"error": "not found"}))),
        }
    }

    /// Everything the page shows, in one response. `limit` caps the events
    /// (newest first; default 500); `next` names the cursor for
    /// `/api/events` when there are older ones. Open critical events come
    /// separately, however old, so none hides behind the limit.
    fn state(&self, query: &str) -> Result<Value> {
        let limit = limit(query);
        let acks = self.store.load_acks()?;
        let mut events = self.store.load_events()?;
        events.reverse();
        let open: Vec<&Event> = events.iter().filter(|e| !acks.contains(&e.id)).collect();
        let count = |s: Severity| open.iter().filter(|e| e.severity == s).count();
        let shown: Vec<&Event> = events.iter().take(limit).collect();
        let critical: Vec<&Event> = open
            .iter()
            .copied()
            .filter(|e| e.severity == Severity::Critical)
            .take(MAX_LIMIT)
            .collect();
        let windows = self.store.load_windows()?;
        Ok(json!({
            "version": env!("CARGO_PKG_VERSION"),
            "now": Timestamp::now(),
            "open": {
                "critical": count(Severity::Critical),
                "warning": count(Severity::Warning),
                "info": count(Severity::Info),
            },
            "total_events": events.len(),
            "sources": self.store.load_status()?,
            "maintenance": windows,
            "expectations": windows,
            "events": with_acks(&shown, &acks),
            "next": next_cursor(&shown, limit, events.len()),
            "open_critical": with_acks(&critical, &acks),
        }))
    }

    /// One page of older events: `before` is the `next` of the previous
    /// page, `limit` its size (default 500).
    fn events(&self, query: &str) -> Result<Value> {
        let limit = limit(query);
        let before = param(query, "before").filter(|b| !b.is_empty());
        let acks = self.store.load_acks()?;
        // One more than asked tells whether there are older ones.
        let mut page = self.store.events_page(before.as_deref(), limit + 1)?;
        let more = page.len() > limit;
        page.truncate(limit);
        let refs: Vec<&Event> = page.iter().collect();
        Ok(json!({
            "events": with_acks(&refs, &acks),
            "next": if more { page.last().map(|e| e.id.clone()) } else { None },
        }))
    }
}

/// The most events one response carries.
const MAX_LIMIT: usize = 2000;

fn limit(query: &str) -> usize {
    param(query, "limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(500)
        .clamp(1, MAX_LIMIT)
}

fn with_acks(events: &[&Event], acks: &BTreeSet<String>) -> Vec<Value> {
    events
        .iter()
        .map(|e| {
            let mut v = serde_json::to_value(e).unwrap_or(Value::Null);
            v["acked"] = json!(acks.contains(&e.id));
            v
        })
        .collect()
}

/// The cursor after SHOWN, the first `limit` of `total` events.
fn next_cursor(shown: &[&Event], limit: usize, total: usize) -> Option<String> {
    (total > limit)
        .then(|| shown.last().map(|e| e.id.clone()))
        .flatten()
}

#[derive(Deserialize)]
struct Ids {
    ids: Vec<String>,
}

#[derive(Deserialize)]
struct NewWindow {
    duration: String,
    #[serde(default)]
    resource: Option<String>,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    kinds: Vec<String>,
    #[serde(default)]
    reason: String,
}

fn header<'a>(req: &'a Request, name: &str) -> Option<&'a str> {
    req.headers()
        .iter()
        .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str())
}

fn cookie<'a>(req: &'a Request, name: &str) -> Option<&'a str> {
    req.headers()
        .iter()
        .filter(|h| h.field.as_str().as_str().eq_ignore_ascii_case("Cookie"))
        .flat_map(|h| h.value.as_str().split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, v)| *k == name && !v.is_empty())
        .map(|(_, v)| v)
}

fn param(query: &str, name: &str) -> Option<String> {
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

fn redirect(to: &str) -> Resp {
    text(302, "text/plain", "").with_header(hdr("Location", to))
}

fn error_page(code: u16, msg: &str) -> Resp {
    let esc = msg
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    text(
        code,
        "text/html; charset=utf-8",
        &format!(
            "<!DOCTYPE html><meta charset=utf-8><title>maoline</title>\
             <body style=\"font:16px system-ui;margin:3em\"><p>{esc}</p>\
             <p><a href=\"/auth/login\">Sign in again</a></p>"
        ),
    )
}

fn hdr(k: &str, v: &str) -> Header {
    Header::from_bytes(k.as_bytes(), v.as_bytes()).expect("static header")
}

fn with_security_headers<R: Read>(r: Response<R>) -> Response<R> {
    r.with_header(hdr("X-Content-Type-Options", "nosniff"))
        .with_header(hdr("X-Frame-Options", "DENY"))
        .with_header(hdr("Referrer-Policy", "no-referrer"))
        .with_header(hdr(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; manifest-src 'self'; worker-src 'self'; frame-ancestors 'none'",
        ))
        .with_header(hdr("Cache-Control", "no-store"))
}

fn text(code: u16, ctype: &str, body: &str) -> Resp {
    with_security_headers(
        Response::from_string(body)
            .with_status_code(code)
            .with_header(hdr("Content-Type", ctype)),
    )
}

fn bytes(code: u16, ctype: &str, body: &[u8]) -> Resp {
    with_security_headers(
        Response::from_data(body.to_vec())
            .with_status_code(code)
            .with_header(hdr("Content-Type", ctype)),
    )
}

fn json_resp(code: u16, v: &Value) -> Resp {
    text(code, "application/json", &v.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpStream;

    fn request(addr: SocketAddr, raw: &str) -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(raw.as_bytes()).unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out
    }

    #[test]
    fn api_roundtrip() {
        let dir = std::env::temp_dir().join(format!("maoline-web-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(&dir).unwrap();
        let ev = Event::new(
            "prod",
            "instance.action",
            Severity::Critical,
            "1",
            "x".into(),
        );
        store.append_events(std::slice::from_ref(&ev)).unwrap();

        let server = Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_ip().unwrap();
        let web = Web::new(store.clone(), Some("s3cret".into()), None);
        std::thread::spawn(move || web.serve_on(server));

        let page = request(addr, "GET / HTTP/1.0\r\n\r\n");
        assert!(page.contains("200") && page.contains("<html"));
        let denied = request(addr, "GET /api/state HTTP/1.0\r\n\r\n");
        assert!(denied.starts_with("HTTP/1.0 401") || denied.starts_with("HTTP/1.1 401"));
        let state = request(
            addr,
            "GET /api/state HTTP/1.0\r\nAuthorization: Bearer s3cret\r\n\r\n",
        );
        assert!(state.contains("\"critical\":1"));
        assert!(state.contains("\"next\":null"), "{state}");

        // Logged after EV: newest first, the log is NEWER, MID, EV.
        let mid = Event::new("prod", "instance.action", Severity::Info, "0", "y".into());
        let newer = Event::new("prod", "instance.action", Severity::Info, "2", "z".into());
        store.append_events(&[mid.clone(), newer.clone()]).unwrap();
        let first = request(
            addr,
            "GET /api/state?limit=1 HTTP/1.0\r\nAuthorization: Bearer s3cret\r\n\r\n",
        );
        assert!(
            first.contains(&format!("\"next\":\"{}\"", newer.id)),
            "{first}"
        );
        // The open critical event is listed although the page is full.
        let body: Value = serde_json::from_str(first.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(body["open_critical"][0]["id"], json!(ev.id));
        assert_eq!(body["events"].as_array().unwrap().len(), 1);
        let page = request(
            addr,
            &format!(
                "GET /api/events?before={}&limit=1 HTTP/1.0\r\nAuthorization: Bearer s3cret\r\n\r\n",
                newer.id
            ),
        );
        assert!(
            page.contains(&mid.id) && page.contains(&format!("\"next\":\"{}\"", mid.id)),
            "{page}"
        );
        let last = request(
            addr,
            &format!(
                "GET /api/events?before={}&limit=5 HTTP/1.0\r\nAuthorization: Bearer s3cret\r\n\r\n",
                mid.id
            ),
        );
        assert!(
            last.contains(&ev.id) && last.contains("\"next\":null"),
            "{last}"
        );

        let body = format!("{{\"ids\":[\"{}\"]}}", ev.id);
        let no_hdr = request(
            addr,
            &format!(
                "POST /api/ack HTTP/1.0\r\nAuthorization: Bearer s3cret\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        );
        assert!(no_hdr.contains("403"));
        let ok = request(
            addr,
            &format!(
                "POST /api/ack HTTP/1.0\r\nAuthorization: Bearer s3cret\r\nX-Maoline: 1\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        );
        assert!(ok.contains("\"acknowledged\":1"), "{ok}");
        assert!(store.load_acks().unwrap().contains(&ev.id));

        let exp = r#"{"duration":"2h","kinds":["guest.*"],"reason":"test"}"#;
        let created = request(
            addr,
            &format!(
                "POST /api/maintenance HTTP/1.0\r\nAuthorization: Bearer s3cret\r\nX-Maoline: 1\r\nContent-Length: {}\r\n\r\n{exp}",
                exp.len()
            ),
        );
        assert!(created.contains("201"), "{created}");
        assert_eq!(store.load_windows().unwrap().len(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn push_wakes_the_source() {
        let dir = std::env::temp_dir().join(format!("maoline-push-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(&dir).unwrap();
        let token_file = dir.join("push-token");
        std::fs::write(&token_file, "0123456789abcdef\n").unwrap();
        let cfg = crate::config::PushConfig {
            token_file,
            min_interval_seconds: 30,
            confirm_hosts: vec!["*.oraclecloud.com".into()],
        };
        let wake = std::sync::Arc::new(crate::push::Wake::default());
        let web = Web::new(store, Some("s3cret".into()), None)
            .with_push(
                &cfg,
                ["oci".to_string()].into(),
                std::sync::Arc::clone(&wake),
            )
            .unwrap();
        let server = Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_ip().unwrap();
        std::thread::spawn(move || web.serve_on(server));

        let post = |path: &str, body: &str| {
            request(
                addr,
                &format!(
                    "POST {path} HTTP/1.0\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                ),
            )
        };
        assert!(post("/push/oci/wrong-token-wrong!", "{}").contains("404"));
        assert!(post("/push/other/0123456789abcdef", "{}").contains("404"));
        let refused = post(
            "/push/oci/0123456789abcdef",
            r#"{"ConfirmationURL":"https://evil.example.com/x"}"#,
        );
        assert!(refused.contains("400"), "{refused}");
        assert!(wake.wait(std::time::Duration::from_millis(1)).is_empty());
        assert!(post("/push/oci/0123456789abcdef", r#"{"eventType":"x"}"#).contains("202"));
        assert_eq!(
            wake.wait(std::time::Duration::from_millis(100)),
            ["oci".to_string()].into()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn constant_time() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }

    #[test]
    fn open_only_on_loopback() {
        let dir = std::env::temp_dir().join(format!("maoline-web-open-{}", std::process::id()));
        let store = Store::open(&dir).unwrap();
        let cfg = |listen: &str| crate::config::WebConfig {
            listen: listen.into(),
            token_file: None,
            oidc: None,
        };
        assert!(Web::from_config(store.clone(), &cfg("127.0.0.1:0")).is_ok());
        assert!(Web::from_config(store, &cfg("0.0.0.0:8080")).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn oidc_gates_the_page() {
        let dir = std::env::temp_dir().join(format!("maoline-web-oidc-{}", std::process::id()));
        let store = Store::open(&dir).unwrap();
        let oidc = Oidc::new(crate::config::OidcConfig {
            issuer: "http://127.0.0.1:9/never".into(),
            client_id: "maoline".into(),
            client_secret_file: None,
            redirect_url: "https://maoline.example.com/auth/callback".into(),
            scopes: vec!["openid".into()],
            allowed_groups: vec![],
            allowed_users: vec![],
            session_hours: 1,
        })
        .unwrap();
        let server = Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_ip().unwrap();
        std::thread::spawn(move || Web::new(store, None, Some(oidc)).serve_on(server));
        let page = request(addr, "GET / HTTP/1.0\r\n\r\n");
        assert!(
            page.contains(" 302 ") && page.contains("Location: /auth/login"),
            "{page}"
        );
        let api = request(
            addr,
            "GET /api/state HTTP/1.0\r\nCookie: maoline_session=guess\r\n\r\n",
        );
        assert!(api.contains(" 401 "), "{api}");
        // The provider is down: a clean error, no crash.
        let login = request(addr, "GET /auth/login HTTP/1.0\r\n\r\n");
        assert!(login.contains(" 502 "), "{login}");
        let cb = request(addr, "GET /auth/callback?code=x&state=y HTTP/1.0\r\n\r\n");
        assert!(cb.contains(" 403 "), "{cb}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
