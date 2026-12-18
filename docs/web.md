# Web dashboard

The dashboard shows the watched hosts, the sources, the events and the
maintenance windows, like the TUI, and lets you acknowledge events and add or
remove maintenance windows. It reads and writes the same state directory as the watcher.

Each host has its own page (`#host=<source>/<id>`): what the provider says
about it (flavor or shape, zone, addresses, the hypervisor host id, launch
and creation times), its attached volumes, how often it moved, and its
events, newest first.

Each source has a page too (`#source=<name>`): its provider, how its last
poll went (time, summary, error), the resources it watches (hosts link to
their page, buckets, users and volumes are listed) and its recent events.

Events load 200 at a time. Scrolling to the bottom of a page loads the
next older 200 (or "load older" below the list). Counts on host and source
pages cover the events loaded so far; the overview's tiles and its open
critical events always cover everything.
Source names, provider tags and host names link to these pages everywhere,
and a whole row in the hosts and sources tables is clickable: a click
anywhere in it, or Enter on the focused row, opens the page, while links and
buttons inside a row keep their own action.

When critical events are open, the overview lists them right under the
tiles, with an "Acknowledge all" for just those; the section is gone when
there are none.

The count tiles are links: an "open critical", "open warnings" or "open
info" tile filters the page's events to that severity (open only) and
scrolls to them, "events kept" shows all of them, and "sources ok" scrolls
to the sources.

Event kinds are colored by what they mean: red when something broke or is
gone (`source.error`, `rule.failed`, `*.gone`, `bucket.public`,
`bucket.shrunk`, a suspected clone), green when it is back
(`source.recovered`), orange for changes, blue for new things; the rest
(`audit.event`, `instance.action`) stays neutral.

An event's summary is highlighted from its own fields: the action (an OCI
audit event name, an OpenStack instance action), the resource (a link to
its page when it is a watched host), the actor, and `(failed)`. Long OCIDs
are shortened to `ocid1.<type>.…<last 6>`, the full id on hover.

Events in a row that are the same thing again (same source, kind, action,
resource, severity and state; only the actor may differ, as with a
provider's rotating principals) collapse into one row with a count, the
time span and the number of actors. A click expands it to the single
events; "Ack all" acknowledges the whole run. Events on which a rule acted
are never folded.

"Hide" on an event or a run hides events like it (same source, kind,
action and resource) in this browser tab only: nothing changes on the
server, and a new tab shows everything again. The filters show how many are
hidden, with "show" (dimmed) and "unhide all". To drop events for good, use
`ignore` or a rule with an `ignore` action ([rules](rules.md)).

Every events table (overview, host and source pages) has the same filters:
a severity (all, warning and up, or one severity) and "open only". The
choice is shared by the pages and kept in the browser. A click on an event
shows its JSON, colored, with a Copy button; selecting text in it does not
close it.

"New maintenance window" opens a form (on the overview, and on host and
source pages, where it is prefilled with that host and its source). Source,
resource and kind fields suggest what maoline knows: the configured sources,
the watched resources by id and name, and the event kinds seen so far (with
their `prefix.*` globs), so the lists follow your setup.

On a phone (under 700 px) every events table turns into cards: time,
severity and buttons on top, what happened below at full width; columns
that do not fit are dropped and long ids wrap instead of widening the page.

The dashboard is a progressive web app: browsers offer to install it, and
its service worker shows a short notice when the server cannot be reached
(it caches nothing). Provider marks: OpenStack from
[Simple Icons](https://simpleicons.org) (CC0), OCI is Oracle's favicon,
Wasabi a plain bucket.

## Running it

With a `[web]` section, `maoline watch` serves the dashboard next to the
watcher. `maoline web` serves it alone, for example on another machine that
shares the state directory:

```toml
[web]
listen = "127.0.0.1:8080"
```

```sh
maoline web                       # uses [web], else 127.0.0.1:8080
maoline web --listen 127.0.0.1:9000
```

Put it behind a reverse proxy that terminates TLS (nginx, Caddy). It speaks
plain HTTP and keeps no state of its own beyond the sign-in sessions.

## Access

| Setting | Who gets in |
|---|---|
| none | anyone who can reach it: only allowed on a loopback address |
| `token_file` | requests with `Authorization: Bearer <token>` (scripts, monitoring) |
| `[web.oidc]` | people who sign in with your OpenID Connect provider |

`token_file` and `[web.oidc]` can be combined. With OIDC, opening the page
without a session sends the browser to the provider.

## OpenID Connect

```toml
[web.oidc]
issuer = "https://idm.example.com/oauth2/openid/maoline"
client_id = "maoline"
client_secret_file = "/run/secrets/maoline-oidc-secret"   # omit for a public client
redirect_url = "https://maoline.example.com/auth/callback"
allowed_groups = ["maoline-users"]   # optional
allowed_users = []                   # optional: preferred_username, email or sub
session_hours = 12
```

Register `redirect_url` as the client's redirect URI at the provider. The
sign-in is the authorization code flow with:

- PKCE (`S256`) on every request, also for confidential clients;
- a random `state`, kept on the server and bound to the browser by a
  short-lived `HttpOnly` cookie, used once;
- a `nonce` that must come back in the ID token;
- the ID token's signature checked against the provider's JWKS (`ES256` or
  `RS256`; `none` and HMAC are refused), and its issuer, audience (`azp`
  when there are several), expiry and issue time.

Groups come from the token's `groups` claim; maoline asks for the `groups`
scope when `allowed_groups` is set and `scopes` names neither `groups` nor
`groups_name`. A group matches by name or as `name@domain`, which covers
Kanidm's SPNs.

Sessions are random 256-bit cookies (`HttpOnly`, `SameSite=Lax`, `Secure`
when `redirect_url` is https), kept in memory: restarting maoline signs
everyone out. Signing out ends the session in maoline, not at the provider.

### Kanidm

```sh
kanidm system oauth2 create maoline "maoline" https://maoline.example.com
kanidm system oauth2 add-redirect-url maoline https://maoline.example.com/auth/callback
kanidm group create maoline-users
kanidm group add-members maoline-users alice
kanidm system oauth2 update-scope-map maoline maoline-users openid profile email groups
kanidm system oauth2 show-basic-secret maoline > /run/secrets/maoline-oidc-secret
```

The issuer is `https://<kanidm>/oauth2/openid/maoline`. Kanidm signs ID
tokens with ES256 by default, which maoline verifies.

## Writes and CSRF

Every write (`POST`, `DELETE`) needs the `X-Maoline: 1` header. Browsers only
send a custom header cross-origin after a CORS preflight, which maoline never
approves, so another site cannot act through a signed-in browser. The page
sets a strict Content Security Policy and refuses to be framed.

## API

| Request | Does |
|---|---|
| `GET /api/state?limit=500` | counts, sources, maintenance windows, the newest events (at most 2000), every open critical event, and `next` when there are older events |
| `GET /api/events?before=<next>&limit=500` | the next older page of events and its own `next` (`null` on the last page) |
| `POST /api/ack` `{"ids": [...]}` | acknowledge events |
| `POST /api/unack` `{"ids": [...]}` | reopen events |
| `POST /api/maintenance` `{"duration": "2h", "kinds": [...], "resource": ..., "source": ..., "reason": ...}` | add a maintenance window |
| `DELETE /api/maintenance/<id>` | remove one (`/api/expectations` still works as an alias) |

```sh
curl -s -H "Authorization: Bearer $(cat token)" https://maoline.example.com/api/state | jq .open
```
