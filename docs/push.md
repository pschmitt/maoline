# Push

Polling finds everything, but only once per `interval`. A provider that
can notify maoline when something happens gets its source polled at once
instead. The poll still makes the events: a push only says "look now", so
a lost, forged or broken push costs nothing but latency, and polling goes
on as before.

```toml
[push]
token_file = "/run/secrets/maoline-push-token"
# min_interval_seconds = 30
# confirm_hosts = ["*.oraclecloud.com"]
```

Pushes arrive on the dashboard's listener (`[web]` is required) as
`POST /push/<source>/<token>`, where `<source>` is the `name` of a
configured source and `<token>` is the content of `token_file` (at least
16 characters). Anything else is answered with 404. The token is part of
the URL, so it shows in a reverse proxy's access log; keep that log
private or exclude the path.

| Key | Default | |
| --- | --- | --- |
| `token_file` | | File with the token |
| `min_interval_seconds` | `30` | At most one early poll per source in this time; later pushes wait for its end |
| `confirm_hosts` | `["*.oraclecloud.com"]` | Hosts (globs) whose subscription confirmation URLs maoline visits (https only) |

The body is ignored, apart from a subscription confirmation.

## OCI

OCI Events can send matching events to a Notifications topic, and an
HTTPS subscription of that topic posts them to maoline:

1. A Notifications topic, with an HTTPS (custom URL) subscription to
   `https://<dashboard>/push/<oci source name>/<token>`.
2. maoline confirms the subscription itself: OCI posts a message with an
   `X-OCI-NS-ConfirmationURL` header, and maoline visits that URL when its
   host matches `confirm_hosts`.
3. An Events rule in each watched compartment that sends the events you
   care about (compute instance and volume events, for example
   `com.oraclecloud.computeapi.*` and `com.oraclecloud.blockvolumes.*`) to
   the topic.

The audit log reaches maoline's next poll a few minutes late anyway (OCI
writes it with a delay), so `audit_overlap_minutes` still applies.

## OpenStack and Wasabi

OpenStack sends its notifications only on the provider's internal message
bus, and Wasabi has no event notifications a tenant can subscribe to:
these sources are polled only.
