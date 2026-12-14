# Notifications

Every new event goes to each `[[notify]]` whose `min_severity` it reaches
(default `warning`). A failed notification is logged and does not stop the
others; the event is in the log either way. `maoline notify-test` sends a
test event to every notifier and reports which ones worked.

## ntfy

```toml
[[notify]]
type = "ntfy"
url = "https://ntfy.sh/a-long-random-topic"
token_file = "/run/secrets/ntfy-token"   # optional, for protected topics
min_severity = "warning"
```

The title is `maoline [severity] kind on resource`, the body the summary,
source, resource, actor and time. Critical events are sent with priority
`urgent`, warnings with `high`.

## Webhook

```toml
[[notify]]
type = "webhook"
url = "https://automation.example.com/webhook/maoline"
headers = { "X-Source" = "maoline" }
token_file = "/run/secrets/webhook-token"   # sent as a bearer token
```

The body is the [event](events.md) as JSON. Any 2xx answer counts as
delivered.

## Command

```toml
[[notify]]
type = "command"
command = ["/usr/local/bin/page-me"]
min_severity = "critical"
```

The command gets the event as JSON on stdin and these environment
variables:

| Variable | |
| --- | --- |
| `MAOLINE_EVENT_ID` | Event id |
| `MAOLINE_SEVERITY` | `info`, `warning` or `critical` |
| `MAOLINE_KIND` | Event kind |
| `MAOLINE_SOURCE` | Source name |
| `MAOLINE_RESOURCE` | Resource name or id |
| `MAOLINE_SUMMARY` | One-line summary |
| `MAOLINE_TITLE` | Title as ntfy gets it |
| `MAOLINE_BODY` | Body as ntfy gets it |

A non-zero exit or more than 60 seconds count as failed. Examples:

```sh
#!/bin/sh
# Signal, through signal-cli
signal-cli send -m "$MAOLINE_TITLE: $MAOLINE_SUMMARY" +15550100

# A Home Assistant notification
curl -fsS -H "Authorization: Bearer $(cat /run/secrets/ha-token)" \
  -H 'Content-Type: application/json' \
  -d "$(jq -n --arg t "$MAOLINE_TITLE" --arg m "$MAOLINE_SUMMARY" '{title: $t, message: $m}')" \
  https://ha.example.com/api/services/notify/mobile_app_phone
```

Apprise, Matrix, e-mail and anything else with a command-line tool work
the same way.
