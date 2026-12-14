# Rules

`[[rule]]` blocks decide what happens to an event once its source reported
it: change its severity, drop it, keep it out of the notifications, send it
to particular notifiers, or run a command. They run in the order they are
written, after `ignore`, `[severity]` and maintenance windows.

```toml
[[notify]]
name = "phone"
type = "ntfy"
url = "https://ntfy.example.com/maoline"
min_severity = "critical"

[[notify]]
name = "log"
type = "webhook"
url = "https://hooks.example.com/maoline"
min_severity = "info"

# A suspected clone of a VM: page at once and stop the host from being
# unlocked remotely until someone has looked.
[[rule]]
name = "suspected compromise"
kinds = ["guest.disk_elsewhere", "instance.action.createImage", "oci.audit.*Export*"]
min_severity = "critical"
in_maintenance = false
actions = [
  { type = "notify", notifiers = ["phone"] },
  { type = "command", command = ["luks-ssh-unlock", "hold", "{resource_name}", "--reason", "maoline: {kind} ({id})"] },
]

# Restic prunes shrink the backup buckets every night.
[[rule]]
name = "restic prunes"
sources = ["wasabi"]
kinds = ["bucket.shrunk"]
resources = ["restic-*"]
stop = true
actions = [{ type = "severity", severity = "info" }, { type = "silence" }]
```

## Matching

Every condition that is set must match; one that is left out matches
everything.

| Key | |
| --- | --- |
| `kinds` | Event kinds, globs ([events](events.md)) |
| `sources` | Source names, globs |
| `resources` | Resource ids or names, globs |
| `min_severity` | `info`, `warning` or `critical`, as earlier rules left it |
| `in_maintenance` | `true`: only inside a maintenance window; `false`: only outside |
| `trusted_actor` | `true`: only actions of trusted identities; `false`: only the others |
| `stop` | Once this rule matched, skip the rules after it |

## Actions

| `type` | Keys | |
| --- | --- | --- |
| `severity` | `severity` | Set the severity. Later rules see the new one. |
| `ignore` | | Drop the event: not logged, not notified. |
| `silence` | | Log it, but do not send it to the notifiers that would get it by their `min_severity`. |
| `notify` | `notifiers` | Send it to these notifiers (by `name`), whatever their `min_severity`. |
| `command` | `command`, `timeout_seconds` (60) | Run a command. |

A command runs without a shell. In its arguments `{id}`, `{kind}`,
`{severity}`, `{source}`, `{resource}`, `{resource_id}`, `{resource_name}`
(the id when there is no name), `{summary}` and `{actor}` are replaced. The
event is on its stdin as JSON and in the same `MAOLINE_*` variables a
command notifier gets ([notifications](notifications.md)).

Commands run before the event is logged and notified, so a protective
action does not wait for a slow notifier. A notifier gets an event at most
once, even when both its `min_severity` and a `notify` action ask for it.

## What happened

Every action a rule took is recorded on the event (`actions`: rule,
action, detail, whether it worked and the error). `maoline show ID`, the
TUI's event details and the dashboard show them. A failed command does not
stop the other actions; it is also reported on stderr.
