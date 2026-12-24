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

# OCI's backup policy makes and expires volume backups every night at
# 23:00 UTC, as Oracle itself. Drop those, but only around that time.
[[rule]]
name = "oci auto-backups"
sources = ["oci"]
kinds = ["audit.event"]
resources = ["Auto-backup for *"]
actors = ["Oracle (no principal)"]
hours = ["22:45-01:00"]
timezone = "UTC"
actions = [{ type = "ignore" }]
```

## Trusted actors

Sources mark actions by identities you trust (`trusted_principal_ids` and
friends for OCI, `trusted_user_ids` for OpenStack). A rule can trust more,
across sources, by who did it:

```toml
# My own console sessions are not a compromise; keep them as info and out
# of the hold rule below, which only acts on untrusted actors.
[[rule]]
name = "my sessions"
actors = ["alice", "ci-*"]
actions = [{ type = "trust" }, { type = "severity", severity = "info" }]

[[rule]]
name = "suspected compromise"
trusted_actor = false
min_severity = "critical"
actions = [{ type = "command", command = ["luks-ssh-unlock", "hold", "{resource_name}"] }]
```

`actors` match the name the provider reports, and a name is not proof of
identity: whoever can create users in the account can pick any name. Prefer
the sources' id lists for what must not be spoofed, and keep `trust` rules
narrow (`sources`, `kinds`).

## Matching

Every condition that is set must match; one that is left out matches
everything.

| Key | |
| --- | --- |
| `kinds` | Event kinds, globs ([events](events.md)) |
| `sources` | Source names, globs |
| `events` | Operation names of OCI audit events (`details.event_name`), globs; other events do not match |
| `resources` | Resource ids or names, globs |
| `min_severity` | `info`, `warning` or `critical`, as earlier rules left it |
| `in_maintenance` | `true`: only inside a maintenance window; `false`: only outside |
| `trusted_actor` | `true`: only actions of trusted identities; `false`: only the others |
| `signed` | `true`: only requests with a valid signature ([OCI consoles](oci.md#your-own-consoles)); `false`: only the others |
| `actors` | Who did it (the event's `actor`), globs; an event without an actor does not match |
| `hours` | Daily windows `HH:MM-HH:MM` the event happened in (its `occurred_at`, else when maoline saw it); a window may wrap midnight, the end is not included |
| `timezone` | Time zone of `hours`, e.g. `UTC` or `Europe/Berlin`; the system's when not set. Names other than `UTC` need the system's time zone database |
| `stop` | Once this rule matched, skip the rules after it |

## Actions

| `type` | Keys | |
| --- | --- | --- |
| `severity` | `severity` | Set the severity. Later rules see the new one. |
| `ignore` | | Drop the event: not logged, not notified. |
| `trust` | | Count the actor as trusted (`trusted_actor`). Later rules see it, so a rule with `trusted_actor = false` skips it. |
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
stop the other actions; it is also reported on stderr and raises a
critical `rule.failed` event of its own (source `maoline`, the same
resource), which the rules and notifiers handle like any other: a hold that
did not happen is paged, not only marked on the event that asked for it.
