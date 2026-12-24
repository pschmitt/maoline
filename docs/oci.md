# OCI

maoline reads Oracle Cloud Infrastructure with an API key, as the OCI CLI
does. It signs requests itself (RSA-SHA256 HTTP signatures); the OCI CLI or
SDK are not needed.

## Credentials

Create a user for maoline, give it an API key and write the usual CLI
configuration:

```ini
# ~/.oci/config
[DEFAULT]
user=ocid1.user.oc1..aaaa…
fingerprint=12:34:…
key_file=~/.oci/maoline.pem
tenancy=ocid1.tenancy.oc1..aaaa…
region=eu-frankfurt-1
```

```toml
[[oci]]
name = "oracle"
profile = "DEFAULT"
```

The key must be an unencrypted RSA key (PKCS#8 or PKCS#1 PEM); keep its
file at mode `0600`. Session-token profiles and pass phrases are not
supported.

Give the user's group read access, nothing more:

```text
Allow group maoline to read audit-events in tenancy
Allow group maoline to read instance-family in tenancy
```

## What is read

| API | Call | Becomes |
| --- | --- | --- |
| Compute | `ListInstances` | `instance.new`, `instance.gone`, `instance.state_changed`, `instance.host_changed` (fault domain), `instance.maintenance` (reboot due) |
| Compute | `ListInstanceMaintenanceEvents` | `instance.maintenance` |
| Audit | `ListEvents` | `audit.event` |
| Compute | `GetInstanceConsoleConnection`, `GetConsoleHistory` | the instance of a console audit event |

If the maintenance events API is not available or not allowed, maoline
skips it and keeps the rest.

## Compartments

The Audit API lists the events of one compartment, not of its children.
List every compartment that holds your instances and volumes in
`compartments`; without it, only the tenancy's root compartment is read.

## Audit events

Every write call (POST, PUT, DELETE, …) in the compartments becomes an
`audit.event`; reads are dropped unless `include_reads = true`. With
`instances` set, only events about those instances are kept.

| Event | Severity |
| --- | --- |
| By a trusted principal (`trusted_principal_ids`, `trusted_principal_names`, or the API key's user) | info |
| A routine call named in `info_events` | info |
| Without a principal (Oracle's own services) | warning |
| Copying, exporting, attaching, console access or instance actions, by anyone else | critical |
| Anything else, by anyone else | warning |

A console connection or console history is a resource of its own, so its
audit events would name it instead of the instance. maoline looks up its
instance and reports the event on the instance (resource id and name; the
console's id is in the details as `console`), so `instances`,
`exclude_names` and rules such as a LUKS hold act on the right host. When
the lookup fails, the event keeps the console's id.

Audit events can arrive minutes late, so every poll reads the last
`audit_overlap_minutes` (30) again and skips events it has seen.

## Your own consoles

[console](https://github.com/pschmitt/console) can sign the requests that open
and close an OCI console connection. Give both the same random key (at least
32 characters, e.g. `openssl rand -hex 32`) and ignore only what is signed:

```toml
[[oci]]
name = "oracle"
console_key_file = "/run/secrets/console-oci-key"

[[rule]]
name = "my own consoles"
sources = ["oracle"]
kinds = ["audit.event"]
actors = ["alice"]
signed = true
actions = [{ type = "ignore" }]
```

The signature covers the instance and the time: opening a connection must
follow it within five minutes, closing it within a day. It does not stop
someone who has the key as well as the OCI credentials, and one who can read
the audit log could reuse a signature for the same instance within those five
minutes.

## Noise

OCI services act in your compartments on their own: Cloud Guard, logging,
the Oracle Cloud Agent. Drop such events by type:

```toml
ignore_event_types = ["com.oraclecloud.cloudguard.*"]
```

The event type is in every event's details (`maoline show ID`).

Some OCI services act under **resource principals** whose OCIDs rotate —
Oracle's cost optimizer, for instance, appears as a fresh
`ocid1.optimizervrp.*` principal with every call, so a `trusted_principal_ids`
allowlist cannot catch them. Keep such calls at info by their stable
operation name instead:

```toml
info_events = ["SummarizeMetricsData"]
```

## Skipping resources

Discovery is the default: without `instances`, every instance the credentials can
see is watched, and new ones are picked up on the next poll. Skip
ephemeral ones (build VMs, test instances) by name or tag:

```toml
exclude_names = ["ci-*"]
exclude_tags = ["ephemeral", "Operations.env=test*"]
```

A tag pattern is `key` (the tag is there) or `key=value`; both are globs.
Freeform tags are `key=value`, defined tags `namespace.key=value`. Audit events and maintenance of skipped instances are dropped. A skipped instance is not reported at all, not even when it goes
away.

The audit events that count as copying or exposing an instance (the list
above the severity table) are the default of `sensitive_events`; set it to
your own list (globs) to change them.
