# Events

Every event has a stable id, a kind, a severity, the source, the resource,
the actor if known, a one-line summary and the raw provider data
(`details`). `maoline events --json` prints them one per line.

```json
{
  "id": "3f9c0d1e2a4b5c6d",
  "observed_at": "2026-03-01T10:05:00Z",
  "occurred_at": "2026-03-01T10:01:12Z",
  "source": "prod",
  "kind": "instance.action",
  "severity": "critical",
  "resource_id": "6b1e…",
  "resource_name": "web-01",
  "actor": "a9f0…",
  "trusted_actor": false,
  "signed": false,
  "in_maintenance": false,
  "summary": "live-migration on web-01 from another project (likely the operator) (a9f0…)",
  "details": { "action": "live-migration", "foreign_project": true, "instance_action": { } }
}
```

## Severities

- **critical**: something copied, moved or reset your VM, and you did not.
- **warning**: something changed that you did not do.
- **info**: something changed that you did, or announced (`in_maintenance`).

Change them per kind with `[severity]` and drop kinds with `ignore`; see
[configuration](configuration.md).

## Kinds

| Kind | Source | Default severity |
| --- | --- | --- |
| `instance.action` | OpenStack | info (trusted), warning, critical (operator or sensitive action) |
| `instance.new` | OpenStack, OCI | info |
| `instance.gone` | OpenStack, OCI | critical; info if a trusted user deleted it |
| `instance.state_changed` | OpenStack, OCI | warning; info after a trusted action; critical when an OCI instance terminates |
| `instance.host_changed` | OpenStack (`hostId`), OCI (fault domain) | critical without a recorded move, else warning; info after a trusted move |
| `instance.maintenance` | OCI | warning for new maintenance, info for its progress |
| `volume.snapshot_created` | OpenStack | critical; info if a trusted user made it |
| `volume.attachment_changed` | OpenStack | warning; critical if attached to a server you do not watch |
| `audit.event` | OCI | info (trusted), warning, critical (sensitive) |
| `bucket.new` | Wasabi | info |
| `bucket.gone` | Wasabi | critical |
| `bucket.versioning_changed` | Wasabi | critical when versioning is lost, else warning |
| `bucket.object_lock_changed` | Wasabi | critical when object lock is lost, else warning |
| `bucket.policy_changed` | Wasabi | warning |
| `bucket.acl_changed` | Wasabi | warning |
| `bucket.public` | Wasabi | critical |
| `bucket.shrunk` | Wasabi | warning; critical past half |
| `iam.user_new` | Wasabi | warning |
| `iam.user_gone` | Wasabi | warning |
| `iam.user_changed` | Wasabi | warning |
| `iam.key_new` | Wasabi | warning |
| `iam.key_gone` | Wasabi | info |
| `iam.key_status_changed` | Wasabi | warning when activated, info when deactivated |
| `guest.clone_suspected` | guest | critical |
| `guest.unclean_reboot` | guest | critical |
| `guest.reboot` | guest | info |
| `guest.hardware_changed` | guest | warning |
| `guest.clock_jump` | guest | warning |
| `guest.identity_changed` | guest | warning |
| `source.error` | maoline | warning, after `source_failure_threshold` failed polls |
| `source.recovered` | maoline | info |
| `rule.failed` | maoline | critical: a rule's action (a command) failed; names the rule, the event and the error |

The details of each kind are in [OpenStack](openstack.md), [OCI](oci.md),
[Wasabi](wasabi.md) and [guest checks](guest.md).

## Storage

Events are rows of the `events` table in `maoline.db` in the state directory
(indexed by time, source, kind and severity) and are never changed, except
that the watcher deletes those older than `retention_days` when it starts.
Acknowledgements live in their own table, so the event log
stays a plain record.
