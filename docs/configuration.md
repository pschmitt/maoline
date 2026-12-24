# Configuration

TOML, at `~/.config/maoline/config.toml` (root: `/etc/maoline/config.toml`).
`maoline config example` prints a commented example; `maoline config
check` validates a file. Unknown keys are errors, so typos do not go
unnoticed.

Secrets never go into the file itself: keys ending in `_file`, the
`clouds_yaml` path, the OCI `config_file` and the Wasabi `credentials_file`
point at files that hold them.

## Top level

| Key | Default | |
| --- | --- | --- |
| `interval` | `300` | Seconds between two polls (at least 30) |
| `state_dir` | see [usage](usage.md#paths) | Where the state database (`maoline.db`) lives |
| `retention_days` | `180` | Events older than this are pruned when the watcher starts |
| `source_failure_threshold` | `3` | Failed polls in a row before `source.error` |
| `ignore` | `[]` | Event kinds (globs) that are dropped, e.g. `["instance.new"]` |
| `[severity]` | | Severity per event kind (glob), e.g. `"guest.reboot" = "warning"`; an exact kind beats a glob, a longer glob beats a shorter one |

## `[[openstack]]`

One table per project. See [OpenStack](openstack.md).

| Key | Default | |
| --- | --- | --- |
| `name` | required | Source name in events and the TUI |
| `cloud` | | A cloud from clouds.yaml |
| `clouds_yaml` | search path | `OS_CLIENT_CONFIG_FILE`, `./clouds.yaml`, `~/.config/openstack/clouds.yaml`, `/etc/openstack/clouds.yaml` |
| `auth_url`, `region`, `interface` | from the cloud | `interface` defaults to `public` |
| `username`, `user_id`, `user_domain_name` | from the cloud | |
| `password_file` | | File with the password |
| `project_id`, `project_name`, `project_domain_name` | from the cloud | |
| `application_credential_id` | from the cloud | |
| `application_credential_secret_file` | | File with the secret |
| `trusted_user_ids` | `[]` | Keystone user ids whose actions are expected; the user maoline signs in as is always trusted |
| `servers` | `[]` (all) | Server ids or names to watch |
| `volumes` | `true` | Watch Cinder snapshots and attachments |
| `compute_microversion` | `"2.58"` | Nova microversion |
| `exclude_names` | `[]` | Skip servers by name (globs) |
| `exclude_tags` | `[]` | Skip servers by tag: `key` or `key=value` (globs); server tags and metadata |
| `sensitive_actions` | see [OpenStack](openstack.md) | Instance actions (globs) that are critical when someone else does them |

Explicit keys override the values from clouds.yaml.

## `[[oci]]`

One table per tenancy and region. See [OCI](oci.md).

| Key | Default | |
| --- | --- | --- |
| `name` | required | Source name |
| `config_file` | `~/.oci/config` | OCI CLI configuration |
| `profile` | `DEFAULT` | Profile in it |
| `region`, `key_file` | from the profile | Overrides |
| `compartments` | the tenancy | Compartment OCIDs; the Audit API does not include child compartments |
| `trusted_principal_ids` | `[]` | Principal OCIDs whose actions are expected; the API key's user is always trusted |
| `trusted_principal_names` | `[]` | Principal names (globs) whose actions are expected |
| `console_key_file` | | Key shared with `console`, to recognize [your own consoles](oci.md#your-own-consoles) |
| `instances` | `[]` (all) | Instance OCIDs or display names to watch |
| `ignore_event_types` | `[]` | Audit event types (globs) to drop |
| `include_reads` | `false` | Also report GET and HEAD calls |
| `audit_overlap_minutes` | `30` | Minutes re-read on every poll, for late audit events |
| `exclude_names` | `[]` | Skip instances by name (globs) |
| `exclude_tags` | `[]` | Skip instances by tag: `key` or `key=value` (globs); freeform tags and defined tags as `namespace.key` |
| `sensitive_events` | see [OCI](oci.md) | Audit event names (globs) that are critical when someone else does them |
| `info_events` | `[]` | Routine audit event names (globs), e.g. provider calls by rotating resource principals, kept at info instead of warning |

## `[[wasabi]]`

One table per Wasabi account. See [Wasabi](wasabi.md).

| Key | Default | |
| --- | --- | --- |
| `name` | required | Source name |
| `region` | `"us-east-1"` | The account's home region, where buckets are listed |
| `credentials_file` | `~/.aws/credentials` | AWS shared credentials file |
| `profile` | `"wasabi"` | Profile in it |
| `access_key_id` | | An access key instead of the file; goes with `secret_access_key_file` |
| `secret_access_key_file` | | File with the secret key |
| `buckets` | `[]` (all) | Bucket names (globs) to watch |
| `usage` | `true` | Count objects and bytes per bucket |
| `usage_interval_minutes` | `60` | Minutes between two counts of a bucket |
| `max_objects` | `1000000` | Buckets with more objects are not counted |
| `shrink_percent` | `20` | Report a bucket that shrank by more than this |
| `shrink_critical_percent` | `50` | Shrinking by more than this is critical |
| `exclude_names` | `[]` | Skip buckets by name (globs) |
| `exclude_tags` | `[]` | Skip buckets by tag: `key` or `key=value` (globs); bucket tags (read only when set) |
| `endpoint` | `"s3.{region}.wasabisys.com"` | S3 endpoint host; `{region}` is the bucket's region |
| `iam_endpoint`, `iam_region` | `"iam.wasabisys.com"`, `"us-east-1"` | IAM endpoint and the region it signs as |
| `iam` | `true` | Watch IAM users, access keys, groups and policies |

## `[guest]`

Present (even empty) to turn the [guest checks](guest.md) on.

| Key | Default | |
| --- | --- | --- |
| `enable` | `true` | |
| `metadata` | `"auto"` | Metadata service for the instance id: `auto`, `openstack`, `oci`, `off` |
| `clock_jump_threshold` | `5.0` | Seconds of wall clock jump that raise `guest.clock_jump` |

## `[[notify]]`

See [notifications](notifications.md). Every notifier has `min_severity`
(`info`, `warning`, `critical`; default `warning`) and an optional `name`,
by which [rules](rules.md) address it.

| `type` | Keys |
| --- | --- |
| `ntfy` | `url` (server and topic), `token_file` |
| `webhook` | `url`, `headers` (table), `token_file` (sent as a bearer token) |
| `command` | `command` (argv list) |

## `[push]`

See [push](push.md): `token_file`, `min_interval_seconds` (30),
`confirm_hosts` (`["*.oraclecloud.com"]`). Needs `[web]`.

## `[[rule]]`

See [rules](rules.md): `name`, the conditions `kinds`, `sources`,
`resources`, `min_severity`, `in_maintenance`, `trusted_actor`, `actors`,
`hours` (with `timezone`), `stop`, and `actions`.
