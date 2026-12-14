# OpenStack

maoline signs in to Keystone (v3) with ordinary project credentials and
reads Nova and Cinder. It needs no admin rights and changes nothing.

## Credentials

The simplest setup reuses a cloud from `clouds.yaml`:

```toml
[[openstack]]
name = "prod"
cloud = "mycloud"
```

Prefer an application credential with a read-only role (`reader`, where
the cloud has it) made for maoline alone:

```sh
openstack application credential create maoline --role reader
```

```toml
[[openstack]]
name = "prod"
auth_url = "https://keystone.example.com:5000/v3"
application_credential_id = "1c6f…"
application_credential_secret_file = "/run/secrets/maoline-os-secret"
```

Password authentication works too (`username`, `password_file`,
`project_name`, the domain keys). The token is renewed five minutes before
it expires.

## What is read

| API | Call | Becomes |
| --- | --- | --- |
| Nova | `GET /servers/detail` | `instance.new`, `instance.gone`, `instance.state_changed`, `instance.host_changed` |
| Nova | `GET /servers/{id}/os-instance-actions` | `instance.action` |
| Cinder | `GET /volumes/detail` | `volume.attachment_changed` |
| Cinder | `GET /snapshots/detail` | `volume.snapshot_created` |

`servers` limits the watch to some servers; volumes are then those
attached to them. Without it, every server and volume of the project is
watched.

## Instance actions

Nova records an instance action for every operation on a server: who asked
(user and project id), what (`reboot`, `live-migration`, `createImage`, …)
and when. Actions started by an administrator appear in your project's
list too, with the administrator's user and project. maoline rates them:

| Action | Severity |
| --- | --- |
| By a trusted user (`trusted_user_ids`, or maoline's own user) | info |
| From a project other than yours (the operator) | critical |
| Copying, moving, rescuing or rebuilding, by anyone else | critical |
| Anything else, by anyone else | warning |

Your own automation (Terraform, CI) should sign in as users listed in
`trusted_user_ids`, so its actions stay info. Find a user id with
`openstack user show --format value -c id NAME` or in the event details.

## Host moves

Nova's `hostId` is a hash of your project and the compute host. It changes
when a server moves, even if nobody tells you. maoline reports the change
as a warning when a moving action (migration, resize, evacuation, …) was
recorded in the same poll, and as critical when none was.

## Microversions

maoline asks for compute microversion 2.58 (filtering instance actions by
time) and volume 3.41 (the user who made a snapshot). Clouds that are older
than that reject the request; set `compute_microversion = "2.21"` (or
lower) for those. Below 2.21, the actions of deleted servers cannot be
read, and `instance.gone` does not say who deleted the server.

## Policy

Most clouds let project members (and readers) list the instance actions of
their servers. Some providers restrict it. If maoline reports `403` for
`os-instance-actions`, ask the provider: an operator who hides this from
you is an answer in itself.

## Skipping resources

Discovery is the default: without `servers`, every server the credentials can
see is watched, and new ones are picked up on the next poll. Skip
ephemeral ones (build VMs, test servers) by name or tag:

```toml
exclude_names = ["ci-*"]
exclude_tags = ["rworker-kind", "env=test*"]
```

A tag pattern is `key` (the tag is there) or `key=value`; both are globs.
Server tags count as keys without a value, server metadata as `key=value`. Volumes attached only to skipped servers are skipped too. A skipped server is not reported at all, not even when it goes
away.

The instance actions that count as copying or exposing a server
(`createImage`, `createBackup`, `rescue`, ...) are the default of
`sensitive_actions`; set it to your own list (globs) to change them.
