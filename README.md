<p align="center"><img src=".github/logo.svg" alt="maoline" width="160"></p>

<p align="center">
  <a href="https://github.com/pschmitt/maoline/actions/workflows/test.yaml"><img src="https://github.com/pschmitt/maoline/actions/workflows/test.yaml/badge.svg" alt="test"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-blue" alt="GPL-3.0"></a>
  <a href="https://build.brkn.lol/badge/maoline"><img src="https://build.brkn.lol/badge/maoline.svg" alt="circus"></a>
</p>

<h1 align="center">maoline</h1>

<p align="center">Watch what your cloud provider does to your VMs. Paranoia, as a service.</p>

Your VMs run on someone else's computer. The provider can reboot them,
live-migrate them, snapshot their disks or boot a copy, and you may never
hear about it. maoline polls what OpenStack and Oracle Cloud (OCI) record
about your servers and checks from inside the VM. It reports what you did
not do yourself, through ntfy, a webhook or any command.

It catches a provider that is careless or does things without telling you.
It cannot prove that a determined provider did nothing; see the
[threat model](docs/threat-model.md).

## Features

- **OpenStack instance actions**: every Nova action on your servers, with
  the user and project behind it. Actions from another project (the
  operator) are critical. See [OpenStack](docs/openstack.md).
- **Host moves**: a changed `hostId` (OpenStack) or fault domain (OCI),
  with or without a recorded migration.
- **Disk copies**: new Cinder snapshots and attachments to servers you do
  not watch; OCI backups, image exports and volume clones in the audit log.
- **OCI audit log**: write events in your compartments by principals you
  did not trust, plus instance maintenance events. See [OCI](docs/oci.md).
- **Wasabi buckets**: buckets that vanish, go public, lose versioning or
  object lock, or shrink (a wiped backup), and new IAM users and access
  keys. See [Wasabi](docs/wasabi.md).
- **Guest checks**: from inside the VM, hard resets, a disk booted in
  another VM (a clone or restored snapshot), different hardware after a
  reboot, and wall clock jumps of a paused or migrated VM. See
  [guest checks](docs/guest.md).
- **Trust and maintenance windows**: actions by your own users are info only;
  `maoline maintenance add 2h` marks announced maintenance. See
  [maintenance windows](docs/maintenance-windows.md).
- **Notifications**: ntfy, a JSON webhook or a command, each with its own
  minimum severity. See [notifications](docs/notifications.md).
- **Rules and actions**: per kind, source, resource or severity, change the
  severity, silence, page particular notifiers or run a command (for
  example, hold a host's remote disk unlock). See [rules](docs/rules.md).
- **CLI and TUI**: list, inspect and acknowledge events; the TUI shows
  events, watched resources and maintenance windows. See [usage](docs/usage.md).
- **Web dashboard**: the same in a browser, plus a page per host (facts,
  volumes, moves, its events), with OpenID Connect sign-in
  (PKCE, verified ID tokens, group checks) or a bearer token. See
  [web dashboard](docs/web.md).
- **Nix**: a sandboxed NixOS service, or a Home Manager user service that
  uses your own cloud credentials. See [Nix](docs/nix.md).

## Install

```sh
cargo install --git https://github.com/pschmitt/maoline
```

On NixOS, import the flake's module and set `services.maoline.enable`; see
[Nix](docs/nix.md).

## Quick start

```sh
maoline config example > ~/.config/maoline/config.toml  # then edit it
maoline config check                                     # validate it
maoline check            # first poll: records a baseline, reports nothing
maoline watch            # poll every 5 minutes, notify new events
maoline                  # the TUI
maoline maintenance add 1h -m "kernel upgrade"   # announce your own maintenance
```

Run `maoline watch` as a service; [usage](docs/usage.md) has the details.

## Documentation

| Topic | |
| --- | --- |
| [Threat model](docs/threat-model.md) | What maoline can and cannot detect |
| [Usage](docs/usage.md) | CLI commands, the TUI, running the watcher |
| [Web dashboard](docs/web.md) | the dashboard, OpenID Connect sign-in, its API |
| [Configuration](docs/configuration.md) | Every configuration key |
| [OpenStack](docs/openstack.md) | Credentials, what is watched, microversions |
| [OCI](docs/oci.md) | API keys, IAM policy, compartments, audit noise |
| [Guest checks](docs/guest.md) | Reboots, clones, hardware and clock checks inside the VM |
| [Events](docs/events.md) | Every event kind and its severity |
| [Maintenance windows](docs/maintenance-windows.md) | Announcing maintenance, trusted users |
| [Notifications](docs/notifications.md) | ntfy, webhooks and commands |
| [Rules](docs/rules.md) | Matching events and acting on them |
| [Push](docs/push.md) | Polling a source at once on an OCI notification |
| [Nix](docs/nix.md) | Flake package, NixOS and Home Manager modules |
| [Development](docs/development.md) | Building, testing, layout |
| [Changelog](CHANGELOG.md) | Release notes |

## License

[GPL-3.0-only](LICENSE).
