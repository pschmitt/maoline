# Maintenance windows

Not every change is suspicious. maoline has two ways to tell it what is
yours.

## Trusted identities

Actions by trusted identities are rated info:

- OpenStack: `trusted_user_ids`, plus the user maoline signs in as.
- OCI: `trusted_principal_ids` and `trusted_principal_names` (globs), plus
  the API key's user.

List the users your automation runs as: Terraform, CI, the account you use
in the console.

## Maintenance windows

A maintenance window announces maintenance for a while. Events inside it
that match are marked `in_maintenance` (`expected` in logs written by older
versions) and lowered to info, so they are
logged but do not page you.

```sh
maoline maintenance add 2h -m "provider maintenance, ticket 1234"
maoline maintenance add 30m --resource 'web-*' --kind 'instance.*' --kind 'guest.reboot'
maoline maintenance add 1d --source oracle -m "OCI reboot migration"
maoline maintenance list          # list them
maoline maintenance rm 1a2b3c4d   # remove one
```

An event matches when:

- it happened (or was first seen) inside the window,
- its source is `--source`, if given,
- its resource id or name matches `--resource` (a glob), if given,
- its kind matches one of the `--kind` globs, if any.

The old commands `expect`, `expectations` and `unexpect` still work as hidden
aliases for one more release.

In the TUI, `n` on any tab adds one: `2h resource=web-* kind=guest.* reason`.

### Around your own maintenance

Announce your own reboots before you make them, for example in an upgrade
script:

```sh
maoline maintenance add 20m --kind 'guest.*' --kind 'instance.*' -m "kernel upgrade"
systemctl reboot
```

A clean reboot is info anyway; the window also covers the state
changes and actions the provider records around it.
