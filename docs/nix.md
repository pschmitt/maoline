# Nix

The flake provides the package, an overlay, a NixOS module and a Home
Manager module.

```sh
nix run github:pschmitt/maoline -- --help
```

## NixOS module

```nix
{
  inputs.maoline.url = "github:pschmitt/maoline";

  outputs = { nixpkgs, maoline, ... }: {
    nixosConfigurations.vm = nixpkgs.lib.nixosSystem {
      modules = [
        maoline.nixosModules.default
        ./configuration.nix
      ];
    };
  };
}
```

```nix
{ config, pkgs, ... }:
{
  services.maoline = {
    enable = true;
    settings = {
      guest = { };
      openstack = [
        {
          name = "prod";
          cloud = "mycloud";
          clouds_yaml = "/run/secrets/clouds.yaml";
        }
      ];
      notify = [
        {
          type = "ntfy";
          url = "https://ntfy.sh/a-long-random-topic";
        }
      ];
    };
    # Packages on the PATH of command notifiers.
    path = [ pkgs.curl ];
  };
}
```

| Option | |
| --- | --- |
| `services.maoline.enable` | Run `maoline watch` as a service |
| `services.maoline.package` | The package (the flake's by default) |
| `services.maoline.settings` | The [configuration](configuration.md), written to `/etc/maoline/config.toml` |
| `services.maoline.path` | Packages for `command` notifiers |

`settings` ends up in the Nix store, which is world-readable: keep secrets
in files (sops-nix, agenix) and point `clouds_yaml`, `config_file`,
`password_file`, `token_file` and the like at them.

The service runs as root, for the SMBIOS UUID and root-owned secret files,
but without capabilities, with a read-only system (`ProtectSystem=strict`)
and its state in `/var/lib/maoline`. The package is in
`environment.systemPackages`, so `sudo maoline` opens the TUI on the
service's state.

## Home Manager module

To watch your clouds from a workstation with your own credentials
(`~/.config/openstack/clouds.yaml`, `~/.oci/config`), run maoline as a user
service instead:

```nix
{
  imports = [ maoline.homeManagerModules.default ];

  services.maoline = {
    enable = true;
    settings.openstack = [
      {
        name = "prod";
        cloud = "mycloud";
      }
    ];
  };
}
```

It has the same options as the NixOS module and writes
`~/.config/maoline/config.toml`; the state is in `~/.local/state/maoline`,
so `maoline` opens the TUI on it without sudo. Guest checks belong in the
NixOS module: they need root.

## Package

`packages.<system>.default` builds with crane: the dependencies are a
separate derivation, so changes to the source or the version reuse them.
The build runs the unit tests and installs shell completions and the
example configuration (`share/maoline/config.example.toml`).

`checks.<system>.module` evaluates the module with every source and
notifier type and validates the configuration file it writes.
