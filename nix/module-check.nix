# Evaluates the NixOS module with a configuration that uses every source and
# notifier type, and validates the TOML it writes with the real binary.
{
  nixpkgs,
  system,
  module,
}:
let
  pkgs = nixpkgs.legacyPackages.${system};
  nixos = nixpkgs.lib.nixosSystem {
    inherit system;
    modules = [
      module
      {
        boot.isContainer = true;
        system.stateVersion = "25.11";
        services.maoline = {
          enable = true;
          settings = {
            interval = 120;
            severity."guest.reboot" = "warning";
            guest.metadata = "off";
            openstack = [
              {
                name = "prod";
                cloud = "mycloud";
                trusted_user_ids = [ "0123" ];
              }
            ];
            oci = [
              {
                name = "oracle";
                compartments = [ "ocid1.tenancy.oc1..example" ];
              }
            ];
            notify = [
              {
                type = "ntfy";
                url = "https://ntfy.example.com/topic";
              }
              {
                type = "command";
                command = [
                  "logger"
                  "-t"
                  "maoline"
                ];
                min_severity = "critical";
              }
            ];
          };
        };
      }
    ];
  };
  inherit (nixos.config.services.maoline) package;
  unit = nixos.config.systemd.units."maoline.service".unit;
in
pkgs.runCommand "maoline-module-check" { } ''
  ${pkgs.lib.getExe package} --config ${
    nixos.config.environment.etc."maoline/config.toml".source
  } config check
  grep -q 'ExecStart=.*/bin/maoline watch' ${unit}/maoline.service
  touch $out
''
