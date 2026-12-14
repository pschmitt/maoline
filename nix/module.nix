{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.maoline;
  settingsFormat = pkgs.formats.toml { };
  configFile = settingsFormat.generate "maoline.toml" cfg.settings;
in
{
  options.services.maoline = {
    enable = lib.mkEnableOption "maoline, a watcher for what your cloud provider does to your VMs";

    package = lib.mkOption {
      type = lib.types.package;
      description = "The maoline package.";
    };

    settings = lib.mkOption {
      inherit (settingsFormat) type;
      default = { };
      example = lib.literalExpression ''
        {
          interval = 300;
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
              url = "https://ntfy.sh/my-topic";
              min_severity = "warning";
            }
          ];
        }
      '';
      description = ''
        The configuration, written to `/etc/maoline/config.toml`. See
        `docs/configuration.md`. Never put secrets here: the file lands in
        the world-readable Nix store. Point the `*_file` keys, `clouds_yaml`
        and `config_file` at secret files instead.
      '';
    };

    path = lib.mkOption {
      type = lib.types.listOf lib.types.package;
      default = [ ];
      example = lib.literalExpression "[ pkgs.curl pkgs.jq ]";
      description = "Packages on the PATH of `command` notifiers.";
    };
  };

  config = lib.mkIf cfg.enable {
    environment.systemPackages = [ cfg.package ];
    environment.etc."maoline/config.toml".source = configFile;

    systemd.services.maoline = {
      description = "maoline cloud provider watcher";
      wantedBy = [ "multi-user.target" ];
      wants = [ "network-online.target" ];
      after = [ "network-online.target" ];
      restartTriggers = [ configFile ];
      inherit (cfg) path;
      environment.MAOLINE_CONFIG = "/etc/maoline/config.toml";
      serviceConfig = {
        ExecStart = "${lib.getExe cfg.package} watch";
        Restart = "always";
        RestartSec = 30;
        # Stopping writes the clean-shutdown marker of the guest checks.
        TimeoutStopSec = 20;
        StateDirectory = "maoline";
        StateDirectoryMode = "0700";
        # Root, for the SMBIOS UUID and root-owned secret files, but without
        # any capability and with a read-only system.
        CapabilityBoundingSet = "";
        AmbientCapabilities = "";
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = "read-only";
        PrivateTmp = true;
        PrivateDevices = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectKernelLogs = true;
        ProtectControlGroups = true;
        ProtectClock = true;
        ProtectHostname = true;
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
          "AF_UNIX"
        ];
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        SystemCallArchitectures = "native";
        SystemCallFilter = [
          "@system-service"
          "~@privileged"
        ];
        UMask = "0077";
      };
    };
  };
}
