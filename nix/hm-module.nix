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
    enable = lib.mkEnableOption "maoline as a user service, watching your clouds from your own account";

    package = lib.mkOption {
      type = lib.types.package;
      description = "The maoline package.";
    };

    settings = lib.mkOption {
      inherit (settingsFormat) type;
      default = { };
      example = lib.literalExpression ''
        {
          openstack = [
            {
              name = "prod";
              cloud = "mycloud";
            }
          ];
        }
      '';
      description = ''
        The configuration, written to `~/.config/maoline/config.toml`. See
        `docs/configuration.md`. Keep secrets out of it: it lands in the Nix
        store. A user service reads your own `clouds.yaml` and `~/.oci/config`.
      '';
    };

    path = lib.mkOption {
      type = lib.types.listOf lib.types.package;
      default = [ ];
      description = "Packages on the PATH of `command` notifiers.";
    };
  };

  config = lib.mkIf cfg.enable {
    home.packages = [ cfg.package ];
    xdg.configFile."maoline/config.toml".source = configFile;

    systemd.user.services.maoline = {
      Unit = {
        Description = "maoline cloud provider watcher";
        X-Restart-Triggers = [ "${configFile}" ];
      };
      Service = {
        ExecStart = "${lib.getExe cfg.package} watch";
        Restart = "always";
        RestartSec = 30;
        TimeoutStopSec = 20;
        Environment = lib.optional (cfg.path != [ ]) "PATH=${lib.makeBinPath cfg.path}";
      };
      Install.WantedBy = [ "default.target" ];
    };
  };
}
