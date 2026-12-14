{
  description = "Watch what your cloud provider does to your VMs (OpenStack, OCI)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    # Builds the dependencies in their own derivation, so CI caches and hosts
    # reuse them instead of recompiling every crate on each change.
    crane.url = "github:ipetkov/crane";
  };

  outputs =
    {
      self,
      nixpkgs,
      flake-utils,
      crane,
    }:
    let
      packageFor = pkgs: pkgs.callPackage ./nix/package.nix { craneLib = crane.mkLib pkgs; };
      eachSystem = flake-utils.lib.eachSystem [ "x86_64-linux" "aarch64-linux" ] (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          maoline = packageFor pkgs;
        in
        {
          packages = {
            default = maoline;
            inherit maoline;
          };

          apps.default = {
            type = "app";
            program = "${maoline}/bin/maoline";
          };

          # The package build runs the unit tests.
          checks = {
            inherit maoline;
            # Evaluates the NixOS module and validates the configuration file
            # it writes with `maoline config check`.
            module = import ./nix/module-check.nix {
              inherit nixpkgs system;
              module = self.nixosModules.default;
            };
          };

          devShells.default = pkgs.mkShell {
            inputsFrom = [ maoline ];
            packages = with pkgs; [
              cargo
              rustc
              clippy
              rustfmt
              cargo-deny
              rust-analyzer
              nixfmt
              statix
              deadnix
            ];
          };

          formatter = pkgs.nixfmt-tree;
        }
      );
    in
    eachSystem
    // {
      overlays.default = final: _prev: { maoline = packageFor final; };

      nixosModules.default =
        { lib, pkgs, ... }:
        {
          imports = [ ./nix/module.nix ];
          services.maoline.package =
            lib.mkDefault
              self.packages.${pkgs.stdenv.hostPlatform.system}.default;
        };

      homeManagerModules.default =
        { lib, pkgs, ... }:
        {
          imports = [ ./nix/hm-module.nix ];
          services.maoline.package =
            lib.mkDefault
              self.packages.${pkgs.stdenv.hostPlatform.system}.default;
        };

      hydraJobs = nixpkgs.lib.genAttrs [ "x86_64-linux" "aarch64-linux" ] (system: {
        packages = self.packages.${system};
        inherit (self.checks.${system}) module;
      });
    };
}
