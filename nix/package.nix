{
  lib,
  stdenv,
  runCommand,
  # crane's library for this nixpkgs (`crane.mkLib pkgs`).
  craneLib,
  installShellFiles,
  cacert,
}:
let
  cargoToml = lib.importTOML ../Cargo.toml;
  inherit (cargoToml.package) version;
  # The package's own version, normalized out of everything the dependency
  # build sees, so a version bump keeps that derivation (and its caches).
  normalizedContents =
    file:
    builtins.replaceStrings
      [ "name = \"maoline\"\nversion = \"${version}\"" ]
      [ "name = \"maoline\"\nversion = \"0.0.0\"" ]
      (builtins.readFile file);
  normalized = file: builtins.toFile (baseNameOf file) (normalizedContents file);
  common = {
    pname = "maoline";
    inherit version src;
    strictDeps = true;
    cargoVendorDir = craneLib.vendorCargoDeps {
      cargoLockContents = normalizedContents ../Cargo.lock;
    };
    cargoExtraArgs = "--locked";
  };
  depsSrc = runCommand "maoline-deps-src" { } ''
    mkdir -p $out/src
    cp ${normalized ../Cargo.toml} $out/Cargo.toml
    cp ${normalized ../Cargo.lock} $out/Cargo.lock
    echo 'fn main() {}' > $out/src/main.rs
  '';
  # The dependencies, built once: source changes and version bumps reuse them.
  deps = craneLib.buildDepsOnly (
    builtins.removeAttrs common [ "src" ]
    // {
      pname = "maoline-deps";
      version = "0";
      dummySrc = depsSrc;
    }
  );
  # Only what the binary is built from, so editing docs, Nix files or CI does
  # not rebuild it.
  src = lib.fileset.toSource {
    root = ./..;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../src
      ../examples/config.toml
      # The dashboard serves the logo (include_str!).
      ../.github/logo.svg
    ];
  };
in
craneLib.buildPackage (
  common
  // {
    cargoArtifacts = deps;
    nativeBuildInputs = [ installShellFiles ];
    # The unit tests run here, reusing the built dependencies.
    doCheck = true;
    # The OIDC tests build HTTP clients, which want a CA bundle; the sandbox
    # has none.
    preCheck = ''
      export SSL_CERT_FILE=${cacert}/etc/ssl/certs/ca-bundle.crt
    '';

    postInstall = lib.optionalString (stdenv.buildPlatform.canExecute stdenv.hostPlatform) ''
      installShellCompletion --cmd maoline \
        --bash <($out/bin/maoline completions bash) \
        --zsh <($out/bin/maoline completions zsh) \
        --fish <($out/bin/maoline completions fish)
      install -Dm644 ${../examples/config.toml} $out/share/maoline/config.example.toml
    '';

    passthru = {
      # CI (ci-workflows nix-build) also pushes the crane dependency build
      # and vendored sources it finds on the package.
      cargoArtifacts = deps;
      inherit (common) cargoVendorDir;
    };

    meta = {
      description = "Watch what your cloud provider does to your VMs (OpenStack, OCI)";
      homepage = "https://github.com/pschmitt/maoline";
      license = lib.licenses.gpl3Only;
      maintainers = [ lib.maintainers.pschmitt ];
      mainProgram = "maoline";
      platforms = lib.platforms.linux;
    };
  }
)
