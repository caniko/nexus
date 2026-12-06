{
  description = "Nexus: modular scientific impact ledger, review portal, and static publisher";

  inputs = {
    harbor-rs.url = "git+https://github.com/caniko/harbor-rs.git?ref=trunk&rev=29073b5141de6244f1d41f567827d87948be91fa";
    nixpkgs.follows = "harbor-rs/nixpkgs";
    rust-overlay.follows = "harbor-rs/rust-overlay";
  };

  outputs = {
    self,
    nixpkgs,
    harbor-rs,
    rust-overlay,
    ...
  }: let
    perSystem = nixpkgs.lib.genAttrs ["x86_64-linux" "aarch64-linux" "aarch64-darwin"] (system: let
      pkgs = import nixpkgs {
        inherit system;
        overlays = [(import rust-overlay)];
      };
      inherit (harbor-rs.lib.mkToolchain {inherit pkgs;}) craneLib rustToolchain;
      cross = harbor-rs.lib.mkCross {inherit pkgs system;};
      src = pkgs.lib.cleanSourceWith {
        src = ./.;
        filter = path: type:
          craneLib.filterCargoSources path type
          || pkgs.lib.hasPrefix "${toString ./schemas}/" "${path}/"
          || pkgs.lib.hasPrefix "${toString ./migrations}/" "${path}/"
          || pkgs.lib.hasPrefix "${toString ./assets}/" "${path}/"
          || path == toString ./docs/deployment.md
          || pkgs.lib.hasInfix "/templates/" "${path}/"
          || pkgs.lib.hasPrefix "${toString ./.}/crates/nexus-review/static/" "${path}/"
          || pkgs.lib.hasInfix "/tests/fixtures/" "${path}/";
      };
      common = {
        inherit src;
        strictDeps = true;
      };
      cargoArtifacts = craneLib.buildDepsOnly (common // {cargoExtraArgs = "--workspace";});
      shared = common // {inherit cargoArtifacts;};
      package = pname: workspacePackage: binary:
        craneLib.buildPackage (shared
          // {
            inherit pname;
            version = "0.1.0";
            cargoExtraArgs = "-p ${workspacePackage} --bin ${binary}";
            doCheck = false;
            meta.mainProgram = binary;
          });
      server = package "nexus-server" "nexus-server" "nexus-server";
      cli = package "nexus-cli" "nexus-cli" "nexus";
      upload = package "nexus-upload" "nexus-cli" "nexus-upload";
    in {
      packages = {
        default = server;
        nexus = cli;
        nexus-server = server;
        nexus-oci = pkgs.dockerTools.buildLayeredImage {
          name = "nexus";
          contents = [server pkgs.cacert pkgs.tzdata];
          config = {
            Entrypoint = ["/bin/nexus-server"];
            Cmd = ["serve" "--listen" "0.0.0.0:8780"];
            ExposedPorts."8780/tcp" = {};
          };
        };
        nexus-upload = upload;
        nexus-cli = cli;
      };
      formatter = import ./nix/treefmt.nix {
        inherit pkgs;
        toolchain = rustToolchain;
      };
      checks =
        {
          default = craneLib.cargoTest (shared
            // {
              cargoExtraArgs = "--workspace";
              # Linux Nix sandboxes can map / to nobody, which reconciliation must reject.
              # The separate native workspace test job runs the workload filesystem tests.
              preCheck = ''
                nexusTestFilters=()
                if [ "$(uname -s)" = Linux ] && [ "$(stat -c %u /)" = 65534 ]; then
                  echo "Sandbox root is unmapped; workload filesystem tests run in the native workspace gate"
                  nexusTestFilters=(--skip workload)
                fi
              '';
              cargoTestExtraArgs = ''-- "''${nexusTestFilters[@]}"'';
            });
          clippy = craneLib.cargoClippy (shared // {cargoClippyExtraArgs = "--workspace --all-targets -- -D warnings";});
          fmt = craneLib.cargoFmt {inherit src;};
        }
        // pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          workload-tokens =
            pkgs.runCommand "nexus-workload-tokens-module-check" {
              passed = import ./nix/tests/workload-tokens.nix self;
            } ''
              test -n "$passed"
              touch "$out"
            '';
        };
      devShells = harbor-rs.lib.mkDevShells {
        inherit pkgs cross craneLib;
        packages = [pkgs.postgresql];
      };
    });
  in {
    packages = builtins.mapAttrs (_: v: v.packages) perSystem;
    checks = builtins.mapAttrs (_: v: v.checks) perSystem;
    formatter = builtins.mapAttrs (_: v: v.formatter) perSystem;
    devShells = builtins.mapAttrs (_: v: v.devShells) perSystem;
    nixosModules = {
      nexus = import ./nix/module.nix self;
      default = self.nixosModules.nexus;
    };
  };
}
