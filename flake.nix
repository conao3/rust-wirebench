{
  description = "wirebench - Miniature real Linux 7.x network and fault-injection lab inside cargo test";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    # nixpkgs-unstable has no x86_64-darwin; 26.05 is the last release branch that ships it.
    nixpkgs-x86_64-darwin.url = "github:NixOS/nixpkgs/nixpkgs-26.05-darwin";
    flake-utils.url = "github:numtide/flake-utils";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      nixpkgs-x86_64-darwin,
      flake-utils,
      rust-overlay,
    }:
    flake-utils.lib.eachSystem [ "x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin" ] (
      system:
      let
        pkgsInput = if system == "x86_64-darwin" then nixpkgs-x86_64-darwin else nixpkgs;
        pkgs = import pkgsInput {
          inherit system;
          overlays = [ (import rust-overlay) ];
        };
        rustToolchain = (pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml).override {
          extensions = [
            "rust-src"
            "clippy"
            "rustfmt"
          ];
          targets = [
            "aarch64-unknown-linux-musl"
          ];
        };
        rustPlatform = pkgs.makeRustPlatform {
          cargo = rustToolchain;
          rustc = rustToolchain;
        };
        commonArgs = {
          version = (pkgs.lib.importTOML ./Cargo.toml).workspace.package.version;
          src = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [
              ./Cargo.toml
              ./Cargo.lock
              ./README.md
              ./crates
            ];
          };
          cargoLock.lockFile = ./Cargo.lock;
        };
        cargo-wirebench = rustPlatform.buildRustPackage (
          commonArgs
          // {
            pname = "cargo-wirebench";
            cargoBuildFlags = [
              "--package"
              "cargo-wirebench"
            ];
            # Unit tests run in `checks.tests`; E2E tests need guest artifacts from the network.
            doCheck = false;
            meta = {
              description = "Cargo subcommand for wirebench network fault-injection labs";
              homepage = "https://github.com/conao3/rust-wirebench";
              license = pkgs.lib.licenses.asl20;
              mainProgram = "cargo-wirebench";
            };
          }
        );
      in
      {
        packages = {
          default = cargo-wirebench;
          inherit cargo-wirebench;
        };

        checks = {
          package = cargo-wirebench;
          tests = rustPlatform.buildRustPackage (
            commonArgs
            // {
              pname = "wirebench-tests";
              buildPhase = ''
                runHook preBuild
                cargo fmt --all -- --check
                cargo clippy --offline --locked --workspace --all-targets -- -D warnings
                runHook postBuild
              '';
              checkPhase = ''
                runHook preCheck
                cargo test --offline --locked --workspace --lib --bins
                runHook postCheck
              '';
              installPhase = "touch $out";
            }
          );
        };

        formatter = pkgs.nixfmt-tree;

        devShells.default = pkgs.mkShell {
          buildInputs = [
            rustToolchain
            pkgs.pkg-config
            pkgs.zig
            pkgs.cargo-zigbuild
          ];
        };
      }
    );
}
