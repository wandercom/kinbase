{
  description = "Kinbase development environment and package";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { nixpkgs, rust-overlay, ... }:
    let
      systems = [ "aarch64-darwin" "aarch64-linux" "x86_64-linux" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
      workspace = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).workspace.package;
      rustVersion = workspace."rust-version";
      pkgsFor = system: import nixpkgs {
        inherit system;
        overlays = [ rust-overlay.overlays.default ];
      };
      rustToolchainFor = pkgs: pkgs.rust-bin.stable.${rustVersion};
    in
    {
      packages = forAllSystems (system:
        let
          pkgs = pkgsFor system;
          rustToolchain = (rustToolchainFor pkgs).minimal;
          rustPlatform = pkgs.makeRustPlatform {
            cargo = rustToolchain;
            rustc = rustToolchain;
          };
          amendments = pkgs.lib.filterAttrs
            (name: type: type == "regular" && builtins.match "amendment-.*[.]md" name != null)
            (builtins.readDir ./spec);
        in
        {
          default = rustPlatform.buildRustPackage {
            pname = "kinbase";
            version = workspace.version;
            src = pkgs.lib.fileset.toSource {
              root = ./.;
              fileset = pkgs.lib.fileset.unions ([
                ./Cargo.toml
                ./Cargo.lock
                ./crates
                ./docs/amendments.md
                ./docs/index.html
                ./docs/overview.md
                ./docs/repository-url.txt
                ./tools/doc_links.py
              ] ++ pkgs.lib.mapAttrsToList (name: _: ./spec + "/${name}") amendments);
            };
            cargoLock.lockFile = ./Cargo.lock;
            nativeCheckInputs = [ pkgs.git pkgs.python3 ];
          };
        });

      devShells = forAllSystems (system:
        let
          pkgs = pkgsFor system;
        in
        {
          default = pkgs.mkShell {
            packages = [ pkgs.git pkgs.python3 (rustToolchainFor pkgs).default ];
          };
        });
    };
}
