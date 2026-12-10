{
  description = "cloaksh: hybrid Linux shell for AI agents on unkernel-rs";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };
        aarch64MuslCc = pkgs.pkgsCross.aarch64-multiplatform-musl.stdenv.cc;
      in {
        devShells.default = pkgs.mkShell {
          packages = [
            pkgs.rustc
            pkgs.cargo
            pkgs.clippy
            pkgs.rustfmt
            pkgs.gcc
            pkgs.gnumake
            pkgs.ripgrep
          ];
          CROSS_CC = "${aarch64MuslCc}/bin/aarch64-unknown-linux-musl-gcc";
        };
      });
}
