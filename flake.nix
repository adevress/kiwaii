{
  description = "kiwaii - direct-style asynchronous HTTP/1.1 and DNS toolkit built on dojio effio";

  inputs = {
    # nixos-25.11 provides llvmPackages_18.clang-tools and go-task; the same
    # collection is the default of `nixpkgs` in default.nix
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-25.11";
    # dojio dojio-effects branch, which provides the Effio effect-handler
    # API. Its upstream recipe provides packages.<system>.dojio and
    # packages.<system>.dojio-clang.
    dojio.url = "github:radiostreams/dojio/dojio-effects";
    dojio.inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs =
    { self, nixpkgs, dojio }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];

      forAllSystems =
        function:
        nixpkgs.lib.genAttrs systems (
          system: function system nixpkgs.legacyPackages.${system}
        );

      clangStdenv = pkgs: pkgs.llvmPackages_18.stdenv;
    in
    {
      # full inheritance: every nixpkgs package plus the kiwaii targets
      legacyPackages = forAllSystems (
        system: _pkgs:
        import ./default.nix {
          inherit system nixpkgs;
          dojio = dojio.packages.${system}.dojio;
        }
      );

      # nix build .#kiwaii / .#kiwaii-clang / .#kiwaii-asan / .#kiwaii-ubsan
      packages = forAllSystems (
        system: pkgs:
        let
          dependencies = import ./dependencies.nix {
            inherit system pkgs;
            # pre-built by dojio's own upstream nix recipe
            dojio = dojio.packages.${system}.dojio;
          };
          kiwaii = pkgs.callPackage ./package.nix (builtins.removeAttrs dependencies [ "pkgs" ]);
          # dojio's default package is GCC + LTO: clang cannot link its LTO
          # objects. The upstream flake also ships a clang/LTO-free variant,
          # used by every clang-based kiwaii package.
          kiwaii-clang = kiwaii.override {
            stdenv = clangStdenv pkgs;
            dojio = dojio.packages.${system}.dojio-clang;
          };
        in
        rec {
          inherit kiwaii kiwaii-clang;
          default = kiwaii;

          kiwaii-asan = kiwaii-clang.override { sanitizer = "address"; };
          kiwaii-ubsan = kiwaii-clang.override { sanitizer = "undefined"; };
        }
      );

      # nix develop .#default : the full toolchain, with every FetchContent
      # dependency exported so CMake never needs the network. The clang variant
      # is used as the base because its upstream dojio package has LTO disabled
      # and is therefore linkable by both gcc and clang.
      devShells = forAllSystems (
        system: pkgs:
        let
          kiwaii = self.packages.${system}.kiwaii-clang;
          dojio-gcc = dojio.packages.${system}.dojio;
          dojio-clang = dojio.packages.${system}.dojio-clang;
          exportFetchContent = nixpkgs.lib.concatStringsSep "\n" (
            nixpkgs.lib.mapAttrsToList (
              name: path:
              "export FETCHCONTENT_SOURCE_DIR_${nixpkgs.lib.toUpper name}=${path}"
            ) kiwaii.passthru.fetchContentSources
          );
        in
        {
          default = pkgs.mkShell {
            inputsFrom = [ kiwaii ];
            packages = with pkgs; [
              gcc
              llvmPackages_18.clang-tools
              llvmPackages_18.clang
              git
              cacert
              go-task
            ];
            env = {
              # dojio's effect type tags are header-inline statics: a kiwaii
              # binary must link the dojio build made with the same compiler.
              # The build scripts prepend the matching pkg-config directory.
              KIWAII_DOJIO_GCC_PKG_CONFIG = "${dojio-gcc}/lib/pkgconfig";
              KIWAII_DOJIO_CLANG_PKG_CONFIG = "${dojio-clang}/lib/pkgconfig";
            };
            shellHook = ''
              ${exportFetchContent}
            '';
          };
        }
      );

      checks = forAllSystems (
        system: _pkgs:
        {
          inherit (self.packages.${system})
            kiwaii
            kiwaii-clang
            kiwaii-asan
            kiwaii-ubsan
            ;
        }
      );
    };
}
