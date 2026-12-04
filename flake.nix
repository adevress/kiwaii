{
  description = "kiwaii - asynchronous HTTP/1.1 client and server built on dojio";

  inputs = {
    # nixos-25.11 provides llvmPackages_18.clang-tools and go-task; the same
    # collection is the default of `nixpkgs` in default.nix
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-25.11";
  };

  outputs =
    { self, nixpkgs }:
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
      # nix build .#kiwaii / .#kiwaii-clang / .#kiwaii-asan / .#kiwaii-ubsan
      packages = forAllSystems (
        system: pkgs:
        let
          dependencies = import ./dependencies.nix { inherit system pkgs; };
          kiwaii = pkgs.callPackage ./package.nix (builtins.removeAttrs dependencies [ "pkgs" ]);
          kiwaii-clang = kiwaii.override { stdenv = clangStdenv pkgs; };
        in
        rec {
          inherit kiwaii kiwaii-clang;
          default = kiwaii;

          kiwaii-asan = kiwaii-clang.override { sanitizer = "address"; };
          kiwaii-ubsan = kiwaii-clang.override { sanitizer = "undefined"; };
        }
      );

      # nix develop .#default : the full toolchain, with every FetchContent
      # dependency exported so CMake never needs the network
      devShells = forAllSystems (
        system: pkgs:
        let
          kiwaii = self.packages.${system}.kiwaii;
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
              llvmPackages_18.clang-tools
              llvmPackages_18.clang
              git
              cacert
              go-task
            ];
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
