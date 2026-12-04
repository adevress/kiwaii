# Non-flake entry point for kiwaii.
#
# Returns the union of the nixpkgs package collection resolved by
# `dependencies.nix` with the locally defined `kiwaii` target added on top
# (inheritance), so both `nix-build -A kiwaii` and `nix-build -A <nixpkgs pkg>`
# work:
#
#   nix-build -A kiwaii
#   nix-build -A kiwaii --arg nixpkgs /path/to/nixpkgs
#
# `nixpkgs` is optional: when it is left null, `dependencies.nix` uses its own
# pinned default (the nixos-25.11 collection).
{
  system ? builtins.currentSystem,
  nixpkgs ? null,
}:
let
  dependencies = import ./dependencies.nix (
    if nixpkgs != null then { inherit system nixpkgs; } else { inherit system; }
  );
  pkgs = dependencies.pkgs;
  kiwaii = pkgs.callPackage ./package.nix (builtins.removeAttrs dependencies [ "pkgs" ]);
in
pkgs
// {
  inherit kiwaii;
  default = kiwaii;
}
