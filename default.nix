# Non-flake entry point for kiwaii.
#
# Returns the union of the nixpkgs package collection resolved by
# `dependencies.nix` with the locally defined `kiwaii` target added on top
# (inheritance), so both `nix-build -A kiwaii` and `nix-build -A <nixpkgs pkg>`
# work:
#
#   nix-build -A kiwaii --arg dojio /path/to/dojio-result
#   nix-build -A kiwaii --arg nixpkgs /path/to/nixpkgs --arg dojio /path/to/dojio-result
#
# `nixpkgs` is optional: when it is left null, `dependencies.nix` uses its own
# pinned default (the nixos-25.11 collection). `dojio` is also optional but is
# required to build `kiwaii` unless the selected nixpkgs provides `pkgs.dojio`
# (for example through dojio's flake overlay).
{
  system ? builtins.currentSystem,
  nixpkgs ? null,
  # Pre-built dojio derivation from dojio's upstream nix recipe. It can be
  # omitted when the selected nixpkgs already provides pkgs.dojio (for example
  # after importing dojio's flake as an overlay).
  dojio ? null,
}:
let
  dependencies = import ./dependencies.nix (
    (if nixpkgs != null then { inherit system nixpkgs; } else { inherit system; })
    // (if dojio != null then { inherit dojio; } else { })
  );
  pkgs = dependencies.pkgs;
  kiwaii = pkgs.callPackage ./package.nix (builtins.removeAttrs dependencies [ "pkgs" ]);
in
pkgs
// {
  inherit kiwaii;
  default = kiwaii;
}
