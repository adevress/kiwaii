# Dependency listing.
#
# Owns the default pinned nixpkgs point (the nixos-25.11 collection) and
# provides only the dependencies that the given nixpkgs does not already
# contain, so upstream packages are used whenever possible. Callers can pass
# `nixpkgs` (a nixpkgs source tree) and/or `pkgs` (an already imported package
# set, e.g. from the flake); otherwise the pinned collection is imported.
{
  system ? builtins.currentSystem,
  # pinned nixos-25.11 revision, the same one locked by flake.nix
  nixpkgs ? builtins.fetchTarball {
    url = "https://github.com/NixOS/nixpkgs/archive/b6018f87da91d19d0ab4cf979885689b469cdd41.tar.gz";
    sha256 = "sha256-twXPFqFsrrY5r28Zh7Homgcp2gUMBgQ6WDS98Q/3xFI=";
  },
  pkgs ? import nixpkgs { inherit system; },
  # Pre-built dojio derivation. The flake passes the package produced by
  # dojio's upstream recipe; non-flake users can pass it explicitly or import
  # dojio's flake as an overlay so that pkgs.dojio exists. dojio is not part of
  # nixpkgs and is never built from a source checkout here.
  dojio ? null,
}:
{
  inherit pkgs;

  dojio =
    if dojio != null then
      dojio
    else if pkgs ? dojio then
      pkgs.dojio
    else
      throw ''
        dojio is not available in the selected nixpkgs.
        Use the flake, import dojio's flake as an overlay so pkgs.dojio exists,
        or pass the upstream dojio package explicitly (--arg dojio <path>).
      '';
}
