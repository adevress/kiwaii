# Dependency listing.
#
# Owns the default pinned nixpkgs point (the nixos-25.11 collection) and
# provides only the dependencies that the given nixpkgs does not already
# contain, so upstream packages are used whenever possible. Callers can pass
# `nixpkgs` (a nixpkgs source tree) and/or `pkgs` (an already imported package
# set, e.g. from the flake); otherwise the pinned collection is imported.
{
  system ? builtins.currentSystem,
  nixpkgs ? builtins.fetchTarball "https://github.com/NixOS/nixpkgs/archive/refs/heads/nixos-25.11.tar.gz",
  pkgs ? import nixpkgs { inherit system; },
}:
{
  inherit pkgs;

  # dojio is not packaged in nixpkgs: fall back to the last version on GitHub
  dojio =
    if pkgs ? dojio then
      pkgs.dojio
    else
      pkgs.fetchFromGitHub {
        owner = "radiostreams";
        repo = "dojio";
        rev = "af71d1b31d5ac776011ac86de5a2de25b9ee0a5b";
        hash = "sha256-tWZhaM4Yt2OHmBEAJlcNX2ThYuJ9f2iynt2AVZFXzDE=";
      };
}
