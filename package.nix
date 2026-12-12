# Nix derivation for kiwaii.
#
# Runtime and public dependencies are taken from nixpkgs (zlib, OpenSSL, fmt,
# tl::expected) and linked through pkg-config/CMake. dojio is not part of
# nixpkgs: the caller (default.nix / flake.nix) passes the pre-built derivation
# produced by dojio's own upstream nix recipe, so kiwaii never builds dojio
# from source. Test and benchmark only sources (doctest, nanobench, cxxopts)
# are handed to CMake through the standard FETCHCONTENT_SOURCE_DIR_<NAME>
# overrides, so the sandboxed configure step never touches the network.
#
# The optional `sanitizer` argument selects one of the CMake sanitizer switches
# so the flake can expose address/undefined sanitizer packages (`nix build
# .#kiwaii-asan`).
{
  lib,
  stdenv,
  cmake,
  ninja,
  pkg-config,
  zlib,
  openssl,
  # dojio derivation (the asynchronous io_uring runtime), built by dojio's
  # upstream nix recipe and passed in by the caller.
  dojio,
  # public/runtime dependencies from nixpkgs
  fmt,
  tl-expected,
  # test and benchmark only dependencies: their sources are handed to CMake
  # FetchContent instead of being fetched again
  doctest,
  nanobench,
  cxxopts,
  sanitizer ? null,
}:

let
  # exposed through passthru so the dev shell can point CMake at the same
  # read-only sources instead of hitting the network
  fetchContentSources = {
    doctest = doctest.src;
    nanobench = nanobench.src;
    cxxopts = cxxopts.src;
  };

  sanitizerFlags = {
    address = [ "-DKIWAII_SANITIZER_ADDRESS=ON" ];
    undefined = [ "-DKIWAII_SANITIZER_UNDEFINED=ON" ];
    memory = [ "-DKIWAII_SANITIZER_MEMORY=ON" ];
  };
in
stdenv.mkDerivation (finalAttrs: {
  pname = "kiwaii" + lib.optionalString (sanitizer != null) "-${sanitizer}";
  # single source of truth, shared with CMake (top-level VERSION file)
  version = lib.removeSuffix "\n" (builtins.readFile ./VERSION);

  # keep .git, build/, buildA/, build-agent/, result*, ... out of the store
  src = lib.cleanSourceWith {
    src = ./.;
    filter =
      path: _type:
      let
        base = baseNameOf (toString path);
      in
      base != ".git" && !(lib.hasPrefix "build" base) && !(lib.hasPrefix "result" base);
  };

  nativeBuildInputs = [
    cmake
    ninja
    pkg-config
  ];

  buildInputs = [
    zlib
    openssl
    dojio
    fmt
    tl-expected
  ];

  cmakeFlags = [
    # LTO is disabled to avoid potential toolchain mismatches with the
    # pre-built dojio dependency.
    "-DKIWAII_LTO_OPT=OFF"
    # the nixpkgs CMake hook passes absolute install dirs, which dojio's and
    # kiwaii's relocatable .pc templates join into a broken `${prefix}//...`;
    # keep them relative so the generated pkg-config files are valid
    "-DCMAKE_INSTALL_LIBDIR=lib"
    "-DCMAKE_INSTALL_INCLUDEDIR=include"
    "-DCMAKE_INSTALL_BINDIR=bin"
    "-DFETCHCONTENT_SOURCE_DIR_CXXOPTS=${fetchContentSources.cxxopts}"
    "-DFETCHCONTENT_SOURCE_DIR_DOCTEST=${fetchContentSources.doctest}"
    "-DFETCHCONTENT_SOURCE_DIR_NANOBENCH=${fetchContentSources.nanobench}"
  ]
  ++ lib.optionals (sanitizer != null) sanitizerFlags.${sanitizer};

  # the server tests register a 16 MiB io_uring buffer pool, which needs a
  # matching RLIMIT_MEMLOCK that is not guaranteed inside the build sandbox;
  # `nix build` only builds, the test suite runs through the dev shell in CI
  doCheck = false;

  passthru = { inherit fetchContentSources; };

  meta = with lib; {
    description = "Asynchronous HTTP/1.1 client and server built on dojio";
    homepage = "https://github.com/adevress/kiwaii";
    license = licenses.boost;
    platforms = platforms.linux;
    mainProgram = "kwi";
  };
})
