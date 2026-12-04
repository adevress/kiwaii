# Nix derivation for kiwaii.
#
# kiwaii is built around CMake FetchContent. Dependencies that are already
# packaged in nixpkgs (fmt, doctest, nanobench, tl::expected, cxxopts) are taken
# from the nixpkgs instance passed to this recipe; dojio, which is not packaged
# in nixpkgs, is passed in by the caller (default.nix / flake.nix) after being
# resolved from GitHub. Every source is handed to CMake through the standard
# FETCHCONTENT_SOURCE_DIR_<NAME> overrides, so the sandboxed configure step
# never touches the network.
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
  # dojio source, resolved by the caller (default.nix / flake.nix)
  dojio,
  # dependencies already packaged in nixpkgs: their sources are handed to CMake
  # FetchContent instead of being fetched again
  fmt,
  doctest,
  nanobench,
  tl-expected,
  cxxopts,
  sanitizer ? null,
}:

let
  # exposed through passthru so the dev shell can point CMake at the same
  # read-only sources instead of hitting the network
  fetchContentSources = {
    inherit dojio;
    fmt = fmt.src;
    doctest = doctest.src;
    nanobench = nanobench.src;
    tl_expected = tl-expected.src;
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
  version = "0.1.0";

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
  ];

  cmakeFlags = [
    # both LTO switches are off: dojio is a FetchContent subproject and its
    # own DOJIO_LTO_OPT would otherwise emit LTO objects that are linked
    # without the LTO plugin, producing "undefined reference" failures
    "-DKIWAII_LTO_OPT=OFF"
    "-DDOJIO_LTO_OPT=OFF"
    # the nixpkgs CMake hook passes absolute install dirs, which dojio's and
    # kiwaii's relocatable .pc templates join into a broken `${prefix}//...`;
    # keep them relative so the generated pkg-config files are valid
    "-DCMAKE_INSTALL_LIBDIR=lib"
    "-DCMAKE_INSTALL_INCLUDEDIR=include"
    "-DCMAKE_INSTALL_BINDIR=bin"
    "-DFETCHCONTENT_SOURCE_DIR_DOJIO=${fetchContentSources.dojio}"
    "-DFETCHCONTENT_SOURCE_DIR_CXXOPTS=${fetchContentSources.cxxopts}"
    "-DFETCHCONTENT_SOURCE_DIR_FMT=${fetchContentSources.fmt}"
    "-DFETCHCONTENT_SOURCE_DIR_DOCTEST=${fetchContentSources.doctest}"
    "-DFETCHCONTENT_SOURCE_DIR_NANOBENCH=${fetchContentSources.nanobench}"
    "-DFETCHCONTENT_SOURCE_DIR_TL_EXPECTED=${fetchContentSources.tl_expected}"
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
