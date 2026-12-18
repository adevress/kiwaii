#!/usr/bin/env bash
# Configure, build, test and benchmark kiwaii with the compiler passed on the
# command line.
#
# The script is meant to run inside the flake development shell
# (`nix develop .#default`), which provides both compilers, cmake, ninja, the
# pkg-config dependencies (dojio, fmt, zlib, OpenSSL) and every FetchContent
# test dependency. It exits non-zero as soon as the configure, the build, a test
# or a benchmark fails, so it can gate CI.
#
# usage: scripts/run-build.sh <cc> <cxx> [build_type]
set -euo pipefail

if [[ $# -lt 2 ]]; then
  echo "usage: $(basename "$0") <cc> <cxx> [build_type]" >&2
  exit 2
fi

cc="$1"
cxx="$2"
build_type="${3:-RelWithDebInfo}"
build_dir="build/ci-${cc}"

# Inside the Nix dev shell both gcc-built and clang-built dojio packages are
# available; dojio's effect type tags require linking the one built with the
# same compiler as kiwaii.
dojio_pc_var="KIWAII_DOJIO_GCC_PKG_CONFIG"
case "$cxx" in
  *clang*) dojio_pc_var="KIWAII_DOJIO_CLANG_PKG_CONFIG" ;;
esac
if [[ -n "${!dojio_pc_var:-}" ]]; then
  export PKG_CONFIG_PATH="${!dojio_pc_var}:${PKG_CONFIG_PATH:-}"
fi

cmake -G Ninja -S . -B "$build_dir" \
  -DCMAKE_BUILD_TYPE="$build_type" \
  -DKIWAII_LTO_OPT=OFF \
  -DKIWAII_ENABLE_JSON_RPC=ON \
  -DCMAKE_C_COMPILER="$cc" \
  -DCMAKE_CXX_COMPILER="$cxx"
cmake --build "$build_dir"

# The kiwaii server tests register a 16 MiB io_uring buffer pool, which needs a
# matching RLIMIT_MEMLOCK. Raise the soft limit when the hard limit allows it
# and, on CI runners where the hard limit is too low for an unprivileged
# process, re-run ctest through `sudo prlimit`. ctest is called by absolute path
# so it is still found after `sudo` resets PATH to its secure_path.
ctest_cmd=("$(command -v ctest)" --test-dir "$build_dir" --output-on-failure)
if ! ulimit -l unlimited 2>/dev/null; then
  if command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
    ctest_cmd=(sudo -n prlimit --memlock=unlimited:unlimited -- "${ctest_cmd[@]}")
  fi
fi
"${ctest_cmd[@]}"

"$build_dir/src/kiwaii_benchmarks"
