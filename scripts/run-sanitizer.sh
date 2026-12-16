#!/usr/bin/env bash
# Configure, build and run the kiwaii test suite under one sanitizer.
#
# The script is meant to run inside the flake development shell
# (`nix develop .#default`), which provides clang 18, the sanitizer runtimes,
# cmake, ninja, the pkg-config dependencies (a non-LTO dojio, fmt, zlib,
# OpenSSL) and every FetchContent test dependency. It exits non-zero as soon as
# the configure, the build or any test fails, so it can gate CI.
#
# usage: scripts/run-sanitizer.sh <address|undefined>
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: $(basename "$0") <address|undefined>" >&2
  exit 2
fi

sanitizer="$1"
build_type="RelWithDebInfo"
build_dir="build/sanitizer-${sanitizer}"

case "${sanitizer}" in
  address)
    sanitizer_flag="-DKIWAII_SANITIZER_ADDRESS=ON"
    test_env="ASAN_OPTIONS=detect_leaks=1:detect_stack_use_after_return=1:strict_string_checks=1:check_initialization_order=1:strict_init_order=1"
    ;;
  undefined)
    sanitizer_flag="-DKIWAII_SANITIZER_UNDEFINED=ON"
    test_env="UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1"
    ;;
  *)
    echo "unknown sanitizer: ${sanitizer} (expected address or undefined)" >&2
    exit 2
    ;;
esac

if [[ -n "${KIWAII_DOJIO_CLANG_PKG_CONFIG:-}" ]]; then
  export PKG_CONFIG_PATH="${KIWAII_DOJIO_CLANG_PKG_CONFIG}:${PKG_CONFIG_PATH:-}"
fi

cmake -G Ninja -S . -B "$build_dir" \
  -DCMAKE_BUILD_TYPE="$build_type" \
  "$sanitizer_flag" \
  -DKIWAII_LTO_OPT=OFF \
  -DKIWAII_ENABLE_JSON_RPC=ON \
  -DCMAKE_C_COMPILER=clang \
  -DCMAKE_CXX_COMPILER=clang++
cmake --build "$build_dir"

# The kiwaii server tests register a 16 MiB io_uring buffer pool, which needs a
# matching RLIMIT_MEMLOCK. Raise the soft limit when the hard limit allows it
# and, on CI runners where the hard limit is too low for an unprivileged
# process, re-run ctest through `sudo prlimit`. ctest is called by absolute path
# so it is still found after `sudo` resets PATH to its secure_path.
ctest_cmd=(env $test_env "$(command -v ctest)" --test-dir "$build_dir" --output-on-failure)
if ! ulimit -l unlimited 2>/dev/null; then
  if command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
    ctest_cmd=(sudo -n prlimit --memlock=unlimited:unlimited -- "${ctest_cmd[@]}")
  fi
fi
"${ctest_cmd[@]}"
