## Code style instructions
- Use '//' comment style and '///' for documentations
- Use `pragma once` instead of include guards
- Respect the existing namespace hierarchy
- never use `using namespace` in C++
- Type need to be written in CamelCase
- functions and variable names are in snakecase
- do not use pre-increment and post-increment syntax outside of for loops
- Use fixed-size integer types everywhere (`std::int32_t`, `std::uint64_t`, ...). Platform-dependent
  integer types (`int`, `long`, `unsigned`, `short`, `std::size_t`, ...) are only allowed at C API call
  boundaries (syscalls, POSIX functions, kernel structs, `main`'s signature), with an explicit cast
- Never use `printf`/`fprintf`/`iostream` for output, and use libfmt (`fmt::format`, `fmt::print`) for
  all formatted output and string building; fmt is used in header-only mode inside the library
- For the rest, in C++ use a style similar to the CPP core guidelines

## Compilation instructions
 - dojio (the asynchronous io_uring runtime) is an external dependency resolved
   through pkg-config (`pkg_check_modules(DOJIO REQUIRED IMPORTED_TARGET dojio)`),
   like fmt, zlib and OpenSSL. The flake pins dojio to its latest tagged release
   (0.7.2) and provides it through the development shell and the package
   derivation, so no FetchContent clone of dojio is performed.
   fmt, doctest and nanobench (test/benchmark only) are fetched with FetchContent;
   a sibling `../dojio` checkout's already fetched sources are reused when present.
 - `cmake --install` ships the public headers, the library and `kiwaii.pc`, which
   declares `dojio` as a public requirement and `zlib`/`libssl`/`libcrypto` as
   private ones (resolved by `pkg-config --static`).
 - HTTPS support needs OpenSSL (`find_package(OpenSSL)`); on a Nix system without a dev
   shell the headers/libraries are picked up from the store automatically.
 - Create build directory `mkdir -p build-agent`
 - Run `cd build-agent && cmake -G Ninja ../ && ninja -v`

## Dependency resolution

- Read @misc/PACKAGING_GUIDELINES.md for dependency resolution

## Test instructions
 - Run `ctest -V`

## Formatting instructions
- Run `task format`
