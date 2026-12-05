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
 - dojio (the asynchronous io_uring runtime) is pulled with CMake FetchContent. When a
   sibling `../dojio` checkout exists it is reused as the FetchContent source directory,
   so the build also works offline; otherwise the pinned upstream repository is cloned.
   Pass `-DKIWAII_EXTERNAL_DOJII=ON` to skip FetchContent for dojio and resolve it
   through pkg-config instead (`pkg_check_modules(DOJIO IMPORTED_TARGET dojio)`);
   fmt, doctest and nanobench are still fetched with FetchContent.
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
