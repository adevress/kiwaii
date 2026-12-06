# Guidelines for CMake dependency resolution

Definition:
 - "external dependency": Dependency provided by a package manager (e.g Nix) or by the user manually
 - "embedded dependency": Dependency downloaded by the build system or the VCS. It can be `git submodule` or `cmake FetchContent`

## CMake: Decisions about dependency resolution

For any project dependency:
Step#1:  Is the dependency transitive (e.g it appears in the public API) ?
  -> Yes: Resolve as 'external dependency'
  -> No: Go to Step#2

Step#2: Is the dependency only used for internal tests or benchmarks ?
 -> Yes: Resolve as 'embedded dependency'
 -> No: Go to Step#3

Step#3: Is the software requiring the dependency a CLI or a library/module (e.g python module )
 -> Library/Module: Resolve as 'external dependency'
 -> CLI: Go to Step#4

Step#4: Is the dependency a small static or/and header only library or a full framework ?
 -> small/static: Resolve as 'embedded dependency'
 -> framework: Resolve as 'external dependency'


## CMake: Dependency discovery mechanism

For external library dependency resolution:
- Use pkgconfig first if provided by the dependency
- Else, fall back to find_package if a cmake config is provided
- Else fall back to check_include_files / find_library


# Guidelines for Nix packaging

By default, and expected if explicitly specified otherwise, use Nix for your dependency resolution

## Requirements

- Each repo needs to be buildable with and without nix's flake `support`
- Each repo needs to have a target corresponding to its main packages (e.g a `hello` repo has a `.#hello` target)
- The recipe should return the union of the upstream nixpkgs with the locally defined packages added on top (inheritance).


## Nix file structures

- `package.nix`: Build recipe
 - Should contain the recipe to build the software
 - Should not contain versions of any dependency or repo address
 - Should accept all dependencies as lambda parameters

- `dependencies.nix`: Dependency listing
 - Provide the default pinned point for the nixpkgs collection but use the provided nixpkgs if the parameter is passed
 - Provide dependencies *ONLY* if the nixpkgs parameter passed in the lambda does not already contain them.
 

- `default.nix`: entry point for non-flake builds
 - Accept an optional nixpkgs parameter
 - Use `dependencies.nix` for dependency resolutions, pass nixpkgs to it
 - Use `package.nix` for the build recipe. Pass the dependencies to it
 - Provide both the entire package collection of nixpkgs and the target associated to the package

- `flake.nix`: entry point for flake
 - Use definitions done in `dependencies.nix`
 - Use `package.nix` for the build recipe
 - Have the same local targets that `default.nix`
