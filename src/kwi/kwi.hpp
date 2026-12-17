#pragma once

/// Internal entry points shared across the kwi CLI subcommands.

#include <string>

#include <dojio/result.hpp>

namespace kwi {

/// Human-readable description of a dojio::ErrorCode.
[[nodiscard]] std::string describe_error(const dojio::ErrorCode& error);

/// Runs the `kwi fetch` subcommand.
int run_fetch(int argc, char** argv);

/// Runs the `kwi serve` subcommand.
int run_serve(int argc, char** argv);

} // namespace kwi
