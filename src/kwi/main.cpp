// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// kwi: the kiwaii command line tool, built on the direct-style effio API.
//
//   kwi fetch [curl-style options] URL...   direct-style HTTP/1.1 client
//   kwi serve [options]                     direct-style HTTP/1.1 file server
//
// Both subcommands run inside dojio::effio fibers (no callbacks, no blocking
// network or file I/O on the serving/client fibers).

#include "kwi.hpp"

#include <cstdio>
#include <string>
#include <string_view>
#include <variant>

#include <fmt/format.h>

namespace kwi {

std::string describe_error(const dojio::ErrorCode& error) {
  if (std::holds_alternative<dojio::Cancelled>(error)) {
    return "operation cancelled";
  }
  return std::get<dojio::IoError>(error).message();
}

} // namespace kwi

namespace {

void print_usage() {
  fmt::print("kwi: kiwaii direct-style HTTP/1.1 tool\n\n"
             "usage: kwi <command> [options]\n\n"
             "commands:\n"
             "  fetch   fetch URLs over HTTP/1.1\n"
             "  serve   serve a directory over HTTP/1.1\n\n"
             "run 'kwi <command> --help' for command options\n");
}

} // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    print_usage();
    return 2;
  }
  const std::string_view command = argv[1];
  if (command == "fetch") {
    return kwi::run_fetch(argc - 1, argv + 1);
  }
  if (command == "serve") {
    return kwi::run_serve(argc - 1, argv + 1);
  }
  if (command == "-h" || command == "--help" || command == "help") {
    print_usage();
    return 0;
  }
  fmt::print(stderr, "kwi: unknown command '{}'\n", command);
  print_usage();
  return 2;
}
