// Copyright (c) 2026, Adrien Devresse and the Kiwaii authors
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#pragma once

/// Umbrella header of the kiwaii library: a direct-style asynchronous HTTP/1.1
/// server and client and a direct-style DNS client/resolver, built entirely on
/// dojio::effio (effect handlers over io_uring, no callbacks, no blocking I/O).

#include <kiwaii/dns/dns.hpp>
#include <kiwaii/fs.hpp>
#include <kiwaii/http/client.hpp>
#include <kiwaii/http/compression.hpp>
#include <kiwaii/http/dispatcher.hpp>
#include <kiwaii/http/escape.hpp>
#include <kiwaii/http/file_server.hpp>
#include <kiwaii/http/headers.hpp>
#include <kiwaii/http/message.hpp>
#include <kiwaii/http/mime.hpp>
#include <kiwaii/http/multipart.hpp>
#include <kiwaii/http/parser.hpp>
#include <kiwaii/http/router.hpp>
#include <kiwaii/http/server.hpp>
#include <kiwaii/http/url.hpp>
#include <kiwaii/json_escape.hpp>
#include <kiwaii/siphash.hpp>
#include <kiwaii/tls/tls.hpp>
#if defined(KIWAII_HAS_JSON_RPC)
#include <kiwaii/jsonrpc/jsonrpc.hpp>
#endif
