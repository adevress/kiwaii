function(kiwaii_add_library target_name)
    set(options)
    set(oneValueArgs)
    set(multiValueArgs SOURCES HEADERS PUBLIC_LIBS PRIVATE_LIBS)
    cmake_parse_arguments(LIB "${options}" "${oneValueArgs}" "${multiValueArgs}" ${ARGN})

    # the library is always built as a static library, like dojio
    add_library(${target_name} STATIC)
    target_sources(${target_name} PRIVATE ${LIB_SOURCES} ${LIB_HEADERS})

    target_include_directories(${target_name}
        PUBLIC
            $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>
            $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
    )

    # dojio and tl::expected are public dependencies: the public kiwaii headers
    # use dojio types (RingEngine, Result, FileDescriptor, Ipv4Endpoint,
    # RegisteredBuffer) and <tl/expected.hpp>. fmt is used by the implementation
    # only; zlib backs the content codings.
    target_link_libraries(${target_name} PUBLIC ${KIWAII_DOJIO_TARGET} ${KIWAII_TL_EXPECTED_TARGET} ${LIB_PUBLIC_LIBS} ${KIWAII_COMMON_LINK_FLAGS})
    target_link_libraries(${target_name} PRIVATE ${KIWAII_FMT_TARGET} ${KIWAII_ZLIB_TARGET} ${KIWAII_OPENSSL_TARGET} ${LIB_PRIVATE_LIBS})

    target_compile_options(${target_name} PRIVATE ${KIWAII_COMMON_FLAGS})
endfunction()

function(kiwaii_add_test target_name)
    set(options)
    set(oneValueArgs)
    set(multiValueArgs SOURCES LIBS DEFINITIONS)
    cmake_parse_arguments(TEST "${options}" "${oneValueArgs}" "${multiValueArgs}" ${ARGN})

    add_executable(${target_name})
    target_sources(${target_name} PRIVATE ${TEST_SOURCES})
    # the unit tests also exercise non-installed internal headers (src/ is not
    # part of the public include path)
    target_include_directories(${target_name} PRIVATE ${PROJECT_SOURCE_DIR}/src)
    target_link_libraries(${target_name} PUBLIC doctest ${TEST_LIBS} Threads::Threads ${KIWAII_COMMON_LINK_FLAGS})
    target_compile_options(${target_name} PRIVATE ${KIWAII_COMMON_FLAGS})
    target_compile_definitions(${target_name} PRIVATE ${TEST_DEFINITIONS})
    add_test(NAME ${target_name}_exe COMMAND ${target_name})
endfunction()

function(kiwaii_add_bench target_name)
    set(options)
    set(oneValueArgs)
    set(multiValueArgs SOURCES LIBS)
    cmake_parse_arguments(BENCH "${options}" "${oneValueArgs}" "${multiValueArgs}" ${ARGN})

    add_executable(${target_name})
    target_sources(${target_name} PRIVATE ${BENCH_SOURCES})
    target_link_libraries(${target_name} PRIVATE nanobench::nanobench ${BENCH_LIBS} Threads::Threads ${KIWAII_COMMON_LINK_FLAGS})
    target_compile_options(${target_name} PRIVATE ${KIWAII_COMMON_FLAGS})
endfunction()

set(KIWAII_LIB_SOURCES
    "kiwaii/http/headers.cpp"
    "kiwaii/http/message.cpp"
    "kiwaii/http/mime.cpp"
    "kiwaii/http/url.cpp"
    "kiwaii/http/parser.cpp"
    "kiwaii/http/compression.cpp"
    "kiwaii/http/escape.cpp"
    "kiwaii/http/multipart.cpp"
    "kiwaii/http/server.cpp"
    "kiwaii/http/client.cpp"
    "kiwaii/http/router.cpp"
    "kiwaii/http/file_server.cpp"
    "kiwaii/fs.cpp"
    "kiwaii/json_escape.cpp"
    "kiwaii/tls/tls.cpp"
    "kiwaii/dns/name.cpp"
    "kiwaii/dns/message.cpp"
    "kiwaii/dns/resolv_conf.cpp"
    "kiwaii/dns/client.cpp"
    "kiwaii/dns/resolver.cpp"
)
set(KIWAII_LIB_PRIVATE_LIBS "")
if(KIWAII_ENABLE_JSON_RPC)
    list(APPEND KIWAII_LIB_SOURCES "kiwaii/jsonrpc/jsonrpc.cpp")
    list(APPEND KIWAII_LIB_PRIVATE_LIBS ${KIWAII_NLOHMANN_JSON_TARGET})
endif()

# kiwaii static library: asynchronous HTTP/1.1 server and client, plus an
# asynchronous DNS resolver (and optional JSON-RPC 2.0), all on top of dojio.
kiwaii_add_library(kiwaii
    SOURCES ${KIWAII_LIB_SOURCES}
    PRIVATE_LIBS ${KIWAII_LIB_PRIVATE_LIBS}
)
if(KIWAII_ENABLE_JSON_RPC)
    target_compile_definitions(kiwaii PUBLIC KIWAII_HAS_JSON_RPC=1)
endif()

set(KIWAII_TEST_SOURCES
    "tests/entry_point_unit_test.cpp"
    "tests/test_siphash.cpp"
    "tests/test_headers.cpp"
    "tests/test_message.cpp"
    "tests/test_mime.cpp"
    "tests/test_url.cpp"
    "tests/test_fs.cpp"
    "tests/test_parser.cpp"
    "tests/test_response_parser.cpp"
    "tests/test_compression.cpp"
    "tests/test_escape.cpp"
    "tests/test_multipart.cpp"
    "tests/test_server.cpp"
    "tests/test_client.cpp"
    "tests/test_dispatcher.cpp"
    "tests/test_operations.cpp"
    "tests/test_tls.cpp"
    "tests/test_dns_name.cpp"
    "tests/test_dns_message.cpp"
    "tests/test_dns_resolver.cpp"
    "tests/test_security.cpp"
)
if(KIWAII_ENABLE_JSON_RPC)
    list(APPEND KIWAII_TEST_SOURCES "tests/test_jsonrpc.cpp")
endif()

# unit + integration tests (doctest) — public API only
kiwaii_add_test(kiwaii_unit_tests
    SOURCES ${KIWAII_TEST_SOURCES}
    LIBS kiwaii ${KIWAII_FMT_TARGET} ${KIWAII_OPENSSL_TARGET}
)

# benchmarks (nanobench)
kiwaii_add_bench(kiwaii_benchmarks
    SOURCES "benches/bench_kiwaii.cpp"
    LIBS kiwaii ${KIWAII_FMT_TARGET}
)

# the kwi command line tool: fetch (HTTP client) and serve (HTTP server) plus
# the DNS resolution used by fetch
add_executable(kwi)
target_sources(kwi PRIVATE "kwi/main.cpp" "kwi/fetch.cpp" "kwi/serve.cpp")
target_link_libraries(kwi PRIVATE kiwaii ${KIWAII_FMT_TARGET} cxxopts Threads::Threads ${KIWAII_COMMON_LINK_FLAGS})
target_compile_options(kwi PRIVATE ${KIWAII_COMMON_FLAGS})
