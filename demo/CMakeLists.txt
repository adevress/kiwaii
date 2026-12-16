# demo programs built on the kiwaii static library

add_executable(demo_http_ping_pong)
target_sources(demo_http_ping_pong PRIVATE "http_ping_pong.cpp")
target_link_libraries(demo_http_ping_pong PRIVATE kiwaii ${KIWAII_FMT_TARGET} Threads::Threads ${KIWAII_COMMON_LINK_FLAGS})
target_compile_options(demo_http_ping_pong PRIVATE ${KIWAII_COMMON_FLAGS})

# asynchronous static file server (dojio file I/O, MIME types, directory listing)
add_executable(demo_http_file_server)
target_sources(demo_http_file_server PRIVATE "http_file_server.cpp")
target_link_libraries(demo_http_file_server PRIVATE kiwaii ${KIWAII_FMT_TARGET} cxxopts Threads::Threads ${KIWAII_COMMON_LINK_FLAGS})
target_compile_options(demo_http_file_server PRIVATE ${KIWAII_COMMON_FLAGS})

# HTTP router REST API demo (cats/dogs registry with prefix groups, PUT/POST/GET/HEAD/DELETE)
add_executable(demo_http_router_pets)
target_sources(demo_http_router_pets PRIVATE "http_router_pets.cpp")
target_link_libraries(demo_http_router_pets PRIVATE kiwaii ${KIWAII_FMT_TARGET} Threads::Threads ${KIWAII_COMMON_LINK_FLAGS})
target_compile_options(demo_http_router_pets PRIVATE ${KIWAII_COMMON_FLAGS})

if(KIWAII_ENABLE_JSON_RPC)
# JSON-RPC 2.0 hello world 10K requests client + server demo (two threads)
add_executable(demo_jsonrpc_hello_10k)
target_sources(demo_jsonrpc_hello_10k PRIVATE "jsonrpc_hello_10k.cpp")
target_link_libraries(demo_jsonrpc_hello_10k PRIVATE kiwaii ${KIWAII_FMT_TARGET} Threads::Threads ${KIWAII_COMMON_LINK_FLAGS})
target_compile_options(demo_jsonrpc_hello_10k PRIVATE ${KIWAII_COMMON_FLAGS})

# MCP (Model Context Protocol) hello world server demo over JSON-RPC 2.0 / HTTP
add_executable(demo_mcp_hello_server)
target_sources(demo_mcp_hello_server PRIVATE "mcp_hello_server.cpp")
target_link_libraries(demo_mcp_hello_server PRIVATE kiwaii ${KIWAII_FMT_TARGET} Threads::Threads ${KIWAII_COMMON_LINK_FLAGS})
target_compile_options(demo_mcp_hello_server PRIVATE ${KIWAII_COMMON_FLAGS})
endif()

# end-to-end smoke tests
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
add_test(NAME demo_http_ping_pong_test COMMAND demo_http_ping_pong --requests 20000 --pipeline 512)
set_tests_properties(demo_http_ping_pong_test PROPERTIES LABELS "demo" TIMEOUT 120)
add_test(NAME demo_http_router_pets_test COMMAND demo_http_router_pets --self-test)
set_tests_properties(demo_http_router_pets_test PROPERTIES LABELS "demo" TIMEOUT 60)
if(KIWAII_ENABLE_JSON_RPC)
add_test(NAME demo_jsonrpc_hello_10k_test COMMAND demo_jsonrpc_hello_10k --requests 10000)
set_tests_properties(demo_jsonrpc_hello_10k_test PROPERTIES LABELS "demo" TIMEOUT 120)
add_test(NAME demo_mcp_hello_server_test COMMAND demo_mcp_hello_server --self-test)
set_tests_properties(demo_mcp_hello_server_test PROPERTIES LABELS "demo" TIMEOUT 60)
endif()
endif()
