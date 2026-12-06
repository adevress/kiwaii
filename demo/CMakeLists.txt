# demo programs built on the kiwaii static library

add_executable(demo_http_ping_pong)
target_sources(demo_http_ping_pong PRIVATE "http_ping_pong.cpp")
target_link_libraries(demo_http_ping_pong PRIVATE kiwaii ${KIWAII_FMT_TARGET} Threads::Threads ${KIWAII_COMMON_LINK_FLAGS})
target_compile_options(demo_http_ping_pong PRIVATE ${KIWAII_COMMON_FLAGS})

# end-to-end smoke test: a short pipelined ping/pong run must complete every request
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
add_test(NAME demo_http_ping_pong_test COMMAND demo_http_ping_pong --requests 20000 --pipeline 64)
set_tests_properties(demo_http_ping_pong_test PROPERTIES LABELS "demo" TIMEOUT 120)
endif()
