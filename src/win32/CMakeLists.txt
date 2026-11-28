cmake_minimum_required(VERSION 3.10)
project(cpp_tunnel_client CXX)

if(NOT WIN32)
    message(FATAL_ERROR "This CMake project builds the native Windows client only.")
endif()

set(CMAKE_CXX_STANDARD 11)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(cpp-tunnel-client
    client_main.cpp
    win_presence.cpp
    win_reverse_udp.cpp
    win_session.cpp
    win_udp_relay.cpp
    win_config.cpp
    ../common/crypto.cpp
    ../common/protocol.cpp
    ../common/config_util.cpp
)

target_include_directories(cpp-tunnel-client PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/..
    ${CMAKE_CURRENT_SOURCE_DIR}/../common
)

target_compile_definitions(cpp-tunnel-client PRIVATE _WIN32_WINNT=0x0600)
target_link_libraries(cpp-tunnel-client PRIVATE ws2_32 bcrypt)

if(MSVC)
    target_compile_options(cpp-tunnel-client PRIVATE /W4 /D_CRT_SECURE_NO_WARNINGS)
else()
    target_compile_options(cpp-tunnel-client PRIVATE -Wall -Wextra)
endif()