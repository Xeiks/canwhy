cmake_minimum_required(VERSION 3.25)
project(canwhy LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()
add_compile_options(-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Werror)

option(CANWHY_SANITIZE "Build with AddressSanitizer and UBSan" OFF)
if(CANWHY_SANITIZE)
    add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
endif()

add_library(canwhy_core
    src/address_claims.cpp
    src/analyzer.cpp
    src/bus.cpp
    src/iso_tp.cpp
    src/iso_tp_addresses.cpp
    src/j1939_id.cpp
    src/j1939_transport.cpp
    src/line_reader.cpp
    src/log_line.cpp
    src/text.cpp
    src/trouble_codes.cpp
    src/uds.cpp
    src/uds_names.cpp
)
target_include_directories(canwhy_core PUBLIC src)

enable_testing()
find_package(GTest REQUIRED)
include(GoogleTest)
add_executable(canwhy_tests
    tests/address_claims_test.cpp
    tests/analyzer_test.cpp
    tests/iso_tp_addresses_test.cpp
    tests/iso_tp_test.cpp
    tests/j1939_transport_test.cpp
    tests/line_reader_test.cpp
    tests/log_line_test.cpp
    tests/trouble_codes_test.cpp
    tests/uds_test.cpp
)
target_link_libraries(canwhy_tests PRIVATE canwhy_core GTest::gtest_main)
gtest_discover_tests(canwhy_tests)
