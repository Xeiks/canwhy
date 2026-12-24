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

option(CANWHY_FUZZ "Build the fuzz targets, needs Clang" OFF)
if(CANWHY_FUZZ)
    add_compile_options(-fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=all -g)
    add_link_options(-fsanitize=address,undefined)
endif()

add_library(canwhy_core
    src/address_claims.cpp
    src/analyzer.cpp
    src/bus.cpp
    src/cli_options.cpp
    src/iso_tp.cpp
    src/iso_tp_addresses.cpp
    src/j1939_id.cpp
    src/j1939_transport.cpp
    src/line_reader.cpp
    src/log_line.cpp
    src/report.cpp
    src/text.cpp
    src/trouble_codes.cpp
    src/uds.cpp
    src/uds_names.cpp
)
target_include_directories(canwhy_core PUBLIC src)
find_package(nlohmann_json REQUIRED)
target_link_libraries(canwhy_core PUBLIC nlohmann_json::nlohmann_json)

add_executable(canwhy src/main.cpp)
target_link_libraries(canwhy PRIVATE canwhy_core)

if(CANWHY_FUZZ)
    foreach(target log_fuzz frames_fuzz)
        add_executable(${target} fuzz/${target}.cpp)
        target_link_libraries(${target} PRIVATE canwhy_core -fsanitize=fuzzer)
    endforeach()
endif()

enable_testing()
find_package(GTest REQUIRED)
include(GoogleTest)
add_executable(canwhy_tests
    tests/address_claims_test.cpp
    tests/analyzer_test.cpp
    tests/cli_options_test.cpp
    tests/iso_tp_addresses_test.cpp
    tests/iso_tp_test.cpp
    tests/j1939_transport_test.cpp
    tests/line_reader_test.cpp
    tests/log_line_test.cpp
    tests/report_test.cpp
    tests/trouble_codes_test.cpp
    tests/uds_test.cpp
)
if(CMAKE_SYSTEM_NAME STREQUAL Linux)
    target_sources(canwhy_tests PRIVATE tests/kernel_test.cpp tests/vcan.cpp)
endif()
target_link_libraries(canwhy_tests PRIVATE canwhy_core GTest::gtest_main)
gtest_discover_tests(canwhy_tests)

# The binary itself, the way a user runs it.
function(add_cli_test name script)
    add_test(NAME Cli.${name} COMMAND sh -c "${script}" WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}/examples)
    set_tests_properties(Cli.${name} PROPERTIES ENVIRONMENT "CANWHY=$<TARGET_FILE:canwhy>")
endfunction()
add_cli_test(ProblemsHaveTheirOwnExitCode [[$CANWHY diagnostics.log; test $? -eq 1]])
add_cli_test(AHealthyLogEndsWithZero [[head -9 diagnostics.log | $CANWHY -]])
add_cli_test(ExplainsTheExamples
             [[for kind in uds-negative-response isotp-wrong-sequence uds-no-answer-after-pending isotp-no-flow-control
               do $CANWHY diagnostics.log | grep -F "$kind" || exit 1; done
               for kind in j1939-trouble-codes j1939-missing-packet j1939-timeout j1939-aborted j1939-address-conflict
               do $CANWHY truck.log | grep -F "$kind" || exit 1; done]])
add_cli_test(ReadsTheConsoleFormat [[$CANWHY console.txt | grep -F '8 frames, 3 problems, 0 notes']])
add_cli_test(PrintsAJsonObjectPerLine
             [[$CANWHY --json truck.log | python3 -c '
import json, sys
objects = [json.loads(line) for line in sys.stdin]
problems = sum(o.get("severity") == "problem" for o in objects)
assert problems > 0 and objects[-1]["type"] == "summary" and objects[-1]["problems"] == problems']])
add_cli_test(FollowsOtherIdentifiers
             [[printf 'can0 6F1 [4] 03 22 F1 90\ncan0 612 [4] 03 7F 22 31\n' | $CANWHY --isotp 6F1:612 -
               test $? -eq 1]])
add_cli_test(BadUsageFails [[$CANWHY --nonsense; test $? -eq 2]])
add_cli_test(AMissingLogFails [[$CANWHY missing.log; test $? -eq 2]])
add_cli_test(ADirectoryIsNoLog [[$CANWHY . 2>&1 | grep -F 'cannot read']])
add_cli_test(SomethingElseIsNoLog [[$CANWHY ../CMakeLists.txt; test $? -eq 2]])
add_cli_test(JsonSurvivesABrokenInterfaceName
             [[printf '(1.0) \377 7E8#037F2231\n' | $CANWHY --json - | python3 -c '
import json, sys
assert json.loads(sys.stdin.readline())["interface"] == "\ufffd"']])
add_cli_test(TheReadmeShowsTheRealOutput
             [[shown=$(sed -n '/^\$ canwhy examples/,/^```/p' ../README.md | sed '1d;$d')
               test "$shown" = "$($CANWHY diagnostics.log)"]])
