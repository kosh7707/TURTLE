cmake_minimum_required(VERSION 3.20)
project(turtle VERSION 1.5.0 LANGUAGES CXX)

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
    message(FATAL_ERROR "TURTLE requires Linux")
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

foreach(role client server)
    add_library(turtle-submission-${role} OBJECT src/role/main.cpp)
    target_include_directories(turtle-submission-${role} PRIVATE src/include src)
    target_compile_options(turtle-submission-${role} PRIVATE -Wall -Wextra -Wpedantic -pthread)
    target_compile_definitions(turtle-submission-${role} PRIVATE TURTLE_SUBMISSION_SERVER=$<STREQUAL:${role},server>)
endforeach()

set(submission_objects "")
foreach(part client server)
    set(object "${CMAKE_CURRENT_BINARY_DIR}/submission-${part}.o")
    add_custom_command(OUTPUT "${object}"
        COMMAND "${CMAKE_COMMAND}" -E copy "$<TARGET_OBJECTS:turtle-submission-${part}>" "${object}"
        DEPENDS turtle-submission-${part} $<TARGET_OBJECTS:turtle-submission-${part}>
        VERBATIM)
    list(APPEND submission_objects "${object}")
endforeach()
add_custom_target(turtle-submission-roles ALL DEPENDS ${submission_objects})

add_executable(turtle-submission-job src/controller/main.cpp src/network/network.cpp)
target_include_directories(turtle-submission-job PRIVATE src)
target_compile_options(turtle-submission-job PRIVATE -Wall -Wextra -Wpedantic)

add_executable(turtle-decompose src/controller/decompose_main.cpp)
target_include_directories(turtle-decompose PRIVATE src)
target_compile_options(turtle-decompose PRIVATE -Wall -Wextra -Wpedantic)

add_executable(turtle-fault-source src/controller/fault_source_main.cpp)
target_compile_options(turtle-fault-source PRIVATE -Wall -Wextra -Wpedantic)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    option(BUILD_TESTING "Build the TURTLE tests" OFF)
    if(BUILD_TESTING)
        if(NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/CMakeLists.txt")
            message(FATAL_ERROR "BUILD_TESTING=ON requires tests/CMakeLists.txt. Use -DBUILD_TESTING=OFF to build without tests.")
        endif()
        include(CTest)
        add_subdirectory(tests)
    endif()
endif()
