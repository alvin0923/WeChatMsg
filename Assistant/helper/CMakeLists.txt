cmake_minimum_required(VERSION 3.20)
project(wechatmsg_safe_hook_demo LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(demo_target demo_target.cpp)
add_executable(demo_injector demo_injector.cpp)
add_library(probe_demo SHARED probe_demo.cpp)

target_include_directories(demo_target PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_include_directories(demo_injector PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_include_directories(probe_demo PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")

if(MSVC)
    foreach(target demo_target demo_injector probe_demo)
        target_compile_options(${target} PRIVATE /W4 /permissive- /utf-8)
    endforeach()
endif()
