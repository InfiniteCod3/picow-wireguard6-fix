cmake_minimum_required(VERSION 3.13)

include(pico_sdk_import.cmake)
project(pico_wireguard C CXX ASM)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

add_subdirectory(src/crypto)

add_library(pico_wireguard INTERFACE)

target_sources(pico_wireguard INTERFACE
  ${CMAKE_CURRENT_LIST_DIR}/src/crypto.c
  ${CMAKE_CURRENT_LIST_DIR}/src/wireguard.c
  ${CMAKE_CURRENT_LIST_DIR}/src/wireguardif.c
  ${CMAKE_CURRENT_LIST_DIR}/src/wireguard-platform.c
)

# use μNaCl
target_compile_definitions(pico_wireguard INTERFACE USE_mNaCl)

target_include_directories(pico_wireguard INTERFACE
  ${CMAKE_CURRENT_LIST_DIR}/src
)

target_link_libraries(pico_wireguard INTERFACE
  pico_wireguard_crypto
  pico_stdlib
  pico_rand
  hardware_sync
)

get_property(dirs DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} PROPERTY INCLUDE_DIRECTORIES)
foreach(dir ${dirs})
  message(STATUS "dir='${dir}'")
endforeach()
