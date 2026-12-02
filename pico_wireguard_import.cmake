if (DEFINED ENV{PICO_WIREGUARD_PATH} AND (NOT PICO_WIREGUARD_PATH))
    set(PICO_WIREGUARD_PATH $ENV{PICO_WIREGUARD_PATH})
    message("Using PICO_WIREGUARD_PATH from environment ('${PICO_WIREGUARD_PATH}')")
endif ()

if (NOT PICO_WIREGUARD_PATH)
    set(PICO_WIREGUARD_PATH "${CMAKE_CURRENT_LIST_DIR}/pi-pico-wireguard-lwip")
endif ()

add_subdirectory(${PICO_WIREGUARD_PATH} ${CMAKE_BINARY_DIR}/lib/pico_wireguard)

