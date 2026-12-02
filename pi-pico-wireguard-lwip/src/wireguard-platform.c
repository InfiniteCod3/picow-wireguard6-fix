#include "wireguard-platform.h"
#include "hardware/sync.h"
#include "pico/time.h"
#include "pico/rand.h"
#include <pico/types.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include "crypto.h"

static int64_t utc_offset_us = 0;
static bool utc_synced = false;
static uint64_t last_tai_sec = 0;
static uint32_t last_tai_nsec = 0;

uint32_t wireguard_sys_now() {
    absolute_time_t time = get_absolute_time();
    return to_ms_since_boot(time);
}

void wireguard_platform_set_utc_time(uint64_t unix_sec, uint32_t unix_usec) {
    uint64_t utc_us = unix_sec * 1000000ULL + (uint64_t)(unix_usec % 1000000U);
    uint64_t mono_us = to_us_since_boot(get_absolute_time());
    uint32_t irq = save_and_disable_interrupts();
    utc_offset_us = (int64_t)utc_us - (int64_t)mono_us;
    utc_synced = true;
    restore_interrupts(irq);
}

void wireguard_random_bytes(void *bytes, size_t size) {
    uint8_t *out = (uint8_t *)bytes;
    while (size > 0) {
        uint32_t r = get_rand_32();
        size_t chunk = size < sizeof(r) ? size : sizeof(r);
        memcpy(out, &r, chunk);
        out += chunk;
        size -= chunk;
    }
}


void wireguard_tai64n_now(uint8_t *output) {
    uint64_t mono_us = to_us_since_boot(get_absolute_time());
    uint32_t irq = save_and_disable_interrupts();
    uint64_t total_us = mono_us;
    if (utc_synced) {
        int64_t signed_us = (int64_t)mono_us + utc_offset_us;
        total_us = signed_us > 0 ? (uint64_t)signed_us : 0ULL;
    }
    uint64_t seconds = 0x400000000000000aULL + (total_us / 1000000ULL);
    uint32_t nanos = (uint32_t)((total_us % 1000000ULL) * 1000ULL);

    if (seconds < last_tai_sec || (seconds == last_tai_sec && nanos <= last_tai_nsec)) {
        seconds = last_tai_sec;
        nanos = last_tai_nsec + 1U;
        if (nanos >= 1000000000U) {
            seconds++;
            nanos = 0;
        }
    }
    last_tai_sec = seconds;
    last_tai_nsec = nanos;
    restore_interrupts(irq);

    U64TO8_BIG(output + 0, seconds);
    U32TO8_BIG(output + 8, nanos);
}

bool wireguard_is_under_load() {
    return false;
}
