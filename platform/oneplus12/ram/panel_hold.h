// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include <stdbool.h>
#include <stdint.h>

// Require a released sample before a new press. A scheduler gap cannot
// count as evidence that the button remained down.
struct panel_hold {
    bool armed, pressed;
    uint64_t start, last;
};

static bool panel_held(struct panel_hold *key, uint64_t ms, bool down) {
    if (ms < key->last || ms-key->last > 200) key->armed = false;
    key->last = ms;
    if (!down) {
        key->pressed = false;
        key->armed = true;
    } else if (key->armed) {
        if (!key->pressed) key->start = ms;
        key->pressed = true;
        if (ms-key->start >= 2000) {
            key->armed = false;
            return true;
        }
    }
    return false;
}
