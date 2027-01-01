// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include "insert_lab.h"
#include "bound_link.h"
#include "stages.h"
#ifdef VELOX_MEASURED_SUPPLIERS
#include "rail_check.h"
#include "rails.h"
#endif

static bool load_stage(const char *const files[], size_t count) {
    for (size_t i = 0; i < count; ++i)
        if (!supplier_fixture() || !isolated() || insert_phy(files[i])) return false;
    return true;
}

#define ELEMENTS(array) (sizeof(array) / sizeof((array)[0]))
static const char *wait_suppliers(void) {
    // No physical board is present. Exercise the stop before any late modules.
    unsigned missing = 0;
    for (unsigned attempt = 0; attempt < 21; ++attempt) {
        missing = 0;
        for (size_t i = 0; i < EARLY_LINKS; ++i) {
            if (!bound_link(&links[i])) {
                ++missing;
                if (attempt == 20) dprintf(1, "WAIT %s\n", links[i].key);
            }
        }
#ifdef VELOX_MEASURED_SUPPLIERS
        int present = rail_count("/sys/class/regulator", usb_rails, ELEMENTS(usb_rails));
        if (present != 0) return "reject unexpected regulator topology";
        if (attempt == 20) dprintf(1, "PHY USB rails %d/%zu bound\n", present, ELEMENTS(usb_rails));
#endif
        if (!missing) return "reject unexpected hardware";
        if (attempt < 20) usleep(50000);
    }
    return missing == EARLY_LINKS && isolated() ? "stopped before charger" : "reject partial binding";
}
