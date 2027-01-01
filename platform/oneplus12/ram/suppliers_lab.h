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
#ifdef VELOX_MEASURED_SUPPLIERS
#include "board_drivers.h"

// The diskless negative control may insert only the measured early set.
static bool load_measured(const char *const files[], size_t count) {
    if (files != early_files || count != ELEMENTS(early_files) || !load_stage(files, count))
        return false;
    if (!same_node(AT_FDCWD, "/sys/bus/platform/drivers/qcom,spmi-sdam/module",
                   "/sys/module/nvmem_qcom_spmi_sdam") ||
        !same_node(AT_FDCWD, "/sys/bus/platform/drivers/msm-eud/module", "/sys/module/eud"))
        return false;
    dprintf(1, "PHY SDAM and EUD registered\n");
    return true;
}

static enum usb_sample never_idle(void) { return USB_REJECT; }

static const char *measured_stop(void) {
    const char *root = "/sys/class/regulator";
    if (board_driver_sequence(root, 21, load_measured, never_idle) != USB_SUPPLIERS_MISSING)
        return "reject unexpected driver stage";
    struct usb_snapshot state = usb_snapshot(root, EARLY_LINKS);
    for (size_t i = 0; i < EARLY_LINKS; ++i)
        if (state.missing & (1u << i)) dprintf(1, "WAIT %s\n", links[i].key);
    dprintf(1, "PHY USB rails %d/%zu bound\n", state.rails, ELEMENTS(usb_rails));
    return state.missing == (1u << EARLY_LINKS) - 1 && state.rails == 0 && isolated()
           ? "stopped before charger" : "reject partial binding";
}
#else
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
        if (!missing) return "reject unexpected hardware";
        if (attempt < 20) usleep(50000);
    }
    return missing == EARLY_LINKS && isolated() ? "stopped before charger" : "reject partial binding";
}
#endif
