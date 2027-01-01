// SPDX-License-Identifier: AGPL-3.0-only
// Include after the measured stages and regulator manifests.
#pragma once
#include "rail_check.h"
#include "usb_startup.h"

_Static_assert(EARLY_LINKS == 15 && ELEMENTS(links) == 18, "unexpected USB topology");
_Static_assert(ELEMENTS(early_files) == 65 && ELEMENTS(late_files) == 12, "unexpected USB modules");
_Static_assert(ELEMENTS(usb_rails) == 7, "unexpected USB regulator count");

struct usb_snapshot { unsigned missing; int rails; };

static struct usb_snapshot usb_snapshot(const char *regulators, size_t required) {
    struct usb_snapshot state = {0, rail_count(regulators, usb_rails, ELEMENTS(usb_rails))};
    for (size_t i = 0; i < required; ++i)
        if (!bound_link(&links[i])) state.missing |= 1u << i;
    return state;
}

static bool usb_wait_bound(const char *regulators, size_t required, unsigned attempts) {
    for (unsigned i = 0; i < attempts; ++i) {
        struct usb_snapshot state = usb_snapshot(regulators, required);
        if (state.rails < 0) return false;
        if (!state.missing && state.rails == (int)ELEMENTS(usb_rails)) return true;
        if (i + 1 < attempts) usleep(50000);
    }
    return false;
}

// The caller supplies the isolation-aware loader and final UDC/role check.
// Do not retry module insertion when binding is delayed or an insertion fails.
enum usb_stage {
    USB_EARLY_FAILED, USB_SUPPLIERS_MISSING, USB_CHARGER_FAILED, USB_SWITCH_FAILED,
    USB_SWITCH_MISSING, USB_DWC3_FAILED, USB_DWC3_MISSING, USB_NOT_IDLE, USB_IDLE
};

static bool usb_bound_now(void *context) {
    const char *root = context;
    return usb_wait_bound(root, ELEMENTS(links), 1);
}

static inline enum usb_stage board_driver_sequence(const char *regulators, unsigned attempts,
        bool (*load)(const char *const [], size_t), enum usb_sample (*sample)(void)) {
    const size_t before_switch = ELEMENTS(late_files) - 2;
    if (!attempts || !load(early_files, ELEMENTS(early_files))) return USB_EARLY_FAILED;
    if (!usb_wait_bound(regulators, EARLY_LINKS, attempts)) return USB_SUPPLIERS_MISSING;
    if (!load(late_files, before_switch)) return USB_CHARGER_FAILED;
    if (!usb_wait_bound(regulators, EARLY_LINKS, attempts)) return USB_SUPPLIERS_MISSING;
    if (!load(late_files + before_switch, 1)) return USB_SWITCH_FAILED;
    if (!usb_wait_bound(regulators, EARLY_LINKS + 1, attempts)) return USB_SWITCH_MISSING;
    if (!load(late_files + before_switch + 1, 1)) return USB_DWC3_FAILED;
    if (!usb_wait_bound(regulators, ELEMENTS(links), attempts)) return USB_DWC3_MISSING;
    return usb_wait_ready(attempts, sample, usb_bound_now, (void *)regulators) ? USB_IDLE : USB_NOT_IDLE;
}
