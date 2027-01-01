// SPDX-License-Identifier: AGPL-3.0-only
// Opt-in diagnostic PID 1. No dummy controller, UART relay, or Android services.
#pragma once
#if !defined(VELOX_WAFFLE_PROBE) || defined(VELOX_LIVE_UART_TEST) || defined(VELOX_PHY_TEST) || defined(VELOX_ACM_TEST)
#error Board USB entry must be separate from virtual transports
#endif
#include "bound_link.h"
#include "stages.h"
#include "rail_check.h"
#include "rails.h"
#define ELEMENTS(array) (sizeof(array) / sizeof((array)[0]))
#include "board_drivers.h"
#include "driver_guard.h"
#include "board_receipt.h"
#include "acm_setup.h"
#include "insert_lab.h"

static bool board_load(const char *const files[], size_t count) {
    for (size_t i = 0; i < count; ++i)
        if (!isolated() || insert_phy(files[i]) || !isolated()) return false;
    return true;
}

static bool board_publish(const char *run) {
    const unsigned long flags = MS_NOSUID|MS_NOEXEC;
    if (!isolated() || !waffle_idle() ||
        mount("tmpfs", "/run", "tmpfs", flags|MS_NODEV, "size=1m,mode=0700")) return false;
    bool ports = !mkdir("/run/ports", 0700) && !mkdir("/run/cfg", 0700) &&
                 !mount("tmpfs", "/run/ports", "tmpfs", flags, "size=64k,mode=0700");
    bool config = ports && !mount("configfs", "/run/cfg", "configfs", flags|MS_NODEV, NULL);
    bool ok = false;
    struct acm_setup setup = {0};
    if (config && acm_create(&setup) && acm_identify() && acm_tag(&setup, run) && acm_link(&setup)) {
        int gadget = open(ACM_PATH, O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        if (gadget >= 0) {
            ok = board_acm_run(gadget, run);
            if (close(gadget)) ok = false;
        }
    }
    if (!acm_remove(&setup)) ok = false;
    if (config && umount("/run/cfg")) ok = false;
    if (ports && umount("/run/ports")) ok = false;
    if (umount("/run")) ok = false;
    return ok && isolated() && waffle_idle();
}

static int load_board_drivers(void) {
    if (close(log_fd) || !isolated() || waffle_port() != PORT_ABSENT) return -1;
    return board_driver_sequence("/sys/class/regulator", 21, board_load, waffle_startup);
}

static const char *board_usb_boot(void) {
    const char *run = getenv("VELOX_RUN"), *usb = getenv("VELOX_USB");
    const char *request = getenv("VELOX_RETURN");
    // Preserve the unrequested diagnostic baseline, but never restart it as a USB success.
    if (!usb && !request) return "board checks complete";
    if (!live_label(run) || !usb || strcmp(usb, run) || (request && strcmp(request, run)))
        return "reject USB request";
    if (!isolated() || waffle_port() != PORT_ABSENT) return "reject initial USB state";
    int stage = guarded_load(load_board_drivers, USB_IDLE, 30000);
    if (stage == DRIVER_TIMEOUT) return "reject driver timeout";
    if (stage == DRIVER_UNREAPED) return "reject driver cleanup";
    if (stage < 0) return "reject driver worker";
    static const char *const errors[] = {
        "reject early modules", "reject USB suppliers", "reject charger modules",
        "reject switch module", "reject switch binding", "reject DWC3 module",
        "reject DWC3 binding", "reject USB role"
    };
    _Static_assert(ELEMENTS(errors) == USB_IDLE, "missing driver failure marker");
    if (stage != USB_IDLE) return errors[stage];
    if (!board_publish(run)) return "reject USB session";
    dprintf(1, "VELOX07 USB session released\n");
    return "board checks complete";
}
