// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include <stdbool.h>
#include <unistd.h>

// Only before publishing a gadget. Never retry a busy or invalid controller.
enum usb_sample { USB_REJECT, USB_READY, USB_PENDING };

static inline bool usb_wait_ready(unsigned attempts, enum usb_sample (*sample)(void),
                                  bool (*valid)(void *), void *context) {
    for (unsigned i = 0; i < attempts; i++) {
        if (!valid(context)) return false;
        enum usb_sample state = sample();
        if (state == USB_READY) return valid(context);
        if (state != USB_PENDING || i+1 == attempts) break;
        usleep(50000);
    }
    return false;
}
