// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include "bound_link.h"
#include "udc.h"

enum board_port { PORT_INVALID, PORT_ABSENT, PORT_IDLE, PORT_CONFIGURED };

// Check the device behind this exact UDC, not just any matching platform device.
static enum board_port board_udc(const char *root, const struct link_check *parent,
                                 const struct link_check *core) {
    int fd = udc_open_one(root, "a600000.dwc3");
    if (fd == UDC_ABSENT) return PORT_ABSENT;
    if (fd < 0) return PORT_INVALID;
    enum board_port result = PORT_INVALID;
    int child = openat(fd, "device", O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if (child >= 0) {
        int bus = openat(child, "..", O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        if (bus >= 0) {
            if (bound_device(core, child) && bound_device(parent, bus) &&
                udc_value(fd, "maximum_speed", "super-speed\n")) {
                if (udc_state(fd, false)) result = PORT_IDLE;
                else if (udc_state(fd, true)) result = PORT_CONFIGURED;
            }
            close(bus);
        }
        close(child);
    }
    close(fd);
    return result;
}
