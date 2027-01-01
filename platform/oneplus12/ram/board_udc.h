// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include "bound_link.h"
#include "board_role.h"

enum board_port { PORT_INVALID, PORT_ABSENT, PORT_IDLE, PORT_CONFIGURED, PORT_PENDING };

// Check the device behind this exact UDC, not just any matching platform device.
static enum board_port board_udc(const char *root, const char *switches, const char *ports,
                                 const char *ucsi, const struct link_check *parent,
                                 const struct link_check *core, int *peer, bool startup) {
    int fd = udc_open_one(root, "a600000.dwc3");
    if (fd == UDC_ABSENT && startup) return PORT_PENDING;
    if (fd == UDC_ABSENT)
        return board_roles(switches, ports, -1, -1, ucsi, peer) ? PORT_ABSENT : PORT_INVALID;
    if (fd < 0) return PORT_INVALID;
    enum board_port result = PORT_INVALID;
    int child = openat(fd, "device", O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if (child >= 0) {
        int bus = openat(child, "..", O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        if (bus >= 0) {
            if (bound_device(core, child) && bound_device(parent, bus) &&
                udc_value(fd, "maximum_speed", "super-speed\n")) {
                bool pending = false;
                if (startup) {
                    if (udc_state(fd, false) && role_class(switches, child, bus, NULL, NULL, &pending)) {
                        if (pending) result = PORT_PENDING;
                        else if (board_roles(switches, ports, child, bus, ucsi, NULL) && udc_state(fd, false))
                            result = PORT_IDLE;
                    }
                } else if (board_roles(switches, ports, child, bus, ucsi, peer)) {
                    if (udc_state(fd, false)) result = PORT_IDLE;
                    else if (udc_state(fd, true)) result = PORT_CONFIGURED;
                    if (!board_roles(switches, ports, child, bus, ucsi, peer)) result = PORT_INVALID;
                }
            }
            close(bus);
        }
        close(child);
    }
    close(fd);
    return result;
}
