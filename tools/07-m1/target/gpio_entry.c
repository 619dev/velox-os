// SPDX-License-Identifier: AGPL-3.0-only
// Diskless virt only. Exercise the production evdev path without simulated samples.
#define _GNU_SOURCE
#define VELOX_PANEL_STOP
#include <stdio.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include "bound_link.h"
#include "isolation.h"
#include "driver_guard.h"
#include "panel_key.h"

static int blocked(void) {
    int fd = panel_key_open();
    if (fd < 0) return 0;
    bool down, held = getenv("HELD") != NULL;
    dprintf(1, "VXKEY opened\n");
    if (held) {
        do {
            usleep(10000);
            if (!panel_key_down(fd, &down)) return 1;
        } while (!down);
        dprintf(1, "VXKEY already pressed\n");
    }
    int probe = dup(fd);
    if (probe < 0 || !panel_watch(fd)) return 1;
    dprintf(1, "VXKEY watching\n");
    bool prior = held;
    for (;;) {
        if (!panel_key_down(probe, &down)) return 1;
        if (down != prior) dprintf(1, "VXKEY %s\n", down ? "down" : "up");
        prior = down;
        usleep(10000);
    }
}

int main(void) {
    if (getpid() != 1) return 1;
    if (!mount("sysfs", "/sys", "sysfs", MS_NOSUID|MS_NODEV|MS_NOEXEC|MS_RDONLY, NULL)
        && lab() && isolated() && !mkdir("/run", 0755)
        && !pipe2(panel_stop_pipe, O_CLOEXEC|O_NONBLOCK)) {
        int stage = guarded_until(blocked, 1, 6500, panel_stop_pipe[0]);
        dprintf(1, "VXKEY result %d\n", stage);
    }
    reboot(RB_POWER_OFF);
    for (;;) pause();
}
