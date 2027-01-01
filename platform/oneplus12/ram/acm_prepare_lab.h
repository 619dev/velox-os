// SPDX-License-Identifier: AGPL-3.0-only
// Exercise the target kernel's ConfigFS and ACM code without binding a UDC.
#pragma once
#ifndef VELOX_BOARD_SUPPLIER_TEST
#error This probe requires the virtual board supplier fixture
#endif

#include "acm_setup.h"
#include "board_udc.h"

static bool acm_cycle(bool cancel) {
    struct acm_setup setup = {0};
    bool ok = virtual_model() && acm_create(&setup) && (cancel || acm_link(&setup));
    return acm_remove(&setup) && ok;
}

static bool prepare_acm_lab(void) {
    if (!virtual_model() || !isolated()) return false;
    const struct link_check *parent = &links[EARLY_LINKS + 1], *core = &links[EARLY_LINKS + 2];
    if (strcmp(parent->key, "controller") || strcmp(core->key, "core") ||
        board_udc("/sys/class/udc", parent, core) != PORT_ABSENT) return false;
    dprintf(1, "ACM controller absent\n");
    if (mount("configfs", "/run", "configfs", MS_NODEV|MS_NOSUID|MS_NOEXEC, NULL)) return false;
    bool cancelled = acm_cycle(true);
    if (cancelled) dprintf(1, "ACM partial setup released\n");
    bool first = cancelled && acm_cycle(false);
    if (first) dprintf(1, "ACM port 0 unbound released\n");
    bool second = first && acm_cycle(false);
    if (second) dprintf(1, "ACM port 0 reused released\n");
    return !umount("/run") && second &&
           board_udc("/sys/class/udc", parent, core) == PORT_ABSENT;
}
