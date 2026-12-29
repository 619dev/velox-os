// SPDX-License-Identifier: AGPL-3.0-only
// Included by phy_lab.h in the dedicated diskless virt fixture only.
#pragma once
#include "bound_link.h"
#include "stages.h"

static bool load_stage(const char *const files[], size_t count) {
    for (size_t i = 0; i < count; ++i)
        if (!lab() || !isolated() || insert_phy(files[i])) return false;
    return true;
}

#define ELEMENTS(array) (sizeof(array) / sizeof((array)[0]))
static const char *staged_lab(bool require_binding) {
    if (!load_stage(early_files, ELEMENTS(early_files))) return "reject early modules";
    if (require_binding) {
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
    // Separate registration control. No DT from the phone is supplied to QEMU.
    if (!load_stage(late_files, ELEMENTS(late_files))) return "reject late modules";
    for (size_t i = 0; i < ELEMENTS(links); ++i) {
        const struct link_check *check = &links[i];
        int fd = open(check->driver, O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        if (fd < 0 || (*check->owner && !same_node(fd, "module", check->owner)))
            return "reject driver owner";
        close(fd);
        if (bound_link(check)) return "reject unexpected binding";
        dprintf(1, "DRIVER %s registered\n", check->key);
    }
    return isolated() && no_device("/sys/class/udc") ? "staged unbound no-udc" : "reject hardware";
}
#undef ELEMENTS
