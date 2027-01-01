// SPDX-License-Identifier: AGPL-3.0-only
// Included by phy_lab.h in the dedicated diskless virt fixture only.
#pragma once
#include "suppliers_lab.h"

static const char *staged_lab(bool require_binding) {
    if (!load_stage(early_files, ELEMENTS(early_files))) return "reject early modules";
#ifdef VELOX_ADSP_LAB
#include "adsp_files.h"
    // Never enter the late stage. Two project helpers are already in this set.
    if (!require_binding || !load_stage(adsp_files, ELEMENTS(adsp_files)) ||
        !no_device("/sys/class/remoteproc")) return "reject ADSP isolation";
    return wait_suppliers();
#else
    if (require_binding) return wait_suppliers();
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
#endif
}
#undef ELEMENTS
