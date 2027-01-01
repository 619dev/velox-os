// SPDX-License-Identifier: AGPL-3.0-only
// A UCSI driver may remain bound after asynchronous PPM initialization failed.
#pragma once
#include "bound_link.h"

enum typec_result { TYPEC_INVALID, TYPEC_EMPTY, TYPEC_BOUND };

static enum typec_result typec_scan(const char *root, const struct link_check *ucsi) {
    DIR *dir = opendir(root);
    if (!dir) return TYPEC_INVALID;
    bool seen = false, ok = false;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) { ok = !errno; break; }
        const char *name = entry->d_name;
        // Exclude partner, cable and alternate mode entries.
        if (strncmp(name, "port", 4) || !name[4] ||
            name[4 + strspn(name+4, "0123456789")]) continue;
        if (!ucsi || seen) break;
        int fd = openat(dirfd(dir), name, O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        if (fd < 0) break;
        int parent = openat(fd, "device", O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        seen = parent >= 0 && same_node(fd, "subsystem", root) &&
               bound_device(ucsi, parent);
        if (parent >= 0) close(parent);
        close(fd);
        if (!seen) break;
    }
    closedir(dir);
    if (!ok) return TYPEC_INVALID;
    return seen ? TYPEC_BOUND : TYPEC_EMPTY;
}
