// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include "bound_link.h"

struct rail_check { const char *node, *provider, *driver, *module; };

// Class indices vary across boots. Match each unique firmware node once.
static int rail_count(const char *root, const struct rail_check *rails, size_t count) {
    DIR *dir = opendir(root);
    if (!dir || !count || count > 31) {
        if (dir) closedir(dir);
        return -1;
    }
    unsigned seen = 0;
    int result = -1;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) {
            if (!errno) result = __builtin_popcount(seen);
            break;
        }
        if (entry->d_name[0] == '.') continue;
        int fd = openat(dirfd(dir), entry->d_name, O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        if (fd < 0) break;
        bool valid = true;
        for (size_t i = 0; i < count; ++i) {
            const struct rail_check *rail = &rails[i];
            if (!same_node(fd, "of_node", rail->node)) continue;
            valid = !(seen & (1u << i)) && same_node(fd, "subsystem", root) &&
                    same_node(fd, "device/of_node", rail->provider) &&
                    same_node(fd, "device/driver", rail->driver) &&
                    same_node(fd, "device/driver/module", rail->module);
            seen |= 1u << i;
            break;
        }
        close(fd);
        if (!valid) break;
    }
    closedir(dir);
    return result;
}
