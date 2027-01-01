// SPDX-License-Identifier: AGPL-3.0-only
// Read-only checks for the measured dual-role topology. No role negotiation.
#pragma once
#include "bound_link.h"
#include "udc.h"

static bool role_owner(int entry, int expected) {
    struct stat a, b;
    return !fstatat(entry, "device", &a, 0) && !fstat(expected, &b) &&
           a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}

// With no controller the virtual board must also have no switches or ports.
static bool role_class(const char *root, int core, int parent, const char *ucsi) {
    DIR *dir = opendir(root);
    if (!dir) return false;
    bool ok = false;
    unsigned seen = 0;
    unsigned expected = core < 0 ? 0 : (ucsi ? 1 : 3);
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) {
            ok = !errno && seen == expected;
            break;
        }
        const char *name = entry->d_name;
        if (name[0] == '.') continue;
        // Type-C partner and cable entries are not ports.
        if (ucsi && (strncmp(name, "port", 4) || !name[4] ||
                     name[4 + strspn(name + 4, "0123456789")])) continue;
        if (!expected) break;
        int fd = openat(dirfd(dir), name, O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        if (fd < 0) break;
        unsigned bit = 0;
        if (same_node(fd, "subsystem", root)) {
            if (ucsi) {
                if (same_node(fd, "device/of_node", ucsi) &&
                    udc_value(fd, "data_role", "host [device]\n") &&
                    udc_value(fd, "power_role", "source [sink]\n")) bit = 1;
            } else if (role_owner(fd, parent)) {
                if (udc_value(fd, "role", "device\n")) bit = 1;
            } else if (role_owner(fd, core)) {
                struct stat st;
                if (fstatat(fd, "role", &st, AT_SYMLINK_NOFOLLOW) && errno == ENOENT) bit = 2;
            }
        }
        close(fd);
        if (!bit || (seen & bit)) break;
        seen |= bit;
    }
    closedir(dir);
    return ok;
}

static bool board_roles(const char *switches, const char *ports, int core, int parent,
                        const char *ucsi) {
    return ucsi && role_class(switches, core, parent, NULL) &&
           role_class(ports, core, parent, ucsi);
}
