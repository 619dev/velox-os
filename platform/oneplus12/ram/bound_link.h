// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

struct link_check { const char *key, *driver, *node, *owner; };

static bool same_node(int dir, const char *link, const char *target) {
    struct stat a, b;
    return !fstatat(dir, link, &a, 0) && !stat(target, &b) &&
           S_ISDIR(a.st_mode) && a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}

static bool bound_device(const struct link_check *check, int expected) {
    struct stat target;
    if (expected >= 0 && fstat(expected, &target)) return false;
    DIR *dir = opendir(check->driver);
    if (!dir) return false;
    int fd = dirfd(dir);
    bool ok = false;
    unsigned matches = 0;
    if (*check->owner) {
        if (!same_node(fd, "module", check->owner)) goto done;
    } else {
        struct stat owner;
        if (!fstatat(fd, "module", &owner, AT_SYMLINK_NOFOLLOW) || errno != ENOENT) goto done;
    }
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) { ok = !errno && matches == 1; break; }
        const char *name = entry->d_name;
        if (name[0] == '.' || !strcmp(name, "module") || entry->d_type != DT_LNK) continue;
        int device = openat(fd, name, O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        if (device < 0) break;
        if (same_node(device, "of_node", check->node) &&
            same_node(device, "driver", check->driver)) {
            struct stat actual;
            if (expected >= 0 && (fstat(device, &actual) || actual.st_dev != target.st_dev ||
                                  actual.st_ino != target.st_ino)) {
                close(device);
                break;
            }
            ++matches;
        }
        close(device);
    }
done:
    closedir(dir);
    return ok;
}

static inline bool bound_link(const struct link_check *check) {
    return bound_device(check, -1);
}
