// SPDX-License-Identifier: AGPL-3.0-only
// Verify the peripheral before publishing and before opening a serial endpoint.
#pragma once
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>

static bool udc_value(int dir, const char *attr, const char *expected) {
    int fd = openat(dir, attr, O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    if (fd < 0) return false;
    char buf[64];
    ssize_t n = read(fd, buf, sizeof buf);
    return !close(fd) && n >= 0 && (size_t)n == strlen(expected) &&
           !memcmp(buf, expected, (size_t)n);
}

static bool udc_check(const char *root, const char *name, bool configured) {
    DIR *dir = opendir(root);
    if (!dir) return false;
    int fd = -1;
    bool ok = false;
    for (;;) {
        errno = 0;
        struct dirent *e = readdir(dir);
        if (!e) {
            ok = !errno && fd >= 0;
            break;
        }
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        if (fd >= 0 || strcmp(name, e->d_name)) break;
        fd = openat(dirfd(dir), name, O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        if (fd < 0) break;
    }
    closedir(dir);
    if (ok && configured)
        ok = udc_value(fd, "function", "velox\n") && udc_value(fd, "state", "configured\n") &&
             (udc_value(fd, "current_speed", "high-speed\n") ||
              udc_value(fd, "current_speed", "super-speed\n")) &&
             udc_value(fd, "function", "velox\n");
    else if (ok)
        ok = udc_value(fd, "function", "");
    if (fd >= 0) close(fd);
    return ok;
}
