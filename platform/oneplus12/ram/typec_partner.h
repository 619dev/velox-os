// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include <stdio.h>
#include "bound_link.h"

// The class alias and the child of the selected port must identify one partner.
static int typec_partner_open(const char *root, int port, const char *name) {
    char child[64];
    int n = snprintf(child, sizeof child, "%s-partner", name);
    if (n < 1 || (size_t)n >= sizeof child) return -1;
    int fd = openat(port, child, O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if (fd < 0) return -1;
    int base = open(root, O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    struct stat a, b;
    bool ok = base >= 0 && same_node(fd, "subsystem", root) &&
              !fstat(fd, &a) && !fstatat(base, child, &b, 0) &&
              a.st_dev == b.st_dev && a.st_ino == b.st_ino;
    if (base >= 0) close(base);
    if (ok) return fd;
    close(fd);
    return -1;
}
