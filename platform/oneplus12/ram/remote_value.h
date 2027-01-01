// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include "bound_link.h"

static bool adsp_value(int fd, const char *key, const char *value) {
    int attr = openat(fd, key, O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if (attr < 0) return false;
    char buf[32];
    ssize_t n = read(attr, buf, sizeof buf);
    return !close(attr) && n > 0 && (size_t)n == strlen(value) && !memcmp(buf, value, n);
}
