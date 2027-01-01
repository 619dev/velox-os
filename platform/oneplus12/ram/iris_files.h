// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
// Integrity check of the generic ramdisk after unpacking. Host pins SHA-256.
static bool iris_files(void) {
    static const struct { const char *path; size_t size; unsigned crc; } expected[] = {
#include "stock_iris.inc"
    };
    _Static_assert(sizeof expected / sizeof *expected == 6, "unexpected Iris set");
    for (size_t i = 0; i < 6; ++i) {
        int fd = open(expected[i].path, O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
        if (fd < 0) return false;
        struct stat st;
        bool ok = !fstat(fd, &st) && st.st_mode == (S_IFREG|0400) && !st.st_uid &&
                  st.st_size == (off_t)expected[i].size;
        unsigned crc = ~0u;
        size_t left = expected[i].size;
        while (ok && left) {
            unsigned char data[4096];
            ssize_t n = read(fd, data, left < sizeof data ? left : sizeof data);
            if (n <= 0) { ok = false; break; }
            left -= n;
            for (ssize_t j = 0; j < n; j++) {
                crc ^= data[j];
                for (int k = 0; k < 8; k++) crc = (crc>>1) ^ ((crc & 1) ? 0xedb88320u : 0);
            }
        }
        if (close(fd) || !ok || ~crc != expected[i].crc) return false;
    }
    return true;
}
