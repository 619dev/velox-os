// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include <sys/syscall.h>

static int insert_phy(const char *file) {
    int fd = open(file, O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    if (fd < 0) return -1;
    int error = syscall(SYS_finit_module, fd, "", 0) ? errno : 0;
    close(fd);
    dprintf(1, "PHY %s errno=%d\n", file, error);
    return error;
}
