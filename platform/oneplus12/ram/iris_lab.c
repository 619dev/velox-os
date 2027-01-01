// SPDX-License-Identifier: AGPL-3.0-only
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include "isolation.h"

int main(void) {
    if (getpid() != 1 || mount("sysfs", "/sys", "sysfs",
          MS_NODEV|MS_NOSUID|MS_NOEXEC|MS_RDONLY, NULL) || !lab() || !isolated()) return 1;
    int fd = open("/iris_probe.ko", O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if (fd < 0) return 1;
    int status = syscall(SYS_finit_module, fd, "", 0) ? errno : 0;
    if (close(fd) || !isolated() || umount("/sys")) return 1;
    dprintf(1, "VXIRIS result %d\n", status);
    reboot(RB_POWER_OFF);
    for (;;) pause();
}
