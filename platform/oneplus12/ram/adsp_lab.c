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
#include "insert_lab.h"

int main(void) {
    if (getpid() != 1 || mount("sysfs", "/sys", "sysfs",
          MS_NODEV|MS_NOSUID|MS_NOEXEC|MS_RDONLY, NULL) || !lab() || !isolated()) return 1;
    static const char *const drivers[] = {
        "gh_arm_drv", "gh_dbl", "gh_msgq", "gh_rm_drv", "qcom-scm", "mdt_loader"
    };
    for (size_t i = 0; i < sizeof drivers / sizeof drivers[0]; ++i) {
        char path[96];
        snprintf(path, sizeof path, "/lib/modules/%s.ko", drivers[i]);
        if (!isolated() || insert_phy(path)) return 1;
    }
    int status = insert_phy("/adsp_probe.ko");
    if (status < 0 || !isolated() || umount("/sys")) return 1;
    dprintf(1, "VXMDT result %d\n", status);
    reboot(RB_POWER_OFF);
    for (;;) pause();
}
