// SPDX-License-Identifier: AGPL-3.0-only
// QEMU-only initramfs for the OTA kernel. No Android init, drivers or disks.
#define _GNU_SOURCE
#include <stdio.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
    if (getpid() != 1) return 1;
    const unsigned long flags = MS_RDONLY | MS_NODEV | MS_NOSUID | MS_NOEXEC;
    int ok = 0;
    if (!mount("sysfs", "/sys", "sysfs", flags, NULL) &&
        !mount("proc", "/proc", "proc", flags, NULL) &&
        !mount("pstore", "/sys/fs/pstore", "pstore", flags, NULL)) {
        pid_t child = fork();
        if (!child) {
            char *env[] = {"PATH=/bin", "LC_ALL=C", NULL};
            execle("/bin/sh", "sh", "/bin/check", (char *)NULL, env);
            _exit(127);
        }
        int status;
        ok = child > 0 && waitpid(child, &status, 0) == child &&
             WIFEXITED(status) && WEXITSTATUS(status) == 0 && !umount("/sys/fs/pstore");
    }
    dprintf(1, "VXREAD %s\n", ok ? "complete" : "failed");
    reboot(RB_POWER_OFF);
    for (;;) pause();
}
