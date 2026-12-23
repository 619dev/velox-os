// SPDX-License-Identifier: AGPL-3.0-only
// Minimal initramfs PID 1. Never open block devices or start a shell.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <unistd.h>

static bool exact(const char *name, const char *expected, size_t size) {
    char buf[256];
    int fd = open(name, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    ssize_t n = read(fd, buf, sizeof(buf));
    close(fd);
    return n >= 0 && (size_t)n == size && !memcmp(buf, expected, size);
}

#define PROPERTY(file, value) exact(file, value, sizeof(value))

static bool no_mmc(void) {
    DIR *dir = opendir("block");
    if (!dir) return false;
    bool clean = true;
    errno = 0;
    struct dirent *entry;
    while ((entry = readdir(dir))) {
        if (!strncmp(entry->d_name, "mmcblk", 6)) {
            clean = false;
            break;
        }
    }
    if (errno) clean = false;
    closedir(dir);
    return clean;
}

static const char *probe(const char *mode) {
    if (!no_mmc()) return "reject mmc";
    if (chdir("firmware/devicetree/base")) return "reject missing-dt";
    if (mode && !strcmp(mode, "qemu")) {
        if (!PROPERTY("compatible", "linux,dummy-virt")) return "reject qemu-dt";
        return "qemu ram-init ok";
    }
    if (!mode || strcmp(mode, "pinephone")) return "reject mode";
    if (!PROPERTY("compatible", "pine64,pinephone-1.2\0pine64,pinephone\0allwinner,sun50i-a64"))
        return "reject board";
    if (!PROPERTY("aliases/serial0", "/soc/serial@1c28000") ||
        !PROPERTY("soc/serial@1c28000/status", "okay")) return "reject uart";
    if (!PROPERTY("soc/mmc@1c0f000/status", "disabled") ||
        !PROPERTY("soc/mmc@1c10000/status", "disabled") ||
        !PROPERTY("soc/mmc@1c11000/status", "disabled")) return "reject storage-dt";
    return "pinephone dt-1.2 ram-init ok";
}

#ifndef UNIT_TEST
#include <stdlib.h>
int main(void) {
    if (getpid() != 1) return 1;
    const unsigned long flags = MS_NOSUID | MS_NOEXEC;
    if (!mount("devtmpfs", "/dev", "devtmpfs", flags, NULL)) {
        int fd = open("/dev/console", O_RDWR | O_NOCTTY);
        if (fd >= 0) {
            for (int i = 0; i < 3; i++) dup2(fd, i);
            if (fd > 2) close(fd);
        }
    }
    const char *result = "reject sysfs";
    if (!mount("sysfs", "/sys", "sysfs", flags | MS_RDONLY | MS_NODEV, NULL) && !chdir("/sys"))
        result = probe(getenv("VELOX_PROBE"));
    dprintf(STDOUT_FILENO, "VELOX07 %s\n", result);
    reboot(RB_POWER_OFF);
    for (;;) pause();
}
#endif
