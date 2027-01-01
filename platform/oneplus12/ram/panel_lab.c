// SPDX-License-Identifier: AGPL-3.0-only
// Disposable ARM64 virt only. No physical board, modeset, MMIO or storage.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <signal.h>
#include <sys/wait.h>
#include <time.h>
#include "isolation.h"
#include "bound_link.h"
#include "panel_order.h"
#include "panel_selection.h"

#ifdef EMBED_FRAME
extern bool virtual_receipt(void);
#endif

static bool selection(void) {
    char line[4096];
    if (mount("proc", "/proc", "proc", MS_NODEV|MS_NOSUID|MS_NOEXEC|MS_RDONLY, NULL)) return false;
    FILE *cmd = fopen("/proc/cmdline", "r");
    bool ok = cmd && fgets(line, sizeof(line), cmd) && strchr(line, '\n') &&
              fgetc(cmd) == EOF && !ferror(cmd) && panel_selection(line, PRIMARY_VALUE, SECONDARY_VALUE);
    if (cmd && fclose(cmd)) ok = false;
    return !umount("/proc") && ok;
}

#ifdef CHECK_STOCK_IRIS
// Integrity check of the virtual ramdisk after unpacking. Host pins SHA-256.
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
#endif

static bool load(void) {
    if (!lab() || !isolated()) return false;
#ifdef CHECK_STOCK_IRIS
    if (!iris_files()) {
        dprintf(1, "VXIRIS rejected\n");
        return false;
    }
    dprintf(1, "VXIRIS checked 6\n");
#endif
#ifdef SPLIT_INIT_BYTES
    struct stat external;
    if (lstat("/init", &external) || external.st_mode != (S_IFREG | 0755) ||
        external.st_uid || external.st_gid || external.st_nlink != 1 ||
        external.st_size != SPLIT_INIT_BYTES) {
        dprintf(1, "VXPANEL invalid external init\n");
        return false;
    }
#endif
    const char *mode = getenv("CASE");
    if (!mode) return false;
    if (!selection()) {
        dprintf(1, "VXPANEL invalid selection\n");
        return false;
    }
    bool guarded = false;
#ifdef CHECK_BINDINGS
    guarded = !strcmp(mode, "unbound");
#endif
    if (!guarded && strcmp(mode, "selected") && strcmp(mode, "missing-provider")) return false;
    for (size_t i = 0; i < sizeof(files)/sizeof(files[0]); ++i) {
        if (!strcmp(mode, "missing-provider") && strcmp(files[i], "/panel.ko")) continue;
#ifdef CHECK_BINDINGS
        if (guarded && !strcmp(files[i], "/panel.ko")) {
            for (size_t j = 0; j < sizeof(required)/sizeof(required[0]); ++j) {
                if (!bound_link(&required[j])) {
                    dprintf(1, "VXPANEL unbound %s\n", required[j].key);
                    return false;
                }
            }
        }
#endif
        int fd = open(files[i], O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) return false;
        bool panel = !strcmp(files[i], "/panel.ko");
        int err = syscall(SYS_finit_module, fd, panel ? PANEL_ARGS : "", 0) ? errno : 0;
        dprintf(1, "VXPANEL load %s %d\n", files[i], err);
        if (close(fd) || err || !isolated()) return false;
    }
    const char *drivers[] = {"/sys/bus/platform/drivers/msm_drm",
                             "/sys/bus/platform/drivers/msm-dsi-display"};
    for (size_t i = 0; i < sizeof(drivers)/sizeof(drivers[0]); ++i) {
        struct stat st;
        if (lstat(drivers[i], &st) || !S_ISDIR(st.st_mode)) return false;
        char link[160];
        int len = snprintf(link, sizeof(link), "%s/module", drivers[i]);
        struct stat owner, module;
        if (len < 0 || (size_t)len >= sizeof(link) || stat(link, &owner) ||
            stat("/sys/module/msm_drm", &module) || owner.st_dev != module.st_dev ||
            owner.st_ino != module.st_ino) return false;
        dprintf(1, "VXPANEL registered %s\n", drivers[i]);
    }
    const char *params[] = {"/sys/module/msm_drm/parameters/dsi_display0",
                            "/sys/module/msm_drm/parameters/dsi_display1"};
    const char *values[] = {PRIMARY_VALUE "\n", SECONDARY_VALUE "\n"};
    for (unsigned port = 0; port < 2; ++port) {
        int fd = open(params[port], O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
        if (fd < 0) return false;
        char data[513];
        ssize_t n = read(fd, data, sizeof(data));
        if (close(fd) || n < 0 || (size_t)n != strlen(values[port]) ||
            memcmp(data, values[port], (size_t)n)) return false;
        dprintf(1, "VXPANEL matched port %u\n", port);
    }
    DIR *drm = opendir("/sys/class/drm");
    if (!drm) return false;
    bool empty = false;
    for (;;) {
        errno = 0;
        struct dirent *e = readdir(drm);
        if (!e) { empty = !errno; break; }
        if (numbered(e->d_name, "card")) break;
    }
    if (closedir(drm) || !empty || !isolated()) return false;
#ifdef EMBED_FRAME
    if (!virtual_receipt() || umount("/sys/kernel/debug")) return false;
    dprintf(1, "VXFRAME done\n");
#endif
    return true;
}

// Keep PID 1 runnable even if a module open or probe sleeps indefinitely.
static bool supervised_load(void) {
    struct timespec start, now;
    if (clock_gettime(CLOCK_MONOTONIC, &start)) return false;
    pid_t child = fork();
    if (child < 0) return false;
    if (!child) _exit(load() ? 0 : 1);
    for (;;) {
        if (clock_gettime(CLOCK_MONOTONIC, &now)) break;
        time_t seconds = now.tv_sec - start.tv_sec;
        if (seconds > 10 || (seconds == 10 && now.tv_nsec >= start.tv_nsec)) {
            dprintf(1, "VXPANEL driver timeout\n");
            break;
        }
        int status;
        pid_t done = waitpid(child, &status, WNOHANG);
        if (done == child) return WIFEXITED(status) && !WEXITSTATUS(status);
        if (done < 0 && errno != EINTR) break;
        usleep(20000);
    }
    // A task sleeping uninterruptibly may not reap before poweroff.
    kill(child, SIGKILL);
    return false;
}

int main(void) {
    if (getpid() != 1 || mount("sysfs", "/sys", "sysfs",
            MS_NODEV|MS_NOSUID|MS_NOEXEC|MS_RDONLY, NULL)) return 1;
    bool ok = supervised_load();
    if (umount("/sys")) ok = false;
    dprintf(1, "VXPANEL %s\n", ok ? "no device" : "rejected");
    reboot(RB_POWER_OFF);
    for (;;) pause();
}
