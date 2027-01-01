// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include <linux/input.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/sysmacros.h>
#include "bound_link.h"
#include "panel_hold.h"

static int panel_stop_pipe[2];

static bool panel_event(dev_t *result) {
    DIR *dir = opendir("/sys/class/input");
    if (!dir) return false;
    bool found = false, ok = false;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) { ok = found && !errno; break; }
        if (!numbered(entry->d_name, "event")) continue;
        int event = openat(dirfd(dir), entry->d_name, O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        if (event < 0) break;
        if (!same_node(event, "device/device/of_node", "/sys/firmware/devicetree/base/soc/gpio_keys")) {
            close(event);
            continue;
        }
        struct stat st;
        bool valid = !found && same_node(event, "device/device/driver", "/sys/bus/platform/drivers/gpio-keys")
            && fstatat(event, "device/device/driver/module", &st, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT;
        char buf[32], path[64];
        int fd = openat(event, "dev", O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
        ssize_t n = fd < 0 ? -1 : read(fd, buf, sizeof buf-1);
        if (fd >= 0 && close(fd)) valid = false;
        unsigned index = 0;
        if (n > 0) buf[n] = 0;
        valid = valid && n > 4 && buf[n-1] == '\n' && !memcmp(buf, "13:", 3) &&
                strspn(buf+3, "0123456789") == (size_t)n-4 && n <= 11 &&
                sscanf(buf, "13:%u", &index) == 1 && index < (1u<<20) &&
                snprintf(path, sizeof path, "/sys/dev/char/13:%u", index) > 0 && same_node(event, ".", path);
        if (close(event) || !valid) break;
        *result = makedev(13, index);
        found = true;
    }
    return !closedir(dir) && ok;
}

static bool panel_key_down(int fd, bool *down) {
    unsigned char state[KEY_CNT/8] = {0};
    if (ioctl(fd, EVIOCGKEY(sizeof state), state) < KEY_VOLUMEDOWN/8+1) return false;
    *down = (state[KEY_VOLUMEDOWN/8] & (1u << (KEY_VOLUMEDOWN%8))) != 0;
    return true;
}

static bool panel_key_valid(int fd, dev_t device) {
    struct stat st;
    dev_t again;
    char phys[64] = {0};
    unsigned char keys[KEY_CNT/8] = {0}, expected[KEY_CNT/8] = {0};
    expected[KEY_VOLUMEDOWN/8] = 1u << (KEY_VOLUMEDOWN%8);
    return !fstat(fd, &st) && S_ISCHR(st.st_mode) && st.st_rdev == device &&
           panel_event(&again) && again == device &&
           ioctl(fd, EVIOCGPHYS(sizeof phys), phys) == sizeof("gpio-keys/input0") &&
           !memcmp(phys, "gpio-keys/input0", sizeof("gpio-keys/input0")) &&
           ioctl(fd, EVIOCGBIT(EV_KEY, sizeof keys), keys) >= KEY_VOLUMEDOWN/8+1 &&
           !memcmp(keys, expected, sizeof keys);
}

static int panel_key_open(void) {
    dev_t dev;
    if (!panel_event(&dev) || mount("tmpfs", "/run", "tmpfs", MS_NOSUID|MS_NOEXEC,
                                   "size=64k,mode=0700")) return -1;
    int fd = -1;
    if (!mknod("/run/stop", S_IFCHR|0400, dev))
        fd = open("/run/stop", O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC);
    if (umount2("/run", MNT_DETACH) || fd < 0 || !panel_key_valid(fd, dev)) {
        if (fd >= 0) close(fd);
        return -1;
    }
    return fd;
}

// Fork before opening the display or inserting msm_drm. Never let the key
// observer inherit a DRM fd. No reads from the event queue, no exclusive grab.
static bool panel_watch(int fd) {
    bool down;
#ifdef SYNTHETIC_PANEL
    bool test = fd == -2;
#else
    bool test = false;
#endif
    if (!test && fd < 0) return false;
    if (!test && !panel_key_down(fd, &down)) { close(fd); return false; }
    pid_t worker = getpid();
    pid_t pid = fork();
    if (pid) return (test || !close(fd)) && pid > 0;
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != worker) _exit(1);
    struct panel_hold hold = {0};
    struct timespec now;
    char request = 'E';
    while (!clock_gettime(CLOCK_MONOTONIC, &now)) {
        if (test) down = hold.armed;
        else if (!panel_key_down(fd, &down)) break;
        if (panel_held(&hold, (uint64_t)now.tv_sec*1000 + now.tv_nsec/1000000, down)) {
            request = 'K';
            break;
        }
        usleep(50000);
    }
    _exit(write(panel_stop_pipe[1], &request, 1) == 1 ? 0 : 1);
}
