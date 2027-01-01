// SPDX-License-Identifier: AGPL-3.0-only
// ConfigFS setup only. The caller owns controller binding and unbinding.
#pragma once
#ifdef VELOX_BOARD_SUPPLIER_TEST
#define ACM_PATH "/run/usb_gadget/velox"
#elif defined(VELOX_ACM_TEST) || defined(VELOX_BOARD_USB_TEST)
#define ACM_PATH "/run/cfg/usb_gadget/velox"
#else
#error Only virtual fixtures can create an ACM gadget
#endif

static bool acm_absent(const char *path) {
    struct stat st;
    return lstat(path, &st) < 0 && errno == ENOENT;
}

static bool acm_attr(const char *path, const char *expected) {
    int fd = open(path, O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if (fd < 0) return false;
    char buf[16];
    ssize_t n = read(fd, buf, sizeof buf);
    return !close(fd) && n == (ssize_t)strlen(expected) && !memcmp(buf, expected, n);
}

struct acm_setup {
    bool created, function, config, linked;
};

static bool acm_create(struct acm_setup *g) {
    if (!isolated() || !acm_absent("/sys/class/tty/ttyGS0") || mkdir(ACM_PATH, 0700)) return false;
    g->created = true;
    if (!acm_attr(ACM_PATH "/UDC", "\n") || mkdir(ACM_PATH "/functions/acm.usb0", 0700)) return false;
    g->function = true;
    struct stat st;
    return acm_attr(ACM_PATH "/functions/acm.usb0/port_num", "0\n") &&
           !stat("/sys/class/tty/ttyGS0/dev", &st) && S_ISREG(st.st_mode);
}

static bool acm_link(struct acm_setup *g) {
    if (!g->function || mkdir(ACM_PATH "/configs/c.1", 0700)) return false;
    g->config = true;
    if (symlink(ACM_PATH "/functions/acm.usb0", ACM_PATH "/configs/c.1/acm.usb0")) return false;
    g->linked = true;
    return acm_attr(ACM_PATH "/UDC", "\n") && isolated();
}

static bool acm_remove(const struct acm_setup *g) {
    if (!g->created) return true;
    if (!acm_attr(ACM_PATH "/UDC", "\n")) return false;
    bool ok = true;
    if (g->linked && unlink(ACM_PATH "/configs/c.1/acm.usb0")) ok = false;
    if (g->config && rmdir(ACM_PATH "/configs/c.1")) ok = false;
    if (g->function && rmdir(ACM_PATH "/functions/acm.usb0")) ok = false;
    if (rmdir(ACM_PATH)) ok = false;
    return ok && acm_absent(ACM_PATH) && acm_absent("/sys/class/tty/ttyGS0") && isolated();
}
