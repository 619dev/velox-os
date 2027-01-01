// SPDX-License-Identifier: AGPL-3.0-only
// ConfigFS setup only. The caller owns controller binding and unbinding.
#pragma once
#ifdef VELOX_BOARD_SUPPLIER_TEST
#define ACM_PATH "/run/usb_gadget/velox"
#elif defined(VELOX_ACM_TEST) || defined(VELOX_BOARD_USB_TEST) || defined(VELOX_BOARD_USB_ENTRY)
#define ACM_PATH "/run/cfg/usb_gadget/velox"
#else
#error Requires an explicit USB diagnostic profile
#endif

#ifndef VELOX_BOARD_SUPPLIER_TEST
static bool attribute(const char *path, const char *value) {
    int fd = open(path, O_WRONLY|O_NOFOLLOW);
    if (fd < 0) return false;
    ssize_t written = write(fd, value, strlen(value));
    return !close(fd) && written == (ssize_t)strlen(value);
}

// Lab-only composite gadget IDs, not a production USB identity.
static bool acm_identify(void) {
    return attribute(ACM_PATH "/idVendor", "0x1d6b") &&
           attribute(ACM_PATH "/idProduct", "0x0104");
}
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
    bool created, function, config, linked, strings;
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

#if defined(VELOX_BOARD_USB_ENTRY) || defined(VELOX_BOARD_USB_TEST)
// This identifier lasts one diagnostic boot. Do not use the phone serial.
static bool acm_tag(struct acm_setup *g, const char *run) {
    if (!run || strlen(run) != 32 || strspn(run, "0123456789abcdef") != 32 ||
        mkdir(ACM_PATH "/strings/0x409", 0700)) return false;
    g->strings = true;
    char tag[19];
    return snprintf(tag, sizeof tag, "VX%.16s", run) == 18 &&
           attribute(ACM_PATH "/strings/0x409/manufacturer", "Velox") &&
           attribute(ACM_PATH "/strings/0x409/product", "Velox diagnostic") &&
           attribute(ACM_PATH "/strings/0x409/serialnumber", tag);
}
#endif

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
    if (g->strings && rmdir(ACM_PATH "/strings/0x409")) ok = false;
    if (rmdir(ACM_PATH)) ok = false;
    return ok && acm_absent(ACM_PATH) && acm_absent("/sys/class/tty/ttyGS0") && isolated();
}
