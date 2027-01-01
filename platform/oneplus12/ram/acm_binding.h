// SPDX-License-Identifier: AGPL-3.0-only
// The caller creates one private ConfigFS gadget, links ACM, and owns teardown.
#pragma once
#include "udc.h"
#include <stdio.h>
#include <sys/stat.h>
#include <sys/types.h>
#ifdef __linux__
#include <sys/sysmacros.h>
#endif
#include <termios.h>

struct acm_binding {
    int gadget;
    const char *controller; // ConfigFS readback including newline
    bool (*idle)(void);
    bool (*configured)(void);
};

static bool acm_function(int gadget) {
    struct stat function, linked;
    return udc_value(gadget, "functions/acm.usb0/port_num", "0\n") &&
           !fstatat(gadget, "functions/acm.usb0", &function, AT_SYMLINK_NOFOLLOW) &&
           S_ISDIR(function.st_mode) &&
           !fstatat(gadget, "configs/c.1/acm.usb0", &linked, 0) &&
           function.st_dev == linked.st_dev && function.st_ino == linked.st_ino;
}

static bool acm_select(int gadget, const char *value) {
    int fd = openat(gadget, "UDC", O_WRONLY|O_NOFOLLOW|O_CLOEXEC|O_TRUNC);
    if (fd < 0) return false;
    ssize_t n = write(fd, value, strlen(value));
    return !close(fd) && n == (ssize_t)strlen(value);
}

static bool acm_online(const struct acm_binding *b) {
    return udc_value(b->gadget, "UDC", b->controller) && acm_function(b->gadget) &&
           b->configured();
}

// Never clear an existing binding or a controller substituted during the session.
static bool acm_release(const struct acm_binding *b) {
    return udc_value(b->gadget, "UDC", b->controller) && acm_select(b->gadget, "\n") &&
           udc_value(b->gadget, "UDC", "\n") && b->idle();
}

static bool acm_bind(const struct acm_binding *b) {
    if (!acm_function(b->gadget) || !b->idle() || !udc_value(b->gadget, "UDC", "\n") ||
        !acm_select(b->gadget, b->controller)) return false;
    for (int i = 0; i < 200; ++i) {
        if (!udc_value(b->gadget, "UDC", b->controller)) break;
        if (acm_online(b)) return true;
        usleep(20000);
    }
    acm_release(b);
    return false;
}

static bool acm_endpoint(const struct acm_binding *b, int device, const char *tty_root) {
    struct stat st;
    int flags = fcntl(device, F_GETFL);
    if (flags < 0 || (flags & (O_ACCMODE|O_NONBLOCK)) != (O_RDWR|O_NONBLOCK) ||
        fstat(device, &st) || !S_ISCHR(st.st_mode) || !isatty(device)) return false;
    char number[32];
    snprintf(number, sizeof number, "%u:%u\n", (unsigned)major(st.st_rdev), (unsigned)minor(st.st_rdev));
    int dir = open(tty_root, O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if (dir < 0) return false;
    bool ok = udc_value(dir, "ttyGS0/dev", number);
    return !close(dir) && ok && acm_online(b);
}

#ifdef __linux__
// The caller has mounted an empty, private, device-enabled tmpfs at /run/ports.
static inline int serial_port(const char *name) {
    if (strcmp(name, "ttyGS0") && strcmp(name, "ttyACM0") && strcmp(name, "ttyAMA0")) return -1;
    char path[80];
    snprintf(path, sizeof path, "/sys/class/tty/%s/dev", name);
    FILE *f = NULL;
    for (int i = 0; i < 200 && !(f = fopen(path, "r")); ++i) usleep(20000);
    if (!f) return -1;
    unsigned maj, min;
    char end;
    int count = fscanf(f, "%u:%u%c", &maj, &min, &end);
    bool complete = count == 3 && end == '\n' && fgetc(f) == EOF && !ferror(f);
    fclose(f);
    snprintf(path, sizeof path, "/run/ports/%s", name);
    if (!complete || !maj || mknod(path, S_IFCHR|0600, makedev(maj, min))) return -1;
    int fd = open(path, O_RDWR|O_NONBLOCK|O_NOCTTY|O_NOFOLLOW|O_CLOEXEC);
    // The node is temporary. The open file descriptor owns the port.
    if (unlink(path) || fd < 0) {
        if (fd >= 0) close(fd);
        return -1;
    }
    struct termios t;
    if (!tcgetattr(fd, &t)) {
        cfmakeraw(&t);
        if (!tcsetattr(fd, TCSANOW, &t)) return fd;
    }
    close(fd);
    return -1;
}

static inline int acm_open_device(void) {
    return serial_port("ttyGS0");
}
#endif
