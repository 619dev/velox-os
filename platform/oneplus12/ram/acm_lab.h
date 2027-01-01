// SPDX-License-Identifier: AGPL-3.0-only
// Dummy USB stays in the diskless guest. The live test relays bytes over its virtual UART.
#pragma once
#include "udc.h"
#include "acm_setup.h"
#include "acm_binding.h"
#include <poll.h>
#include <termios.h>
#include <time.h>

#ifdef VELOX_BOARD_USB_TEST
#if !defined(VELOX_LIVE_UART_TEST) || defined(VELOX_ACM_TEST) || defined(VELOX_BOARD_SUPPLIER_TEST)
#error Only the dedicated virtual board USB overlay may load dummy modules
#endif
#include "insert_lab.h"
#elif defined(VELOX_WAFFLE_PROBE)
#error Dummy USB must never be built into the board probe
#endif

static long now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) return -1;
    return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static bool frame(int fd, char *buf, size_t size, long end) {
    struct pollfd p = { .fd = fd, .events = POLLIN };
    while (size) {
        long now = now_ms();
        if (now < 0 || now >= end || poll(&p, 1, end-now) != 1 || !(p.revents & POLLIN))
            return false;
        ssize_t n = read(fd, buf, size);
        if (n <= 0) return false;
        buf += n;
        size -= n;
    }
    return true;
}

static const char *exchange(int host, int device, const char *mode) {
    // The test harness supplies a fresh challenge on each QEMU invocation.
    const char *nonce = getenv("NONCE");
    if (!nonce || strlen(nonce) != 32 || strspn(nonce, "0123456789abcdef") != 32)
        return "reject fixture";
    char ping[39], request[38];
    snprintf(ping, sizeof ping, "PING %s\n", nonce);
    if (!strcmp(mode, "invalid")) ping[5] = '/';
    long end = now_ms() + 2500;
    if (write(host, ping, 3) != 3) return "reject host";
    usleep(40000);
    if (strcmp(mode, "partial") && write(host, ping + 3, 35) != 35) return "reject host";
    if (!frame(device, request, sizeof request, end)) return "reject request timeout";
    if (memcmp(request, "PING ", 5) || request[37] != '\n') return "reject request";
    for (int i = 5; i < 37; ++i)
        if (!memchr("0123456789abcdef", request[i], 16)) return "reject request";
    char reply[] = "VELOX07 worker-ready 00000000000000000000000000000000\n";
    memcpy(reply + 21, request + 5, 32);
    char received[sizeof reply - 1], expected[sizeof reply];
    snprintf(expected, sizeof expected, "VELOX07 worker-ready %s\n", nonce);
    if (!strcmp(mode, "stale")) expected[21] ^= 1;
    if (write(device, reply, sizeof received) != sizeof received ||
        !frame(host, received, sizeof received, end)) return "reject response timeout";
    if (memcmp(received, expected, sizeof received)) return "reject response";
    char ack[4];
    if (write(host, !strcmp(mode, "badack") ? "NOK\n" : "ACK\n", 4) != 4 ||
        !frame(device, ack, sizeof ack, end) || memcmp(ack, "ACK\n", 4)) return "reject ack";
    dprintf(1, "HOST ttyACM0 %.*s", (int)sizeof received, received);
    return "acm verified";
}

#include "live_receipt.h"

// Only this virtual fixture bridges the guest's USB host port to the Mac.
// The relay knows the frame lengths but cannot manufacture an answer.
static bool relay_frames(int host, int uart, long long end) {
#ifdef VELOX_BOARD_USB_TEST
    char open_frame[26];
    if (!live_io(uart, open_frame, sizeof open_frame, false, end) ||
        !live_io(host, open_frame, sizeof open_frame, true, end)) return false;
    const size_t lengths[] = {43, 42, 76, 41, 42, 76, 77, 45};
#else
    const size_t lengths[] = {43, 42, 76, 41, 42};
#endif
    char buf[77];
    for (size_t i = 0; i < sizeof lengths / sizeof lengths[0]; ++i) {
        int from = i % 2 ? uart : host;
        int to = i % 2 ? host : uart;
        size_t prefix = 0;
#ifdef VELOX_ROLE_RECEIPT
        // A test-only UART control byte is never sent over the USB link.
        if (i == 3 || i == 5 || i == 7) {
            if (!live_io(from, buf, 1, false, end)) return false;
            if (buf[0] == '!') return disconnect_dummy(i);
            prefix = 1;
        }
#endif
        if (!live_io(from, buf+prefix, lengths[i]-prefix, false, end) ||
            !live_io(to, buf, lengths[i], true, end)) return false;
    }
    return true;
}

#ifdef VELOX_BOARD_USB_TEST
static bool virtual_connected(void *context) {
    (void)context;
    return virtual_model() && isolated() && udc_check("/sys/class/udc", "dummy_udc.0", true);
}
#endif

static const char *live_lab(int host, int device) {
    const char *run = getenv("VELOX_RUN");
    if (!live_label(run) || !isolated()) return "reject live inputs";
    int uart = serial_port("ttyAMA0");
    if (uart < 0) return "reject live uart";
#ifdef VELOX_BOARD_USB_TEST
    char tag[20];
    if (snprintf(tag, sizeof tag, "VX%.16s\n", run) != 19 ||
        !udc_value(AT_FDCWD, "/sys/class/tty/ttyACM0/device/../serial", tag)) {
        close(uart);
        return "reject USB descriptor";
    }
    dprintf(1, "ACM endpoint verified\n");
#endif
    long long start = live_clock();
    pid_t child = start < 0 ? -1 : fork();
    if (!child) {
        close(device);
        _exit(relay_frames(host, uart, start + 6000) ? 0 : 1);
    }
    close(uart);
    if (child < 0) return "reject live fork";
#ifdef VELOX_BOARD_USB_TEST
    bool ok = live_session(device, run, start + 5500, virtual_connected, NULL);
    if (ok) dprintf(1, "USB close confirmed\n");
#else
    bool ok = live_receipt(device, run, start + 5500);
#endif
    if (!ok) kill(child, SIGKILL);
    int status;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) ||
        WEXITSTATUS(status) || !ok || !isolated()) return "reject live receipt";
    return "live acm verified";
}

static bool dummy_idle(void) {
    return udc_check("/sys/class/udc", "dummy_udc.0", false);
}

static bool dummy_ready(void) {
    return udc_check("/sys/class/udc", "dummy_udc.0", true);
}

static const char *acm_lab_cleanup(const char *mode, bool *removed) {
    *removed = false;
    const char *root = "/sys/class/udc", *name = "dummy_udc.0";
#ifdef VELOX_DRAIN_TEST
    if (!virtual_model() || !isolated() || !dummy_idle()) return "reject virtual controller";
#elif defined(VELOX_BOARD_USB_TEST)
    if (!virtual_model() || !isolated() || insert_phy("/cdc-acm.ko") ||
        !virtual_model() || !isolated() || insert_phy("/dummy_hcd.ko"))
        return "reject virtual modules";
#else
    if (!lab()) return "reject dummy";
#endif
    if (!udc_check(root, name, false)) return "reject dummy";
    unsigned long flags = MS_NOSUID|MS_NOEXEC;
    if (mkdir("/run/ports", 0700) || mkdir("/run/cfg", 0700) ||
        mount("tmpfs", "/run/ports", "tmpfs", flags, "size=64k,mode=0700"))
        return "reject ports";
    if (mount("configfs", "/run/cfg", "configfs", flags|MS_NODEV, NULL)) {
        umount("/run/ports");
        return "reject configfs";
    }
    const char *result = "reject gadget";
    struct acm_setup setup = {0};
    if (acm_create(&setup) && acm_identify() &&
#ifdef VELOX_BOARD_USB_TEST
        acm_tag(&setup, getenv("VELOX_RUN")) &&
#endif
        acm_link(&setup) && isolated()) {
        int dir = open(ACM_PATH, O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        struct acm_binding binding = {dir, "dummy_udc.0\n", dummy_idle, dummy_ready};
        int device = dir >= 0 ? acm_open_device() : -1;
        if (device >= 0 && acm_bind(&binding)) {
            dprintf(1, "UDC configured busy\n");
            int host = serial_port("ttyACM0");
            if (device < 0 || host < 0 || !acm_endpoint(&binding, device, "/sys/class/tty") ||
                acm_endpoint(&binding, host, "/sys/class/tty")) {
                result = "reject ACM endpoint";
            } else {
                result = !strcmp(mode, "live") ? live_lab(host, device) : exchange(host, device, mode);
                if (!acm_endpoint(&binding, device, "/sys/class/tty")) result = "reject lost endpoint";
            }
            if (host >= 0) close(host);
            if (device >= 0) close(device);
            if (!acm_release(&binding)) result = "reject unbind";
            else dprintf(1, "UDC released\n");
        }
        else if (device >= 0) close(device);
        if (dir >= 0 && close(dir)) result = "reject gadget close";
    }
    bool clean = acm_remove(&setup);
    if (!clean) result = "reject gadget cleanup";
    int cfg = umount("/run/cfg");
    if (umount("/run/ports") || cfg) return "reject mounts";
    *removed = clean;
    return result;
}

static inline const char *acm_lab(const char *mode) {
    bool removed;
    return acm_lab_cleanup(mode, &removed);
}
