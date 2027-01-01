// SPDX-License-Identifier: AGPL-3.0-only
// Dummy USB stays in the diskless guest. The live test relays bytes over its virtual UART.
#pragma once
#include "udc.h"
#include "acm_setup.h"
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

static bool attribute(const char *path, const char *value) {
    int fd = open(path, O_WRONLY|O_NOFOLLOW);
    if (fd < 0) return false;
    ssize_t written = write(fd, value, strlen(value));
    return !close(fd) && written == (ssize_t)strlen(value);
}

static int serial_port(const char *name) {
    char path[80];
    snprintf(path, sizeof path, "/sys/class/tty/%s/dev", name);
    FILE *f = NULL;
    for (int i = 0; i < 200 && !(f = fopen(path, "r")); ++i) usleep(20000);
    if (!f) return -1;
    unsigned maj, min;
    int count = fscanf(f, "%u:%u", &maj, &min);
    fclose(f);
    snprintf(path, sizeof path, "/run/ports/%s", name);
    if (count != 2 || !maj || mknod(path, S_IFCHR|0600, makedev(maj, min))) return -1;
    int fd = open(path, O_RDWR|O_NONBLOCK|O_NOCTTY|O_NOFOLLOW);
    if (fd < 0) return -1;
    struct termios t;
    if (!tcgetattr(fd, &t)) {
        cfmakeraw(&t);
        if (!tcsetattr(fd, TCSANOW, &t)) return fd;
    }
    close(fd);
    return -1;
}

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
    const size_t lengths[] = {43, 42, 76, 41, 42, 76};
#else
    const size_t lengths[] = {43, 42, 76, 41, 42};
#endif
    char buf[76];
    for (size_t i = 0; i < sizeof lengths / sizeof lengths[0]; ++i) {
        int from = i % 2 ? uart : host;
        int to = i % 2 ? host : uart;
        if (!live_io(from, buf, lengths[i], false, end) ||
            !live_io(to, buf, lengths[i], true, end)) return false;
    }
    return true;
}

#ifdef VELOX_BOARD_USB_TEST
static bool virtual_connected(void) {
    return virtual_model() && isolated() && udc_check("/sys/class/udc", "dummy_udc.0", true);
}
#endif

static const char *live_lab(int host, int device) {
    const char *run = getenv("VELOX_RUN");
    if (!live_label(run) || !isolated()) return "reject live inputs";
    int uart = serial_port("ttyAMA0");
    if (uart < 0) return "reject live uart";
    long long start = live_clock();
    pid_t child = start < 0 ? -1 : fork();
    if (!child) {
        close(device);
        _exit(relay_frames(host, uart, start + 6000) ? 0 : 1);
    }
    close(uart);
    if (child < 0) return "reject live fork";
#ifdef VELOX_BOARD_USB_TEST
    bool ok = live_session(device, run, start + 5500, virtual_connected);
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

static const char *acm_lab(const char *mode) {
    const char *root = "/sys/class/udc", *name = "dummy_udc.0";
#ifdef VELOX_BOARD_USB_TEST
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
    if (acm_create(&setup) && attribute(ACM_PATH "/idVendor", "0x1d6b") &&
        attribute(ACM_PATH "/idProduct", "0x0104") && acm_link(&setup) &&
        udc_check(root, name, false) && attribute(ACM_PATH "/UDC", name)) {
        bool ready = false;
        for (int i = 0; i < 200; ++i) {
            if (udc_check(root, name, true)) { ready = true; break; }
            usleep(20000);
        }
        if (!ready || udc_check(root, name, false)) {
            result = "reject controller state";
        } else {
            dprintf(1, "UDC configured busy\n");
            int device = serial_port("ttyGS0"), host = serial_port("ttyACM0");
            result = device < 0 ? "reject device port" : host < 0 ? "reject host port" :
                     !strcmp(mode, "live") ? live_lab(host, device) : exchange(host, device, mode);
            if (host >= 0) close(host);
            if (device >= 0) close(device);
        }
        if (!attribute(ACM_PATH "/UDC", "\n") || !udc_check(root, name, false))
            result = "reject unbind";
        else dprintf(1, "UDC released\n");
    }
    if (!acm_remove(&setup)) result = "reject gadget cleanup";
    if (umount("/run/cfg") || umount("/run/ports")) return "reject mounts";
    return result;
}
