// SPDX-License-Identifier: AGPL-3.0-only
// Test-only overlay for the diskless board fixture. No serial device discovery.
#pragma once
#include <termios.h>
#include "live_receipt.h"

#ifndef VELOX_WAFFLE_PROBE
#error This fixture needs the board checks
#endif

static bool virtual_model(void) {
    const char model[] = "linux,dummy-virt";
    char data[sizeof model + 1];
    int fd = open("/sys/firmware/devicetree/base/model", O_RDONLY|O_CLOEXEC);
    if (fd < 0) return false;
    ssize_t n = read(fd, data, sizeof data);
    close(fd);
    return n == sizeof model && !memcmp(data, model, sizeof model);
}

static inline bool live_uart_lab(const char *run) {
    if (!virtual_model() || !isolated()) return false;
    struct termios tty;
    if (tcgetattr(0, &tty)) return false;
    cfmakeraw(&tty);
    long long now = live_clock();
    return now >= 0 && !tcsetattr(0, TCSANOW, &tty) && !fcntl(0, F_SETFL, O_NONBLOCK) &&
           live_receipt(0, run, now + 5500);
}
