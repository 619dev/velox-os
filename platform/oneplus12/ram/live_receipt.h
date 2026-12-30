// SPDX-License-Identifier: AGPL-3.0-only
// One bounded exchange on an already opened raw serial endpoint.
#pragma once
#include <poll.h>

static bool live_label(const char *label) {
    return label && strlen(label) == 32 && strspn(label, "0123456789abcdef") == 32;
}

static long long live_clock(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) return -1;
    return ts.tv_sec * 1000LL + ts.tv_nsec / 1000000;
}

static bool live_io(int fd, char *p, size_t left, bool sending, long long deadline) {
    struct pollfd poller = { .fd = fd, .events = sending ? POLLOUT : POLLIN };
    while (left) {
        long long now = live_clock();
        if (now < 0 || now >= deadline) return false;
        int ready = poll(&poller, 1, (int)(deadline - now));
        if (ready < 0 && errno == EINTR) continue;
        if (ready != 1 || !(poller.revents & poller.events)) return false;
        ssize_t n = sending ? write(fd, p, left) : read(fd, p, left);
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (n <= 0) return false;
        left -= n;
        p += n;
    }
    return true;
}

// Both labels are public freshness checks, not authentication.
static bool live_receipt(int fd, const char *run, long long end) {
    if (!live_label(run)) return false;
    char line[112], challenge[33];
    int n = snprintf(line, sizeof line, "VX1 HELLO %s\n", run);
    if (n != 43 || !live_io(fd, line, n, true, end) ||
        !live_io(fd, line, 42, false, end) || memcmp(line, "VX1 PING ", 9) || line[41] != '\n')
        return false;
    memcpy(challenge, line + 9, 32);
    challenge[32] = 0;
    if (!live_label(challenge) || !strcmp(run, challenge)) return false;
    n = snprintf(line, sizeof line, "VX1 READY %s %s\n", run, challenge);
    if (n != 76 || !live_io(fd, line, n, true, end) ||
        !live_io(fd, line, 41, false, end) || memcmp(line, "VX1 ACK ", 8) ||
        memcmp(line + 8, challenge, 32) || line[40] != '\n') return false;
    n = snprintf(line, sizeof line, "VX1 DONE %s\n", challenge);
    return n == 42 && live_io(fd, line, n, true, end);
}
