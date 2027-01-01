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

static bool live_transfer(int fd, char *p, size_t left, bool sending, long long deadline,
                          bool (*connected)(void *), void *context) {
    struct pollfd poller = { .fd = fd, .events = sending ? POLLOUT : POLLIN };
    long long next_check = 0;
    while (left) {
        long long now = live_clock();
        if (now < 0 || now >= deadline) return false;
        if (connected && now >= next_check) {
            if (next_check && !connected(context)) return false;
            next_check = now + 100;
        }
        int wait = (int)(deadline - now);
        // A role change need not wake an already open ttyGS0.
        if (connected && next_check < deadline) wait = (int)(next_check - now);
        int ready = poll(&poller, 1, wait);
        if (!ready && connected) continue;
        if (ready < 0 && errno == EINTR) continue;
        if (ready != 1 || (poller.revents & (POLLERR|POLLHUP|POLLNVAL)) || !(poller.revents & poller.events)) return false;
        ssize_t n = sending ? write(fd, p, left) : read(fd, p, left);
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (n <= 0) return false;
        left -= n;
        p += n;
    }
    return true;
}

static inline bool live_io(int fd, char *p, size_t left, bool sending, long long deadline) {
    return live_transfer(fd, p, left, sending, deadline, NULL, NULL);
}

// Both labels are public freshness checks, not authentication.
// On USB the device must not tear down the link just because write(DONE)
// succeeded. Require a peer response and recheck the same active controller.
static bool live_session(int fd, const char *run, long long end, bool (*connected)(void *), void *context) {
    if (!live_label(run) || (connected && !connected(context))) return false;
    char line[112], challenge[33];
    // SET_CONFIGURATION does not imply that the host has opened its TTY.
    // OPEN carries only the public descriptor suffix, never the full run.
    if (connected && (!live_transfer(fd, line, 26, false, end, connected, context) ||
                      memcmp(line, "VX1 OPEN ", 9) || memcmp(line + 9, run, 16) ||
                      line[25] != '\n' || !connected(context))) return false;
    int n = snprintf(line, sizeof line, "VX1 HELLO %s\n", run);
    if (n != 43 || !live_transfer(fd, line, n, true, end, connected, context) ||
        !live_transfer(fd, line, 42, false, end, connected, context) || memcmp(line, "VX1 PING ", 9) || line[41] != '\n')
        return false;
    memcpy(challenge, line + 9, 32);
    challenge[32] = 0;
    if (!live_label(challenge) || !strcmp(run, challenge) || (connected && !connected(context))) return false;
    n = snprintf(line, sizeof line, "VX1 READY %s %s\n", run, challenge);
    if (n != 76 || !live_transfer(fd, line, n, true, end, connected, context) ||
        !live_transfer(fd, line, 41, false, end, connected, context) || memcmp(line, "VX1 ACK ", 8) ||
        memcmp(line + 8, challenge, 32) || line[40] != '\n') return false;
    if (connected && !connected(context)) return false;
    n = snprintf(line, sizeof line, "VX1 DONE %s\n", challenge);
    if (n != 42 || !live_transfer(fd, line, n, true, end, connected, context)) return false;
    if (!connected) return true;
    if (!live_transfer(fd, line, 76, false, end, connected, context) || memcmp(line, "VX1 CLOSE ", 10) ||
        memcmp(line + 10, run, 32) || line[42] != ' ' ||
        memcmp(line + 43, challenge, 32) || line[75] != '\n' || !connected(context)) return false;
    // CLOSED proves acceptance of CLOSE. Hold the endpoint until the host
    // releases it, so a queued reply is not discarded by immediate unbind.
    n = snprintf(line, sizeof line, "VX1 CLOSED %s %s\n", run, challenge);
    if (n != 77 || !live_transfer(fd, line, n, true, end, connected, context) ||
        !live_transfer(fd, line, 45, false, end, connected, context) || memcmp(line, "VX1 RELEASE ", 12) ||
        memcmp(line + 12, challenge, 32) || line[44] != '\n' || !connected(context)) return false;
    long long now = live_clock();
    return now >= 0 && now < end;
}

static inline bool live_receipt(int fd, const char *run, long long end) {
    return live_session(fd, run, end, NULL, NULL);
}
