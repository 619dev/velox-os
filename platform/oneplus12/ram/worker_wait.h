// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include <errno.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

// A stuck worker must not strand PID 1. Even SIGKILL may be delayed by kernel I/O.
#ifdef VELOX_PANEL_STOP
static int wait_worker_until(pid_t pid, int *status, unsigned milliseconds, int cancel) {
#else
static int wait_worker(pid_t pid, int *status, unsigned milliseconds) {
#endif
    struct timespec start, now;
    if (clock_gettime(CLOCK_MONOTONIC, &start)) return -1;
    for (;;) {
        pid_t done = waitpid(pid, status, WNOHANG);
        if (done == pid) return 1;
        if (done < 0 && errno != EINTR) return -1;
#ifdef VELOX_PANEL_STOP
        if (cancel >= 0) {
            char request;
            ssize_t n = read(cancel, &request, 1);
            if (n == 1 && request == 'K') return 2;
            if (n >= 0 || (errno != EAGAIN && errno != EINTR)) { errno = EIO; return -1; }
        }
#endif
        if (clock_gettime(CLOCK_MONOTONIC, &now)) return -1;
        if ((now.tv_sec-start.tv_sec)*1000000000LL + now.tv_nsec-start.tv_nsec >=
            milliseconds*1000000LL) return 0;
        usleep(10000);
    }
}

#ifdef VELOX_PANEL_STOP
static int wait_worker(pid_t pid, int *status, unsigned milliseconds) {
    return wait_worker_until(pid, status, milliseconds, -1);
}
#endif
