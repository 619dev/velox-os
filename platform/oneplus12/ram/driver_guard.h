// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include <signal.h>
#include "worker_wait.h"

enum { DRIVER_FAILED = -1, DRIVER_TIMEOUT = -2, DRIVER_UNREAPED = -3, DRIVER_CANCELLED = -4 };

// The loader can block in a vendor driver. PID 1 owns the receipt and
// shutdown path. Never retry insertion or accept a late success on timeout.
#ifdef VELOX_PANEL_STOP
static int guarded_until(int (*load)(void), int last_stage, unsigned timeout_ms, int cancel) {
#else
static int guarded_load(int (*load)(void), int last_stage, unsigned timeout_ms) {
#endif
    enum { BASE = 64 };
    if (!load || !timeout_ms || last_stage < 0 || last_stage > 255 - BASE) return DRIVER_FAILED;
    struct timespec start, end;
    if (clock_gettime(CLOCK_MONOTONIC, &start)) return DRIVER_FAILED;
    pid_t child = fork();
    if (child < 0) return DRIVER_FAILED;
    if (!child) {
        int stage = load();
        _exit(stage >= 0 && stage <= last_stage ? BASE + stage : 1);
    }
    int status;
#ifdef VELOX_PANEL_STOP
    int done = wait_worker_until(child, &status, timeout_ms, cancel);
#else
    int done = wait_worker(child, &status, timeout_ms);
#endif
    if (done != 1) {
        if (done < 0 && errno == ECHILD) return DRIVER_FAILED;
        if (kill(child, SIGKILL) || wait_worker(child, &status, 500) != 1) return DRIVER_UNREAPED;
#ifdef VELOX_PANEL_STOP
        if (done == 2) return DRIVER_CANCELLED;
#endif
        return done == 0 ? DRIVER_TIMEOUT : DRIVER_FAILED;
    }
    if (!WIFEXITED(status) || clock_gettime(CLOCK_MONOTONIC, &end)) return DRIVER_FAILED;
    if ((end.tv_sec-start.tv_sec)*1000000000LL + end.tv_nsec-start.tv_nsec >=
        timeout_ms*1000000LL) return DRIVER_TIMEOUT;
    int stage = WEXITSTATUS(status) - BASE;
    return stage >= 0 && stage <= last_stage ? stage : DRIVER_FAILED;
}
