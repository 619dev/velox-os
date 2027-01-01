// SPDX-License-Identifier: AGPL-3.0-only
// Device side only. The caller owns the configured gadget and raw, nonblocking ttyGS0.
#pragma once
#include <stdio.h>
#include <time.h>
#include "board_udc.h"
#include "usb_startup.h"
#include "live_receipt.h"
#include "acm_binding.h"
#ifndef UCSI_INDEX
#error Include the generated board driver manifest first
#endif

#ifndef VELOX_CLASS_ROOT
#define VELOX_CLASS_ROOT "/sys/class"
#endif

static enum board_port waffle_peer(int *peer, bool startup) {
    return board_udc(VELOX_CLASS_ROOT "/udc", VELOX_CLASS_ROOT "/usb_role",
                     VELOX_CLASS_ROOT "/typec", links[UCSI_INDEX].node,
                     &links[EARLY_LINKS + 1], &links[EARLY_LINKS + 2], peer, startup);
}

static enum board_port waffle_port(void) {
    return waffle_peer(NULL, false);
}

static inline enum usb_sample waffle_startup(void) {
    enum board_port port = waffle_peer(NULL, true);
    return port == PORT_IDLE ? USB_READY : port == PORT_PENDING ? USB_PENDING : USB_REJECT;
}

static bool same_connection(void *peer) {
    return waffle_peer(peer, false) == PORT_CONFIGURED;
}

static inline bool waffle_connected(void) {
    return waffle_port() == PORT_CONFIGURED;
}

static inline bool board_receipt(int device, const char *run, long long deadline) {
    // Hold the first partner directory through CLOSE, even across a quick replug.
    int peer = -1;
    bool ok = live_session(device, run, deadline, same_connection, &peer);
    return peer >= 0 && !close(peer) && ok;
}

static inline bool waffle_idle(void) {
    return waffle_port() == PORT_IDLE;
}

// Caller supplies a private, prepared gadget and a raw ttyGS0 opener. Never
// adopt a configured controller. Always relinquish our binding on failure.
static inline bool board_acm_session(int gadget, int (*open_device)(void), const char *run) {
    const struct acm_binding binding = {gadget, "a600000.dwc3\n", waffle_idle, waffle_connected};
    if (!live_label(run) || !open_device || !waffle_idle()) return false;
    // Put ttyGS0 into raw mode before the host can send OPEN.
    int fd = open_device();
    if (fd < 0) return false;
    if (!acm_bind(&binding)) {
        close(fd);
        return false;
    }
    long long start = live_clock();
    bool ok = start >= 0 && acm_endpoint(&binding, fd, VELOX_CLASS_ROOT "/tty") &&
              board_receipt(fd, run, start + 5500) &&
              acm_endpoint(&binding, fd, VELOX_CLASS_ROOT "/tty");
    if (close(fd)) ok = false;
    return acm_release(&binding) && ok;
}

#ifdef __linux__
static inline bool board_acm_run(int gadget, const char *run) {
    return board_acm_session(gadget, acm_open_device, run);
}
#endif
