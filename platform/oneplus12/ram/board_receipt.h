// SPDX-License-Identifier: AGPL-3.0-only
// Device side only. The caller owns the configured gadget and raw, nonblocking ttyGS0.
#pragma once
#include <stdio.h>
#include <time.h>
#include "board_udc.h"
#include "live_receipt.h"
#ifndef UCSI_INDEX
#error Include the generated board driver manifest first
#endif

#ifndef VELOX_CLASS_ROOT
#define VELOX_CLASS_ROOT "/sys/class"
#endif

static enum board_port waffle_port(void) {
    return board_udc(VELOX_CLASS_ROOT "/udc", VELOX_CLASS_ROOT "/usb_role",
                     VELOX_CLASS_ROOT "/typec", links[UCSI_INDEX].node,
                     &links[EARLY_LINKS + 1], &links[EARLY_LINKS + 2]);
}

static inline bool waffle_connected(void) {
    return waffle_port() == PORT_CONFIGURED;
}

static inline bool board_receipt(int device, const char *run, long long deadline) {
    return live_session(device, run, deadline, waffle_connected);
}
