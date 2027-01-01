// SPDX-License-Identifier: AGPL-3.0-only
// Separate opt-in sequence. Requires the generated combined manifest and board_drivers.h.
#pragma once
#include "adsp_suppliers.h"
#include "adsp_channel.h"
#include "remote_session.h"
#include "typec_port.h"

enum adsp_usb_stage {
    ADSP_LOAD_FAILED, ADSP_SUPPLIERS_MISSING, ADSP_CHANNEL_MISSING,
    ADSP_USB_MISSING, ADSP_PORT_BUSY, ADSP_PORT_READY, ADSP_START_FAILED, ADSP_TYPEC_MISSING, ADSP_TYPEC_STALE
};

_Static_assert(ELEMENTS(files) == 34 &&
#ifdef VELOX_BOARD_UCSI_OBSERVER
               ELEMENTS(transport_files) == 48 &&
#else
               ELEMENTS(transport_files) == 47 &&
#endif
               ELEMENTS(late_files) == 12, "unexpected ADSP/USB module boundary");

struct adsp_watch {
    const char *root;
    int processor;
    enum adsp_usb_stage failure;
};

static bool adsp_ready_now(void *context) {
    struct adsp_watch *watch = context;
    if (!adsp_suppliers_ready(watch->root, providers, ELEMENTS(providers), rails, ELEMENTS(rails)))
        watch->failure = ADSP_SUPPLIERS_MISSING;
    else if (!adsp_matches(watch->processor, "running\n", true))
        watch->failure = ADSP_CHANNEL_MISSING;
    else if (!usb_wait_bound(watch->root, ELEMENTS(links), 1))
        watch->failure = ADSP_USB_MISSING;
    else if (typec_scan(ADSP_SYS "/class/typec", &links[UCSI_INDEX]) != TYPEC_BOUND)
        watch->failure = ADSP_TYPEC_MISSING;
    else return true;
    return false;
}

// The running check must observe a bound, running remote processor and its
// message channel. Only the optional caller callback can request a transition.
// Optional session is caller-owned. Keep its descriptor through USB teardown;
// release an owned reference only after dependent users have stopped.
static enum adsp_usb_stage adsp_usb_session(const char *root, unsigned attempts,
        bool (*load)(const char *const [], size_t), enum usb_sample (*sample)(void),
        struct remote_session *session, bool (*verified)(void)) {
    if (session && (session->phase != REMOTE_NEW || session->fd != -1 || !session->request ||
                    !verified || !verified())) return ADSP_START_FAILED;
    if (!attempts || !load(files, ELEMENTS(files))) return ADSP_LOAD_FAILED;
    for (unsigned i = 0; ; i++) {
        if (adsp_suppliers_ready(root, providers, ELEMENTS(providers), rails, ELEMENTS(rails))) break;
        if (i+1 == attempts) return ADSP_SUPPLIERS_MISSING;
        usleep(50000);
    }
    if (!load(transport_files, ELEMENTS(transport_files))) return ADSP_LOAD_FAILED;
    if (session) {
        for (unsigned i = 0; ; ++i) {
            session->fd = adsp_open("offline\n", false);
            if (session->fd >= 0) break;
            if (i+1 == attempts) return ADSP_START_FAILED;
            usleep(50000);
        }
        session->matches = adsp_processor;
        if (!adsp_suppliers_ready(root, providers, ELEMENTS(providers), rails, ELEMENTS(rails)))
            return ADSP_SUPPLIERS_MISSING;
        if (!verified()) return ADSP_START_FAILED;
        if (typec_scan(ADSP_SYS "/class/typec", NULL) != TYPEC_EMPTY) return ADSP_TYPEC_STALE;
        if (remote_acquire_wait(session, attempts)) return ADSP_START_FAILED;
    }
    int expected = session ? session->fd : -1;
    // Allow asynchronous probing only on initial acquisition. Later loss stops immediately.
    for (unsigned i = 0; !adsp_matches(expected, "running\n", true); ++i) {
        if (i+1 == attempts) return ADSP_CHANNEL_MISSING;
        usleep(50000);
    }
    // The first two late files are already in transport_files.
    bool port_seen = false;
    const size_t start[] = {2, 10, 11, 12};
    for (size_t stage = 0; stage < ELEMENTS(start); stage++) {
        size_t required = EARLY_LINKS + (stage > 1 ? stage-1 : 0);
        if (!adsp_suppliers_ready(root, providers, ELEMENTS(providers), rails, ELEMENTS(rails)))
            return ADSP_SUPPLIERS_MISSING;
        if (!adsp_matches(expected, "running\n", true)) return ADSP_CHANNEL_MISSING;
        if (!usb_wait_bound(root, required, attempts)) return ADSP_USB_MISSING;
        if (!adsp_matches(expected, "running\n", true)) return ADSP_CHANNEL_MISSING;
        // The UCSI connector points to the role switch registered by dwc3-msm.
        // Its driver can be bound while port creation waits for that last module.
        const char *ports = ADSP_SYS "/class/typec";
        for (unsigned i = 0; ; ++i) {
            enum typec_result port = typec_scan(ports, &links[UCSI_INDEX]);
            if (port == TYPEC_BOUND) {
                port_seen = true;
                break;
            }
            if (port_seen || port != TYPEC_EMPTY) return ADSP_TYPEC_MISSING;
            if (stage+1 < ELEMENTS(start)) break;
            if (i+1 == attempts) return ADSP_TYPEC_MISSING;
            usleep(50000);
            if (!adsp_matches(expected, "running\n", true)) return ADSP_CHANNEL_MISSING;
        }
        if (!adsp_matches(expected, "running\n", true)) return ADSP_CHANNEL_MISSING;
        if (stage+1 < ELEMENTS(start) &&
            !load(late_files+start[stage], start[stage+1]-start[stage])) return ADSP_LOAD_FAILED;
    }
    struct adsp_watch watch = {root, expected, ADSP_PORT_BUSY};
    return usb_wait_ready(attempts, sample, adsp_ready_now, &watch) ? ADSP_PORT_READY : watch.failure;
}

// Existing observation-only callers never request a state transition.
static inline enum adsp_usb_stage adsp_usb_sequence(const char *root, unsigned attempts,
        bool (*load)(const char *const [], size_t), enum usb_sample (*sample)(void)) {
    return adsp_usb_session(root, attempts, load, sample, NULL, NULL);
}
