// SPDX-License-Identifier: AGPL-3.0-only
// A failed handshake may still have a clean teardown. Never use the protocol
// result alone to decide whether the remote processor can be released.
#pragma once
#include "remote_session.h"

struct usb_teardown {
    bool started, removed;
    bool (*quiescent)(void);
};

static inline int usb_remote_release(struct remote_session *session, const struct usb_teardown *usb) {
    if (!usb || usb->started != usb->removed || !usb->quiescent || !usb->quiescent())
        return EBUSY;
    return remote_release(session);
}
