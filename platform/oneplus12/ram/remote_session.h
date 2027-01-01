// SPDX-License-Identifier: AGPL-3.0-only
// One attempt per session. Only release a reference acquired by this session.
#pragma once
#include <stdbool.h>
#include <errno.h>
#include <unistd.h>

enum remote_phase { REMOTE_NEW, REMOTE_ATTEMPTED, REMOTE_PENDING, REMOTE_OWNED, REMOTE_RELEASED };
struct remote_session {
    enum remote_phase phase;
    int fd;
    bool (*matches)(int, const char *);
    int (*request)(int, bool);
};

// EINPROGRESS means queued only. This mode requires an exclusive requester.
// A wait deadline does not cancel the work or authorize a stop.
static inline int remote_acquire_wait(struct remote_session *s, unsigned polls) {
    if (s->phase != REMOTE_NEW) return EALREADY;
    s->phase = REMOTE_ATTEMPTED;
    if (!s->matches(s->fd, "offline\n")) return EBUSY;
    int err = s->request(s->fd, true);
    if (err == EINPROGRESS) {
        s->phase = REMOTE_PENDING;
        for (unsigned i = 0; i < polls; ++i) {
            if (s->matches(s->fd, "running\n")) {
                s->phase = REMOTE_OWNED;
                return 0;
            }
            if (i+1 < polls) usleep(50000);
        }
        return ETIMEDOUT;
    }
    if (err) return err;
    s->phase = REMOTE_OWNED;
    return s->matches(s->fd, "running\n") ? 0 : EIO;
}

static inline int remote_acquire(struct remote_session *s) {
    return remote_acquire_wait(s, 1);
}

static inline int remote_release(struct remote_session *s) {
    if (s->phase != REMOTE_OWNED) return EPERM;
    s->phase = REMOTE_RELEASED;
    if (!s->matches(s->fd, "running\n")) return EBUSY;
    int err = s->request(s->fd, false);
    if (err) return err;
    return s->matches(s->fd, "offline\n") ? 0 : EIO;
}
