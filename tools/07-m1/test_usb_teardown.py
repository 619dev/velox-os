# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path
import subprocess
import tempfile
import unittest

SOURCE = r"""
#include <assert.h>
#include <string.h>
#include "usb_teardown.h"

static unsigned stops;
static bool quiet;
static bool quiescent(void) { return quiet; }
static bool matches(int fd, const char *state) {
    return fd == 9 && !strcmp(state, stops ? "offline\n" : "running\n");
}
static int request(int fd, bool start) {
    assert(fd == 9 && !start && !stops);
    ++stops;
    return 0;
}
int main(void) {
    for (unsigned flags = 0; flags < 16; ++flags) {
        stops = 0;
        quiet = flags & 4;
        struct usb_teardown usb = {flags & 1, flags & 2, flags & 8 ? quiescent : NULL};
        struct remote_session s = {REMOTE_OWNED, 9, matches, request};
        assert(usb_remote_release(&s, NULL) == EBUSY);
        if (flags != 12 && flags != 15) {
            assert(usb_remote_release(&s, &usb) == EBUSY);
            assert(!stops && s.phase == REMOTE_OWNED);
        } else {
            s.phase = REMOTE_PENDING;
            assert(usb_remote_release(&s, &usb) == EPERM && !stops);
            s.phase = REMOTE_OWNED;
            assert(!usb_remote_release(&s, &usb));
            assert(usb_remote_release(&s, &usb) == EPERM);
            assert(stops == 1 && s.phase == REMOTE_RELEASED);
        }
    }
}
"""


class UsbTeardown(unittest.TestCase):
    def test_release_gate(self):
        board = Path(__file__).resolve().parents[2] / "platform/oneplus12/ram"
        with tempfile.TemporaryDirectory() as folder:
            exe = Path(folder)/"teardown"
            subprocess.run(["cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-I", board,
                            "-x", "c", "-", "-o", exe], text=True, input=SOURCE, check=True)
            subprocess.run([exe], check=True)
