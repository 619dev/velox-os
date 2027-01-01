# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest

from modified_init import entries
from rehearse import record
from target.entry_check import timeout_evidence
from target.entry_ram import inert_archive

SOURCE = r"""
#include <assert.h>
#include "driver_guard.h"

static int ready(void) { return 8; }
static int rejected(void) { return 0; }
static int invalid(void) { return 9; }
static int stopped(void) { raise(SIGKILL); return 8; }
static int exited(void) { _exit(0); }
static int stuck(void) { for (;;) pause(); }

int main(void) {
    assert(guarded_load(ready, 8, 1000) == 8);
    assert(guarded_load(rejected, 8, 1000) == 0);
    assert(guarded_load(invalid, 8, 1000) == DRIVER_FAILED);
    assert(guarded_load(exited, 8, 1000) == DRIVER_FAILED);
    assert(guarded_load(stopped, 8, 1000) == DRIVER_FAILED);
    assert(guarded_load(stuck, 8, 50) == DRIVER_TIMEOUT);
    assert(guarded_load(ready, 8, 0) == DRIVER_FAILED);
    assert(guarded_load(ready, 192, 1000) == DRIVER_FAILED);
    assert(waitpid(-1, NULL, WNOHANG) == -1 && errno == ECHILD);
    return 0;
}
"""


# Force the cleanup path without creating or signaling a real stuck process.
UNREAPED = r"""
#include <assert.h>
#include <signal.h>
#include <unistd.h>
#include <sys/wait.h>
static int kills;
static int fake_kill(pid_t pid, int sig) {
    assert(pid == 123 && sig == SIGKILL);
    ++kills;
    return 0;
}
#define fork() 123
#define waitpid(pid,status,flags) 0
#define kill fake_kill
#include "driver_guard.h"
static int unused_loader(void) { return 8; }
int main(void) {
    assert(guarded_load(unused_loader, 8, 10) == DRIVER_UNREAPED);
    assert(kills == 1);
    return 0;
}
"""


HANDOFF = r"""
#include <assert.h>
#include "remote_guard.h"
static pid_t parent;
static int mode, stopped;
static bool match(int fd, const char *state) {
    if (mode == 3 && getpid() == parent) return false;
    return fd >= 0 && !strcmp(state, stopped ? "offline\n" : "running\n");
}
static int request(int fd, bool start) {
    assert(getpid() == parent && !start && fd >= 0);
    ++stopped;
    return 0;
}
static int load(struct remote_session *s) {
    if (mode == 1) for (;;) pause();
    if (mode == 2) return 0;
    if (mode == 5) return 2;
    s->fd = open(mode == 4 ? "/dev/null" : ".", O_RDONLY);
    s->phase = mode == 6 ? REMOTE_PENDING : REMOTE_OWNED;
    return 0;
}
int main(void) {
    parent = getpid();
    for (mode = 6; mode >= 0; --mode) {
        struct remote_session s = {REMOTE_NEW, -1, match, request};
        int rc = guarded_remote(&s, load, 0, 2, mode == 1 ? 50 : 1000);
        assert(guarded_remote(&s, load, 0, 2, 1000) == DRIVER_FAILED);
        assert(remote_acquire(&s) == EALREADY);
        if (mode) {
            assert(rc == (mode == 1 ? DRIVER_TIMEOUT : mode == 5 ? 2 : DRIVER_FAILED));
            assert(s.fd == -1 && remote_release(&s) == EPERM && !stopped);
        } else {
            assert(rc == 0 && s.phase == REMOTE_OWNED && s.fd >= 0);
            assert(fcntl(s.fd, F_GETFD) & FD_CLOEXEC);
            assert(remote_release(&s) == 0 && stopped == 1);
            assert(remote_release(&s) == EPERM);
            close(s.fd);
        }
        assert(waitpid(-1, NULL, WNOHANG) == -1 && errno == ECHILD);
    }
}
"""


class DriverGuard(unittest.TestCase):
    def compile_and_run(self, source):
        root = Path(__file__).resolve().parents[2] / "platform/oneplus12/ram"
        with tempfile.TemporaryDirectory() as work:
            exe = Path(work) / "guard"
            subprocess.run(["cc", "-Wall", "-Werror", "-I", str(root), "-x", "c", "-", "-o", str(exe)],
                           input=source.encode(), check=True)
            subprocess.run([exe], timeout=6, check=True)

    def test_remote_handoff(self):
        self.compile_and_run(HANDOFF)

    def test_loader_outcomes(self):
        self.compile_and_run(SOURCE)

    def test_no_retry_when_cleanup_times_out(self):
        self.compile_and_run(UNREAPED)

    def test_only_fault_case_replaces_module(self):
        path = b"lib/modules/gh_arm_drv.ko"
        regular = entries(inert_archive(8192, 64))
        blocked = entries(inert_archive(8192, 64, stall_driver=True))
        self.assertEqual(blocked.keys() - regular.keys(), {path})
        self.assertTrue(stat.S_ISFIFO(blocked[path][0]))
        self.assertNotIn(path, regular)

    def test_clock_stall_is_separate(self):
        path = b"lib/modules/clk-qcom.ko"
        base = entries(inert_archive(8192, 64))
        fault = entries(inert_archive(8192, 64, stall_clock=True))
        self.assertEqual(fault.keys() - base.keys(), {path})
        self.assertTrue(stat.S_ISFIFO(fault[path][0]))
        self.assertRaises(ValueError, inert_archive, 8192, 64, stall_driver=True, stall_clock=True)

    def test_stall_record(self):
        cases = record("usb-entry")["cases"]
        self.assertEqual(cases["driver-stall"], dict(driver_deadline_ms=30000, modules=1,
                         outcome="reject driver timeout", qmp_reason="guest-shutdown", terminal_psci_smc=True))
        self.assertEqual(cases["board"]["modules"], 65)

    def test_timeout_window(self):
        start = "[  2.000000][ T1] Run /velox-init as init process\n"
        stop = "[ 32.000000][ T1] VELOX07 waffle pid1 reject driver timeout run=abc\n"
        timeout_evidence(start + stop)
        for bad in (stop, start, start+stop+stop, start+stop.replace("32.000000", "31.999999"),
                    start+stop.replace("32.", "42."), start+stop.replace("32.", "??.")):
            self.assertRaises(ValueError, timeout_evidence, bad)
