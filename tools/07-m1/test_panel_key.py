# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path
import subprocess
import tempfile
import unittest

from panel_key import PROBE, analyze


class PanelKey(unittest.TestCase):
    def test_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            driver = root/"bus/platform/drivers/gpio-keys"
            node = root/"firmware/devicetree/base/soc/gpio_keys"
            device = root/"devices/platform/gpio_keys"
            source = device/"input/input31"
            event = source/"event7"
            inputs = root/"class/input"
            numbers = root/"dev/char"
            for path in (driver, node, event, source/"capabilities", inputs, numbers):
                path.mkdir(parents=True)
            (device/"driver").symlink_to(driver)
            (device/"of_node").symlink_to(node)
            (source/"device").symlink_to(device)
            (source/"phys").write_text("gpio-keys/input0\n")
            (source/"capabilities/key").write_text("4000000000000 0\n")
            (event/"device").symlink_to(source)
            (event/"dev").write_text("13:71\n")
            (inputs/"event7").symlink_to(event)
            (numbers/"13:71").symlink_to(event)

            def sample():
                raw = subprocess.check_output(["sh", "-c", PROBE.replace("/sys/", str(root)+"/")],
                                              text=True).strip()
                return analyze(raw)
            self.assertTrue(sample()["unique"])
            (inputs/"event0").symlink_to(event)
            self.assertFalse(sample()["unique"])
            (inputs/"event0").unlink()
            (source/"capabilities/key").write_text("c000000000000 0\n")
            self.assertEqual(sample()["volume_down_only"], 0)
            (driver/"module").symlink_to(device)
            self.assertEqual(sample()["driver_matches"], 0)
        for bad in ("1 2 1 1", "0 0 0 1", "private", "1 1 1 1 1"):
            self.assertRaises(ValueError, analyze, bad)

    def test_hold_and_cancel(self):
        source = r"""
#include <assert.h>
#include <fcntl.h>
#define VELOX_PANEL_STOP
#include "driver_guard.h"
#include "panel_hold.h"
static int pipefd[2];
static int stuck(void) { for (;;) pause(); }
static int request(void) {
    assert(write(pipefd[1], "K", 1) == 1);
    return stuck();
}
static int error(void) {
    assert(write(pipefd[1], "E", 1) == 1);
    return stuck();
}
int main(void) {
    struct panel_hold key = {0};
    for (int i = 0; i < 3000; i += 50) assert(!panel_held(&key, i, true));
    assert(!panel_held(&key, 3000, false));
    for (int i = 3050; i < 5050; i += 50) assert(!panel_held(&key, i, true));
    assert(panel_held(&key, 5050, true));
    assert(!panel_held(&key, 5100, true));
    assert(!panel_held(&key, 5150, false));
    assert(!panel_held(&key, 5200, true));
    assert(!panel_held(&key, 8000, true));
    for (int i = 8050; i < 11000; i += 50) assert(!panel_held(&key, i, true));
    for (int i = 11000; i < 15000; i += 50) assert(!panel_held(&key, i, i % 500 != 0));
    assert(pipe(pipefd) == 0);
    assert(fcntl(pipefd[0], F_SETFL, O_NONBLOCK) == 0);
    assert(guarded_until(request, 1, 1000, pipefd[0]) == DRIVER_CANCELLED);
    assert(guarded_until(error, 1, 1000, pipefd[0]) == DRIVER_FAILED);
    assert(guarded_until(stuck, 1, 50, pipefd[0]) == DRIVER_TIMEOUT);
    assert(waitpid(-1, NULL, WNOHANG) < 0 && errno == ECHILD);
}
"""
        include = Path(__file__).resolve().parents[2]/"platform/oneplus12/ram"
        with tempfile.TemporaryDirectory() as tmp:
            program = Path(tmp)/"stop"
            subprocess.run(["cc", "-Wall", "-Werror", "-I", str(include), "-x", "c", "-", "-o",
                            str(program)], text=True, input=source, check=True)
            subprocess.run([program], check=True, timeout=4)

    def test_arm64_cancellation(self):
        from rehearse import record
        report = record("panel-key-lab")
        self.assertTrue(report["virtual_hardware"])
        self.assertFalse(report["native_boot_verified"] or report["display_verified"])
        self.assertNotEqual(report["kernel_sha256"], record("panel-candidate")["kernel_sha256"])
        cases = report["cases"]
        for key, status in (("key-stop", "stop volume down"), ("driver-stall", "reject driver timeout")):
            result = cases[key]
            self.assertEqual(result["loaded"], 10)
            self.assertEqual(result["outcome"], status)
            self.assertTrue(result["terminal_psci_smc"])
            self.assertEqual(result["qmp_reason"], "guest-shutdown")
        for key in ("project-match", "full-command"):
            self.assertEqual(cases[key], record("panel-board")["cases"][key])
