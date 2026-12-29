import unittest

from target.smc import check_boot, psci


class Tree:
    def __init__(self, method="smc", disabled=False, count=1):
        self.method, self.disabled, self.count = method, disabled, count

    def nodes(self):
        return range(self.count)

    def strings(self, node, prop):
        return ["arm,psci-1.0"] if prop == "compatible" else [self.method]

    def path(self, node):
        return "/soc/psci"

    def status(self, path):
        return ["disabled"] if self.disabled and path == "/soc" else ["okay"]


class SmcTests(unittest.TestCase):
    def test_enabled_conduit(self):
        self.assertEqual(psci(Tree(), "smc")["method"], "smc")
        for invalid in (Tree("hvc"), Tree(disabled=True), Tree(count=0), Tree(count=2)):
            self.assertRaises(ValueError, psci, invalid, "smc")

    def test_both_boots(self):
        markers = ["psci: probing for conduit method from DT.", "psci: PSCIv1.1 detected in firmware.",
                   "psci: Using standard PSCI v0.2 function IDs"]
        boot = "\n".join(markers)
        reset = "\nreboot: Restarting system\n"
        check_boot(boot + reset + boot)
        for bad in (boot, boot + boot + reset, boot + reset + boot + reset,
                    boot + reset + boot.replace(markers[1], "")):
            self.assertRaises(ValueError, check_boot, bad)
