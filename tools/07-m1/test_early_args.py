import unittest

from early_args import EXPECTED, classify, panic_settings
from recovery_logs import observe
from target.entry import validate
from rehearse import record


class EarlyTests(unittest.TestCase):
    def test_kernel_argument_filter(self):
        args = "console=ttynull\nbootconfig\nloglevel=6\nbootconfig\ninit=/init"
        self.assertFalse(classify(args)["rdinit_present"])
        for extra in ("rdinit=/init", "init=/init", "androidboot.dtbo_idx=7", "unknown"):
            self.assertRaises(ValueError, classify, args + "\n" + extra)
        self.assertRaises(ValueError, classify, args.replace("init=/init", "init=/other"))

    def test_panic_sources(self):
        def read(*answers):
            replies = iter(answers)
            return panic_settings(lambda command: next(replies))

        config = "CONFIG_PANIC_TIMEOUT=-1"
        self.assertEqual(read("", config, "unavailable"), record("early-args")["panic"])
        self.assertEqual(read("panic=3", config, "0"),
                         dict(compiled_seconds=-1, cmdline_seconds=3, android_runtime_seconds=0))
        for bad in ("panic", "panic=", "panic=0\npanic=0", "panic=2147483648", "unrelated"):
            self.assertRaises(ValueError, read, bad, config, "0")
        self.assertRaises(ValueError, read, "", config, "not an integer")

    def test_entry_visibility(self):
        quiet = ("Linux version 6.1.174-velox-target (lab)\nKernel command line: console=ttynull "
                 "bootconfig rdinit=/velox-init bootconfig loglevel=6 init=/init console=ttyAMA0\n"
                 "[ T1] VELOX07 waffle pid1 root-ro worker-ready\n"
                 "VELOX07 board checks complete\nreboot: Power down")
        verbose = quiet.replace("level=6", "level=7").replace(
            "[ T1]", "Run /velox-init as init process\n[ T1]")
        self.assertEqual(validate(quiet, 6), validate(verbose, 7))
        for bad in (quiet.replace("rdinit=/velox-init", "rdinit=/init"),
                    quiet.replace("init=/init ", ""), quiet.replace("worker-ready", "error"),
                    quiet + "\nRun /init as init process", quiet + "\nFailed to execute"):
            self.assertRaises(ValueError, validate, bad, 6)
        self.assertRaises(ValueError, validate, verbose.replace("Run /velox-init", "Run /init"), 7)

    def test_recovery_state_and_privacy(self):
        label = "ab" * 16

        def run(*args):
            if args == ("devices", "-l"):
                return "private recovery usb:1 transport_id:4"
            self.assertEqual(args[:3], ("-t", "4", "shell"))
            cmd = args[3]
            if cmd == "uname -r":
                return record("usb")["kernel"]
            if cmd == "getprop ro.bootmode":
                return "recovery"
            if cmd == "id -u":
                return "2000"
            if cmd == "getenforce":
                return "Enforcing"
            if cmd.startswith("grep -c "):
                return "1"
            if cmd.startswith(("if [ -r ", "if [ -x ")):
                return "yes"
            if cmd.startswith("getprop ro.boot."):
                return EXPECTED[cmd.split(".")[-1]]
            if "grep -Fxc" in cmd:
                return "match"
            if "result=absent" in cmd:
                if " run=" + label in cmd:
                    return "board"
                return "absent"
            self.assertIn("grep -Fq", cmd)
            return "reboot"

        result = observe(run)
        self.assertEqual(result["previous_console_signature"], "reboot")
        self.assertEqual(result["previous_pid1_category"], "absent")
        self.assertFalse(result["velox_marker_verified"])
        self.assertFalse(result["run_id_matched"])
        tagged = observe(run, run_id=label)
        self.assertTrue(tagged["run_id_matched"])
        self.assertEqual(tagged["previous_pid1_category"], "board")
        self.assertFalse(tagged["native_boot_verified"] or tagged["velox_marker_verified"])
        self.assertNotIn(label, str(tagged))
        def fault(*args):
            if "result=absent" in args[-1]:
                return "ambiguous"
            if "stage=none" in args[-1]:
                return "root-mount-panic"
            return run(*args)

        failed = observe(fault, run_id=label)
        self.assertEqual(failed["previous_console_fault"], "root-mount-panic")
        self.assertFalse(failed["run_id_matched"] or failed["native_boot_verified"])
        for mode in ("device", "sideload", "unauthorized", "offline"):
            self.assertRaises(ValueError, observe, lambda *a: f"private {mode} usb:1 transport_id:3")

    def test_console_rotation_and_corruption(self):
        import struct
        from target.quiet import unpack_console, CONSOLE_SIZE, MARKER

        size = CONSOLE_SIZE - 12
        contents = b"x" * (size - len(MARKER)) + MARKER
        offset = len(MARKER) // 2
        rotated = contents[-offset:] + contents[:-offset]
        header = struct.pack("<4sII", b"DBGC", offset, size)
        self.assertEqual(unpack_console(header + rotated), contents)
        part = struct.pack("<4sII", b"DBGC", 3, 3) + b"abc" + rotated[3:]
        self.assertEqual(unpack_console(part), b"abc")
        for bad in (part[:-1], b"junk" + part[4:], struct.pack("<4sII", b"DBGC", 3, 4) + rotated):
            self.assertRaises(ValueError, unpack_console, bad)
