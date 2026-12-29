# SPDX-License-Identifier: AGPL-3.0-only
import gzip
import unittest

from builtin.check import verify_archive
from ram.package import archive
from target.fixture import verify_board
from target.quiet import MARKER, MISSING, evidence


class MissingInit(unittest.TestCase):
    def test_serial_order_and_reason(self):
        entry = "Run /velox-init as init process"
        marker = "[pid1] " + MISSING.decode()
        reason = "VELOX07 reject missing init"
        stop = "reboot: Power down"
        log = "\n".join([entry, marker, reason, stop])
        verify_board("missing-init", log)
        for bad in (log.replace(marker, ""), log.replace(reason, "VELOX07 reject split inputs"),
                    log.replace(marker, marker * 2), log + MARKER.decode(),
                    "\n".join([entry, reason, marker, stop]), log + "Run /init as init process"):
            with self.assertRaises(ValueError):
                verify_board("missing-init", bad)

    def test_silent_requires_distinct_signal(self):
        stop = b"reboot: Power down"
        self.assertEqual(evidence(MISSING + stop, False, missing=True)["missing_init_count"], 1)
        for bad in (stop, MISSING, stop + MISSING, MISSING*2 + stop, MARKER + MISSING + stop):
            with self.assertRaises(ValueError):
                evidence(bad, False, missing=True)
        for success in (True, False):
            with self.assertRaises(ValueError):
                evidence(MISSING + stop, success)

    def test_embedded_nodes_are_exact(self):
        elf = b"\x7fELFdemo"
        raw = gzip.decompress(archive(elf, overlay=True))
        offset = raw.index(b"TRAILER!!!") - 110
        nodes = bytearray()
        for name, mode, major, minor in ((b"sys", 0o40755, 0, 0), (b"dev", 0o40755, 0, 0),
                                         (b"dev/console", 0o20600, 5, 1), (b"dev/kmsg", 0o20600, 1, 11)):
            fields = (1, mode, 0, 0, 1, 0, 0, 0, 0, major, minor, len(name)+1, 0)
            nodes.extend(b"070701" + b"".join(b"%08x" % x for x in fields) + name + b"\0")
            nodes.extend(bytes(-len(nodes) % 4))
        full = raw[:offset] + nodes + raw[offset:]
        verify_archive(full, elf, diagnostic=True)
        with self.assertRaises(ValueError):
            verify_archive(full, elf)
        for bad in (raw, full.replace(b"dev/kmsg", b"dev/null"), full.replace(b"0000000b", b"0000000a"),
                    full.replace(b"00002180", b"000021b6")):
            with self.assertRaises(ValueError):
                verify_archive(bad, elf, diagnostic=True)
