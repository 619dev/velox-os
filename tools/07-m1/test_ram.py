"""Offline regression cases for the lab initramfs and serial evidence."""
import gzip
import stat
import unittest

from ram.package import archive
from ram.verify import audit, validate


def sample():
    # A minimal header for the structural checks, never executed.
    data = bytearray(120)
    data[:6] = b"\x7fELF\x02\x01"
    data[18] = 183
    data[32] = 64
    data[54] = 56
    data[56] = 1
    data[64] = 1
    return bytes(data)


class RamTests(unittest.TestCase):
    def test_minimal(self):
        first = archive(sample())
        self.assertEqual(first, archive(sample()))
        audit(gzip.decompress(first))

    def test_reject_block_and_extra_payload(self):
        raw = gzip.decompress(archive(sample()))
        block = raw.replace(b"%08x" % (stat.S_IFCHR | 0o600),
                            b"%08x" % (stat.S_IFBLK | 0o600))
        for invalid in (block, raw + raw, raw[:500], raw.replace(b"dev/console", b"dev/storage"),
                        gzip.decompress(archive(sample(), b"loader", {"bad.ko": b"x"}))):
            self.assertRaises(ValueError, audit, invalid)

    def test_reject_foreign_executable(self):
        for offset in (18, 64):
            data = bytearray(sample())
            data[offset] = 3
            self.assertRaises(ValueError, audit, gzip.decompress(archive(data)))

    def test_require_both_usb_endpoints(self):
        lines = ["Linux version 6.12.122+deb13-arm64 (lab)", "Machine model: linux,dummy-virt",
                 "Run /init as init process", "using dummy_hcd", "ttyACM0: USB ACM device",
                 "HOST ttyACM0 verified 6af8b231", "VELOX07 acm roundtrip ok", "reboot: Power down"]
        validate("positive", "\n".join(lines))
        for line in lines:
            self.assertRaises(ValueError, validate, "positive", "\n".join(s for s in lines if s != line))
        self.assertRaises(ValueError, validate, "positive", "\n".join(lines + ["Kernel panic"]))
        self.assertRaises(ValueError, validate, "positive", "\n".join(lines + [lines[6]]))

    def test_disk_must_be_visible(self):
        log = ("Linux version 6.12.122+deb13-arm64 (lab)\nMachine model: linux,dummy-virt\n"
               "Run /init as init process\nusing dummy_hcd\nttyACM0: USB ACM device\n"
               "VELOX07 reject storage\nreboot: Power down\n")
        self.assertRaises(ValueError, validate, "disk", log)
        validate("disk", "[vda] 16384 512-byte logical blocks\n" + log)

    def test_callback_evidence(self):
        log = ("Linux version 6.12.122+deb13-arm64 (lab)\nMachine model: linux,dummy-virt\n"
               "Run /init as init process\nusing dummy_hcd\nttyACM0: USB ACM device\n"
               "HOST ttyACM0 verified 6af8b231\nVELOX07 acm roundtrip ok\nreboot: Power down\n")
        marker = "CALLBACK blocked=3 unknown=1 cancelled=1 ram=unchanged\n"
        valid = log.replace("HOST ", marker + "HOST ")
        validate("callbacks", valid)
        for bad in (log, valid.replace(marker, marker * 2), valid.replace("unchanged", "changed"),
                    log.replace("VELOX07 ", marker + "VELOX07 ")):
            self.assertRaises(ValueError, validate, "callbacks", bad)
        self.assertRaises(ValueError, validate, "positive", valid)
