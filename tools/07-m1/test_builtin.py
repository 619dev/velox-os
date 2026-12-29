import gzip
import unittest

from builtin.check import evidence, verify_archive
from ram.package import archive


class BuiltinTests(unittest.TestCase):
    def test_only_independent_entry_allowed(self):
        elf = b"\x7fELFsample"
        raw = gzip.decompress(archive(elf, overlay=True))
        verify_archive(raw, elf)
        for bad in (gzip.decompress(archive(elf)), raw + raw, raw[:125],
                    raw.replace(b"sample", b"tamper"), raw.replace(b"velox-init", b"other-init")):
            self.assertRaises(ValueError, verify_archive, bad, elf)

    def test_early_boot_evidence(self):
        lines = ["Linux version 6.1.174-velox-lab (test)", "Machine model: linux,dummy-virt",
                 "Load bootconfig: 232 bytes 18 nodes", "Kernel command line: rdinit=/velox-init",
                 "Run /velox-init as init process", "VELOX07 pid1 split bootconfig root-ro tmpfs worker-ready",
                 "reboot: Power down"]
        log = "\n".join(lines)
        evidence(log, True)
        self.assertRaises(ValueError, evidence, log, False)
        for line in lines:
            self.assertRaises(ValueError, evidence, log.replace(line, ""), True)
        for bad in ("Kernel panic", "Run /init as init process", "rdinit=/init", "VELOX07 reject"):
            self.assertRaises(ValueError, evidence, log + "\n" + bad, True)
        lines[2] = "no bootconfig found"
        lines[5] = "VELOX07 reject split inputs"
        evidence("\n".join(lines), False)

    def test_target_changes_only_entry_and_archive(self):
        from builtin.config import requested, settings
        original = ('CONFIG_INITRAMFS_SOURCE=""\nCONFIG_CMDLINE="console=ttynull bootconfig"\n'
                    'CONFIG_CMDLINE_EXTEND=y\nCONFIG_SCSI_UFS_QCOM=m\n')
        target = settings(requested(original))
        self.assertEqual(target["CONFIG_SCSI_UFS_QCOM"], "m")
        self.assertEqual(target["CONFIG_CMDLINE"], '"console=ttynull bootconfig rdinit=/velox-init"')
        self.assertEqual(target["CONFIG_INITRAMFS_SOURCE"], '"/work/velox.list"')
        for wrong in (original + "CONFIG_INITRAMFS_FORCE=y\n", requested(original),
                      original.replace("bootconfig", "bootconfig rdinit=/init"),
                      original.replace("EXTEND=y", "EXTEND=n")):
            self.assertRaises(ValueError, requested, wrong)
