"""Run inside the pinned builder, in the directory with the extracted kernel data."""
from pathlib import Path
import subprocess
import tempfile
import unittest

import board


class BoardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = Path("pinephone-1.2.dtb").read_bytes()
        cls.probe = Path("probe-test").resolve()

    def test_truncated(self):
        for bad in (b"", self.raw[:100], self.raw[:-1], b"xxxx" + self.raw[4:]):
            with self.assertRaises(ValueError):
                board.prepare(bad)

    def test_wrong_source(self):
        for path, prop, value in [
            ("/", "compatible", b"pine64,pinephone-1.1\0"),
            ("/aliases", "serial0", b"/soc/serial@1c28400\0"),
            ("/chosen", "stdout-path", b"serial1:115200n8\0"),
            (board.UART, "status", b"disabled\0"),
            (board.HOSTS[2], "bus-width", bytes.fromhex("00000004")),
        ]:
            tree = board.Tree(self.raw)
            tree.set(path, prop, value)
            with self.assertRaises(ValueError):
                board.prepare(tree.pack())

    def test_required_drivers(self):
        config = Path("config").read_text()
        board.check_config(config)
        for name in board.BUILTIN:
            with self.assertRaises(ValueError):
                board.check_config(config.replace(f"CONFIG_{name}=y", f"CONFIG_{name}=m"))
        with self.assertRaises(ValueError):
            board.check_config(config.replace("CONFIG_MMC_SUNXI=m", "CONFIG_MMC_SUNXI=y"))

    def test_live_tree_checks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            block = root / "block"
            block.mkdir()
            base = root / "firmware/devicetree/base"
            tree = board.Tree(Path("pinephone-ram.dtb").read_bytes())
            tree.check(b"disabled\0")

            def prop(node, name):
                file = base / node.lstrip("/") / name
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_bytes(tree.get(node, name))
                return file

            def run(mode="pinephone"):
                return subprocess.check_output([self.probe, mode], text=True, cwd=root).strip()

            self.assertEqual(run(), "reject missing-dt")
            compatible = prop("/", "compatible")
            prop("/aliases", "serial0")
            uart = prop(board.UART, "status")
            for host in board.HOSTS:
                prop(host, "status")
            self.assertEqual(run(), "pinephone dt-1.2 ram-init ok")
            self.assertEqual(run("qemu"), "reject qemu-dt")
            for host in board.HOSTS:
                prop(host, "status").write_bytes(b"okay\0")
                self.assertEqual(run(), "reject storage-dt")
                prop(host, "status")
            uart.unlink()
            self.assertEqual(run(), "reject uart")
            prop(board.UART, "status")
            compatible.write_bytes(b"pine64,pinephone-1.2\0")
            self.assertEqual(run(), "reject board")
            prop("/", "compatible")
            (block / "mmcblk0").mkdir()
            self.assertEqual(run(), "reject mmc")

    def test_boot_profile(self):
        text = Path("/board/extlinux.conf").read_text()
        entries = dict(line.strip().split(maxsplit=1) for line in text.splitlines())
        self.assertEqual(entries["default"], entries["label"])
        self.assertEqual(entries["linux"], "/Image")
        self.assertEqual(entries["initrd"], "/probe.cpio.gz")
        self.assertEqual(entries["fdt"], "/pinephone-ram.dtb")
        self.assertEqual(entries["append"].split(), [
            "console=ttyS0,115200n8", "rdinit=/init", "ro", "panic=0", "VELOX_PROBE=pinephone"])
