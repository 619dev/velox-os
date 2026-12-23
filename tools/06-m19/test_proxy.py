from pathlib import Path
import tempfile
import unittest

from records19 import READY, PORT, ROWS, export, gate, lab, query_count


def packet(direction, data):
    return f" SWTPM_IO_{direction}: length {len(data)}\n" + "".join(
        " " + data[i:i+16].hex(" ") + "\n" for i in range(0, len(data), 16))


def exchange(count=0):
    return (packet("Read", gate["QUERY"]) + packet("Write", lab["packet"]("residual" if count else "zero")))


class ProxyTest(unittest.TestCase):
    def test_devices(self):
        command = lab["guest_command"]
        direct = command("log", None, root="experiment.raw")
        self.assertNotIn("-chardev", direct)
        self.assertIn("if=none,id=root,file=experiment.raw,format=raw,snapshot=on", direct)
        self.assertIn("file,id=status,path=port", command("log", None, capture="port"))
        self.assertIn("socket,id=status,path=socket", command("log", "socket"))
        with self.assertRaises(ValueError):
            command("log", "socket", capture="port")

    def test_packets(self):
        valid = exchange()
        self.assertEqual(query_count(valid*2), 2)
        for bad in (valid.replace("01 7a", "01 00"), valid.replace("155", "154"),
                    valid.replace("Write", "Read"), valid[:-5], packet("Read", gate["QUERY"]),
                    valid + exchange(1)):
            with self.assertRaises(ValueError):
                query_count(bad)

    def test_export(self):
        prefix = ("Booting Linux on physical CPU\nvelox.tpm=required\n" + exchange() + READY + "\n")
        direct = prefix + lab["START"] + "\n" + exchange()*2 + lab["DONE"] + lab["RESET"]
        conflict = (prefix + PORT + "\n" + lab["START"] +
                    "\nsystemd-reboot.service: Main process exited, code=exited, status=1/FAILURE\n" + lab["FAIL"])
        host = "Image: OK\ninitrd.img: OK\nstandard.raw: OK\ndirect reset\nambiguous blocked 10s\n"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            files = {"direct.log": direct, "ambiguous.log": conflict, "run.log": host, "port.bin": ""}
            for name, data in files.items():
                (root / name).write_text(data)
            self.assertEqual(export(root), ROWS)
            for name, bad in (
                ("direct.log", direct.replace(exchange()*2, exchange())),
                ("direct.log", direct.replace(READY, "")),
                ("ambiguous.log", conflict.replace(PORT, "")),
                ("ambiguous.log", conflict.replace(exchange(), "")),
                ("ambiguous.log", conflict.replace(lab["FAIL"], exchange() + lab["FAIL"])),
                ("ambiguous.log", conflict + lab["RESET"]),
                ("run.log", host.replace("10s", "1s")),
                ("port.bin", "unexpected"),
            ):
                (root / name).write_text(bad)
                with self.assertRaises(ValueError):
                    export(root)
                (root / name).write_text(files[name])
