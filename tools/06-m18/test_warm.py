from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

import records18
import warm

lab = warm.lab


def console(index):
    text = (warm.BOOT + "\nKernel command line: velox.tpm=required\n" + records18.COMMAND
            + "\n[ 15.000] systemd[1]: " + lab["START"] + "\n")
    if index == 3:
        return text + "systemd-reboot.service: Main process exited, code=exited, status=1/FAILURE\n" + lab["FAIL"]
    return text + "[ 25.000] systemd[1]: " + lab["DONE"] + "\n" + lab["RESET"]


class WarmBoot(unittest.TestCase):
    def test_reset_opt_in(self):
        before = lab["guest_command"]("log", "socket")
        self.assertIn("-no-reboot", before)
        before.remove("-no-reboot")
        self.assertEqual(before, lab["guest_command"]("log", "socket", allow_reset=True))

    def test_previous_reply(self):
        channel = Mock()
        nonces = [bytes([i])*16 for i in range(7)]
        channel.recv.side_effect = nonces
        trace = Mock()
        trace.read_text.side_effect = [
            "".join(console(i) for i in range(1, boot)) + console(boot).split(lab["START"])[0] + lab["START"]
            for boot in (1, 1, 2, 2, 2, 3, 3)]
        warm.serve(channel, trace)
        sent = [call.args[0] for call in channel.sendall.call_args_list]
        self.assertEqual(sent[:6], [nonce + lab["packet"](kind) for nonce, kind in
                                     zip(nonces, ("zero", "zero", "residual", "zero", "zero", "zero"))])
        self.assertEqual(sent[6], sent[4])
        self.assertNotEqual(sent[6][:16], nonces[6])

    def test_nonce_reuse_and_early_query(self):
        for values in ([bytes(16), bytes(16)], [bytes(15)], [bytes(16), bytes([1])*16, bytes(16)]):
            channel = Mock()
            channel.recv.side_effect = values
            trace = Mock()
            trace.read_text.return_value = warm.BOOT + lab["START"]
            with self.assertRaisesRegex(ValueError, "nonce"):
                warm.serve(channel, trace)
        channel.recv.side_effect = [bytes(16)]
        trace.read_text.return_value = warm.BOOT
        with self.assertRaisesRegex(ValueError, "outside"):
            warm.serve(channel, trace)

    def test_evidence(self):
        first, second, third = map(console, (1, 2, 3))
        valid = first + second + third
        records18.check_console(valid)
        for bad in (first + third, valid + first, valid + lab["RESET"], second + third + first,
                    first + second.replace("25.000", "24.999") + third,
                    valid.replace(records18.COMMAND, "", 1), valid.replace("1/FAILURE", "14/ALRM"),
                    valid.replace("velox.tpm=required", "", 1)):
            with self.assertRaises(ValueError):
                records18.check_console(bad)
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "serial.log").write_text(valid)
            host = ("Image: OK\ninitrd.img: OK\nstandard.raw: OK\n1 zero\n1 zero\n2 residual\n"
                    "2 zero\n2 zero\n3 zero\n3 previous\nqemu-system-aarch64: terminating on signal 15 from pid 1\n"
                    "blocked after replay, observed 10s\n")
            (folder / "run.log").write_text(host)
            self.assertEqual(records18.export(folder), records18.ROWS)
            for marker in ("standard.raw: OK", "2 residual", "3 previous", "observed 10s"):
                (folder / "run.log").write_text(host.replace(marker, ""))
                with self.assertRaises(ValueError):
                    records18.export(folder)
