# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise the guest USB host against scripted packets, without USB devices."""
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest


HARNESS = r"""
#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <string.h>
static int bulk(int fd, unsigned ep, void *p, unsigned n) {
    (void)fd;
    return ep==1 ? (int)fread(p,1,n,stdin) : (int)fwrite(p,1,n,stdout);
}
#include "usb_package.h"
int main(void) {
    (void)virtual_transfer;
    int file=open("sample",O_RDONLY);
    return serve_rom((struct vx_link){0,1,2,0,4096},2,file,65539);
}
"""


def frame(cmd, local, remote, body=b""):
    return struct.pack("<4sIIIII", cmd, local, remote, len(body), sum(body),
                       0xffffffff ^ int.from_bytes(cmd, "little")) + body


class TransportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.folder.cleanup)
        cls.root = Path(cls.folder.name)
        cls.data = bytes(range(256))*256 + b"end"
        (cls.root/"sample").write_bytes(cls.data)
        subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", "-I", Path(__file__).resolve().parent,
                        "-x", "c", "-", "-o", "host"], cwd=cls.root, check=True, input=HARNESS.encode())

    def replay(self, wire):
        return subprocess.run(["./host"], cwd=self.root, input=wire, capture_output=True, timeout=4)

    def test_reads(self):
        ack = frame(b"OKAY", 7, 1)
        wire = ack
        expected = frame(b"OPEN", 1, 0, b"sideload-host:65539:65536\0")
        for index in [1, 0, 1]:
            wire += frame(b"WRTE", 7, 1, b"%08d" % index)
            expected += frame(b"OKAY", 1, 7)
            data = self.data[index*65536:(index+1)*65536]
            for start in range(0, len(data), 4095):
                expected += frame(b"WRTE", 1, 7, data[start:start+4095])
                wire += ack
        wire += frame(b"WRTE", 7, 1, b"DONEDONE")
        result = self.replay(wire)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, expected + frame(b"OKAY", 1, 7))
        self.assertIn(b"done requests=3 unique=2", result.stderr)

    def test_explicit_rejection(self):
        result = self.replay(frame(b"OKAY", 7, 1)+frame(b"WRTE", 7, 1, b"FAILFAIL"))
        self.assertEqual(result.returncode, 0)
        self.assertIn(b"VXUSB rejected requests=0 unique=0", result.stderr)
        self.assertNotIn(b"done", result.stderr)
        self.assertNotIn(b"WRTE", result.stdout)

    def test_malformed_requests(self):
        valid = frame(b"WRTE", 7, 1, b"00000001")
        for bad in (valid[:-1], valid[:-1]+b"0", frame(b"WRTE", 8, 1, b"00000000"),
                    frame(b"WRTE", 7, 1, b"00000002"), frame(b"WRTE", 7, 1, b"0000000x"),
                    frame(b"WRTE", 7, 1, b"0000000"), valid[:20]+bytes(4)+valid[24:]):
            result = self.replay(frame(b"OKAY", 7, 1)+bad)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(b"WRTE", result.stdout)
