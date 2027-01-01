# SPDX-License-Identifier: AGPL-3.0-only
import tempfile
import unittest
from sideload_lab import BLOCK, transfer


class Client:
    def __init__(self, source, block=BLOCK):
        request = b"sideload-host:%d:%d" % (len(source), block)
        self.data = b"%04x" % len(request) + request
        self.source = source
        self.requests = []

    def recv(self, n):
        data, self.data = self.data[:min(n, 3079)], self.data[min(n, 3079):]
        return data

    def sendall(self, data):
        self.requests.append(data)
        if data.isdigit():
            offset = int(data)*BLOCK
            self.data += self.source[offset:offset+BLOCK]


class TransferTests(unittest.TestCase):
    def test_tail(self):
        for extra in (1, 48745, BLOCK):
            raw = b"a"*BLOCK + b"z"*extra
            peer = Client(raw)
            with tempfile.TemporaryFile() as src, tempfile.TemporaryFile() as dest:
                src.write(raw)
                src.flush()
                result = transfer(peer, src, dest)
                dest.seek(0)
                self.assertEqual(dest.read(), raw)
                self.assertEqual(result["received_bytes"], len(raw)+extra)
                self.assertEqual(peer.requests, [b"OKAY", b"00000001", b"00000000", b"00000001", b"DONEDONE"])

    def test_fail_closed(self):
        raw = bytes(BLOCK+1)
        for peer in (Client(raw, 512), Client(raw[:-1]), Client(raw[:-1]+b"x"), Client(raw)):
            if peer.source == raw and b":65536" in peer.data:
                peer.source = raw[:-1]
            with tempfile.TemporaryFile() as src, tempfile.TemporaryFile() as dest:
                src.write(raw)
                src.flush()
                with self.assertRaises(ValueError):
                    transfer(peer, src, dest)
                self.assertNotIn(b"DONEDONE", peer.requests)
