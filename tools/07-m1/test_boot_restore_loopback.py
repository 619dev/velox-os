# SPDX-License-Identifier: AGPL-3.0-only
import hashlib
import struct
import unittest

from boot_backup import PARTS
from boot_restore_loopback import transfer
from test_fastboot_loopback import Peer, packet


class RestoreTests(unittest.TestCase):
    header = b"FB01" + packet(b"getvar:has-slot:init_boot_b")
    start = header + packet(b"download:00000008")
    data = packet(b"AND") + packet(b"ROID!")
    end = packet(b"flash:init_boot_b")
    expected = hashlib.sha256(b"ANDROID!").hexdigest()

    def test_only_exact_b_targets(self):
        for name in PARTS:
            peer = Peer(b"FB01"+packet(b"download:00000008")+self.data+
                        packet(b"flash:"+name.encode()+b"_b"))
            transfer(peer, name, 8, self.expected)
            self.assertEqual(peer.responses, b"FB01"+packet(b"DATA00000008")+packet(b"OKAY")*2)
        self.assertRaises(ValueError, transfer, Peer(b""), "userdata", 8, self.expected)

    def test_wrong_data_or_scope(self):
        for tail in (packet(b"flash:init_boot_a"), packet(b"flash:init_boot"),
                     packet(b"erase:init_boot_b"), packet(b"set_active:a"), self.end+self.end,
                     self.end+packet(b"reboot"), packet(b"flash:boot_b")):
            self.assertRaises(ValueError, transfer, Peer(self.start+self.data+tail),
                              "init_boot", 8, self.expected)
        for data in (packet(b"ANDROID?"), packet(b"ANDROID!!"), packet(b""),
                     struct.pack(">Q", 2**63), self.data[:-1]):
            self.assertRaises(ValueError, transfer, Peer(self.start+data+self.end),
                              "init_boot", 8, self.expected)
        self.assertRaises(ValueError, transfer, Peer(self.header+self.end), "init_boot", 8, self.expected)
