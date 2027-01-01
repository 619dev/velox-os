# SPDX-License-Identifier: AGPL-3.0-only
from io import BytesIO
import struct
import unittest

from builtin.check import digest
from fastboot_loopback import receive
from rehearse import record
from target.entry_check import check_usb_binary
from target.image_v4 import arm64, encode, trial_payload
from target.received_boot import receive as guest_input
from test_image_v4 import image, flip


def packet(data):
    return struct.pack(">Q", len(data)) + data


class Peer:
    """Force short reads across every TCP header and command."""
    def __init__(self, stream):
        self.stream = BytesIO(stream)
        self.responses = bytearray()

    def recv(self, count):
        return self.stream.read(min(count, 3))

    def sendall(self, data):
        self.responses.extend(data)


class Loopback(unittest.TestCase):
    start = b"FB01" + packet(b"download:00000008")
    data = packet(b"AND") + packet(b"ROID!")
    boot = packet(b"boot")

    def test_replies(self):
        for case, reply in (("accepted", packet(b"OKAY")), ("boot_failed", packet(b"FAILtest boot failure")),
                            ("boot_disconnected", b""), ("download_failed", packet(b"FAILtest download failure"))):
            downloaded = case != "download_failed"
            peer = Peer(self.start + self.data + (self.boot if downloaded else b""))
            self.assertEqual(receive(peer, 8, case), b"ANDROID!")
            self.assertEqual(peer.responses, b"FB01" + packet(b"DATA00000008") +
                             (packet(b"OKAY") if downloaded else b"") + reply)
        self.assertRaises(ValueError, receive, Peer(self.start+self.data+self.boot), 8, "download_failed")

    def test_bad_transaction(self):
        for data in (b"FB02", b"FB01" + packet(b"download:00000009"), self.start + packet(b""),
                     self.start + struct.pack(">Q", 1 << 48), self.start + self.data[:-1],
                     self.start + packet(b"ANDROID!!"), self.start + self.data + packet(b"reboot"),
                     self.start + self.data + self.boot*2):
            self.assertRaises(ValueError, receive, Peer(data), 8, "accepted")

    def test_only_verified_capture_reaches_guest(self):
        token = "ab" * 16
        raw = image()
        plain = encode(raw, 123)
        tagged = trial_payload(plain, token, usb_id=token, return_id=token)
        report = dict(kernel_sha256=digest(raw), kernel_bytes=len(raw),
                      transport=dict(payload_bytes=len(plain), untagged_sha256=digest(plain),
                                     runtime_bytes=arm64(raw)))
        stream = token.encode() + tagged
        self.assertEqual(guest_input(BytesIO(stream), report), (token, tagged, plain, raw))
        for invalid in (stream[:-1], stream+b"x", flip(stream, 0), flip(stream, 32+44),
                        flip(stream, 32+1580), flip(stream, 32+4096), flip(stream, -1)):
            self.assertRaises(ValueError, guest_input, BytesIO(invalid), report)

    def test_usb_profile_markers(self):
        fields = (b"reject USB suppliers", b"VX1 CLOSED %s %s\n", b"VX1 RELEASE ")
        binary = b"\0".join(fields)
        check_usb_binary(binary)
        for field in fields:
            self.assertRaises(ValueError, check_usb_binary, binary.replace(field, b""))
        for other in (b"dummy_udc.0", b"VXUART", b"VXCUT ", b"soft_connect", b"/sys/kernel/boot_adsp/boot"):
            self.assertRaises(ValueError, check_usb_binary, binary+other)

    def test_record(self):
        result = record("fastboot-loopback")
        sample = record("usb-entry")
        self.assertEqual(result["untagged_sha256"], sample["transport"]["untagged_sha256"])
        self.assertEqual(result["modeled_usb"], record("usb-receive")["cases"])
        self.assertEqual(result["virtual_boot"], {k: sample["cases"][k] for k in ("board", "silent")})
        self.assertEqual(result["modeled_descriptor_cases"], 8)
        self.assertFalse(any(result[k] for k in ("physical_usb_verified", "bootloader_acceptance_verified",
                                                 "persistent_write_ruled_out", "native_boot_verified")))
        cases = result["loopback"]
        self.assertFalse(cases["download_failed"]["boot_requested"])
        self.assertTrue(cases["boot_disconnected"]["boot_requested"])
        self.assertEqual(cases["boot_failed"]["client_exit"], cases["boot_disconnected"]["client_exit"])
