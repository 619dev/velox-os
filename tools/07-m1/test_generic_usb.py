# SPDX-License-Identifier: AGPL-3.0-only
import hashlib
import unittest

from acm.generic import bind
from target.generic_entry import pack
from target.generic_usb import check
from test_generic_entry import program


class GenericUsbTests(unittest.TestCase):
    def test_label_bound_to_exact_image_and_program(self):
        token = "1a"*16
        binary = (program()+b"reject USB suppliers\0VX1 CLOSED %s %s\n\0VX1 RELEASE \0"
                  +token.encode()+b"\0")
        image = pack(binary, 536871334)
        session = dict(label=token, image_sha256=hashlib.sha256(image).hexdigest())
        self.assertEqual(bind(image, binary, session), token)
        for bad in (dict(session, label="a"*32), dict(session, label="0"*31),
                    dict(session, image_sha256="0"*64), dict(session, extra=True)):
            self.assertRaises(ValueError, bind, image, binary, bad)
        self.assertRaises(ValueError, bind, image, binary+b"!", session)
        for corrupt in (image[:-1]+b"!", pack(binary, 0), pack(binary+b"VXUART", 536871334)):
            changed = dict(session, image_sha256=hashlib.sha256(corrupt).hexdigest())
            self.assertRaises(ValueError, bind, corrupt, binary, changed)
        self.assertRaises(ValueError, bind, corrupt, binary+b"VXUART", changed)

    def test_load_order(self):
        message = "reject USB suppliers"
        start = "Run /init as init process"
        load = "PHY /lib/modules/eud.ko errno=0"
        marker = "VELOX07 waffle pid1 "+message
        stop = "reboot: Power down"
        lines = [start, load, marker, "VELOX07 "+message, stop]
        check("\n".join(lines), "board", ["eud"])
        check("\n".join([marker, stop]), "silent", ["eud"])
        for bad in (lines[1:], lines+[load], lines+[marker], lines+["BUG:"], lines+[stop],
                    [start, marker, load]+lines[3:], lines+["USB session released"]):
            self.assertRaises(ValueError, check, "\n".join(bad), "board", ["eud"])
        conflict = "\n".join(lines).replace(message, "reject USB request")
        self.assertRaises(ValueError, check, conflict, "override", ["eud"])
        check(conflict.replace(load, ""), "override", ["eud"])
