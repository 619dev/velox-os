# SPDX-License-Identifier: AGPL-3.0-only
import struct
import unittest

from rehearse import record
from target.direct import loaders
from target.generic_direct import command, full_config, layout


class GenericDirectTests(unittest.TestCase):
    def test_config(self):
        raw = b"k="+b"x"*48+b"\n"
        raw += b"".join(b"key%d="%i+b"x"*22+b"\n" for i in range(9))
        raw += b"androidboot.dtb_idx=2\n"
        raw = raw.replace(b"key0=", b"key0="+b"x"*(331-len(raw)))
        config = raw+struct.pack("<II", len(raw), sum(raw))+b"#BOOTCONFIG\n"
        observed = record("boot-identity")
        result = full_config(config, observed)
        self.assertEqual(len(result), 1346)
        self.assertEqual(result[-20:], struct.pack("<II", 1326, sum(result[:-20]))+b"#BOOTCONFIG\n")
        self.assertEqual(result.count(b"veloxlab.field"), 28)
        self.assertTrue(result[:-20].endswith(b"androidboot.dtb_idx=2\n#lab\n"))
        self.assertRaises(ValueError, full_config, config[:-1], observed)
        for k in ("lines", "rendered_bytes", "longest_line_bytes"):
            self.assertRaises(ValueError, full_config, config, dict(observed, **{k: observed[k]+1}))

    def test_geometry(self):
        window = record("window")
        chosen = record("boot-placement")["chosen"]
        modified = record("modified-init")
        args = [window, chosen, modified, 36306944, 17664990, 1346]
        pos = layout(*args)
        self.assertEqual(pos["end"]-pos["ram"], 17666336)
        self.assertEqual(pos["zero_fill"], 0)
        self.assertEqual(pos["end_margin"], chosen["end_margin_bytes"])
        for index, value in ((1,dict(chosen, slot="a")), (3,36306945), (4,17664991),
                             (4,17664990+(256<<20)), (5,1347)):
            bad = args.copy()
            bad[index] = value
            self.assertRaises(ValueError, layout, *bad)

    def test_no_extra_boot_override(self):
        vendor = bytes(28)+b"sysctl.kernel.firmware_config.force_sysfs_fallback=1 bootconfig"
        early = record("early-args")
        self.assertTrue(command(vendor, early).endswith(" init=/init loglevel=6"))
        self.assertRaises(ValueError, command, vendor+b" panic=1", early)
        self.assertRaises(ValueError, command, vendor, dict(early, rdinit_present=True))

    def test_storage_is_virtual_and_readonly(self):
        self.assertNotIn("-blockdev", loaders(1,2,3,storage=False))
        args = loaders(1,2,3,storage=True)
        self.assertEqual(args[args.index("-blockdev")+1],
                         "driver=null-co,node-name=sentinel,size=16777216,read-only=on")
