# SPDX-License-Identifier: AGPL-3.0-only
import unittest

import compact_recovery as lab
from storage_layout import DYNAMIC,M,TABLE


class CompactRecovery(unittest.TestCase):
    def test_usb_and_recovery_are_separate(self):
        start=("VXBCB state=1\nVXPKG boot_b\nVXBCB state=0\nVXBCB state=3\n"
               "VXMENU sideload_banner\nVXUSB open size=131073\n"
               "VXCOMPACT begin\nVXCOMPACT pinned\nVXCOMPACT shared\n")
        start+="".join(f"VXCOMPACT verified {i}\n" for i in range(1,37))
        start+="VXCOMPACT published\n"
        done="VXUSB done requests=5 unique=3\n"
        end="VXSTORE status_zero\nVXBCB state=0\n"
        good=start+done+end
        self.assertTrue(lab.outcome(good,131073)["recovery_complete"])
        self.assertFalse(lab.outcome(good,131073)["slot_switch_verified"])
        for bad in (start+done,start+end,good+done,good.replace("done","rejected"),
                    good.replace("unique=3","unique=2"),good.replace("requests=5","requests=2"),
                    good.replace("VXBCB state=0",""),good+"VXSTORE finished failure",
                    good+"VXCOMPACT failed 12",good+"VXUSB error=13",good+"Kernel panic",
                    good.replace("verified 33","verified 34"),good.replace("pinned",""),
                    good.replace("131073","131074"),good+"VXBCB state=3",
                    good.replace("published",""),done+start+end):
            with self.subTest(bad=bad):
                self.assertFalse(lab.outcome(bad,131073)["recovery_complete"])
        with self.assertRaises(ValueError):
            lab.outcome(good.replace("boot_b","boot_a"),131073)

    def test_lp_publication_changes_only_a(self):
        stock={n:dict(size=M,sha256="d"*64) for n in DYNAMIC}
        updated=stock.copy()
        for n in ("system","system_ext","product"):
            updated[n]=dict(size=(132 if n=="system" else 12)*M,sha256="e"*64)
        updated.update({str(i):{} for i in range(33)})
        old,new,before,after=lab.geometry(stock,updated)
        self.assertEqual(sum(new[n][1] for n in DYNAMIC if new[n]!=old[n]),156*M)
        self.assertEqual(before[:12288],after[:12288])
        for i in range(6):
            offset=12288+i*TABLE
            self.assertEqual(before[offset:offset+TABLE]==after[offset:offset+TABLE],i not in (0,3))
        with self.assertRaises(ValueError):
            lab.geometry(stock,{**updated,"vendor":dict(size=M,sha256="a"*64)})

    def test_compact_rewrite_preserves_shared_and_checks_source(self):
        import bz2
        import io
        import payload
        from payload import field

        raw = bytes(4096)
        blob = bz2.compress(raw)
        dest = field(1, 0) + field(2, 1)
        source = io.BytesIO()
        manifest = b""
        for name in ("boot", "vendor"):
            row = field(1, name) + field(7, field(1, len(raw)))
            manifest += field(13, row + payload.operation(source, 1, dest, blob))
        prefix = bytes(24 + len(manifest) + payload.SIG)
        values = {4: source.tell(), 14: 0, 15: b"", 18: b""}
        out = io.BytesIO()
        meta = payload.rewrite(io.BytesIO(prefix + source.getvalue()), manifest, values,
                               {}, out, compact=True)
        out.seek(0)
        for name, part in payload.parts(meta[24:]):
            (op, length), = payload.operations(part)
            self.assertEqual(op[1], 8 if name == "boot" else 1)
            self.assertEqual(payload.decode(op[1], payload.read_blob(out, op), length), raw)
        with self.assertRaises(ValueError):
            payload.rewrite(io.BytesIO(prefix + bytes(source.tell())), manifest, values,
                            {}, io.BytesIO(), compact=True)

    def test_packaged_entry_requires_original_updater_and_pins(self):
        from target.route_candidate import EXTRA
        cert, updater = EXTRA
        files = {cert: b"two certificates", updater: b"original"}
        program = b'androidboot.slot_suffix = "_a"\n'
        for name, raw in files.items():
            program += b"/" + name + b"\0" + lab.sha256(raw).digest()
        lab.check_pair(program, files, b"original")
        for name in files:
            with self.assertRaises(ValueError):
                lab.check_pair(program, {**files, name: b"modified"}, b"original")
        with self.assertRaises(ValueError):
            lab.check_pair(program, files, b"other")
