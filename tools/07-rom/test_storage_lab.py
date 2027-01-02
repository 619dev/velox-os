# SPDX-License-Identifier: AGPL-3.0-only
import struct
import unittest
from zlib import crc32

from slot_replay import plan
from storage_layout import DYNAMIC, M, SUPER, TABLE, baseline, gpt, layout


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.parts = {name: {"size": M} for name in DYNAMIC}
        self.parts.update({f"firmware_{i}": {"size": M+4096} for i in range(33)})

    def test_gpt(self):
        volumes = layout(self.parts)
        self.assertEqual(len(volumes),69)
        self.assertEqual(volumes["metadata"],(2101*M,128*M))
        self.assertEqual(volumes["super"],(2229*M,SUPER))
        records = dict(gpt(volumes))
        for off,buf in records.items():
            if not buf.startswith(b"EFI PART"):
                continue
            header = bytearray(buf[:92])
            crc, = struct.unpack_from("<I",header,16)
            header[16:20]=bytes(4)
            self.assertEqual(crc32(header),crc)
            current, other = struct.unpack_from("<QQ",header,24)
            self.assertEqual(off,current*512)
            self.assertEqual(records[other*512][:8],b"EFI PART")
            table,count,stride,checksum = struct.unpack_from("<QIII",header,72)
            rows=records[table*512]
            self.assertEqual((len(rows),crc32(rows)),(count*stride,checksum))
            for i,(name,(start,size)) in enumerate(volumes.items()):
                left,right,_,raw=struct.unpack_from("<QQQ72s",rows,i*stride+32)
                self.assertEqual((left*512,(right-left+1)*512),(start,size))
                self.assertEqual(raw.decode("utf-16le").rstrip("\0"),name)

    def test_disjoint(self):
        volumes,dest,header=plan(self.parts)
        original=baseline()
        self.assertEqual(original[12288:12288+TABLE],original[12288+4*TABLE:12288+5*TABLE])
        self.assertNotEqual(original[12288:12288+TABLE],header)
        base=volumes["super"][0]
        self.assertEqual(dest["system"],base+len(original))
        ranges=sorted((start,start+self.parts[k]["size"]) for k,start in dest.items())
        for (_,end),(start,_) in zip(ranges,ranges[1:]):
            self.assertLessEqual(end,start)
        for name,(offset,size) in volumes.items():
            if name.endswith("_b"):
                self.assertTrue(all(b<=offset or a>=offset+size for a,b in ranges))

    def test_reject_invalid_sizes(self):
        for invalid in (0,1,SUPER):
            self.parts["system"]["size"]=invalid
            with self.assertRaises(ValueError):
                plan(self.parts)
