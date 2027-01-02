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

    def test_lp_checksums_and_b_sentinels(self):
        from storage_check import table
        initial=baseline()[12288:12288+TABLE]
        mapping=table(initial)
        self.assertEqual(len(mapping),7)
        self.assertEqual(mapping["odm_b"],[(M,M)])
        for index in (0,13,45,80,256,300):
            corrupt=bytearray(initial)
            corrupt[index]^=1
            with self.assertRaises(ValueError):
                table(corrupt)
        _,_,header=plan(self.parts)
        self.assertEqual(table(header)["system_a"],[(8*M,M)])

    def test_shared_origin_and_forbidden_cow_overlap(self):
        from storage_check import shared_ranges
        b={"system_b":[(M,M),(4*M,M)]}
        a={"system_a":[(M,4096),(3*M,M+8192)],"system_a-cow":[(5*M,M)]}
        self.assertEqual(shared_ranges(a,b),{"system_a":12288})
        self.assertEqual(shared_ranges({"system_a":[(2*M,2*M)]},b),{})
        for start in (M+4096,3*M,4*M+8192):
            with self.assertRaises(ValueError):
                shared_ranges({**a,"system_a-cow":[(start,4096)]},b)

    def test_kernel_cow(self):
        import io
        from storage_check import kernel_cow
        disk=bytearray(4*4096)
        struct.pack_into("<IIII",disk,0,0x70416e53,1,1,8)
        struct.pack_into("<QQ",disk,4096,17,2)
        self.assertEqual(kernel_cow(io.BytesIO(disk),[(0,len(disk))]),{17:2})
        for old,new in ((17,3),(19,2),(20,4),(27,1)):
            struct.pack_into("<QQ",disk,4112,old,new)
            with self.assertRaises(ValueError):
                kernel_cow(io.BytesIO(disk),[(0,len(disk))])

    def test_snapshot_view(self):
        from storage_check import effective_spans
        origin=[(0,4*4096)]
        cow=[(50000,5*4096)]
        self.assertEqual(effective_spans(origin,cow,4096,{1:2,2:3}),
                         [(0,4096),(58192,8192),(12288,4096)])
        for bad in ({4:2},{1:5}):
            with self.assertRaises(ValueError):
                effective_spans(origin,cow,4096,bad)

    def test_verdict_requires_all_evidence(self):
        from storage_lab import classify
        evidence = """VXPKG boot_b
VXSTORE mounted
VXMENU sideload_banner
VXUSB open size=131073
VXPKG engine
VXPKG full
VXUSB done requests=3 unique=3
VXSTORE downloaded
VXSTORE verified
VXSTORE kernel_snapshots
VXSTORE finished success
"""
        disk=dict(snapshot_verified=7,a_static_verified=33)
        self.assertTrue(classify(evidence,disk,131073)["install_confirmed"])
        warnings=classify(evidence+"VXSTORE checkpoint_failure\n"*2,disk,131073)
        self.assertTrue(warnings["install_confirmed"])
        self.assertEqual(warnings["checkpoint_errors"],2)
        self.assertFalse(warnings["resume_verified"])
        interrupted=classify(evidence.replace("VXUSB done requests=3 unique=3",
            "VXUSB ack requests=2 unique=2\nVXBCB done"),disk,131073)
        self.assertTrue(interrupted["observer_expired"])
        self.assertFalse(interrupted["install_confirmed"])
        self.assertEqual(interrupted["usb_blocks_confirmed"],2)
        no_reply=classify(evidence.replace("VXUSB done requests=3 unique=3",
            "VXUSB ack requests=4 unique=3 first=1 last=1\nVXUSB error=13"),disk,131073)
        self.assertEqual(no_reply["usb_blocks_confirmed"],no_reply["expected_blocks"])
        self.assertEqual(no_reply["usb_errors"],[13])
        self.assertTrue(no_reply["engine_reported_success"])
        self.assertFalse(no_reply["usb_complete"])
        self.assertFalse(no_reply["install_confirmed"])
        for missing in ("VXSTORE downloaded","VXSTORE verified","VXSTORE finished success","VXUSB done requests=3 unique=3"):
            self.assertFalse(classify(evidence.replace(missing,""),disk,131073)["install_confirmed"])
        for key in disk:
            self.assertFalse(classify(evidence,{**disk,key:0},131073)["install_confirmed"])
        for outcome in ("VXPKG stopped","Kernel panic","VXUSB error=17"):
            self.assertFalse(classify(evidence+outcome,disk,131073)["install_confirmed"])
        for outcome in ("VXPKG fallback","VXPKG target_b","VXPKG metadata_missing"):
            with self.assertRaises(ValueError):
                classify(evidence+outcome,disk,131073)

    def test_private_copy_avoids_active_views(self):
        from private_snapshot import destinations
        from storage_check import table,shared_ranges
        a={"system_a":[(M,4*M)],"system_a-cow":[(45*M,5*M)]}
        b={"system_b":[(M,M)],"vendor_b":[(60*M,M)]}
        private=table(destinations(a,b,self.parts))
        self.assertEqual(len(private),7)
        self.assertEqual(private["odm_a"],[(61*M,M)])
        self.assertFalse(shared_ranges(private,b))
        for used in (SUPER, SUPER-6*M):
            with self.assertRaises(ValueError):
                destinations(a,{"system_b":[(M,used-M)]},self.parts)

    def test_ufs_partition_labels(self):
        from storage_lab import partition_contexts
        raw=b"/dev/block/platform/soc/1d84000.ufshc/by-name/boot_[ab] u:object_r:boot_block_device:s0\n"
        names=("vxota","metadata","super","boot_a","boot_b")
        result=partition_contexts(raw,names)
        self.assertIn(b"/dev/block/vda4 u:object_r:boot_block_device:s0",result)
        self.assertIn(b"/dev/block/vda5 u:object_r:boot_block_device:s0",result)
        self.assertNotIn(b"/dev/block/vda3",result)
        for bad in (b"",raw+raw.replace(b"boot_block",b"other_block")):
            with self.assertRaises(ValueError):
                partition_contexts(bad,names)

    def test_done_is_not_activation(self):
        from storage_lab import classify
        text="""VXPKG boot_b
VXSTORE mounted
VXMENU sideload_banner
VXUSB open size=131073
VXPKG engine
VXPKG full
VXSTORE downloaded
VXSTORE verified
VXSTORE kernel_snapshots
bootcontrolhal: failed to get disk info for xbl_a
bootcontrolhal: set_active_boot_slot: Failed to set active slot
VXUSB done requests=4 unique=3
VXSTORE finished failure
"""
        report=classify(text,dict(snapshot_verified=7,a_static_verified=33),131073)
        self.assertTrue(report["usb_complete"])
        self.assertTrue(report["slot_activation_failed"])
        self.assertTrue(report["xbl_disk_error"])
        self.assertFalse(report["install_confirmed"])
        self.assertFalse(report["safe_to_flash"])

    def test_super_capacity_rejects_bad_mirrors(self):
        from super_capacity import capacity
        data=baseline()[:99*4096]
        stats=capacity(data,self.parts)
        self.assertEqual(stats["occupied_union_bytes"],7*M)
        self.assertEqual(stats["aligned_tail_bytes"],SUPER-8*M)
        self.assertFalse(stats["safe_to_flash"])
        for offset in (4096,8192,12288,12288+5*TABLE):
            bad=bytearray(data)
            bad[offset]^=1
            with self.assertRaises(ValueError):
                capacity(bad,self.parts)

    def test_only_inactive_lp_pairs_can_be_empty(self):
        from super_capacity import capacity
        for i in range(3):
            data=bytearray(baseline()[:99*4096])
            for slot in (i,i+3):
                pos=12288+slot*TABLE
                data[pos:pos+TABLE]=bytes(TABLE)
            if i==1:
                with self.assertRaises(ValueError):
                    capacity(data,self.parts)
            else:
                result=capacity(data,self.parts)
                self.assertEqual((result["logical_tables"],result["empty_mirrors"]),(2,1))
                self.assertEqual(result["active_b_bytes"],7*M)
                self.assertEqual(result["occupied_union_bytes"],7*M)
            for slot in (i,i+3):
                data[12288+slot*TABLE]=1
            with self.assertRaises(ValueError):
                capacity(data,self.parts)

    def test_compact_sharing_requires_equal_targets(self):
        import compact_lab as compact
        parts={p:dict(size=M,sha256="a"*64) for p in DYNAMIC}
        old,new,used=compact.plan(parts,parts,3*M)
        self.assertEqual(used,3*M)
        for name in DYNAMIC:
            self.assertEqual(old[name]==new[name],name in compact.SHARED)
        for name in compact.SHARED:
            bad={**parts,name:dict(size=M,sha256="b"*64)}
            with self.assertRaises(ValueError):
                compact.plan(parts,bad,900*M)
        for budget in (0,2*M,3*M-1,SUPER-4*M):
            with self.assertRaises(ValueError):
                compact.plan(parts,parts,budget)

    def test_device_comparison_allowlist(self):
        from shared_check import compare
        reference=dict(size=M,sha256="a"*64)
        for name in ("odm","system_dlkm","vendor","vendor_dlkm"):
            script=compare(name,reference)
            self.assertIn("/dev/block/mapper/"+name+"_b",script)
            self.assertLess(script.index("blockdev --getsize64"),script.index("sha256sum"))
            self.assertNotIn("echo $sum",script)
        for name in ("system","userdata","vendor_b","super","boot"):
            with self.assertRaises(ValueError):
                compare(name,reference)
        for invalid in (dict(size=0),dict(size=1<<31),dict(sha256="bad")):
            with self.assertRaises(ValueError):
                compare("vendor",{**reference,**invalid})
