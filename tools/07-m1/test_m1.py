import bz2
import lzma
import base64
import hashlib
from pathlib import Path
import struct
import tempfile
import unittest
import zipfile

from device import PARTS, PROFILE, PROPS, capture, check, lock_report
from extract import decode, operations, extract
from kit import targets, verify
from layout import parse


def field(tag, value):
    assert len(value) < 128
    return bytes([8 * tag + 2, len(value)]) + value


def partition(name):
    raw = name.encode()
    info = bytes([8, len(raw)]) + field(2, hashlib.sha256(raw).digest())
    return field(13, field(1, raw) + field(7, info))


def digest(raw):
    return base64.b64encode(hashlib.sha256(raw).digest()).decode()


class Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.ota = self.folder / "ota.zip"
        self.props = dict.fromkeys(PROPS, "")
        self.props.update({"ro.product.device": "OP5929L1", "ro.product.model": "PJD110",
                           "ro.product.odm.device": "OP5929L1", "ro.product.vendor.device": "OP595DL1",
                           "ro.crdroid.device": "waffle", "ro.lineage.device": "waffle",
                           "ro.build.version.sdk": "36", "ro.build.date.utc": "123456",
                           "ro.build.version.security_patch": "2026-06-01",
                           "ro.build.ab_update": "true", "ro.virtual_ab.enabled": "true",
                           "ro.boot.verifiedbootstate": "orange", "ro.soc.model": "SM8650",
                           "ro.product.cpu.abi": "arm64-v8a", "ro.boot.slot_suffix": "_b",
                           "ro.boot.flash.locked": "0", "ro.boot.vbmeta.device_state": "unlocked",
                           "ro.crdroid.version": "synthetic", "ro.build.fingerprint": "fixture",
                           "ro.build.version.incremental": "123"})
        self.rows = "SECRET device usb:1 transport_id:9\n"
        self.data = capture(self.fake)
        self.manifest = b"".join(partition(p) for p in PROFILE["support"])
        for p in PROFILE["support"]:
            (self.folder / (p + ".img")).write_bytes(p.encode())

    def fake(self, *args):
        if args == ("devices", "-l"):
            return self.rows
        self.assertEqual(args[:3], ("-t", "9", "shell"))
        if args[3] == "getprop":
            return self.props[args[4]]
        return {("ls", "-1", "/dev/block/by-name"): "\n".join(PARTS | {"userdata"}),
                ("uname", "-r"): "6.1", ("getenforce",): "Enforcing"}[args[3:]]

    def pack(self, corrupt=False, extra=""):
        header = struct.pack(">4sQQI", b"CrAU", 2, len(self.manifest), 0) + self.manifest
        payload = header + b"X"
        with zipfile.ZipFile(self.ota, "w") as archive:
            archive.writestr("META-INF/com/android/metadata",
                             "ota-type=AB\npre-device=OP5929L1,OP595DL1\npost-sdk-level=36\n"
                             "post-security-patch-level=2026-06-01\npost-timestamp=123456\npost-build=fixture\npost-build-incremental=123\n" + extra)
            archive.writestr("payload_properties.txt",
                             f"FILE_HASH={digest(payload)}\nFILE_SIZE={len(payload)}\n"
                             f"METADATA_HASH={digest(header)}\nMETADATA_SIZE={len(header)}\n")
            archive.writestr("payload.bin", header + b"Y" if corrupt else payload)

    def test_offline_only(self):
        self.pack()
        result = verify(self.data, self.ota, self.folder)
        self.assertTrue(result["offline_match"])
        for k in ("recovery_verified", "signature_verified", "native_boot_verified"):
            self.assertFalse(result[k])
        self.assertNotIn("SECRET", str(self.data))
        self.assertNotIn("userdata", str(self.data))

    def test_transport(self):
        for self.rows in ("", self.rows * 2, self.rows.replace("device", "unauthorized"),
                          self.rows.replace("usb:1", "wifi")):
            self.assertRaises(ValueError, capture, self.fake)

    def test_identity(self):
        for key in ("ro.product.device", "ro.soc.model", "ro.crdroid.device",
                    "ro.boot.slot_suffix", "ro.product.vendor.device", "ro.crdroid.version"):
            with self.subTest(key=key):
                self.assertRaises(ValueError, check, dict(self.data, properties=self.props | {key: ""}))
        self.assertRaises(ValueError, check, dict(self.data, partitions=["boot_a"]))

    def test_mixed_build(self):
        self.pack()
        self.data["properties"]["ro.build.version.incremental"] = "124"
        self.assertRaisesRegex(ValueError, "incremental", verify, self.data, self.ota, self.folder)

    def test_delta(self):
        self.pack(extra="pre-build=earlier\n")
        self.assertRaises(ValueError, verify, self.data, self.ota, self.folder)
        for suffix in (b"\x60\x01", b"\x80\x01\x01", partition("boot"), b"\x80", b"\x6a\xff\x01"):
            self.assertRaises(ValueError, targets, self.manifest + suffix)
        self.assertRaises(ValueError, targets, partition("boot"))

    def test_payload_corruption(self):
        self.pack(corrupt=True)
        self.assertRaisesRegex(ValueError, "payload hash", verify, self.data, self.ota, self.folder)

    def test_image_corruption(self):
        self.pack()
        (self.folder / "boot.img").write_bytes(b"BOOT")
        self.assertRaisesRegex(ValueError, "boot digest", verify, self.data, self.ota, self.folder)
        (self.folder / "boot.img").unlink()
        self.assertRaisesRegex(ValueError, "absent", verify, self.data, self.ota, self.folder)

    def test_lock_is_separate(self):
        self.assertEqual(lock_report(self.props), "android-reports-unlocked")
        props = self.data["properties"]
        props["ro.boot.flash.locked"] = "1"
        self.assertEqual(lock_report(props), "unresolved")
        props.update({"ro.boot.vbmeta.device_state": "locked", "ro.boot.verifiedbootstate": "green"})
        self.pack()
        report = verify(self.data, self.ota, self.folder)
        self.assertEqual(report["android_lock_report"], "android-reports-locked")
        self.assertFalse(report["bootloader_verified"])

    def test_mismatched_metadata(self):
        self.pack()
        for key in ("ro.build.date.utc", "ro.build.version.sdk", "ro.build.version.security_patch"):
            self.data["properties"] = self.props | {key: "42"}
            self.assertRaisesRegex(ValueError, "mismatch", verify, self.data, self.ota, self.folder)

    def test_decoders(self):
        raw = b"hello" * 8192
        for code, blob in ((0, raw), (1, bz2.compress(raw)), (8, lzma.compress(raw))):
            self.assertEqual(decode(code, blob, len(raw)), raw)
            self.assertRaises(ValueError, decode, code, blob + b"!", len(raw))
            self.assertRaises(ValueError, decode, code, blob, 1)
        self.assertRaises(ValueError, decode, 3, raw, len(raw))

    def test_failed_extraction_leaves_no_images(self):
        self.pack()
        path = self.folder / "new"
        self.assertRaisesRegex(ValueError, "incomplete", extract, self.data, self.ota, path)
        self.assertFalse(path.exists())
        self.assertRaises(ValueError, extract, self.data, self.ota, self.folder)
        self.assertRaises(ValueError, operations, bytes([24, 1]), {})

    def test_split_boot(self):
        head = bytearray(4096)
        head[:8] = b"ANDROID!"
        struct.pack_into("<4I", head, 8, 1024, 0, 0, 1584)
        struct.pack_into("<I", head, 40, 4)
        self.assertEqual(parse("boot", head, 8192)["kernel_bytes"], 1024)
        self.assertRaises(ValueError, parse, "boot", head, 4096)
        self.assertRaises(ValueError, parse, "init_boot", head, 8192)
        struct.pack_into("<2I", head, 8, 0, 1024)
        self.assertEqual(parse("init_boot", head, 8192)["ramdisk_bytes"], 1024)
        self.assertRaises(ValueError, parse, "boot", head, 8192)

    def test_layout_bounds(self):
        head = bytearray(4096)
        head[:8] = b"VNDRBOOT"
        struct.pack_into("<5I", head, 8, 4, 4096, 0, 0, 1024)
        struct.pack_into("<IIQIIII", head, 2096, 2128, 4096, 0, 108, 1, 108, 0)
        self.assertEqual(parse("vendor_boot", head, 16384)["fragments"], 1)
        self.assertRaises(ValueError, parse, "vendor_boot", head, 16383)
        struct.pack_into(">6I", head, 0, 0xd7b7ab1e, 64, 32, 32, 1, 32)
        self.assertEqual(parse("dtbo", head, 4096)["entries"], 1)
        struct.pack_into(">I", head, 16, 2)
        self.assertRaises(ValueError, parse, "dtbo", head, 4096)
        self.assertRaises(ValueError, parse, "vbmeta", head, 4096)
