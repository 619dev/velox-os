import base64
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from migrate import copy_checked, digest, validate


def document():
    blob = b"synthetic"
    key = digest(blob)
    rows = [{"id": str(i)} for i in range(10)]
    notes = [{"id": row["id"], "fields": row.copy(),
              "media": [{"sha256": key, "size": len(blob)}]} for row in rows]
    return {"schema": 2, "catalog": {"value": {"rows": rows}}, "notes": notes,
            "objects": {key: base64.b64encode(blob).decode()}}


class MigrationTest(unittest.TestCase):
    def test_shared_attachment(self):
        validate(document())

    def test_unknown_schema(self):
        with self.assertRaisesRegex(ValueError, "schema"):
            validate(dict(document(), schema=3))

    def test_corrupt_blob(self):
        doc = document()
        doc["objects"][digest(b"synthetic")] = "YmFk"
        with self.assertRaisesRegex(ValueError, "corrupt"):
            validate(doc)

    def test_duplicate_note(self):
        doc = document()
        doc["notes"][1] = doc["notes"][0]
        doc["catalog"]["value"]["rows"][1] = {"id": "0"}
        with self.assertRaisesRegex(ValueError, "duplicate"):
            validate(doc)

    def test_wrong_order(self):
        doc = document()
        doc["notes"].reverse()
        with self.assertRaisesRegex(ValueError, "wrong note"):
            validate(doc)

    def test_missing_row(self):
        doc = document()
        doc["notes"].pop()
        with self.assertRaisesRegex(ValueError, "count"):
            validate(doc)

    def test_restore_rejects_truncation_and_corruption(self):
        for damaged in (b"abc", b"abce"):
            with tempfile.TemporaryDirectory() as folder:
                source, dest = Path(folder) / "source", Path(folder) / "restore.raw"
                source.write_bytes(damaged)
                dest.write_bytes(b"previous")
                with self.assertRaisesRegex(ValueError, "digest"):
                    copy_checked(source, dest, digest(b"abcd"))
                self.assertEqual(dest.read_bytes(), b"previous")

    def test_interrupted_publish_preserves_existing_copy(self):
        with tempfile.TemporaryDirectory() as folder:
            source, dest = Path(folder) / "source", Path(folder) / "restore.raw"
            source.write_bytes(b"abcd")
            dest.write_bytes(b"previous")
            with patch("migrate.os.replace", side_effect=OSError("interrupted")):
                with self.assertRaises(OSError):
                    copy_checked(source, dest, digest(b"abcd"))
            self.assertEqual(dest.read_bytes(), b"previous")
            self.assertEqual(source.read_bytes(), b"abcd")
