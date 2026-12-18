import io
from pathlib import Path
import tempfile
import unittest
import zipfile
import subprocess
import vapp

here = Path(__file__).resolve().parent
vectors = here / "vectors"


class HostTests(unittest.TestCase):
    def test_exact_bytes(self):
        policy = vapp.parse((vectors / "policy.json").read_bytes())
        data = (vectors / "notes.vapp").read_bytes()
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for name in [vapp.MAN, vapp.SIG]:
                self.assertEqual(z.read(name), (vectors / name).read_bytes())
        self.assertEqual(
            vapp.verify(data, policy)["signerId"],
            vapp.digest((vectors / "public.bin").read_bytes()),
        )
        for name, code in [
            ("newline", "BAD_SIGNATURE"),
            ("script", "RESOURCE_MISMATCH"),
        ]:
            with self.assertRaisesRegex(vapp.Reject, code):
                vapp.verify((vectors / (name + ".vapp")).read_bytes(), policy)

    def test_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "link.js").symlink_to(vectors / "manifest.json")
            with self.assertRaisesRegex(vapp.Reject, vapp.BAD):
                vapp.resources(Path(d))

    def test_redaction(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "summary"
            r = subprocess.run(
                [
                    here / "vapp",
                    "--report",
                    path,
                    "verify",
                    vectors / "newline.vapp",
                    vectors / "policy.json",
                ],
                capture_output=True,
            )
            self.assertEqual(r.returncode, 1)
            self.assertEqual(r.stdout, path.read_bytes())
            self.assertEqual(
                vapp.parse(r.stdout), dict(stage="verify", code="BAD_SIGNATURE")
            )

    def test_no_replace(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "notes.vapp"
            vapp.save(path, b"ok")
            with self.assertRaises(FileExistsError):
                vapp.save(path, b"new")
            self.assertEqual(path.read_bytes(), b"ok")

    def test_private_input(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "signature"
            r = subprocess.run(
                [here / "vapp", "sign", vectors / vapp.MAN, path],
                input=b"sensitive-test-input",
                capture_output=True,
            )
            self.assertNotEqual(r.returncode, 0)
            self.assertNotIn(b"sensitive-test-input", r.stdout + r.stderr)
            self.assertFalse(path.exists())


if __name__ == "__main__":
    unittest.main()
