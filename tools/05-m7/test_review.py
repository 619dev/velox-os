from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import review


class ReviewTest(unittest.TestCase):
    def test_blank_template(self):
        source = review.BASE / "cases.csv"
        review.check_cases(source)
        with TemporaryDirectory() as directory:
            copy = Path(directory) / "cases.csv"
            for altered in (source.read_text().replace("D01", "D02"),
                            source.read_text().replace("pending", "passed", 1)):
                copy.write_text(altered)
                with self.assertRaises(ValueError):
                    review.check_cases(copy)

    def test_changed_manifest(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "SHA256SUMS").write_text("0" * 64 + "  system.tar.gz\n")
            with self.assertRaisesRegex(ValueError, "manifest differs"):
                review.check_delivery(root)


if __name__ == "__main__":
    unittest.main()
