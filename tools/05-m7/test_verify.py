from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import unittest, json
import verify

class Recovery(unittest.TestCase):
    def test_restart(self):
        with TemporaryDirectory() as d:
            root=Path(d)
            log=root/'verified.json'
            items=['first','second']
            for f in items:
                (root/f).write_text(f)
            (root/'SHA256SUMS').write_text(''.join(verify.digest(root/f)+'  '+f+'\n' for f in items))
            original=verify.digest
            def interrupt(p):
                if p.name=='second':
                    raise KeyboardInterrupt()
                return original(p)
            def run():
                return verify.verify(root,log,set(items))
            with patch.object(verify,'digest',interrupt),self.assertRaises(KeyboardInterrupt):
                run()
            self.assertEqual(list(json.loads(log.read_text())),['first'])
            (root/'first').write_text('changed')
            with self.assertRaises(ValueError):
                run()
            (root/'first').write_text('first')
            (root/'second').unlink()
            with self.assertRaises(ValueError):
                run()
            log.write_text('{')
            (root/'second').write_text('second')
            self.assertEqual(set(run()),set(items))
            self.assertEqual(set(json.loads(log.read_text())),set(items))


if __name__ == "__main__":
    unittest.main()
