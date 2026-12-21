import hashlib
import tempfile
import unittest
from pathlib import Path
from verify_protected import check

class BaselineTests(unittest.TestCase):
    def test_detects_mutation_and_missing_and_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            p = root / 'license'
            p.write_bytes(b'original')
            m = {'protected_paths': ['license'], 'files': {'license': {'sha256': hashlib.sha256(b'original').hexdigest()}}}
            self.assertEqual([], check(root,m))
            p.write_bytes(b'tampered')
            self.assertTrue(check(root,m))
            p.unlink()
            self.assertTrue(check(root,m))
            q = root / 'elsewhere'; q.write_bytes(b'original')
            p.symlink_to(q)
            self.assertTrue(check(root,m))

if __name__ == '__main__':
    unittest.main()
