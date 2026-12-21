import tempfile
import unittest
from pathlib import Path
from recovery_bin import move, restore, inventory

class Recovery(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.volume=Path(self.temp.name)/"volume";self.volume.mkdir()
        self.bin=Path(self.temp.name)/"bin";self.bin.mkdir(mode=0o700)
    def test_move_restore_and_collision(self):
        (self.volume/"a").write_text("original")
        receipt=move(self.volume,self.bin,"/a")
        self.assertFalse((self.volume/"a").exists())
        self.assertEqual(inventory(self.volume,self.bin)[0]["state"],"retained")
        (self.volume/"a").write_text("replacement")
        with self.assertRaises(FileExistsError):restore(self.volume,self.bin,receipt)
        self.assertEqual((self.volume/"a").read_text(),"replacement")
        (self.volume/"a").unlink()
        restore(self.volume,self.bin,receipt)
        self.assertEqual((self.volume/"a").read_text(),"original")
        self.assertEqual(inventory(self.volume,self.bin)[0]["state"],"restored")
    def test_cross_volume(self):
        (self.volume/"folder").mkdir()
        receipt=move(self.volume,self.bin,"/folder")
        other=Path(self.temp.name)/"other";other.mkdir()
        with self.assertRaises(ValueError):restore(other,self.bin,receipt)
    def test_no_traversal_or_symlink(self):
        (self.volume/"link").symlink_to(self.bin)
        for path in ["/../bin","/link","/link/secret","/","/a//b"]:
            with self.assertRaises((ValueError,OSError)):move(self.volume,self.bin,path)
    def test_bin_permissions(self):
        self.bin.chmod(0o755)
        with self.assertRaises(PermissionError):inventory(self.volume,self.bin)
if __name__=="__main__":unittest.main()
