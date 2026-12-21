import hashlib,json,tempfile,unittest,zipfile
from pathlib import Path
import candidate as c
import management as m
class ManagementTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();r=Path(self.temp.name);self.work=r/'work';self.out=r/'out';self.active=self.work/'active';self.world=self.active/'world'
        for p in (self.work,self.active,self.world,self.out):p.mkdir(mode=0o700)
        (self.work/'detached.json').write_text(json.dumps({'purpose':'detached-minecraft-workspace','server_uuid':'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa','plan_digest':'a'*64}))
        self.raw=b'# comment\r\nrcon.password=secret\r\ndifficulty=easy\r\n';self.p=self.active/'server.properties';self.p.write_bytes(self.raw);self.hash=hashlib.sha256(self.raw).hexdigest();(self.world/'level.dat').write_bytes(b'world')
    def tearDown(self):self.temp.cleanup()
    def test_edit_preserves_secrets(self):
        result=m.property_edit(self.work,self.hash,{'difficulty':'hard','max-players':'20'});self.assertEqual(self.p.read_bytes(),b'# comment\r\nrcon.password=secret\r\ndifficulty=hard\r\nmax-players=20\r\n');self.assertNotIn('secret',json.dumps(result));self.assertEqual((self.work/('properties-'+self.hash+'.bak')).read_bytes(),self.raw)
    def test_reject_secret_change(self):
        with self.assertRaises(ValueError):m.property_edit(self.work,self.hash,{'rcon.password':'new'})
    def test_stale(self):
        with self.assertRaises(ValueError):m.property_edit(self.work,'b'*64,{'difficulty':'hard'})
    def test_duplicate_and_ambiguous(self):
        for raw in (b'difficulty=easy\ndifficulty=hard',b'difficulty:easy',b'difficulty=easy\\\ncontinued'):
            with self.assertRaises(ValueError):m.edit(raw,{'difficulty':'hard'})
    def test_world_switch(self):
        m.property_edit(self.work,self.hash,{'level-name':'world'});self.assertIn(b'level-name=world',self.p.read_bytes())
    def test_world_missing(self):
        with self.assertRaises(ValueError):m.property_edit(self.work,self.hash,{'level-name':'missing'})
    def test_export(self):
        sha=c.inventory(self.world)['sha256'];result=m.export_world(self.work,'world',self.out,sha)
        with zipfile.ZipFile(self.out/result['file']) as z:self.assertEqual(z.read('level.dat'),b'world')
        with self.assertRaises(FileExistsError):m.export_world(self.work,'world',self.out,sha)
    def test_export_reject_executable(self):
        (self.world/'bad.jar').write_bytes(b'bad')
        with self.assertRaises(ValueError):m.export_world(self.work,'world',self.out,c.inventory(self.world)['sha256'])
if __name__=='__main__':unittest.main(verbosity=2)
