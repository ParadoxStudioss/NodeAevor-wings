import hashlib,json,tempfile,unittest,zipfile
from pathlib import Path
import candidate as c

class RuntimeManagementTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
        self.src,self.cache,self.out=[self.root/x for x in ('snapshot','cache','output')]
        for p in (self.src,self.cache,self.out):p.mkdir(mode=0o700)
        (self.src/'world').mkdir();(self.src/'world/level.dat').write_bytes(b'world')
        (self.src/'server.jar').write_bytes(b'jar');self.raw=b'rcon.password=secret\ndifficulty=easy\n';(self.src/'server.properties').write_bytes(self.raw)
        self.image='registry.example/java@sha256:'+'a'*64;self.new='registry.example/java@sha256:'+'b'*64
        self.contract={'schema':1,'plan_digest':'a'*64,'action':'java-change','current':{'family':'vanilla','game':'1.21.1','image':self.image},'runtime':{'image':self.new},'target':{'family':'vanilla','game':'1.21.1','kind':'server','checksum':{'algorithm':'sha256','value':hashlib.sha256(b'jar').hexdigest()}},'paths':[],'content':[]}
    def tearDown(self):self.temp.cleanup()
    def build(self):return c.build({'schema':1,'server_uuid':'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa','snapshot_sha256':c.inventory(self.src)['sha256'],'nonce':'a'*32,'contract':self.contract},self.src,self.cache,self.out).parent
    def test_java_only(self):
        p=self.build();self.assertEqual(c.inventory(p/'candidate')['sha256'],c.inventory(self.src)['sha256']);self.assertEqual(json.loads((p/'state.json').read_text())['action'],'java-change')
    def test_java_wrong_jar(self):
        (self.src/'server.jar').write_bytes(b'wrong')
        with self.assertRaises(ValueError):self.build()
    def properties(self,edits):
        self.contract.update(action='properties-update',runtime={'image':self.image},paths=['server.properties']);self.contract['target'].update(kind='content',expected_file_checksum={'algorithm':'sha256','value':hashlib.sha256(self.raw).hexdigest()},properties_edits=edits)
    def test_properties(self):
        self.properties({'difficulty':'hard','level-name':'world'});p=self.build();self.assertEqual((p/'candidate/server.properties').read_bytes(),b'rcon.password=secret\ndifficulty=hard\nlevel-name=world\n');self.assertEqual((p/'rollback/server.properties').read_bytes(),self.raw)
    def test_stale_properties(self):
        self.properties({'difficulty':'hard'});(self.src/'server.properties').write_bytes(b'difficulty=normal\n')
        with self.assertRaises(ValueError):self.build()
    def test_missing_world(self):
        self.properties({'level-name':'absent'})
        with self.assertRaises(ValueError):self.build()
    def export(self):
        self.contract.update(action='world-export',runtime={'image':self.image},paths=['world']);self.contract['target'].update(kind='content',world='world')
    def test_world_export(self):
        self.export();p=self.build();files=list((p/'candidate/exports').glob('*.zip'));self.assertEqual(len(files),1)
        with zipfile.ZipFile(files[0]) as z:self.assertEqual(z.read('level.dat'),b'world')
        self.assertEqual((p/'candidate/world/level.dat').read_bytes(),b'world');self.assertFalse((p/'rollback/exports').exists())
    def test_world_export_unsafe(self):
        self.export();(self.src/'world/bad.jar').write_bytes(b'bad')
        with self.assertRaises(ValueError):self.build()
