import base64, hashlib, hmac, json, os, tempfile, time, unittest, zipfile
from pathlib import Path
from unittest.mock import patch
import candidate as c

class CandidateTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
        self.src,self.cache,self.out=[self.root/x for x in ('snapshot','cache','output')]
        for p in (self.src,self.cache,self.out):p.mkdir(mode=0o700)
        (self.src/'world').mkdir();(self.src/'world/level.dat').write_bytes(b'world')
        (self.src/'server.jar').write_bytes(b'old');(self.src/'server.properties').write_bytes(b'private config')
        self.key=b'a'*32;self.now=int(time.time());self.pin=self.store(b'new')
        self.contract={'schema':1,'action':'version','expires':self.now+300,'plan_digest':'a'*64,'current':{'family':'vanilla','game':'1.20.1','image':'java'},'runtime':{'image':'java'},'target':{'family':'vanilla','game':'1.20.2','kind':'server','checksum':self.pin},'paths':[],'content':[]}
    def tearDown(self):self.temp.cleanup()
    def store(self,data):
        h=hashlib.sha256(data).hexdigest();(self.cache/('sha256-'+h)).write_bytes(data);return {'algorithm':'sha256','value':h}
    def envelope(self,**changes):
        return {'schema':1,'purpose':'offline-candidate-only','server_uuid':'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa','snapshot_sha256':c.inventory(self.src)['sha256'],'issued':self.now,'expires':self.now+120,'nonce':'a'*32,'contract':self.contract,**changes}
    def encode(self,e):
        body=json.dumps(e).encode();return json.dumps({'body':base64.b64encode(body).decode(),'hmac_sha256':hmac.new(self.key,body,hashlib.sha256).hexdigest()}).encode()
    def build(self,e=None):return c.build(e or self.envelope(),self.src,self.cache,self.out)
    def test_signed(self):
        e=self.envelope();self.assertEqual(c.signed_contract(self.encode(e),self.key,self.now),e)
        with self.assertRaises(ValueError):c.signed_contract(self.encode(e),b'b'*32,self.now)
        with self.assertRaises(ValueError):c.signed_contract(self.encode(e),self.key,self.now+121)
    def test_version_preserves_world_and_rollback(self):
        state=self.build();job=state.parent;self.assertEqual(json.loads(state.read_text())['state'],'candidate_ready_not_installed')
        self.assertEqual((job/'candidate/server.jar').read_bytes(),b'new')
        self.assertEqual((job/'candidate/world/level.dat').read_bytes(),b'world')
        self.assertEqual((job/'candidate/server.properties').read_bytes(),b'private config')
        self.assertEqual((job/'rollback/server.jar').read_bytes(),b'old');self.assertEqual((self.src/'server.jar').read_bytes(),b'old')
        with self.assertRaises(FileExistsError):self.build()
    def test_snapshot_changed(self):
        e=self.envelope();(self.src/'world/level.dat').write_bytes(b'changed')
        with self.assertRaises(ValueError):self.build(e)
    def test_corrupt_artifact(self):
        (self.cache/('sha256-'+self.pin['value'])).write_bytes(b'bad')
        with self.assertRaises(ValueError):self.build()
        self.assertFalse(list(self.out.iterdir()))
    def test_reject_downgrade(self):
        self.contract['target']['game']='1.19.1'
        with self.assertRaises(ValueError):self.build()
    def test_reject_loader_installer(self):
        self.contract['target']['kind']='installer';self.contract['target']['family']='forge'
        with self.assertRaises(ValueError):self.build()
    def test_symlink_hardlink_and_case(self):
        link=self.src/'link';link.symlink_to(self.src/'world')
        with self.assertRaises(ValueError):c.inventory(self.src)
        link.unlink();os.link(self.src/'server.jar',link)
        with self.assertRaises(ValueError):c.inventory(self.src)
        link.unlink();(self.src/'SERVER.JAR').write_bytes(b'x')
        with self.assertRaises(ValueError):c.inventory(self.src)
    def test_content_install(self):
        self.contract.update(action='content-install',content=[{'kind':'plugin','filename':'test.jar','compatible':True,'restricted':False,'checksum':self.pin}]);s=self.build()
        self.assertEqual((s.parent/'candidate/plugins/test.jar').read_bytes(),b'new')
    def test_content_existing_rejected(self):
        (self.src/'plugins').mkdir();(self.src/'plugins/test.jar').write_bytes(b'old')
        self.contract.update(action='content-install',content=[{'kind':'plugin','filename':'test.jar','compatible':True,'restricted':False,'checksum':self.pin}])
        with self.assertRaises(ValueError):self.build()
    def test_removal(self):
        (self.src/'mods').mkdir();(self.src/'mods/x.jar').write_bytes(b'new')
        self.contract.update(action='content-remove',paths=['mods/x.jar']);self.contract['target']['expected_file_checksum']=self.pin
        s=self.build();self.assertFalse((s.parent/'candidate/mods/x.jar').exists());self.assertTrue((s.parent/'rollback/mods/x.jar').exists())
    def test_pack(self):
        archive=self.root/'pack.zip';data=b'config'
        with zipfile.ZipFile(archive,'w') as z:z.writestr('overrides/config/a.toml',data)
        pin=self.store(archive.read_bytes());self.contract['action']='modpack-switch';self.contract['target']['pack_manifest']={'format':1,'archives':[{'checksum':pin,'sha256':pin['value']}],'files':[{'kind':'override','path':'config/a.toml','entry':'overrides/config/a.toml','archive_sha256':pin['value'],'checksum':{'algorithm':'sha256','value':hashlib.sha256(data).hexdigest()},'size':len(data)},{'kind':'download','path':'mods/test.jar','checksum':self.pin,'size':3}]}
        s=self.build();self.assertEqual((s.parent/'candidate/config/a.toml').read_bytes(),data);self.assertEqual((s.parent/'candidate/mods/test.jar').read_bytes(),b'new')
    def test_archive_traversal(self):
        archive=self.root/'pack.zip'
        with zipfile.ZipFile(archive,'w') as z:z.writestr('../evil',b'x');z.writestr('ok',b'new')
        with self.assertRaises(ValueError):c.read_override(archive,'ok',self.pin,3)
    def test_interruption_retained(self):
        e=self.envelope()
        with patch.object(c,'copy_snapshot',side_effect=RuntimeError('injected')):
            with self.assertRaises(RuntimeError):self.build(e)
        self.assertEqual(json.loads((self.out/e['nonce']/'state.json').read_text())['state'],'failed_or_uncertain')
        with self.assertRaises(FileExistsError):self.build(e)
    def test_world_import(self):
        (self.src/'imports').mkdir();archive=self.src/'imports/world.zip'
        with zipfile.ZipFile(archive,'w') as z:z.writestr('level.dat',b'world2');z.writestr('region/r.0.0.mca',b'chunk')
        self.contract.update(action='world-import',paths=['imports/world.zip']);self.contract['target']['expected_file_checksum']={'algorithm':'sha256','value':c.hash_file(archive)}
        state=self.build();self.assertEqual((state.parent/'candidate/nodeaevor-imported-world/level.dat').read_bytes(),b'world2');self.assertEqual((state.parent/'candidate/world/level.dat').read_bytes(),b'world')
    def test_world_import_unsafe(self):
        (self.src/'imports').mkdir();archive=self.src/'imports/world.zip'
        with zipfile.ZipFile(archive,'w') as z:z.writestr('level.dat',b'world2');z.writestr('../evil',b'x')
        self.contract.update(action='world-import',paths=['imports/world.zip']);self.contract['target']['expected_file_checksum']={'algorithm':'sha256','value':c.hash_file(archive)}
        with self.assertRaises(ValueError):self.build()
    def test_bad_path(self):
        for p in ('../world','/world','mods/../x.jar','config/test.sh','config/server.properties','kubejs/x.js'):
            with self.subTest(p=p),self.assertRaises(ValueError):c.managed_path(p)
    def test_weak_pin(self):
        self.contract['target']['checksum']={'algorithm':'md5','value':'a'*32}
        with self.assertRaises(ValueError):self.build()
    def test_overlap(self):
        with self.assertRaises(ValueError):c.build(self.envelope(),self.src,self.cache,self.src)

if __name__=='__main__':unittest.main(verbosity=2)
