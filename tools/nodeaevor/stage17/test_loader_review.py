import base64, hashlib, hmac, json, tempfile, time, unittest
from pathlib import Path
import candidate as c
import loader_review as l

class LoaderTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        self.src,self.cache,self.out=[self.root/x for x in ('source','cache','out')]
        for p in (self.src,self.cache,self.out):p.mkdir(mode=0o700)
        (self.src/'server.jar').write_bytes(b'old');(self.src/'world').mkdir();(self.src/'world/level.dat').write_bytes(b'world')
        self.key=b'a'*32;self.image='local/java@sha256:'+'1'*64;self.pin=self.store(b'installer');self.e={'server_uuid':'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa','nonce':'a'*32,'snapshot_sha256':c.inventory(self.src)['sha256'],'contract':{'plan_digest':'b'*64,'action':'version','current':{'family':'fabric','image':self.image,'game':'1.21.1'},'target':{'family':'fabric','kind':'installer','game':'1.21.2','loader':'0.16.0','checksum':self.pin},'runtime':{'image':self.image}}}
        self.r={'schema':1,'purpose':'offline-reviewed-loader-output','server_uuid':self.e['server_uuid'],'plan_digest':'b'*64,'snapshot_sha256':self.e['snapshot_sha256'],'installer_checksum':self.pin,'family':'fabric','game':'1.21.2','loader':'0.16.0','image':self.image,'launch':{'kind':'jar','path':'fabric-server-launch.jar'},'files':[self.row('server.jar',b'vanilla',hashlib.sha256(b'old').hexdigest()),self.row('fabric-server-launch.jar',b'launcher'),self.row('libraries/net/fabricmc/loader.jar',b'library')]}
    def tearDown(self):self.tmp.cleanup()
    def store(self,data):
        sha=hashlib.sha256(data).hexdigest();(self.cache/('sha256-'+sha)).write_bytes(data);return {'algorithm':'sha256','value':sha}
    def row(self,path,data,previous=None):return {'path':path,'sha256':self.store(data)['value'],'size':len(data),'previous_sha256':previous}
    def raw(self):
        body=json.dumps(self.r).encode();return json.dumps({'body':base64.b64encode(body).decode(),'hmac_sha256':hmac.new(self.key,body,hashlib.sha256).hexdigest()}).encode()
    def build(self):return c.build(self.e,self.src,self.cache,self.out,loader=l.read(self.raw(),self.key,self.e))
    def test_fabric(self):
        p=self.build().parent;self.assertEqual((p/'candidate/fabric-server-launch.jar').read_bytes(),b'launcher');self.assertEqual((p/'candidate/world/level.dat').read_bytes(),b'world');self.assertEqual((p/'rollback/server.jar').read_bytes(),b'old')
    def test_quilt(self):
        self.e['contract']['current']['family']=self.e['contract']['target']['family']=self.r['family']='quilt';self.r['launch']['path']='quilt-server-launch.jar';self.r['files'][1]['path']='quilt-server-launch.jar';self.assertTrue((self.build().parent/'candidate/quilt-server-launch.jar').exists())
    def test_forge_neoforge(self):
        for family,prefix in [('forge','libraries/net/minecraftforge/forge/'),('neoforge','libraries/net/neoforged/neoforge/')]:
            with self.subTest(family=family):
                self.e['contract']['current']['family']=self.e['contract']['target']['family']=self.r['family']=family
                path=prefix+'0.16.0/unix_args.txt';self.r['launch']={'kind':'argfile','path':path};self.r['files']=[self.row(path,b'generated args'),self.row(prefix+'0.16.0/runtime.jar',b'jar')];self.e['nonce']='a'*32 if family=='forge' else 'b'*32
                self.assertTrue((self.build().parent/'candidate'/path).exists())
    def test_bad_path(self):
        self.r['files'].append(self.row('world/level.dat',b'bad'))
        with self.assertRaises(ValueError):self.build()
    def test_old_hash_required(self):
        self.r['files'][0]['previous_sha256']=None
        with self.assertRaises(ValueError):self.build()
    def test_bad_signature(self):
        with self.assertRaises(ValueError):l.read(self.raw(),b'b'*32,self.e)
    def test_bad_plan(self):
        self.r['plan_digest']='c'*64
        with self.assertRaises(ValueError):self.build()
    def test_missing_installer(self):
        (self.cache/('sha256-'+self.pin['value'])).unlink()
        with self.assertRaises(FileNotFoundError):self.build()
    def test_corrupt_output(self):
        (self.cache/('sha256-'+self.r['files'][1]['sha256'])).write_bytes(b'bad')
        with self.assertRaises(ValueError):self.build()
    def test_wrong_launch(self):
        self.r['launch']['path']='server.jar'
        with self.assertRaises(ValueError):self.build()
    def test_operator_sign(self):
        review=l.sign(json.dumps(self.r).encode(),self.key,self.e,self.src,self.cache)
        self.assertEqual(l.read(json.dumps(review).encode(),self.key,self.e),self.r)
        (self.src/'world/level.dat').write_bytes(b'changed')
        with self.assertRaises(ValueError):l.sign(json.dumps(self.r).encode(),self.key,self.e,self.src,self.cache)
