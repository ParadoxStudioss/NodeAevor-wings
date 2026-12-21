import io,json,tarfile,time,unittest
from pathlib import Path
import test_loader_review as fixtures
import candidate as c
import loader_execute as x

class ExecutionTests(unittest.TestCase):
    def setUp(self):
        self.fixture=fixtures.LoaderTests();self.fixture.setUp();self.addCleanup(self.fixture.tearDown)
        f=self.fixture;self.seed=f.root/'seed';self.seed.mkdir(mode=0o700);(self.seed/'server.jar').write_bytes(b'vanilla')
        f.e['expires']=int(time.time())+120;f.e['contract']['runtime']['major']=21
        self.files={r['path']:(f.cache/('sha256-'+r['sha256'])).read_bytes() for r in f.r['files']}
        for r in f.r['files']:(f.cache/('sha256-'+r['sha256'])).unlink()
        self.seed_hash=c.inventory(self.seed)['sha256']
    def run_fixture(self,files=None,extra=None,mutate=None):
        f=self.fixture;files=self.files if files is None else files
        class Backend:
            def run(_,installer,seed,review,major,archive,timeout):
                assert (installer/'installer.jar').read_bytes()==b'installer' and major==21
                with tarfile.open(archive,'w') as t:
                    for name,body in files.items():
                        i=tarfile.TarInfo('./'+name);i.size=len(body);t.addfile(i,io.BytesIO(body))
                    if extra:t.addfile(extra)
                if mutate:mutate()
        return x.execute(f.e,f.r,f.src,f.cache,self.seed,self.seed_hash,f.out,Backend())
    def test_verified_output(self):
        job=self.run_fixture();self.assertEqual(json.loads((job/'qualification.json').read_text())['state'],'verified')
        for row in self.fixture.r['files']:self.assertEqual(c.artifact(self.fixture.cache,{'algorithm':'sha256','value':row['sha256']})[0].read_bytes(),self.files[row['path']])
        self.assertEqual((self.fixture.src/'server.jar').read_bytes(),b'old')
        with self.assertRaises(FileExistsError):self.run_fixture()
    def test_corrupt_output(self):
        files=dict(self.files);files['server.jar']=b'corrupt'
        with self.assertRaises(ValueError):self.run_fixture(files)
        self.assertEqual(len(list(self.fixture.cache.iterdir())),1)
    def test_missing_output(self):
        files=dict(self.files);del files['fabric-server-launch.jar']
        with self.assertRaises(ValueError):self.run_fixture(files)
    def test_symlink_output(self):
        t=tarfile.TarInfo('bad');t.type=tarfile.SYMTYPE;t.linkname='/etc/passwd'
        with self.assertRaises(ValueError):self.run_fixture(extra=t)
    def test_traversal_output(self):
        t=tarfile.TarInfo('../bad');t.type=tarfile.DIRTYPE
        with self.assertRaises(ValueError):self.run_fixture(extra=t)
    def test_changed_seed(self):
        with self.assertRaises(ValueError):self.run_fixture(mutate=lambda:(self.seed/'server.jar').write_bytes(b'changed'))
    def test_stale_seed_pin(self):
        self.seed_hash='0'*64
        with self.assertRaises(ValueError):self.run_fixture()
    def test_seed_launcher_forbidden(self):
        (self.seed/'fabric-server-launch.jar').write_bytes(b'launcher');self.seed_hash=c.inventory(self.seed)['sha256']
        with self.assertRaises(ValueError):self.run_fixture()
    def test_fixed_arguments(self):
        r=self.fixture.r;self.assertEqual(x.arguments(r)[0],'server')
        r['family']='quilt';self.assertEqual(x.arguments(r)[:2],['install','server'])
        for family in ('forge','neoforge'):
            r['family']=family;self.assertEqual(x.arguments(r),['--installServer'])
        r['loader']='--evil'
        with self.assertRaises(ValueError):x.arguments(r)
