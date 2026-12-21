import json,shutil,unittest
from pathlib import Path
import candidate as c
import test_candidate
class UpdatesTests(unittest.TestCase):
    def setUp(self):
        self.fixture=test_candidate.CandidateTests();self.fixture.setUp();self.addCleanup(self.fixture.tearDown);f=self.fixture
        f.contract.update(action='content-install',content=[{'provider':'modrinth','project':'test','version':'1','kind':'plugin','filename':'test-1.jar','compatible':True,'restricted':False,'checksum':f.pin}]);self.previous=f.build().parent;self.snapshot=f.root/'updated-snapshot';shutil.copytree(self.previous/'candidate',self.snapshot);self.snapshot.chmod(0o700)
        self.newpin=f.store(b'updated');f.contract.update(action='content-update',content=[{'provider':'modrinth','project':'test','version':'2','kind':'plugin','filename':'test-2.jar','compatible':True,'restricted':False,'checksum':self.newpin}]);self.e=f.envelope(nonce='b'*32,snapshot_sha256=c.inventory(self.snapshot)['sha256'])
    def update(self,previous=True):return c.build(self.e,self.snapshot,self.fixture.cache,self.fixture.out,self.previous if previous else None)
    def test_update(self):
        state=self.update();self.assertEqual((state.parent/'candidate/plugins/test-2.jar').read_bytes(),b'updated');self.assertFalse((state.parent/'candidate/plugins/test-1.jar').exists());self.assertEqual((state.parent/'rollback/plugins/test-1.jar').read_bytes(),b'new')
    def test_missing_ownership(self):
        with self.assertRaises(ValueError):self.update(False)
    def test_changed_source(self):
        (self.snapshot/'plugins/extra.jar').write_bytes(b'extra');self.e['snapshot_sha256']=c.inventory(self.snapshot)['sha256']
        with self.assertRaises(ValueError):self.update()
    def test_wrong_project(self):
        self.e['contract']['content'][0]['project']='another'
        with self.assertRaises(ValueError):self.update()
    def test_tampered_manifest(self):
        p=self.previous/'ownership.json';data=json.loads(p.read_bytes());data['content'][0]['project']='other';p.write_text(json.dumps(data))
        with self.assertRaises(ValueError):self.update()
if __name__=='__main__':unittest.main(verbosity=2)
