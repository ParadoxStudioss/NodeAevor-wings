import base64,hashlib,hmac,json,tempfile,unittest
from pathlib import Path
import candidate as c
import activation as a
import receipt as r
class ReceiptTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();root=Path(self.temp.name);self.job=root/('a'*32);self.work=root/'workspace'
        for p in (self.job,self.work,self.job/'candidate',self.job/'rollback',self.work/'active'):p.mkdir(mode=0o700)
        for p in (self.job/'rollback',self.work/'active',self.job/'candidate'):(p/'server.jar').write_bytes(b'new' if p.name=='candidate' else b'old')
        self.before=a.digest(self.work/'active');self.after=a.digest(self.job/'candidate');self.key=b'k'*32
        self.state={'state':'candidate_ready_not_installed','live_dispatch':False,'server_uuid':'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa','plan_digest':'b'*64,'snapshot_sha256':self.before,'rollback_sha256':self.before,'candidate_sha256':self.after}
        (self.job/'state.json').write_text(json.dumps(self.state));(self.work/'detached.json').write_text(json.dumps({'purpose':'detached-minecraft-workspace','server_uuid':self.state['server_uuid'],'plan_digest':self.state['plan_digest']}))
    def tearDown(self):self.temp.cleanup()
    def issue(self):
        signed=r.issue(self.job,self.key,100);body=base64.b64decode(signed['body']);self.assertEqual(hmac.new(self.key,body,hashlib.sha256).hexdigest(),signed['hmac_sha256']);return json.loads(body)
    def test_receipt(self):
        data=self.issue();self.assertEqual(data['phase'],'candidate_ready_not_installed');self.assertFalse(data['live_dispatch']);self.assertNotIn('workspace',data)
    def test_activation_rollback(self):
        a.operation(self.job,self.work,'activate',self.before);self.assertEqual(self.issue()['phase'],'detached_activated_health_unknown');a.operation(self.job,self.work,'rollback',self.after);self.assertEqual(self.issue()['phase'],'detached_rolled_back')
    def test_changed_candidate(self):
        (self.job/'candidate/server.jar').write_bytes(b'changed')
        with self.assertRaises(ValueError):self.issue()
if __name__=='__main__':unittest.main(verbosity=2)
