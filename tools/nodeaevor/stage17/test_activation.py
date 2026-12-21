import json, unittest, tempfile
from pathlib import Path
from unittest.mock import patch
import candidate as c
import activation as a

class ActivationTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
        self.job=self.root/'job';self.work=self.root/'work'
        for p in (self.job,self.work,self.job/'rollback',self.job/'candidate',self.work/'active'):p.mkdir(mode=0o700)
        for p in (self.job/'rollback',self.work/'active',self.job/'candidate'):
            (p/'world').mkdir();(p/'world/level.dat').write_bytes(b'old world');(p/'server.jar').write_bytes(b'new' if p.name=='candidate' else b'old')
        self.before=a.digest(self.work/'active');self.after=a.digest(self.job/'candidate')
        self.receipt={'state':'candidate_ready_not_installed','live_dispatch':False,'server_uuid':'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa','plan_digest':'a'*64,'snapshot_sha256':self.before,'rollback_sha256':self.before,'candidate_sha256':self.after}
        (self.job/'state.json').write_text(json.dumps(self.receipt));(self.work/'detached.json').write_text(json.dumps({'purpose':'detached-minecraft-workspace','server_uuid':self.receipt['server_uuid'],'plan_digest':self.receipt['plan_digest']}))
    def tearDown(self):self.temp.cleanup()
    def op(self,command,expected):return a.operation(self.job,self.work,command,expected)
    def test_roundtrip(self):
        self.assertEqual(self.op('activate',self.before)['phase'],'detached_activated_health_unknown');self.assertEqual(a.digest(self.work/'active'),self.after)
        self.assertEqual(self.op('rollback',self.after)['phase'],'detached_rolled_back');self.assertEqual(a.digest(self.work/'active'),self.before);self.assertEqual(a.digest(self.job/'candidate'),self.after)
    def test_crash_after_exchange(self):
        exchange=a.exchange
        def fail(x,y):exchange(x,y);raise RuntimeError('interrupted')
        with patch.object(a,'exchange',fail),self.assertRaises(RuntimeError):self.op('activate',self.before)
        self.assertEqual(self.op('reconcile',self.after)['phase'],'detached_activated_health_unknown')
    def test_crash_before_exchange(self):
        with patch.object(a,'exchange',side_effect=RuntimeError('interrupted')),self.assertRaises(RuntimeError):self.op('activate',self.before)
        self.assertEqual(self.op('reconcile',self.before)['phase'],'detached_not_activated')
    def test_changed_world(self):
        self.op('activate',self.before);(self.work/'active/world/level.dat').write_bytes(b'upgraded')
        with self.assertRaises(ValueError):self.op('rollback',a.digest(self.work/'active'))
    def test_replay(self):
        self.op('activate',self.before)
        with self.assertRaises(ValueError):self.op('activate',self.after)
    def test_bad_marker(self):
        (self.work/'detached.json').write_text('{}')
        with self.assertRaises(ValueError):self.op('activate',self.before)
    def test_corrupt_backup(self):
        (self.job/'rollback/server.jar').write_bytes(b'broken')
        with self.assertRaises(ValueError):self.op('activate',self.before)
    def test_stale_review(self):
        with self.assertRaises(ValueError):self.op('activate',self.after)

if __name__=='__main__':unittest.main(verbosity=2)
