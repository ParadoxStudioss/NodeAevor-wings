import base64,hashlib,hmac,json,unittest
import automatic_update as a
class WorkerTests(unittest.TestCase):
    def drive(self,prepare='preparing',activate='reserved',status='healthy',stage_error=False):
        calls=[]
        def call(phase,id=None,attestation=None):
            calls.append(phase)
            if phase=='next':return {'id':'a'*32}
            if phase=='prepare':return {'state':prepare}
            if phase=='snapshot':return {'state':'staging','envelope':{'fixture':True}}
            if phase=='activate':self.assertEqual(attestation,{'attested':True});return {'state':activate}
            if phase=='status':return {'state':status}
            if phase=='review':return {'state':'review_required'}
        def stage(e):
            self.assertEqual(e,{'fixture':True});calls.append('stage')
            if stage_error:raise ValueError('bad artifact')
            return {'attested':True}
        return calls,lambda:a.drive(call,stage,wait=lambda _:None)
    def test_complete(self):
        calls,run=self.drive();self.assertEqual(run(),'healthy');self.assertEqual(calls,['next','prepare','snapshot','stage','activate','status'])
    def test_staging_failure_no_activation(self):
        calls,run=self.drive(stage_error=True)
        with self.assertRaises(ValueError):run()
        self.assertEqual(calls,['next','prepare','snapshot','stage','review'])
    def test_uncertain_activation_no_replay(self):
        calls,run=self.drive(activate='unknown')
        with self.assertRaises(ValueError):run()
        self.assertEqual(calls.count('activate'),1);self.assertEqual(calls[-1],'review')
    def test_failed_preparation(self):
        calls,run=self.drive(prepare='unknown')
        with self.assertRaises(ValueError):run()
        self.assertEqual(calls,['next','prepare','review'])
    def test_idle(self):self.assertEqual(a.drive(lambda _:None,lambda _:self.fail()),'idle')
    def test_signed_binding(self):
        r={'schema':1,'purpose':'automatic-stage-v1','server_uuid':'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa','preparation':'a'*32,'attempt':'b'*32,'inventory_sha256':'c'*64,'issued':100,'expires':150,'previous':None,'contract':{'schema':1,'expires':200,'plan_digest':'d'*64,'action':'version','target':{'kind':'server','family':'vanilla'}}}
        def sign():
            b=json.dumps(r).encode();return {'body':base64.b64encode(b).decode(),'hmac_sha256':hmac.new(b'a'*32,b,hashlib.sha256).hexdigest()}
        self.assertEqual(a.signed_request(sign(),b'a'*32,110),r)
        with self.assertRaises(ValueError):a.signed_request(sign(),b'b'*32,110)
        with self.assertRaises(ValueError):a.signed_request(sign(),b'a'*32,150)
        r['contract']['target']['kind']='installer'
        with self.assertRaises(ValueError):a.signed_request(sign(),b'a'*32,110)
