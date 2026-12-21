import base64, hashlib, hmac, json, shutil, socket, subprocess, tempfile, threading, time, unittest
from pathlib import Path
from unittest.mock import patch
import candidate as c
import activation as a
import qualification as q
import receipt as r


def var(n):
    out=bytearray()
    while True:
        out.append((n&127)|(128 if n>>7 else 0));n>>=7
        if not n:return bytes(out)

class ProtocolTests(unittest.TestCase):
    def test_projection_privacy(self):
        raw=json.dumps({'version':{'name':'Paper 1.21.1','protocol':767},'players':{'online':2,'max':20,'sample':[{'name':'private'}]},'description':'private'}).encode()
        self.assertEqual(q.projection(raw,'1.21.1'),{'version':'1.21.1','protocol':767,'players_online':2,'players_max':20})
    def test_bad_projection(self):
        for raw in [b'{}',b'{"version":{},"version":{}}',b'x'*65537,json.dumps({'version':{'name':'1.21.10','protocol':767},'players':{'online':2,'max':20}}).encode(),json.dumps({'version':{'name':'1.21.1','protocol':True},'players':{'online':2,'max':20}}).encode()]:
            with self.subTest(raw=raw[:64]),self.assertRaises((ValueError,TypeError)):q.projection(raw,'1.21.1')
    @unittest.skipUnless(shutil.which('java') and shutil.which('javac'),'local JDK absent')
    def test_java_probe_real_loopback(self):
        with tempfile.TemporaryDirectory() as temp:
            subprocess.run(['javac','--release','8','-d',temp,str(Path(__file__).with_name('StatusProbe.java'))],check=True,capture_output=True,timeout=10)
            with socket.socket() as listener:
                listener.bind(('127.0.0.1',0));listener.listen(1);port=listener.getsockname()[1]
                body=json.dumps({'version':{'name':'1.21.1','protocol':767},'players':{'online':0,'max':20}}).encode()
                errors=[]
                def serve():
                    try:
                        conn,_=listener.accept()
                        with conn:
                            conn.settimeout(4)
                            with conn.makefile('rb') as f:
                                def vint():
                                    n=0
                                    for i in range(5):
                                        b=f.read(1)[0];n|=(b&127)<<(7*i)
                                        if b<128:return n
                                    raise ValueError()
                                handshake=f.read(vint());request=f.read(vint())
                                if not handshake.startswith(b'\x00') or request!=b'\x00':raise ValueError('bad handshake')
                            payload=b'\x00'+var(len(body))+body
                            conn.sendall(var(len(payload))+payload)
                    except Exception as e:errors.append(e)
                t=threading.Thread(target=serve,daemon=True);t.start()
                result=subprocess.run(['java','-cp',temp,'StatusProbe',str(port)],check=True,capture_output=True,timeout=8)
                t.join(5);self.assertFalse(errors);self.assertEqual(q.projection(result.stdout,'1.21.1')['protocol'],767)

class QualificationTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name);self.job=self.root/('b'*32);self.work=self.root/'workspace'
        for p in (self.job,self.work,self.job/'rollback',self.job/'candidate',self.work/'active'):p.mkdir(mode=0o700)
        for p in (self.job/'rollback',self.work/'active',self.job/'candidate'):(p/'server.jar').write_bytes(b'new' if p.name=='candidate' else b'old')
        self.before=a.digest(self.work/'active');self.after=a.digest(self.job/'candidate');self.key=b'k'*32
        self.state={'state':'candidate_ready_not_installed','live_dispatch':False,'server_uuid':'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa','plan_digest':'a'*64,'snapshot_sha256':self.before,'rollback_sha256':self.before,'candidate_sha256':self.after}
        (self.job/'state.json').write_text(json.dumps(self.state));(self.work/'detached.json').write_text(json.dumps({'purpose':'detached-minecraft-workspace','server_uuid':self.state['server_uuid'],'plan_digest':self.state['plan_digest']}))
        now=int(time.time());self.e={'schema':1,'purpose':'offline-candidate-only','server_uuid':self.state['server_uuid'],'nonce':self.job.name,'issued':now,'expires':now+120,'snapshot_sha256':self.before,'contract':{'schema':1,'expires':now+120,'plan_digest':self.state['plan_digest'],'action':'version','target':{'kind':'server','family':'vanilla','game':'1.21.1'},'runtime':{'major':21,'image':'example/java@sha256:'+'1'*64}}}
    def tearDown(self):self.temp.cleanup()
    def envelope(self):
        raw=json.dumps(self.e).encode();return json.dumps({'body':base64.b64encode(raw).decode(),'hmac_sha256':hmac.new(self.key,raw,hashlib.sha256).hexdigest()}).encode()
    def runq(self,fn):
        class Backend:
            def verify(_, *args):return fn(*args)
        return q.qualify(self.job,self.work,self.envelope(),self.key,Backend())
    def success(self,*args):return {'version':'1.21.1','protocol':767,'players_online':0,'players_max':20}
    def test_success_and_replay(self):
        self.runq(self.success);self.assertEqual(a.digest(self.work/'active'),self.after);self.assertEqual(a.read_json(self.job/'qualification.json')['state'],'detached_activated_after_isolated_probe')
        self.assertEqual(json.loads(base64.b64decode(r.issue(self.job,self.key,int(time.time()))['body']))['health'],'isolated_status_verified')
        a.operation(self.job,self.work,'rollback',self.after)
        self.assertEqual(json.loads(base64.b64decode(r.issue(self.job,self.key,int(time.time()))['body']))['health'],'unverified')
        with self.assertRaises(ValueError):self.runq(self.success)
    def test_failed_probe_preserves_original(self):
        def fail(*args):raise ValueError('bad health')
        with self.assertRaises(ValueError):self.runq(fail)
        self.assertEqual(a.digest(self.work/'active'),self.before);self.assertEqual(a.digest(self.job/'rollback'),self.before);self.assertEqual(a.read_json(self.job/'qualification.json')['state'],'failed_or_uncertain')
    def test_probe_mutation_fails(self):
        def mutate(*args):(self.job/'candidate/server.jar').write_bytes(b'changed');return self.success()
        with self.assertRaises(ValueError):self.runq(mutate)
        self.assertEqual(a.digest(self.work/'active'),self.before)
    def test_tag_rejected(self):
        self.e['contract']['runtime']['image']='example/java:latest'
        with self.assertRaises(ValueError):self.runq(self.success)
        self.assertFalse((self.job/'qualification.json').exists())
    def test_wrong_binding(self):
        self.e['contract']['plan_digest']='c'*64
        with self.assertRaises(ValueError):self.runq(self.success)
    def test_stale_workspace(self):
        (self.work/'active/server.jar').write_bytes(b'changed')
        with self.assertRaises(ValueError):self.runq(self.success)
        self.assertEqual((self.work/'active/server.jar').read_bytes(),b'changed')

if __name__=='__main__':unittest.main(verbosity=2)
