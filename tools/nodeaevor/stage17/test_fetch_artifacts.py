import hashlib,io,tempfile,unittest,socket
from pathlib import Path
from unittest.mock import patch
import fetch_artifacts as f

class Response(io.BytesIO):
    def __init__(self,data,length=None):super().__init__(data);self.length=length
    def getheader(self,k):return self.length if k=='Content-Length' else None
class Connection:
    def close(self):pass
class FetchTests(unittest.TestCase):
    def setUp(self):self.tmp=tempfile.TemporaryDirectory();self.cache=Path(self.tmp.name);self.data=b'artifact';self.hash=hashlib.sha256(self.data).hexdigest();self.art={'url':'https://cdn.modrinth.com/data/project/file.jar','checksum':{'algorithm':'sha256','value':self.hash}};self.contract={'action':'version','target':self.art}
    def tearDown(self):self.tmp.cleanup()
    def opener(self,raw=None,length=None):return lambda _:(Connection(),Response(self.data if raw is None else raw,length))
    def test_fetch_and_cache(self):
        self.assertEqual(f.fetch(self.contract,self.cache,self.opener()),['sha256-'+self.hash]);self.assertEqual((self.cache/('sha256-'+self.hash)).read_bytes(),self.data)
        self.assertEqual(f.fetch(self.contract,self.cache,lambda _:self.fail('should reuse cache')),['sha256-'+self.hash])
    def test_bad_hash_cleanup(self):
        with self.assertRaises(ValueError):f.fetch(self.contract,self.cache,self.opener(b'corrupt'))
        self.assertEqual(list(self.cache.iterdir()),[])
    def test_bad_length(self):
        with self.assertRaises(ValueError):f.fetch(self.contract,self.cache,self.opener(length='99'))
        self.assertEqual(list(self.cache.iterdir()),[])
    def test_corrupt_existing(self):
        path=self.cache/('sha256-'+self.hash);path.write_bytes(b'bad')
        with self.assertRaises(ValueError):f.fetch(self.contract,self.cache,self.opener())
        self.assertEqual(path.read_bytes(),b'bad')
    def test_urls(self):
        for x in ('http://cdn.modrinth.com/x','https://cdn.modrinth.com.evil/x','https://cdn.modrinth.com:443/x','https://user@cdn.modrinth.com/x','https://cdn.modrinth.com/x#bad','https://127.0.0.1/x'):
            with self.subTest(x=x),self.assertRaises(ValueError):f.url(x)
    def test_dns(self):
        for ip in ('127.0.0.1','169.254.169.254','10.0.0.1','::1','224.0.0.1','::ffff:8.8.8.8'):
            with self.subTest(ip=ip),patch.object(socket,'getaddrinfo',return_value=[(None,None,None,None,(ip,443))]),self.assertRaises(ValueError):f.public_addresses('cdn.modrinth.com')
    def test_pack_secondary(self):
        self.contract={'action':'modpack-switch','target':{'pack_manifest':{'format':1,'archives':[dict(self.art,sha256='b'*64)],'files':[]}}}
        with self.assertRaises(ValueError):f.fetch(self.contract,self.cache,self.opener())
        self.assertEqual(list(self.cache.iterdir()),[])
    def test_restricted(self):
        self.contract={'action':'content-install','target':{},'content':[dict(self.art,restricted=True,compatible=True)]}
        with self.assertRaises(ValueError):f.fetch(self.contract,self.cache,self.opener())
