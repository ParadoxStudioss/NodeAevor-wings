#!/usr/bin/env python3
"""Fetch only exact signed Stage 16 artifact pins into a private offline cache."""
import argparse
import hashlib
import http.client
import ipaddress
import os
import re
import socket
import ssl
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit
import candidate as c

HOSTS=frozenset(('piston-data.mojang.com','launcher.mojang.com','fill-data.papermc.io','fill.papermc.io','api.purpurmc.org','maven.fabricmc.net','maven.quiltmc.org','maven.minecraftforge.net','maven.neoforged.net','cdn.modrinth.com','edge.forgecdn.net','media.forgecdn.net','hangarcdn.papermc.io','hangar.papermc.io'))
TOTAL=4*1024**3


def url(value):
    c.require(isinstance(value,str) and 0<len(value)<=4096 and not any(ord(ch)<=32 or ord(ch)==127 for ch in value),'invalid artifact URL')
    p=urlsplit(value);c.require(p.scheme=='https' and p.hostname in HOSTS and p.netloc==p.hostname and not p.fragment and p.path.startswith('/'),'unsupported artifact host or URL')
    return p


def pins(contract):
    action=contract['action'];target=contract['target'];out={}
    def add(a,size=None,secondary=None):
        p=url(a.get('url'));h=a.get('checksum')
        c.require(isinstance(h,dict) and set(h)=={'algorithm','value'},'checksum missing')
        algo,digest=h['algorithm'],h['value'];c.require(algo in ('sha1','sha256','sha512') and isinstance(digest,str) and re.fullmatch('[a-f0-9]{'+str({'sha1':40,'sha256':64,'sha512':128}[algo])+'}',digest),'unsupported hash')
        c.require(size is None or type(size) is int and 0<size<=c.MAX_ARTIFACT,'unsupported artifact size')
        c.require(secondary is None or isinstance(secondary,str) and re.fullmatch('[a-f0-9]{64}',secondary),'invalid archive commitment')
        key=algo+'-'+digest;row=(a['url'],algo,digest,size,secondary)
        c.require(key not in out or out[key]==row,'conflicting artifact pin');out[key]=row
    if action=='version':add(target)
    elif action in ('content-install','content-update'):
        for a in contract['content']:
            c.require(a['restricted'] is False and a['compatible'] is True,'restricted or incompatible artifact');add(a)
    elif action=='modpack-switch':
        pack=target['pack_manifest'];c.require(pack['format']==1 and 1<=len(pack['archives'])<=8 and len(pack['files'])<=500,'invalid pack limits')
        for a in pack['archives']:add(a,secondary=a['sha256'])
        for a in pack['files']:
            if a['kind']=='download':add(a,a.get('size'))
            else:c.require(a['kind']=='override','unknown manifest file kind')
    elif action not in ('content-remove','world-import','java-change','properties-update','world-export'):raise ValueError('unsupported download action')
    c.require(len(out)<=508,'artifact count limit')
    return list(out.values())


def public_addresses(host):
    resolved=[]
    for item in socket.getaddrinfo(host,443,type=socket.SOCK_STREAM):
        ip=ipaddress.ip_address(item[4][0]);c.require(ip.is_global and not ip.is_multicast and not ip.is_reserved and not ip.is_loopback and not ip.is_link_local and getattr(ip,'ipv4_mapped',None) is None,'unsafe publisher DNS address');resolved.append(str(ip))
    c.require(bool(resolved),'publisher DNS unavailable');return list(dict.fromkeys(resolved))


class PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self,host,ip):
        super().__init__(host,443,timeout=8,context=ssl.create_default_context());self.ip=ip
    def connect(self):
        # DNS is resolved exactly once, then the validated IP is dialled. TLS still verifies the publisher hostname.
        raw=socket.create_connection((self.ip,443),self.timeout)
        try:self.sock=self._context.wrap_socket(raw,server_hostname=self.host)
        except BaseException:raw.close();raise


def open_response(value):
    p=url(value);addresses=public_addresses(p.hostname);connection=PinnedHTTPS(p.hostname,addresses[0])
    try:
        connection.request('GET',p.path+('?' + p.query if p.query else ''),headers={'User-Agent':'NodeAevor/Stage17-reviewed-artifact','Accept':'application/octet-stream','Accept-Encoding':'identity','Connection':'close'})
        response=connection.getresponse();c.require(response.status==200 and response.getheader('Content-Encoding','identity')=='identity','publisher rejected request or redirected')
        return connection,response
    except BaseException:connection.close();raise


def fetch(contract,cache,opener=open_response,timeout=240):
    cache=c.private_dir(cache);rows=pins(contract);start=time.monotonic();total=0;results=[]
    c.require(type(timeout) is int and 1<=timeout<=240,'invalid download timeout')
    for value,algo,digest,size,secondary in rows:
        c.require(time.monotonic()-start<timeout,'download time limit')
        path=cache/(algo+'-'+digest)
        if path.exists() or path.is_symlink():
            c.artifact(cache,{'algorithm':algo,'value':digest},size)
            if secondary:c.require(c.hash_file(path,limit=c.MAX_ARTIFACT)==secondary,'archive commitment mismatch')
            total+=path.stat().st_size;c.require(total<=TOTAL,'aggregate artifact limit');results.append(path.name);continue
        connection,response=opener(value)
        try:
            declared=response.getheader('Content-Length')
            if declared is not None:
                c.require(declared.isdecimal() and 0<int(declared)<=c.MAX_ARTIFACT and (size is None or int(declared)==size),'invalid publisher content length')
            fd,tmp=tempfile.mkstemp(prefix='.download-',dir=cache);written=0;h=hashlib.new(algo);sha=hashlib.sha256()
            try:
                with os.fdopen(fd,'wb') as f:
                    while True:
                        c.require(time.monotonic()-start<timeout,'download time limit')
                        block=response.read1(65536)
                        if not block:break
                        written+=len(block);c.require(written<=c.MAX_ARTIFACT and total+written<=TOTAL and (size is None or written<=size),'artifact exceeds budget')
                        h.update(block);sha.update(block);f.write(block)
                    c.require(written>0 and (declared is None or written==int(declared)) and (size is None or written==size) and h.hexdigest()==digest and (secondary is None or sha.hexdigest()==secondary),'download integrity mismatch')
                    f.flush();os.fsync(f.fileno())
                # Publish without replacing a preexisting verified cache entry. No partial content is visible.
                try:os.link(tmp,path)
                except FileExistsError:
                    c.artifact(cache,{'algorithm':algo,'value':digest},size)
                    if secondary:c.require(c.hash_file(path,limit=c.MAX_ARTIFACT)==secondary,'concurrent archive commitment mismatch')
                finally:os.unlink(tmp)
                c.sync_tree(cache);total+=written;results.append(path.name)
            finally:
                if os.path.lexists(tmp):os.unlink(tmp)
        finally:response.close();connection.close()
    return results


if __name__=='__main__':
    import json
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ('envelope','key','cache'):p.add_argument(arg,type=Path)
    a=p.parse_args();st=c.regular(a.key);c.require(st.st_uid==os.geteuid() and not st.st_mode&0o077 and st.st_size<=128,'private operator key required');c.require(c.regular(a.envelope).st_size<=2*1024**2,'envelope size limit')
    e=c.signed_contract(a.envelope.read_bytes(),bytes.fromhex(a.key.read_text().strip()),int(time.time()));print(json.dumps({'verified_artifacts':fetch(e['contract'],a.cache)}))
