#!/usr/bin/env python3
"""Operator-only detached world export and conservative Java properties editing."""
import argparse
import fcntl
import hashlib
import json
import os
import re
import tempfile
import zipfile
from pathlib import Path
import candidate as c
from activation import sync_dir

BOOL = {'true','false'}
RULES = {
    'difficulty': lambda v:v in {'peaceful','easy','normal','hard'},
    'gamemode': lambda v:v in {'survival','creative','adventure','spectator'},
    'max-players': lambda v:v.isascii() and v.isdecimal() and 1<=int(v)<=1000,
    'view-distance': lambda v:v.isascii() and v.isdecimal() and 2<=int(v)<=32,
    'simulation-distance': lambda v:v.isascii() and v.isdecimal() and 2<=int(v)<=32,
    'pvp': lambda v:v in BOOL, 'hardcore': lambda v:v in BOOL,
    'allow-flight': lambda v:v in BOOL, 'spawn-protection': lambda v:v.isascii() and v.isdecimal() and 0<=int(v)<=128,
    'white-list': lambda v:v in BOOL, 'enforce-whitelist': lambda v:v in BOOL,
    'level-name': lambda v:re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}',v) is not None and v not in ('.','..'),
}


def properties(raw):
    c.require(len(raw)<=65536 and not any(b<32 and b not in (9,10,13) or b==127 for b in raw),'unsupported properties size or encoding')
    text=raw.decode('utf-8'); rows=text.splitlines(keepends=True); found={}
    for i,line in enumerate(rows):
        data=line.rstrip('\r\n')
        if not data.strip() or data.lstrip().startswith(('#','!')):continue
        # Java properties permits continuations and escapes. Reject ambiguous syntax instead of silently rewriting it.
        c.require(not data.endswith('\\') and '=' in data,'unsupported properties syntax')
        key,value=data.split('=',1)
        c.require(re.fullmatch(r'[A-Za-z0-9_.-]+',key) is not None,'unsupported escaped or ambiguous key')
        c.require(key not in found,'duplicate property key')
        found[key]=(i,value)
    return rows,found


def edit(raw,updates):
    c.require(isinstance(updates,dict) and 0<len(updates)<=len(RULES),'invalid edits')
    rows,found=properties(raw)
    ending='\r\n' if b'\r\n' in raw else '\n'
    for key,value in updates.items():
        c.require(key in RULES and isinstance(value,str) and len(value)<=64 and RULES[key](value),'unsupported property or value')
        if key in found:
            index,_=found[key];old=rows[index];suffix='\r\n' if old.endswith('\r\n') else '\n' if old.endswith('\n') else ''
            rows[index]=key+'='+value+suffix
        else:
            if rows and not rows[-1].endswith(('\r','\n')):rows[-1]+=ending
            rows.append(key+'='+value+ending)
    return ''.join(rows).encode('utf-8')


def detached(root):
    root=c.private_dir(root);marker=root/'detached.json';c.require(c.regular(marker).st_size<=4096,'invalid detached marker');m=c.strict_json(marker.read_bytes())
    c.require(m.get('purpose')=='detached-minecraft-workspace' and c.UUID.fullmatch(m.get('server_uuid','')) and re.fullmatch('[a-f0-9]{64}',m.get('plan_digest','')),'detached marker required')
    return root


def property_edit(root,expected,updates):
    root=detached(root);fd=os.open(root/'.activation.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);active=c.private_dir(root/'active');p=active/'server.properties';st=c.regular(p)
        c.require(st.st_size<=65536,'properties too large');raw=p.read_bytes();c.require(hashlib.sha256(raw).hexdigest()==expected,'stale properties revision')
        new=edit(raw,updates)
        if 'level-name' in updates:
            world=active/updates['level-name'];c.require(world.is_dir() and not world.is_symlink(),'reviewed world missing');c.regular(world/'level.dat')
        backup=root/('properties-'+expected+'.bak')
        with backup.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
        backup.chmod(0o600);sync_dir(root)
        tmpfd,name=tempfile.mkstemp(prefix='.properties-',dir=active)
        try:
            with os.fdopen(tmpfd,'wb') as f:f.write(new);f.flush();os.fsync(f.fileno());os.fchmod(f.fileno(),st.st_mode&0o777)
            c.require(c.hash_file(p)==expected,'properties changed before publication');os.replace(name,p);sync_dir(active)
        finally:
            if os.path.exists(name):os.unlink(name)
        return {'state':'detached_properties_changed','sha256':c.hash_file(p),'previous_sha256':expected,'changed_keys':sorted(updates),'live_dispatch':False}
    finally:os.close(fd)


def export_world(root,name,out,expected):
    root=detached(root);out=c.private_dir(out);c.require(out!=root and root not in out.parents and out not in root.parents,'export root overlap')
    c.require(RULES['level-name'](name),'invalid world name');fd=os.open(root/'.activation.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);world=c.private_dir(root/'active'/name);inv=c.inventory(world)
        c.require(inv['sha256']==expected,'world inventory changed');c.regular(world/'level.dat');c.require(inv['bytes']<=128*1024**2 and len(inv['entries'])<=4096,'world export limit')
        target=out/(name+'-'+expected+'.zip');tmpfd,tmp=tempfile.mkstemp(prefix='.world-',dir=out)
        try:
            with os.fdopen(tmpfd,'w+b') as f:
                with zipfile.ZipFile(f,'w',compression=zipfile.ZIP_DEFLATED) as z:
                    for path,kind,size,sha,_ in inv['entries']:
                        if kind!='file':continue
                        c.require(not re.search(r'\.(?:sh|bat|cmd|ps1|exe|dll|so|php|py|js|jar)$',path,re.I),'executable world file blocked');data=(world/path).read_bytes();c.require(len(data)==size and hashlib.sha256(data).hexdigest()==sha,'world changed during export');z.writestr(path,data)
                f.flush();os.fsync(f.fileno())
            c.require(c.inventory(world)['sha256']==expected,'world changed during export');os.link(tmp,target);sync_dir(out)
        finally:os.unlink(tmp)
        return {'state':'detached_world_exported','file':target.name,'sha256':c.hash_file(target),'live_dispatch':False}
    finally:os.close(fd)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='command',required=True)
    a=sub.add_parser('properties');a.add_argument('workspace',type=Path);a.add_argument('expected');a.add_argument('edits',type=Path)
    a=sub.add_parser('world-export');a.add_argument('workspace',type=Path);a.add_argument('name');a.add_argument('output',type=Path);a.add_argument('expected')
    a=p.parse_args();print(json.dumps(property_edit(a.workspace,a.expected,c.strict_json(a.edits.read_bytes())) if a.command=='properties' else export_world(a.workspace,a.name,a.output,a.expected),sort_keys=True))
