#!/usr/bin/env python3
"""Trusted host operator bridge from a verified detached candidate to a private
same-device staging tree. Does not stop, start or mutate any customer volume.
Use only after an authoritative snapshot, with the offline review key protected.
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import stat
import tarfile
import time
from decimal import Decimal
from pathlib import Path
import candidate as c
from activation import read_json, sync_dir


def go_digest(rows):
    # Go encoding/json's deterministic struct order and HTML escaping.
    raw=json.dumps(rows,ensure_ascii=False,separators=(',',':'))
    for char,escaped in (('<',r'\u003c'),('>',r'\u003e'),('&',r'\u0026'),('\u2028',r'\u2028'),('\u2029',r'\u2029')):
        raw=raw.replace(char,escaped)
    return hashlib.sha256(raw.encode()).hexdigest()


def entry(path, directory, mode, size, digest, uid, gid, mtime):
    r={'path':path,'directory':directory,'mode':mode,'size':size}
    if not directory:r['sha256']=digest
    r.update(uid=uid,gid=gid,mtime_ns=mtime)
    return r


def tree_rows(root):
    rows=[]; total=0; seen=set(); dev=root.stat().st_dev
    def walk(directory):
        nonlocal total
        for p in sorted(directory.iterdir(),key=lambda x:x.name.encode('utf-8')):
            name=p.relative_to(root).as_posix();c.safe_path(name);s=p.lstat()
            c.require(name.lower() not in seen and len(seen)<c.MAX_FILES and s.st_dev==dev and not s.st_mode&0o7000,'unsafe staged inventory')
            seen.add(name.lower());isdir=stat.S_ISDIR(s.st_mode)
            if not isdir:
                c.regular(p);total+=s.st_size;c.require(total<=c.MAX_TREE,'staged size limit')
            rows.append(entry(name,isdir,stat.S_IMODE(s.st_mode),0 if isdir else s.st_size,None if isdir else c.hash_file(p),s.st_uid,s.st_gid,s.st_mtime_ns))
            if isdir:walk(p)
    walk(root);return rows


def backup_rows(prep,server,attempt,plan):
    r=read_json(prep/'result.json');archive=prep/'snapshot.tar'
    c.require(r.get('server_uuid')==server and r.get('attempt')==attempt and r.get('plan_digest')==plan and r.get('state')=='snapshot_ready','snapshot identity mismatch')
    c.require(c.regular(archive).st_size==r['archive_bytes'] and c.hash_file(archive,limit=22*1024**3)==r['archive_sha256'],'snapshot archive mismatch')
    rows=[];seen=set();total=0
    with tarfile.open(archive,'r:') as t:
        for member in t:
            n=member.name.rstrip('/');c.safe_path(n);c.require(n.lower() not in seen and len(seen)<c.MAX_FILES and (member.isdir() or member.isfile()) and not member.mode&0o7000,'unsupported snapshot member');seen.add(n.lower())
            digest=None
            if member.isfile():
                total+=member.size;c.require(total<=c.MAX_TREE,'snapshot size limit');h=hashlib.sha256();size=0
                with t.extractfile(member) as f:
                    for block in iter(lambda:f.read(1024*1024),b''):size+=len(block);h.update(block)
                c.require(size==member.size,'truncated archive');digest=h.hexdigest()
            rows.append(entry(n,member.isdir(),member.mode,0 if member.isdir() else member.size,digest,member.uid,member.gid,int(Decimal(str(member.pax_headers.get('mtime',member.mtime)))*1000000000)))
    c.require(go_digest(rows)==r['inventory_sha256'],'snapshot inventory mismatch');return r,rows


def private_parent(path):
    try:path.mkdir(mode=0o700)
    except FileExistsError:pass
    return c.private_dir(path)


def stage(wings_root,data,server,preparation,attempt,job,key,now):
    c.require(c.UUID.fullmatch(server) and re.fullmatch('[a-f0-9]{32}',preparation) and re.fullmatch('[a-f0-9]{32}',attempt) and attempt!=preparation and len(key)==32,'invalid stage identity')
    wings_root,data=map(lambda p:Path(p).absolute(),(wings_root,data));job=c.private_dir(job)
    c.require(all(p.resolve()==p and p.is_dir() for p in (wings_root,data)),'unsafe node paths')
    state=read_json(job/'state.json');c.require(state.get('server_uuid')==server and state.get('state')=='candidate_ready_not_installed' and state.get('live_dispatch') is False and not (job/'activation.json').exists(),'unactivated verified candidate required')
    plan=state['plan_digest'];c.require(re.fullmatch('[a-f0-9]{64}',plan),'invalid plan digest')
    prep=c.private_dir(wings_root/'nodeaevor-minecraft-prepare'/server/preparation)
    r,old=backup_rows(prep,server,preparation,plan);old_by={x['path']:x for x in old}
    old_inv=sorted([[x['path'],'directory' if x['directory'] else 'file',x['size'],x.get('sha256'),x['mode']] for x in old])
    rollback=c.inventory(job/'rollback');c.require(rollback['entries']==old_inv and rollback['sha256']==state['snapshot_sha256']==state['rollback_sha256'],'detached source differs from node snapshot')
    source=c.private_dir(job/'candidate');inv=c.inventory(source);c.require(inv['sha256']==state['candidate_sha256'],'candidate has changed')
    # An independently reviewed detached candidate is required; don't accept a
    # state file that hides additional changed customer files.
    old_files={x[0]:x for x in old_inv if x[1]=='file'};new_files={x[0]:x for x in inv['entries'] if x[1]=='file'}
    changed={n for n in set(old_files)|set(new_files) if old_files.get(n)!=new_files.get(n)}
    c.require(changed==set(state['changed_paths']),'candidate changed-path review mismatch')
    live=data/server;ls=live.lstat();c.require(stat.S_ISDIR(ls.st_mode) and live.resolve()==live and not ls.st_mode&0o7000,'unsafe volume root')
    parent=private_parent(private_parent(data/'.nodeaevor-minecraft-stage')/server);target_parent=parent/attempt;target_parent.mkdir(mode=0o700);target=target_parent/'candidate'
    c.require(parent.stat().st_dev==ls.st_dev,'candidate requires same filesystem')
    # Candidate must be a complete tree; the original is never removed or edited.
    c.copy_snapshot(source,target,inv)
    for name,kind,size,digest,mode in reversed(inv['entries']):
        p=target/name;prior=old_by.get(name);uid,gid=(prior['uid'],prior['gid']) if prior else (ls.st_uid,ls.st_gid)
        os.chown(p,uid,gid,follow_symlinks=False);os.chmod(p,mode,follow_symlinks=False)
        if prior and prior['directory']==(kind=='directory') and prior.get('sha256')==digest and prior['mode']==mode:
            stamp=prior['mtime_ns']
        else:stamp=p.stat().st_mtime_ns
        os.utime(p,ns=(stamp,stamp),follow_symlinks=False)
        if kind=='file':
            fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
            try:os.fsync(fd)
            finally:os.close(fd)
    os.chown(target,ls.st_uid,ls.st_gid);os.chmod(target,stat.S_IMODE(ls.st_mode));c.sync_tree(target);sync_dir(target_parent);sync_dir(parent)
    rows=tree_rows(target)
    projected=sorted([[x['path'],'directory' if x['directory'] else 'file',x['size'],x.get('sha256'),x['mode']] for x in rows]);c.require(projected==inv['entries'],'staged copy readback mismatch')
    after=go_digest(rows);config_only=state.get('action')=='java-change';c.require((after==r['inventory_sha256'])==config_only,'configuration-only candidate inventory mismatch')
    body=json.dumps({'schema':1,'purpose':'live-cutover-stage-v2-config-only' if config_only else 'live-cutover-stage-v1','server_uuid':server,'attempt':attempt,'preparation':preparation,'plan_digest':plan,'before':r['inventory_sha256'],'after':after,'issued':now,'expires':now+300},sort_keys=True,separators=(',',':')).encode()
    return {'body':base64.b64encode(body).decode(),'hmac_sha256':hmac.new(key,body,hashlib.sha256).hexdigest()}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ('wings_root','data','server','preparation','attempt','job','key'):p.add_argument(arg,type=Path if arg in ('wings_root','data','job','key') else str)
    a=p.parse_args();st=c.regular(a.key);c.require(st.st_uid==os.geteuid() and not st.st_mode&0o077 and st.st_size<=128,'private operator key required')
    print(json.dumps(stage(a.wings_root,a.data,a.server,a.preparation,a.attempt,a.job,bytes.fromhex(a.key.read_text().strip()),int(time.time())),sort_keys=True))
