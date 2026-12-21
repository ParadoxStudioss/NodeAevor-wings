#!/usr/bin/env python3
"""Offline-only Minecraft candidate builder. Never touches a live Wings volume.
Run as a dedicated unprivileged operator in a private, detached workspace.
The artifact cache is populated by the operator from reviewed publisher URLs.
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import sys
import time
import zipfile

MAX_TREE = 20 * 1024**3
MAX_ARTIFACT = 512 * 1024**2
MAX_FILES = 100_000
HEX = re.compile(r'^[a-f0-9]+$')
UUID = re.compile(r'^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def strict_json(raw):
    def pairs(items):
        out = {}
        for k, v in items:
            require(k not in out, 'duplicate JSON key')
            out[k] = v
        return out
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=lambda _: (_ for _ in ()).throw(ValueError('invalid JSON number')))


def safe_path(name):
    require(isinstance(name, str) and 0 < len(name) <= 512 and '\\' not in name and ':' not in name and not any(ord(c)<32 or ord(c)==127 for c in name), 'unsafe path')
    parts = name.split('/')
    require(all(p not in ('', '.', '..') and len(p.encode()) <= 255 for p in parts), 'unsafe path component')
    return PurePosixPath(name)


def private_dir(path):
    path = Path(path).absolute()
    require(path.resolve() == path, 'symlinked directory path')
    s = path.stat()
    require(stat.S_ISDIR(s.st_mode) and s.st_uid == os.geteuid() and not s.st_mode & 0o077, 'workspace must be private and operator-owned')
    return path


def regular(path):
    s = path.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_nlink == 1, 'nonregular or linked file rejected')
    return s


def hash_file(path, algorithm='sha256', limit=MAX_TREE):
    s = regular(path)
    require(s.st_size <= limit, 'file exceeds limit')
    h = hashlib.new(algorithm)
    count = 0
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as f:
        before = os.fstat(f.fileno())
        require((s.st_dev,s.st_ino,s.st_size)==(before.st_dev,before.st_ino,before.st_size), 'file changed before read')
        for block in iter(lambda: f.read(1024*1024), b''):
            count += len(block)
            require(count <= limit, 'file exceeds limit')
            h.update(block)
        after = os.fstat(f.fileno())
        require(count == s.st_size and before.st_mtime_ns == after.st_mtime_ns and before.st_ctime_ns == after.st_ctime_ns, 'file changed during read')
    return h.hexdigest()


def inventory(root):
    root = private_dir(root)
    rows = []
    seen = set()
    total = 0
    for directory, dirs, files in os.walk(root, followlinks=False):
        for name in sorted(dirs + files):
            p = Path(directory)/name
            rel = p.relative_to(root).as_posix()
            safe_path(rel)
            require(rel.casefold() not in seen, 'case alias in snapshot')
            seen.add(rel.casefold())
            require(len(seen) <= MAX_FILES, 'snapshot entry limit')
            s = p.lstat()
            if stat.S_ISDIR(s.st_mode):
                rows.append([rel,'directory',0,None,stat.S_IMODE(s.st_mode)&0o777])
            else:
                regular(p)
                total += s.st_size
                require(total <= MAX_TREE, 'snapshot size limit')
                rows.append([rel,'file',s.st_size,hash_file(p),stat.S_IMODE(s.st_mode)&0o777])
    rows.sort(key=lambda r:r[0])
    raw = json.dumps(rows,ensure_ascii=True,separators=(',',':')).encode()
    return {'sha256':hashlib.sha256(raw).hexdigest(),'bytes':total,'entries':rows}


def signed_contract(envelope, key, now):
    require(len(key)==32 and len(envelope)<=2*1024**2, 'invalid key or envelope size')
    outer = strict_json(envelope)
    require(set(outer)=={'body','hmac_sha256'}, 'invalid envelope fields')
    body = base64.b64decode(outer['body'],validate=True)
    require(hmac.compare_digest(hmac.new(key,body,hashlib.sha256).hexdigest(),outer['hmac_sha256']), 'signature mismatch')
    e = strict_json(body)
    require(e['schema']==1 and e['purpose']=='offline-candidate-only' and UUID.fullmatch(e['server_uuid']), 'invalid envelope scope')
    require(type(e['issued']) is int and type(e['expires']) is int and e['issued']<=now<e['expires']<=e['issued']+300, 'authorization expired or invalid')
    require(re.fullmatch('[a-f0-9]{32}',e['nonce']) and re.fullmatch('[a-f0-9]{64}',e['snapshot_sha256']), 'invalid envelope identity')
    c = e['contract']
    require(c['schema']==1 and c['expires']>=e['expires'] and re.fullmatch('[a-f0-9]{64}',c['plan_digest']), 'invalid plan contract')
    return e


def artifact(cache, checksum, size=None):
    algo, digest = checksum['algorithm'],checksum['value']
    require(algo in ('sha1','sha256','sha512') and isinstance(digest,str) and HEX.fullmatch(digest) and len(digest)=={'sha1':40,'sha256':64,'sha512':128}[algo], 'unsupported integrity pin')
    p = cache/(algo+'-'+digest)
    require(hash_file(p,algo,MAX_ARTIFACT)==digest, 'artifact checksum mismatch')
    if size is not None:
        require(type(size) is int and regular(p).st_size==size,'artifact size mismatch')
    return (p,algo,digest)


def managed_path(name):
    safe_path(name)
    require(re.fullmatch(r'(?:mods|plugins)/[^/]+\.jar',name,re.I) is not None or re.fullmatch(r'(?:config|defaultconfigs|datapacks|resourcepacks)/.+',name,re.I) is not None, 'unsupported managed path')
    require(not re.search(r'\.(?:sh|bat|cmd|ps1|exe|dll|so|php|py|js|jar)$',name,re.I) or re.fullmatch(r'(?:mods|plugins)/[^/]+\.jar',name,re.I), 'executable override blocked')
    require(PurePosixPath(name).name.lower() not in {'server.properties','ops.json','whitelist.json','banned-players.json','banned-ips.json','eula.txt'},'protected file')
    return name


def read_override(archive, entry, checksum, size):
    safe_path(entry)
    with zipfile.ZipFile(archive) as z:
        infos=z.infolist()
        require(len(infos)<=2048 and sum(i.file_size for i in infos)<=32*1024**2,'archive limit')
        seen=set()
        for i in infos:
            name=i.filename.rstrip('/')
            safe_path(name)
            require(name.casefold() not in seen and not i.flag_bits & 1 and not stat.S_ISLNK(i.external_attr>>16),'unsafe archive member')
            seen.add(name.casefold())
        info=z.getinfo(entry)
        require(not info.is_dir() and info.file_size==size and size<=32*1024**2,'override size mismatch')
        with z.open(info) as f:
            data=f.read(size+1)
        require(len(data)==size and checksum['algorithm']=='sha256' and hashlib.sha256(data).hexdigest()==checksum['value'],'override hash mismatch')
        return data


def compile_changes(c,cache,inv,source,prior=None):
    files={r[0]:r for r in inv['entries'] if r[1]=='file'}
    occupied={r[0].casefold():r[0] for r in inv['entries']}
    target=c['target']; action=c['action']; changes={}
    def add(name,value,replace=False):
        safe_path(name)
        require(name.casefold() not in (n.casefold() for n in changes),'duplicate destination')
        require(name.casefold() not in occupied or replace and occupied[name.casefold()]==name and name in files,'destination already exists or aliases an existing path')
        for parent in PurePosixPath(name).parents:
            if str(parent)=='.': continue
            actual=occupied.get(str(parent).casefold())
            require(actual is None or actual==str(parent) and actual not in files,'destination parent collision')
        changes[name]=value
    if action=='version':
        require(target['kind']=='server' and target['family'] in ('vanilla','paper','purpur'),'family requires a qualified installer, unavailable')
        require(c['current']['family']==target['family'],'family change requires separate qualification')
        if c['current']['image']!=c['runtime']['image']:
            require(all(re.fullmatch(r'[a-z0-9][a-z0-9./:_-]{0,200}@sha256:[a-f0-9]{64}',v) for v in (c['current']['image'],c['runtime']['image'])),'runtime transition requires immutable images')
        old=c['current']['game']; new=target['game']
        require(isinstance(old,str) and re.fullmatch(r'\d+(?:\.\d+)+',old) and re.fullmatch(r'\d+(?:\.\d+)+',new),'unknown version direction')
        require(tuple(map(int,new.split('.'))) >= tuple(map(int,old.split('.'))),'downgrade requires matched world recovery')
        require('server.jar' in files,'fixed server.jar runtime not present')
        add('server.jar',artifact(cache,target['checksum']),True)
    elif action=='java-change':
        require(target['kind']=='server' and target['family'] in ('vanilla','paper','purpur') and c['current']['family']==target['family'] and c['current']['game']==target['game'],'Java-only runtime requires unchanged direct server family and game')
        require(c['current']['image']!=c['runtime']['image'] and all(re.fullmatch(r'[a-z0-9][a-z0-9./:_-]{0,200}@sha256:[a-f0-9]{64}',v) for v in (c['current']['image'],c['runtime']['image'])),'Java-only transition requires distinct immutable images')
        require('server.jar' in files and (target['family']=='vanilla' or target['build']==c['current'].get('build')),'Java-only review requires exact existing build')
        pin=target['checksum'];require(hash_file(source/'server.jar',pin['algorithm'],MAX_ARTIFACT)==pin['value'],'Existing runtime must match reviewed publisher artifact')
    elif action=='content-update':
        require(prior is not None,'verified previous managed-content inventory required')
        old={r['provider']+':'+r['project']:r for r in prior}
        reviewed=content_identity(c['content'])
        require(set(old)==set(reviewed),'update requires all managed project identities in the reviewed plan')
        for name,row in files.items():
            if re.fullmatch(r'(mods|plugins)/[^/]+\.jar',name,re.I):
                require(any(r['path']==name and r['sha256']==row[3] for r in old.values()),'unmanaged or changed existing content')
        for ident,a in reviewed.items():
            oldrow=old[ident];name=managed_path(('mods/' if a['kind']=='mod' else 'plugins/')+a['filename'])
            require(oldrow['path'] in files and files[oldrow['path']][3]==oldrow['sha256'],'managed source changed')
            require(a['kind']==oldrow['kind'],'content kind changed')
            require(a['compatible'] is True and a['restricted'] is False,'content not approved')
            if name!=oldrow['path']: add(oldrow['path'],None,True)
            add(name,artifact(cache,a['checksum']),name==oldrow['path'])
    elif action=='content-install':
        require(0<len(c['content'])<=8,'invalid content count')
        # Existing JARs lack trusted publisher identities. Do not infer compatibility from names.
        require(not any(n.lower().startswith(('mods/','plugins/')) and n.lower().endswith('.jar') for n in files),'existing content requires a verified ownership/dependency inventory')
        for a in c['content']:
            require(a['kind'] in ('mod','plugin') and a['compatible'] is True and a['restricted'] is False,'content not approved')
            name=managed_path(('mods/' if a['kind']=='mod' else 'plugins/')+a['filename'])
            add(name,artifact(cache,a['checksum']))
    elif action=='content-remove':
        require(len(c['paths'])==1,'one removal required')
        name=c['paths'][0];managed_path(name)
        require(re.fullmatch(r'(mods|plugins)/[^/]+\.jar',name,re.I) and name in files and files[name][3]==target['expected_file_checksum']['value'],'removal hash mismatch')
        add(name,None,True)
    elif action=='modpack-switch':
        pack=target['pack_manifest'];require(pack['format']==1 and 0<len(pack['archives'])<=8 and len(pack['files'])<=500,'invalid pack')
        require(not any(n.lower().startswith(('mods/','plugins/')) and n.lower().endswith('.jar') for n in files),'existing content requires verified ownership')
        archives={}
        for a in pack['archives']:
            p,algo,digest=artifact(cache,a['checksum']);sha=hash_file(p,limit=32*1024**2)
            require(sha==a['sha256'] and sha not in archives,'archive provenance mismatch');archives[sha]=p
        for f in pack['files']:
            name=managed_path(f['path'])
            if f['kind']=='download': value=artifact(cache,f['checksum'],f.get('size'))
            elif f['kind']=='override': value=read_override(archives[f['archive_sha256']],f['entry'],f['checksum'],f['size'])
            else: raise ValueError('unknown pack member')
            add(name,value)
    elif action=='properties-update':
        import management
        require(c['current']['game']==target['game'] and c['current']['family']==target['family'] and c['current']['image']==c['runtime']['image'],'properties review cannot change runtime')
        require(c['paths']==['server.properties'] and 'server.properties' in files and files['server.properties'][2]<=65536,'fixed properties path required')
        raw=(source/'server.properties').read_bytes();require(target['expected_file_checksum']=={'algorithm':'sha256','value':hashlib.sha256(raw).hexdigest()},'properties revision changed')
        updates=target['properties_edits'];new=management.edit(raw,updates)
        if 'level-name' in updates:require(updates['level-name']+'/level.dat' in files,'reviewed world missing')
        require(raw!=new,'no property changes');add('server.properties',new,True)
    elif action=='world-export':
        import io
        name=target.get('world');require(isinstance(name,str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}',name) and c['paths']==[name],'invalid world export selection')
        require(c['current']['game']==target['game'] and c['current']['family']==target['family'] and c['current']['image']==c['runtime']['image'],'world export cannot change runtime')
        rows=[r for r in inv['entries'] if r[0].startswith(name+'/') and r[1]=='file'];require(name+'/level.dat' in files and len(rows)<=4096 and sum(r[2] for r in rows)<=128*1024**2,'world export limit or missing level.dat')
        output=io.BytesIO()
        with zipfile.ZipFile(output,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=3) as z:
            for path,_,size,digest,_ in rows:
                relative=path[len(name)+1:];safe_path(relative);require(not re.search(r'\.(?:sh|bat|cmd|ps1|exe|dll|so|php|py|js|jar)$',relative,re.I),'executable world file blocked')
                data=(source/path).read_bytes();require(len(data)==size and hashlib.sha256(data).hexdigest()==digest,'world changed during export');z.writestr(relative,data)
        raw=output.getvalue();require(len(raw)<=130*1024**2,'world archive limit');add('exports/'+name+'-'+hashlib.sha256(raw).hexdigest()[:16]+'.zip',raw)
    elif action=='world-import':
        require(len(c['paths'])==1 and re.fullmatch(r'imports/[^/]+\.zip',c['paths'][0],re.I),'invalid world archive path')
        name=c['paths'][0];pin=target['expected_file_checksum']
        require(pin['algorithm']=='sha256' and name in files and files[name][3]==pin['value'],'world archive hash mismatch')
        archive=source/name
        require(hash_file(archive,limit=MAX_ARTIFACT)==pin['value'],'world archive changed')
        with zipfile.ZipFile(archive) as z:
            entries=z.infolist();require(len(entries)<=4096 and sum(i.file_size for i in entries)<=128*1024**2,'world expansion limit')
            seen=set();has_level=False
            for i in entries:
                path=i.filename.rstrip('/');safe_path(path)
                mode=i.external_attr>>16
                require(path.casefold() not in seen and not i.flag_bits&1 and not stat.S_ISLNK(mode) and (stat.S_IFMT(mode) in (0,stat.S_IFREG,stat.S_IFDIR)),'unsafe world archive')
                seen.add(path.casefold())
                if i.is_dir():continue
                require(not re.search(r'\.(?:sh|bat|cmd|ps1|exe|dll|so|php|py|js|jar)$',path,re.I),'executable world file blocked')
                if path=='level.dat':has_level=True
                with z.open(i) as stream:data=stream.read(i.file_size+1)
                require(len(data)==i.file_size,'world file size mismatch')
                add('nodeaevor-imported-world/'+path,data)
            require(has_level,'world must contain root level.dat')
        require(not any(n.lower()=='nodeaevor-imported-world' or n.lower().startswith('nodeaevor-imported-world/') for n in occupied),'import destination exists')
    else:
        raise ValueError('operation needs additional installer qualification')
    require(changes or action=='java-change','empty candidate changes')
    for name in changes:
        require(not any(str(parent) in changes for parent in PurePosixPath(name).parents if str(parent)!='.'),'planned file/directory collision')
    return changes


def copy_snapshot(source,target,inv):
    target.mkdir(mode=0o700)
    for name,kind,size,digest,mode in inv['entries']:
        src=source/name;dst=target/name
        if kind=='directory': dst.mkdir(mode=0o700)
        else:
            require(hash_file(src)==digest,'snapshot changed before copy')
            with src.open('rb') as i,dst.open('xb') as o:
                shutil.copyfileobj(i,o,1024*1024);o.flush();os.fsync(o.fileno())
            dst.chmod(mode&0o777)
            require(hash_file(dst)==digest,'snapshot copy mismatch')
    # Apply directory permissions after contents exist.
    for name,kind,_,_,mode in reversed(inv['entries']):
        if kind=='directory': (target/name).chmod(mode&0o777)
    require(inventory(target)['sha256']==inv['sha256'],'snapshot readback mismatch')
    sync_tree(target)


def sync_tree(root):
    for directory, _, _ in os.walk(root,topdown=False):
        fd=os.open(directory,os.O_DIRECTORY|os.O_NOFOLLOW)
        try: os.fsync(fd)
        finally: os.close(fd)


def content_identity(artifacts):
    require(isinstance(artifacts,list) and 0<len(artifacts)<=8,'invalid managed content count')
    identities={}
    for a in artifacts:
        require(a.get('provider') in ('modrinth','curseforge','hangar') and a.get('kind') in ('mod','plugin'),'invalid managed content identity')
        require(all(isinstance(a.get(k),str) and re.fullmatch(r'[A-Za-z0-9._+() -]{1,120}',a[k]) for k in ('project','version')),'invalid project/version identity')
        key=a['provider']+':'+a['project'];require(key not in identities,'duplicate managed project');identities[key]=a
    return identities


def previous_ownership(job,e,inv):
    job=private_dir(job);statepath=job/'state.json';manifest=job/'ownership.json'
    require(regular(statepath).st_size<=1024*1024 and regular(manifest).st_size<=1024*1024,'managed ownership limit')
    state=strict_json(statepath.read_bytes());raw=manifest.read_bytes();data=strict_json(raw)
    require(state.get('state')=='candidate_ready_not_installed' and state.get('server_uuid')==e['server_uuid'] and state.get('candidate_sha256')==inv['sha256'],'previous candidate identity or inventory mismatch')
    require(state.get('ownership_sha256')==hashlib.sha256(raw).hexdigest() and data.get('server_uuid')==e['server_uuid'] and data.get('inventory_sha256')==inv['sha256'],'managed ownership binding mismatch')
    rows=data['content'];require(isinstance(rows,list) and 0<len(rows)<=8,'managed ownership limit')
    return rows


def build(e,source,cache,output,previous=None,loader=None):
    source,cache,output=map(private_dir,(source,cache,output))
    for a,b in ((source,cache),(source,output),(cache,output)):
        require(a!=b and a not in b.parents and b not in a.parents,'workspace roots must be disjoint')
    inv=inventory(source)
    require(inv['sha256']==e['snapshot_sha256'],'snapshot inventory mismatch')
    prior=previous_ownership(previous,e,inv) if previous is not None else None
    if loader is not None:
        import loader_review
        require(previous is None,'loader and content ownership reviews are separate')
        changes=loader_review.changes(loader,e['contract'],cache,inv)
    else:
        changes=compile_changes(e['contract'],cache,inv,source,prior)
    needed=2*inv['bytes']+sum(len(v) if isinstance(v,bytes) else v[0].stat().st_size if v is not None else 0 for v in changes.values())
    require(needed<=2*MAX_TREE and shutil.disk_usage(output).free>=needed+16*1024**2,'insufficient staging space')
    # Durable nonce reservation: a failed/interrupted operation is never replayed automatically.
    job=output/e['nonce'];job.mkdir(mode=0o700)
    fd=os.open(output,os.O_DIRECTORY);os.fsync(fd);os.close(fd)
    state=job/'state.json'
    def record(data):
        temp=job/'.state.tmp'
        with temp.open('w') as f:
            json.dump(data,f,sort_keys=True);f.flush();os.fsync(f.fileno())
        os.replace(temp,state)
        fd=os.open(job,os.O_DIRECTORY);os.fsync(fd);os.close(fd)
    record({'state':'preparing','plan_digest':e['contract']['plan_digest']})
    try:
        copy_snapshot(source,job/'rollback',inv)
        copy_snapshot(source,job/'candidate.partial',inv)
        root=job/'candidate.partial'
        for name,value in changes.items():
            p=root/name
            if value is None: p.unlink();continue
            p.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
            # Never write through an existing inode; copy into fresh file first.
            tmp=p.with_name(p.name+'.nodeaevor-stage17-tmp')
            with tmp.open('xb') as f:
                if isinstance(value,bytes): f.write(value)
                else:
                    srcpath,algo,expected=value
                    require(hash_file(srcpath,algo,MAX_ARTIFACT)==expected,'artifact changed before copy')
                    with srcpath.open('rb') as src: shutil.copyfileobj(src,f,1024*1024)
                f.flush();os.fchmod(f.fileno(),next((r[4] for r in inv['entries'] if r[0]==name and r[1]=='file'),0o600));os.fsync(f.fileno())
            if not isinstance(value,bytes): require(hash_file(tmp,algo,MAX_ARTIFACT)==expected,'artifact changed during copy')
            os.replace(tmp,p)
        result=inventory(root)
        require(inventory(source)['sha256']==inv['sha256'] and inventory(job/'rollback')['sha256']==inv['sha256'],'source or rollback changed')
        before={r[0]:r for r in inv['entries'] if r[1]=='file'};after={r[0]:r for r in result['entries'] if r[1]=='file'}
        require(all(after.get(n)==row for n,row in before.items() if n not in changes),'unreviewed file mutation')
        require(set(after)-set(before)<=set(changes),'unreviewed new file')
        sync_tree(root)
        os.rename(root,job/'candidate')
        ownership=None
        if e['contract']['action'] in ('content-install','content-update'):
            # Old synthetic fixture or unidentifiable artifact never grants update ownership.
            if all('provider' in a and 'project' in a and 'version' in a for a in e['contract']['content']):
                rows=[]
                for a in content_identity(e['contract']['content']).values():
                    path=managed_path(('mods/' if a['kind']=='mod' else 'plugins/')+a['filename'])
                    rows.append({**{k:a[k] for k in ('provider','project','version','kind')},'path':path,'sha256':after[path][3]})
                raw=json.dumps({'server_uuid':e['server_uuid'],'inventory_sha256':result['sha256'],'content':rows},sort_keys=True,separators=(',',':')).encode()
                with (job/'ownership.json').open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
                ownership=hashlib.sha256(raw).hexdigest()
        record({'state':'candidate_ready_not_installed','action':e['contract']['action'],'plan_digest':e['contract']['plan_digest'],'server_uuid':e['server_uuid'],'snapshot_sha256':inv['sha256'],'rollback_sha256':inv['sha256'],'candidate_sha256':result['sha256'],'changed_paths':sorted(changes),'health':'unverified','live_dispatch':False,'ownership_sha256':ownership,**({'reviewed_launch':loader['launch']} if loader is not None else {})})
    except BaseException:
        record({'state':'failed_or_uncertain','plan_digest':e['contract']['plan_digest'],'live_dispatch':False})
        raise
    return state


def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='command',required=True)
    i=sub.add_parser('inspect');i.add_argument('snapshot',type=Path)
    r=sub.add_parser('recover-copy');r.add_argument('job',type=Path);r.add_argument('output',type=Path);r.add_argument('expected_snapshot')
    b=sub.add_parser('build');
    for arg in ('envelope','key','snapshot','cache','output'):b.add_argument(arg,type=Path)
    b.add_argument('--previous-job',type=Path);b.add_argument('--loader-review',type=Path)
    args=p.parse_args()
    if args.command=='inspect':
        inv=inventory(args.snapshot);print(json.dumps({k:v for k,v in inv.items() if k!='entries'}));return
    if args.command=='recover-copy':
        job=private_dir(args.job);out=private_dir(args.output)
        require(job!=out and job not in out.parents and out not in job.parents,'recovery roots must be disjoint')
        inv=inventory(job/'rollback');require(inv['sha256']==args.expected_snapshot,'rollback hash mismatch')
        target=out/'recovered-snapshot';copy_snapshot(job/'rollback',target,inv);print(target);return
    require(not regular(args.key).st_mode&0o077 and regular(args.key).st_uid==os.geteuid(),'key must be private')
    require(regular(args.key).st_size<=128 and regular(args.envelope).st_size<=2*1024**2,'input size limit')
    key=bytes.fromhex(args.key.read_text().strip());e=signed_contract(args.envelope.read_bytes(),key,int(time.time()))
    loader=None
    if args.loader_review is not None:
        import loader_review
        require(regular(args.loader_review).st_size<=2*1024**2,'runtime review size limit')
        loader=loader_review.read(args.loader_review.read_bytes(),key,e)
    print(build(e,args.snapshot,args.cache,args.output,args.previous_job,loader))

if __name__=='__main__':
    try: main()
    except (ValueError,OSError,KeyError,TypeError,zipfile.BadZipFile) as exc:
        print('Candidate rejected: '+str(exc),file=sys.stderr);sys.exit(1)
