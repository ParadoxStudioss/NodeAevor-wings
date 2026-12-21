#!/usr/bin/env python3
"""Opt-in colocated Panel/Wings operator worker. No remote shell or auto-approval.
One Stage 8 approved update per invocation; ambiguity leaves durable receipts.
"""
import argparse,base64,fcntl,hashlib,hmac,json,os,pwd,re,shutil,stat,subprocess,tarfile,time
from pathlib import Path
import candidate as c
import fetch_artifacts
import live_stage
from activation import sync_dir


def signed_request(outer,key,now):
    c.require(isinstance(outer,dict) and set(outer)=={'body','hmac_sha256'} and len(key)==32 and isinstance(outer['body'],str) and len(outer['body'])<=3*1024**2,'invalid automatic authorization')
    raw=base64.b64decode(outer['body'],validate=True)
    c.require(isinstance(outer['hmac_sha256'],str) and hmac.compare_digest(hmac.new(key,raw,hashlib.sha256).hexdigest(),outer['hmac_sha256']),'automatic authorization signature mismatch')
    r=c.strict_json(raw);c.require(set(r)=={'schema','purpose','server_uuid','preparation','attempt','inventory_sha256','issued','expires','previous','contract'} and r['schema']==1 and r['purpose']=='automatic-stage-v1','invalid automatic purpose')
    c.require(c.UUID.fullmatch(r['server_uuid']) and all(re.fullmatch('[a-f0-9]{32}',r[k]) for k in ('preparation','attempt')) and r['preparation']!=r['attempt'] and re.fullmatch('[a-f0-9]{64}',r['inventory_sha256']),'invalid automatic binding')
    contract=r['contract'];c.require(type(r['issued']) is int and type(r['expires']) is int and r['issued']<=now<r['expires']<=min(r['issued']+300,contract['expires']) and contract['schema']==1 and re.fullmatch('[a-f0-9]{64}',contract['plan_digest']),'automatic authorization expired')
    action=contract['action'];c.require(action in ('version','java-change','content-install','content-update','content-remove','modpack-switch') and (action=='content-update')==(r['previous'] is not None),'unsupported automatic action')
    if r['previous'] is not None:c.require(re.fullmatch('[a-f0-9]{32}',r['previous']) and r['previous']!=r['attempt'],'invalid prior candidate')
    if action in ('version','java-change'):c.require(contract['target']['kind']=='server' and contract['target']['family'] in ('vanilla','paper','purpur'),'automatic loader output review unavailable')
    return r


def extract_snapshot(prep,rows,destination,archive_sha):
    destination.mkdir(mode=0o700);expected={r['path']:r for r in rows};seen=set()
    with tarfile.open(prep/'snapshot.tar','r:') as archive:
        for member in archive:
            name=member.name.rstrip('/');c.safe_path(name);r=expected.get(name)
            c.require(r is not None and name not in seen and (member.isdir() or member.isfile()) and member.isdir()==r['directory'] and member.mode==r['mode'] and (member.isdir() or member.size==r['size']),'snapshot extraction differs from verified inventory');seen.add(name)
            target=destination/name
            # Parent directories must be known, not implicit archive-created paths.
            for parent in Path(name).parents:
                if str(parent)!='.':c.require(str(parent) in seen and expected[str(parent)]['directory'],'snapshot parent not verified')
            if member.isdir():target.mkdir(mode=0o700)
            else:
                with archive.extractfile(member) as src,target.open('xb') as dst:shutil.copyfileobj(src,dst,1024*1024);dst.flush();os.fsync(dst.fileno())
                c.require(c.hash_file(target)==r['sha256'],'snapshot extraction checksum mismatch');target.chmod(r['mode'])
    c.require(seen==set(expected),'snapshot extraction incomplete')
    for r in reversed(rows):
        if r['directory']:(destination/r['path']).chmod(r['mode'])
    c.require(c.hash_file(prep/'snapshot.tar',limit=22*1024**3)==archive_sha,'snapshot changed during extraction')
    inv=c.inventory(destination);projection=sorted([[r['path'],'directory' if r['directory'] else 'file',r['size'],r.get('sha256'),r['mode']] for r in rows]);c.require(inv['entries']==projection,'extracted snapshot readback mismatch');c.sync_tree(destination);return inv


def stage(outer,key,wings_root,data,work,clock=lambda:int(time.time()),fetch=fetch_artifacts.fetch):
    r=signed_request(outer,key,clock());server=r['server_uuid'];contract=r['contract'];plan=contract['plan_digest'];attempt=r['attempt'];prep=c.private_dir(wings_root/'nodeaevor-minecraft-prepare'/server/r['preparation']);receipt,rows=live_stage.backup_rows(prep,server,r['preparation'],plan)
    c.require(receipt['inventory_sha256']==r['inventory_sha256'],'automatic snapshot commitment changed')
    work=c.private_dir(work);parent=live_stage.private_parent(work/server);job=parent/attempt;job.mkdir(mode=0o700);sync_dir(parent)
    snapshot,cache,output=job/'snapshot',job/'cache',job/'output';cache.mkdir(mode=0o700);output.mkdir(mode=0o700)
    size=sum(x['size'] for x in rows);c.require(shutil.disk_usage(job).free>=3*size+32*1024**2,'insufficient automatic staging capacity')
    inv=extract_snapshot(prep,rows,snapshot,receipt['archive_sha256']);c.require(clock()<r['expires'],'automatic authorization expired during extraction')
    fetch(contract,cache);c.require(clock()<r['expires'],'automatic authorization expired during download')
    prior=None if r['previous'] is None else c.private_dir(parent/r['previous']/'output'/r['previous'])
    e={'schema':1,'purpose':'offline-candidate-only','server_uuid':server,'snapshot_sha256':inv['sha256'],'nonce':attempt,'issued':r['issued'],'expires':r['expires'],'contract':contract}
    state=c.build(e,snapshot,cache,output,prior);c.require(clock()<r['expires'],'automatic authorization expired during candidate build')
    attestation=live_stage.stage(wings_root,data,server,r['preparation'],attempt,state.parent,key,clock());c.require(clock()<r['expires'],'automatic authorization expired during staging')
    result=job/'attestation.json'
    with result.open('x') as out:json.dump(attestation,out,separators=(',',':'));out.flush();os.fsync(out.fileno())
    result.chmod(0o600);sync_dir(job);return attestation


def drive(call,stage_fn,wait=time.sleep,clock=time.monotonic):
    job=call('next');
    if job is None:return 'idle'
    c.require(isinstance(job,dict) and set(job)=={'id'} and re.fullmatch('[a-f0-9]{32}',job['id']),'invalid automatic queue receipt');job=job['id'];deadline=clock()+580
    owned=False
    try:
        p=call('prepare',job);owned=True;c.require(p['state']=='preparing','preparation not acknowledged')
        while clock()<deadline:
            p=call('snapshot',job)
            if p['state']=='staging':break
            c.require(p['state']=='preparing','snapshot not verified');wait(3)
        else:raise ValueError('snapshot timed out')
        a=stage_fn(p['envelope']);p=call('activate',job,a);c.require(p['state'] not in ('unknown','review_required'),'activation uncertain')
        while clock()<deadline:
            p=call('status',job)
            if p['state'] in ('healthy','rolled_back','aborted'):return p['state']
            c.require(p['state'] not in ('unknown','review_required'),'cutover needs operator review');wait(3)
        raise ValueError('automatic update timed out')
    except Exception:
        if owned:
            try:call('review',job)
            except Exception:pass
        raise


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('panel_root','wings_root','data','work','key'):p.add_argument(name,type=Path)
    p.add_argument('panel_user');p.add_argument('node',type=int);a=p.parse_args()
    c.require(os.geteuid()==0 and pwd.getpwnam(a.panel_user).pw_uid!=0 and a.node>0,'run as dedicated trusted node operator, Panel must be non-root')
    a.work=c.private_dir(a.work);keyfile=c.regular(a.key);c.require(a.key.resolve()==a.key.absolute() and keyfile.st_uid==0 and not keyfile.st_mode&0o077 and keyfile.st_size<=128,'private operator key required');key=bytes.fromhex(a.key.read_text().strip())
    c.require(all(x.is_absolute() and x.resolve()==x and x.is_dir() for x in (a.panel_root,a.wings_root,a.data,a.work)),'fixed real roots required')
    c.require(all(a.work!=x and x not in a.work.parents and a.work not in x.parents for x in (a.data,a.panel_root)),'private work root must be outside customer and Panel data')
    fd=os.open(a.work/'worker.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        def call(phase,id=None,attestation=None):
            args=['/usr/sbin/runuser','-u',a.panel_user,'--','/usr/bin/php',str(a.panel_root/'artisan'),'nodeaevor:minecraft-automatic',phase,str(a.node)]
            if id is not None:args.append(id)
            r=subprocess.run(args,input=None if attestation is None else json.dumps(attestation).encode(),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=300,cwd=a.panel_root,env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'},check=True)
            c.require(len(r.stdout)<=3*1024**2,'oversized Panel receipt');return c.strict_json(r.stdout)
        print(json.dumps({'state':drive(call,lambda e:stage(e,key,a.wings_root,a.data,a.work))}))
    finally:os.close(fd)

if __name__=='__main__':
    try:main()
    except Exception:raise SystemExit('Automatic update refused or uncertain. Inspect existing receipts; do not blindly retry.')
