#!/usr/bin/env python3
"""Sign a redacted offline progress receipt for trusted Panel operator import."""
import argparse, base64, fcntl, hashlib, hmac, json, os, re, time
from pathlib import Path
import candidate as c
from activation import read_json, digest


def issue(job,key,now):
    job=c.private_dir(job)
    fd=os.open(job/'.activation.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
        return _issue_locked(job,key,now)
    finally:os.close(fd)


def _issue_locked(job,key,now):
    state=read_json(job/'state.json')
    c.require(state.get('state')=='candidate_ready_not_installed' and state.get('live_dispatch') is False,'no verified candidate')
    c.require(len(key)==32 and re.fullmatch('[a-f0-9]{32}',job.name),'invalid receipt identity')
    before,after=state['snapshot_sha256'],state['candidate_sha256']
    c.require(digest(job/'rollback')==before==state['rollback_sha256'],'rollback mismatch')
    phase='candidate_ready_not_installed';health='unverified'
    if (job/'activation.json').exists():
        a=read_json(job/'activation.json');phase=a['phase']
        c.require(phase in ('detached_activated_health_unknown','detached_rolled_back','detached_not_activated') and a['plan_digest']==state['plan_digest'] and a['server_uuid']==state['server_uuid'] and a['before']==before and a['after']==after,'unresolved or mismatched activation')
        workspace=c.private_dir(a['workspace']);marker=read_json(workspace/'detached.json')
        c.require(marker=={'purpose':'detached-minecraft-workspace','server_uuid':state['server_uuid'],'plan_digest':state['plan_digest']},'workspace binding mismatch')
        expected=(after,before) if phase=='detached_activated_health_unknown' else (before,after)
        wf=os.open(workspace/'.activation.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        try:
            fcntl.flock(wf,fcntl.LOCK_SH|fcntl.LOCK_NB)
            c.require((digest(workspace/'active'),digest(job/'candidate'))==expected,'activation inventory changed')
        finally:os.close(wf)
        if phase=='detached_activated_health_unknown' and (job/'qualification.json').exists():
            q=read_json(job/'qualification.json')
            c.require(q.get('schema')==1 and q.get('plan_digest')==state['plan_digest'] and q.get('candidate_sha256')==after and q.get('live_dispatch') is False,'qualification binding mismatch')
            if q.get('state')=='detached_activated_after_isolated_probe':
                health='isolated_status_verified'
    else:c.require(digest(job/'candidate')==after,'candidate mismatch')
    data={'schema':1,'purpose':'offline-progress-only','nonce':job.name,'server_uuid':state['server_uuid'],'plan_digest':state['plan_digest'],'snapshot_sha256':before,'candidate_sha256':after,'phase':phase,'observed':now,'health':health,'live_dispatch':False}
    body=json.dumps(data,sort_keys=True,separators=(',',':')).encode()
    return {'body':base64.b64encode(body).decode(),'hmac_sha256':hmac.new(key,body,hashlib.sha256).hexdigest()}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('job',type=Path);p.add_argument('key',type=Path);a=p.parse_args();s=c.regular(a.key);c.require(s.st_uid==os.geteuid() and not s.st_mode&0o077 and s.st_size<=128,'private key required');print(json.dumps(issue(a.job,bytes.fromhex(a.key.read_text().strip()),int(time.time())),sort_keys=True))
