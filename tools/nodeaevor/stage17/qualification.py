#!/usr/bin/env python3
"""Opt-in detached Minecraft boot qualification, not a live Wings installer.

Only a pinned, operator-approved local OCI image and fixed Java entrypoint are used.
All writes happen in a bounded container tmpfs. The reviewed candidate is read-only.
No host ports, external network, Docker socket, host scripts or log output are exposed.
"""
import argparse
import fcntl
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
import candidate as c
import activation as a

IMAGE = re.compile(r'[a-z0-9][a-z0-9./:_-]{0,200}@sha256:[a-f0-9]{64}')
PORT = 25565
BOOT = ('cp -R /input/. /work/ && cd /work && '
        'printf "eula=true\\n" > eula.txt && '
        'printf "server-ip=127.0.0.1\\nserver-port=25565\\nenable-status=true\\n'
        'enable-rcon=false\\nenable-query=false\\nonline-mode=false\\n" >> server.properties && '
        'exec java -Xms256m -Xmx1024m "$@" nogui')


def projection(raw, game):
    c.require(isinstance(raw, bytes) and 0 < len(raw) <= 65536, 'invalid status response size')
    d = c.strict_json(raw.decode('utf-8', 'strict'))
    c.require(isinstance(d, dict) and isinstance(d.get('version'), dict) and isinstance(d.get('players'), dict), 'invalid Minecraft status')
    v,p = d['version'],d['players']
    c.require(isinstance(v.get('name'),str) and len(v['name'])<=128 and re.fullmatch(r'[0-9]+(?:\.[0-9]+)+',game), 'invalid reviewed version')
    c.require(re.search(r'(?<![0-9.])'+re.escape(game)+r'(?![0-9.])',v['name']) is not None, 'startup version mismatch')
    c.require(type(v.get('protocol')) is int and 0 <= v['protocol'] <= 2**31-1, 'invalid protocol')
    c.require(all(type(p.get(k)) is int and 0 <= p[k] <= 100000 for k in ('online','max')) and p['online']<=p['max'], 'invalid player counts')
    return {'version':game,'protocol':v['protocol'],'players_online':p['online'],'players_max':p['max']}


def run(args, timeout=15):
    # No shell interpolation, inherited Docker context, output of the game or image pull.
    return subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          timeout=timeout, check=True, env={'PATH':'/usr/bin:/bin','HOME':os.environ.get('HOME','/nonexistent'),
                                                           'DOCKER_HOST':'unix:///var/run/docker.sock'}).stdout


class DockerBoot:
    def __init__(self):
        self.docker = shutil.which('docker',path='/usr/bin:/bin')
        c.require(self.docker is not None, 'local Docker CLI unavailable')
        c.require(os.geteuid()!=0,'use a dedicated non-root operator; root is refused')

    def verify(self, candidate, image, game, major, timeout, launch):
        c.require(IMAGE.fullmatch(image) is not None, 'immutable approved runtime image required')
        c.require(type(major) is int and 8<=major<=99 and 5<=timeout<=180,'invalid runtime bounds')
        inv=c.inventory(candidate)
        c.require(inv['bytes']<=1024**3,'sandbox input exceeds 1 GiB')
        launch_path=launch['path'];c.safe_path(launch_path)
        c.require((candidate/launch_path).is_file() and launch['kind'] in ('jar','argfile'),'reviewed launch output missing')
        argv=['-jar',launch_path] if launch['kind']=='jar' else ['@'+launch_path]
        c.require(all(',' not in str(p) for p in (candidate,)), 'unsupported mount path')
        # Inspect the local image only; --pull=never is also enforced at creation.
        image_data=c.strict_json(run([self.docker,'image','inspect','--format','{{json .Config.Volumes}}',image],timeout=10))
        c.require(image_data in (None,{}),'runtime image declares unmanaged writable volumes')
        name='nodeaevor-qualify-'+os.urandom(16).hex()
        created=False
        with tempfile.TemporaryDirectory(prefix='nodeaevor-probe-') as temp:
            probe=Path(temp)
            c.require(',' not in temp,'unsupported probe path')
            javac=shutil.which('javac',path='/usr/bin:/bin');c.require(javac is not None,'trusted host javac required')
            run([javac,'--release','8','-d',temp,str(Path(__file__).with_name('StatusProbe.java'))])
            uid,gid=os.geteuid(),os.getegid()
            try:
                # Record the random name before attempting creation so ambiguous CLI failures
                # also take the cleanup path. Never expose the daemon socket to the container.
                created=True
                run([self.docker,'run','--detach','--name',name,'--pull=never','--network=none','--read-only',
                     '--cap-drop=ALL','--security-opt=no-new-privileges','--pids-limit=256','--cpus=2',
                     '--memory=4g','--memory-swap=4g','--log-driver=none','--user',f'{uid}:{gid}',
                     '--tmpfs',f'/work:rw,nosuid,nodev,size=2g,uid={uid},gid={gid},mode=0700',
                     '--tmpfs',f'/tmp:rw,nosuid,nodev,size=128m,uid={uid},gid={gid},mode=0700',
                     '--mount',f'type=bind,src={candidate},dst=/input,readonly',
                     '--mount',f'type=bind,src={probe},dst=/probe,readonly',
                     '--env','HOME=/work','--entrypoint','/bin/sh',image,'-c',BOOT,'--',*argv],timeout=30)
                deadline=time.monotonic()+timeout
                # The exact Java major is independently checked inside the selected image.
                # java prints its version on stderr; use a fixed shell to redirect only that command.
                version=run([self.docker,'exec',name,'/bin/sh','-c','java -version 2>&1'],timeout=10).decode('utf-8','replace')
                match=re.search(r'version "(?:1\.)?(\d+)(?:[.\-+\"]|$)',version)
                c.require(match is not None and int(match.group(1))==major,'Java major mismatch')
                last=None
                while time.monotonic()<deadline:
                    try:
                        result=projection(run([self.docker,'exec',name,'java','-cp','/probe','StatusProbe',str(PORT)],timeout=6),game)
                        # Require two independent successful probes to avoid accepting a transient response.
                        if last is not None and result['protocol']==last['protocol']:return result
                        last=result
                    except (subprocess.SubprocessError,ValueError,OSError,UnicodeError):last=None
                    time.sleep(2)
                raise ValueError('isolated Minecraft status did not stabilize')
            finally:
                if created:
                    # No successful qualification or automatic activation if cleanup is uncertain.
                    run([self.docker,'rm','-f',name],timeout=20)


def qualify(job, workspace, envelope, key, backend, timeout=90, loader_raw=None):
    job,workspace=map(c.private_dir,(job,workspace))
    e=c.signed_contract(envelope,key,int(time.time()));contract=e['contract']
    state=a.read_json(job/'state.json');target=contract['target'];runtime=contract['runtime']
    c.require(job.name==e['nonce'] and state['server_uuid']==e['server_uuid'] and state['plan_digest']==contract['plan_digest'] and state['snapshot_sha256']==e['snapshot_sha256'],'qualification authorization mismatch')
    c.require(contract['action']=='version','version qualification only')
    if target['kind']=='server' and target['family'] in ('vanilla','paper','purpur'):
        c.require(loader_raw is None and 'reviewed_launch' not in state,'unexpected loader review');launch={'kind':'jar','path':'server.jar'}
    elif target['kind']=='installer' and target['family'] in ('fabric','quilt','forge','neoforge'):
        import loader_review
        c.require(loader_raw is not None,'signed loader output review required')
        review=loader_review.read(loader_raw,key,e);launch=review['launch']
        c.require(state.get('reviewed_launch')==launch,'loader launch receipt mismatch')
        # All generated runtime outputs must still match the independently signed review.
        for row in review['files']:
            path=row['path'];c.safe_path(path)
            c.require(c.hash_file(job/'candidate'/path,limit=c.MAX_ARTIFACT)==row['sha256'] and (job/'candidate'/path).stat().st_size==row['size'],'loader output changed')
    else:raise ValueError('unsupported family/launcher')
    c.require(IMAGE.fullmatch(runtime['image']) is not None,'review must pin the exact runtime image digest')
    c.require(type(runtime.get('major')) is int and 8<=runtime['major']<=99,'reviewed Java major required')
    c.require(not (job/'qualification.json').exists(),'qualification replay refused; review a new plan')
    before,after=state['snapshot_sha256'],state['candidate_sha256']
    # Hold the job lock during qualification. Activation independently locks both
    # job and workspace and checks the exact hashes before changing either tree.
    fd=os.open(job/'.activation.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        c.require(not (job/'qualification.json').exists() and not (job/'activation.json').exists(),'job already used')
        c.require(a.digest(job/'rollback')==before and a.digest(job/'candidate')==after,'candidate or backup changed')
        write={'schema':1,'plan_digest':state['plan_digest'],'candidate_sha256':after,'state':'probing','live_dispatch':False}
        record(job,write)
        try:
            result=backend.verify(job/'candidate',runtime['image'],target['game'],runtime['major'],timeout,launch)
            c.require(a.digest(job/'candidate')==after and a.digest(job/'rollback')==before,'qualification input changed')
            c.require(time.time()<e['expires'],'authorization expired before activation')
            record(job,{**write,'state':'isolated_status_verified','status':result})
        except BaseException:
            record(job,{**write,'state':'failed_or_uncertain'});raise
    finally:os.close(fd)
    # The boot uses a disposable copy. On failure the original workspace has never been changed.
    # If a concurrent operator changed a workspace or candidate, activation refuses the exact hash.
    try:
        activated=a.operation(job,workspace,'activate',before)
    except BaseException:
        record(job,{**write,'state':'activation_uncertain','status':result});raise
    record(job,{**write,'state':'detached_activated_after_isolated_probe','status':result})
    return activated


def record(job,data):
    path=job/'qualification.json';tmp=job/'.qualification.tmp'
    fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as f:json.dump(data,f,sort_keys=True);f.flush();os.fsync(f.fileno())
    os.replace(tmp,path);a.sync_dir(job)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ('job','workspace','envelope','key'):p.add_argument(arg,type=Path)
    p.add_argument('--timeout',type=int,default=90);p.add_argument('--loader-review',type=Path);args=p.parse_args()
    s=c.regular(args.key);c.require(s.st_uid==os.geteuid() and not s.st_mode&0o077 and s.st_size<=128,'private key required')
    c.require(c.regular(args.envelope).st_size<=2*1024**2,'envelope size limit')
    review=None
    if args.loader_review is not None:
        c.require(c.regular(args.loader_review).st_size<=2*1024**2,'runtime review size limit');review=args.loader_review.read_bytes()
    print(json.dumps(qualify(args.job,args.workspace,args.envelope.read_bytes(),bytes.fromhex(args.key.read_text().strip()),DockerBoot(),args.timeout,review)))
