#!/usr/bin/env python3
"""Atomic activation/recovery for detached, private workspaces only; not live Wings volumes."""
import argparse
import ctypes
import fcntl
import json
import os
import re
from pathlib import Path
import candidate as c


def sync_dir(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)


def write_state(root, state):
    tmp = root / '.activation.tmp'
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(state, f, sort_keys=True); f.flush(); os.fsync(f.fileno())
    os.replace(tmp, root / 'activation.json'); sync_dir(root)


def exchange(a, b):
    # Linux atomic directory exchange. Never fall back to two non-atomic renames.
    libc = ctypes.CDLL(None, use_errno=True)
    fn = getattr(libc, 'renameat2', None)
    c.require(fn is not None, 'atomic directory exchange unavailable')
    fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    fn.restype = ctypes.c_int
    if fn(-100, os.fsencode(a), -100, os.fsencode(b), 2) != 0:
        error = ctypes.get_errno(); raise OSError(error, os.strerror(error))
    sync_dir(a.parent); sync_dir(b.parent)


def read_json(path):
    c.require(c.regular(path).st_size <= 1024*1024, 'oversize journal')
    return c.strict_json(path.read_bytes())


def digest(path): return c.inventory(path)['sha256']


def operation(job, workspace, command, expected):
    job, workspace = map(c.private_dir, (job, workspace))
    c.require(job != workspace and job not in workspace.parents and workspace not in job.parents, 'workspace overlap')
    # Explicit operator-created marker, with exact job and server binding. No paths accepted from JSON.
    receipt = read_json(job / 'state.json'); marker = read_json(workspace / 'detached.json')
    c.require(receipt['state'] == 'candidate_ready_not_installed' and receipt['live_dispatch'] is False, 'candidate not ready')
    c.require(marker == {'purpose':'detached-minecraft-workspace','server_uuid':receipt['server_uuid'],'plan_digest':receipt['plan_digest']}, 'detached workspace identity mismatch')
    c.require(re.fullmatch('[a-f0-9]{64}',expected) is not None, 'exact reviewed inventory required')
    active = c.private_dir(workspace / 'active'); rollback = c.private_dir(job / 'rollback')
    staged = c.private_dir(job / 'candidate')
    c.require(active.stat().st_dev == staged.stat().st_dev, 'atomic exchange requires same filesystem')
    fd = os.open(job / '.activation.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # Also serialize different jobs against one workspace.
        wf = os.open(workspace / '.activation.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(wf, fcntl.LOCK_EX | fcntl.LOCK_NB)
            before, after = receipt['snapshot_sha256'], receipt['candidate_sha256']
            c.require(digest(rollback) == before == receipt['rollback_sha256'], 'rollback snapshot changed')
            journal = job / 'activation.json'
            state = read_json(journal) if journal.exists() else None
            binding = {'server_uuid':receipt['server_uuid'],'plan_digest':receipt['plan_digest'],'workspace':str(workspace),'before':before,'after':after}
            if state:
                c.require(all(state.get(k)==v for k,v in binding.items()), 'activation journal binding mismatch')
            a, b = digest(active), digest(staged)
            c.require(a == expected, 'active inventory differs from reviewed digest')
            if command == 'reconcile':
                c.require(state is not None, 'no activation journal')
                if (a,b)==(after,before): phase='detached_activated_health_unknown'
                elif (a,b)==(before,after): phase='detached_rolled_back' if state['phase'] in ('rollback_pending','detached_rolled_back') else 'detached_not_activated'
                else: raise ValueError('uncertain directory contents; retain both copies')
            elif command == 'activate':
                c.require(state is None and (a,b)==(before,after), 'activation replay or inventory mismatch')
                write_state(job, {**binding,'phase':'activation_pending'})
                exchange(active, staged); phase='detached_activated_health_unknown'
                c.require((digest(active),digest(staged))==(after,before), 'activation readback mismatch')
            elif command == 'rollback':
                c.require(state and state['phase']=='detached_activated_health_unknown' and (a,b)==(after,before), 'changed candidate or unresolved activation; manual recovery required')
                write_state(job, {**binding,'phase':'rollback_pending'})
                exchange(active, staged); phase='detached_rolled_back'
                c.require((digest(active),digest(staged))==(before,after), 'rollback readback mismatch')
            else: raise ValueError('invalid operation')
            result={**binding,'phase':phase,'health':'unverified','live_dispatch':False}
            write_state(job,result); return result
        finally: os.close(wf)
    finally: os.close(fd)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('command',choices=['activate','rollback','reconcile']);p.add_argument('job',type=Path);p.add_argument('workspace',type=Path);p.add_argument('expected_sha256');a=p.parse_args()
    print(json.dumps(operation(a.job,a.workspace,a.command,a.expected_sha256),sort_keys=True))
