"""Import reviewed, pre-generated loader output into a detached candidate.

This never runs installer code. A separate operator-reviewed manifest must pin every
runtime output byte, the approved installer, the previous inventory and the Java image.
"""
import base64, hashlib, hmac, json, re
import candidate as c

FAMILIES = {'fabric':'fabric-server-launch.jar','quilt':'quilt-server-launch.jar'}
LIBRARY = re.compile(r'libraries/(?:[A-Za-z0-9._+\-]+/){1,20}[A-Za-z0-9._+\-]+\.jar')
ARGFILE = re.compile(r'libraries/(?:net/minecraftforge/forge|net/neoforged/neoforge)/[A-Za-z0-9._+\-]+/unix_args\.txt')


def read(raw,key,e):
    c.require(len(raw)<=2*1024**2 and len(key)==32,'invalid runtime review size/key')
    outer=c.strict_json(raw);c.require(set(outer)=={'body','hmac_sha256'},'invalid runtime review fields')
    body=base64.b64decode(outer['body'],validate=True)
    c.require(hmac.compare_digest(hmac.new(key,body,hashlib.sha256).hexdigest(),outer['hmac_sha256']),'runtime review signature mismatch')
    r=c.strict_json(body);contract=e['contract'];target=contract['target']
    c.require(set(r)=={'schema','purpose','server_uuid','plan_digest','snapshot_sha256','installer_checksum','family','game','loader','image','launch','files'},'invalid runtime review document')
    c.require(r['schema']==1 and r['purpose']=='offline-reviewed-loader-output' and r['server_uuid']==e['server_uuid'] and r['plan_digest']==contract['plan_digest'] and r['snapshot_sha256']==e['snapshot_sha256'],'runtime review binding mismatch')
    c.require(contract['action']=='version' and target['kind']=='installer' and r['family']==target['family'] and r['game']==target['game'] and r['loader']==target['loader'] and r['image']==contract['runtime']['image'] and r['installer_checksum']==target['checksum'],'runtime review target mismatch')
    c.require(r['family'] in (*FAMILIES,'forge','neoforge'),'unsupported runtime family')
    c.require(re.fullmatch(r'[a-z0-9][a-z0-9./:_-]{0,200}@sha256:[a-f0-9]{64}',r['image']) is not None,'immutable runtime image required')
    c.require(isinstance(r['files'],list) and 1<=len(r['files'])<=2048,'runtime manifest size limit')
    return r


def changes(r,contract,cache,inv):
    # This additional review must not permit upgrades which the base planner blocks.
    current,target=contract['current'],contract['target'];family=r['family']
    c.require(current['family']==family,'family change requires separate qualification')
    if current['image']!=contract['runtime']['image']:
        c.require(all(re.fullmatch(r'[a-z0-9][a-z0-9./:_-]{0,200}@sha256:[a-f0-9]{64}',v) for v in (current['image'],contract['runtime']['image'])),'runtime transition requires immutable images')
    old,new=current['game'],target['game']
    c.require(all(isinstance(x,str) and re.fullmatch(r'\d+(?:\.\d+)+',x) for x in (old,new)) and tuple(map(int,new.split('.'))) >= tuple(map(int,old.split('.'))),'unknown version direction or downgrade')
    c.artifact(cache,target['checksum']) # exact original installer must also be present
    files={x[0]:x for x in inv['entries'] if x[1]=='file'};occupied={x[0].casefold():x[0] for x in inv['entries']};result={};total=0
    launch=r['launch'];c.require(isinstance(launch,dict) and set(launch)=={'kind','path'},'invalid fixed launch declaration')
    if family in FAMILIES:c.require(launch=={'kind':'jar','path':FAMILIES[family]},'incorrect loader launcher')
    else:
        prefix='libraries/net/minecraftforge/forge/' if family=='forge' else 'libraries/net/neoforged/neoforge/'
        c.require(launch['kind']=='argfile' and isinstance(launch['path'],str) and ARGFILE.fullmatch(launch['path']) and launch['path']==prefix+r['loader']+'/unix_args.txt','incorrect generated argument file')
    for row in r['files']:
        c.require(isinstance(row,dict) and set(row)=={'path','sha256','size','previous_sha256'},'invalid runtime file review')
        path=row['path'];c.safe_path(path)
        c.require(path=='server.jar' or path==launch['path'] or LIBRARY.fullmatch(path),'runtime output path is not allowed')
        c.require(path.casefold() not in {p.casefold() for p in result},'duplicate runtime path')
        existing=occupied.get(path.casefold());oldhash=row['previous_sha256'];c.require((existing is None and oldhash is None) or (existing==path and path in files and oldhash==files[path][3]),'existing runtime file requires exact reviewed ownership')
        for parent in c.PurePosixPath(path).parents:
            if str(parent)=='.':continue
            actual=occupied.get(str(parent).casefold());c.require(actual is None or actual==str(parent) and actual not in files,'runtime parent collision')
        size=row['size'];c.require(type(size) is int and 0<size<=c.MAX_ARTIFACT,'runtime output size limit');total+=size;c.require(total<=2*1024**3,'runtime total size limit')
        c.require(isinstance(row['sha256'],str) and re.fullmatch(r'[a-f0-9]{64}',row['sha256']),'strong output hash required')
        result[path]=c.artifact(cache,{'algorithm':'sha256','value':row['sha256']},size)
    c.require(launch['path'] in result,'reviewed launcher missing')
    if family in FAMILIES:c.require('server.jar' in result,'reviewed vanilla server JAR required')
    return result


def sign(document,key,e,source,cache):
    """Trusted operator only: sign exact reviewed pins after checking actual artifacts."""
    c.require(len(document)<=2*1024**2 and len(key)==32,'invalid review document')
    r=c.strict_json(document)
    body=json.dumps(r,sort_keys=True,separators=(',',':')).encode()
    outer={'body':base64.b64encode(body).decode(),'hmac_sha256':hmac.new(key,body,hashlib.sha256).hexdigest()}
    reviewed=read(json.dumps(outer).encode(),key,e)
    inv=c.inventory(source);c.require(inv['sha256']==e['snapshot_sha256'],'review snapshot changed')
    changes(reviewed,e['contract'],c.private_dir(cache),inv)
    return outer


if __name__=='__main__':
    import argparse,json,os,time
    from pathlib import Path
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ('document','envelope','key','snapshot','cache'):p.add_argument(arg,type=Path)
    a=p.parse_args();st=c.regular(a.key);c.require(st.st_uid==os.geteuid() and not st.st_mode&0o077 and st.st_size<=128,'private operator key required')
    key=bytes.fromhex(a.key.read_text().strip());c.require(c.regular(a.envelope).st_size<=2*1024**2 and c.regular(a.document).st_size<=2*1024**2,'review input size limit')
    e=c.signed_contract(a.envelope.read_bytes(),key,int(time.time()))
    print(json.dumps(sign(a.document.read_bytes(),key,e,a.snapshot,a.cache),sort_keys=True))
