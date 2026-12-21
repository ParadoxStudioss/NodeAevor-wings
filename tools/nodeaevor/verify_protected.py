#!/usr/bin/env python3
"""Verify historical schema, locked dependency inputs and original license notices."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]

def check(root: Path, manifest: dict, upstream: bool = False) -> list[str]:
    errors = []
    paths = manifest['files'] if upstream else manifest['protected_paths']
    if upstream:
        names = subprocess.check_output(['git', 'ls-tree', '-r', '-z', 'upstream'], cwd=root).split(b'\0')
        actual = {entry.split(b'\t', 1)[1].decode(): entry.split(b' ', 1)[0].decode() for entry in names if entry}
        if set(actual) != set(paths):
            errors.append('upstream inventory mismatch')
    for name in paths:
        p = root / name
        if upstream:
            if actual.get(name) != manifest['files'][name]['mode']:
                errors.append(f'{name}: upstream mode mismatch')
            try:
                raw = subprocess.check_output(['git', 'show', 'upstream:' + name], cwd=root, stderr=subprocess.DEVNULL)
            except subprocess.CalledProcessError:
                errors.append(f'{name}: missing upstream blob')
                continue
        else:
            if not p.is_file() or p.is_symlink() or not p.resolve().is_relative_to(root):
                errors.append(f'{name}: missing or unsafe path')
                continue
            raw = p.read_bytes()
        if hashlib.sha256(raw).hexdigest() != manifest['files'][name]['sha256']:
            errors.append(f'{name}: content differs from imported baseline')
    return errors

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('--upstream', action='store_true', help='check every path and mode in the local upstream import branch')
    args = parser.parse_args()
    manifest = json.loads((ROOT / 'docs/nodeaevor/upstream-manifest.json').read_text())
    errors = check(ROOT, manifest, args.upstream)
    if errors:
        print('\n'.join(errors), file=sys.stderr)
        return 1
    count = len(manifest['files'] if args.upstream else manifest['protected_paths'])
    print(f'{manifest["product"]}: {count} baseline paths verified')
    return 0

if __name__ == '__main__':
    sys.exit(main())
