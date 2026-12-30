#!/usr/bin/env python3
"""Package a strict list of public release files; no deployment backups."""
import argparse
import io
from pathlib import Path
import tarfile

ROOT = Path(__file__).resolve().parents[2]
README = ROOT / 'scripts/release/README.md'
UI = ROOT / 'local/acl-direction'


def archive(path, entries):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, 'w:gz') as tar:
        for target, source in entries.items():
            data = source.read_bytes()
            info = tarfile.TarInfo(target)
            info.size = len(data)
            info.mode = 0o755 if target == 'netmaker' or target.endswith('.py') else 0o644
            tar.addfile(info, io.BytesIO(data))
    print(path)


parser = argparse.ArgumentParser(description=__doc__)
sub = parser.add_subparsers(dest='kind', required=True)
for kind in ('server', 'ui'):
    p = sub.add_parser(kind)
    p.add_argument('--version', required=True)
    p.add_argument('--output', type=Path, required=True)
    if kind == 'server':
        p.add_argument('--binary', type=Path, required=True)
        p.add_argument('--arch', required=True)
args = parser.parse_args()

if args.kind == 'server':
    archive(args.output / f'netmaker-{args.version}-linux-{args.arch}.tar.gz',
            {'netmaker': args.binary, 'LICENSE.md': ROOT / 'LICENSE.md', 'README.md': README})
else:
    archive(args.output / f'netmaker-ui-{args.version}-patch.tar.gz',
            {'build-ui.py': ROOT / 'scripts/release/build-ui.py', 'patch-ui.py': UI / 'patch-ui.py',
             'Dockerfile.ui': UI / 'Dockerfile.ui', 'README.md': README})
