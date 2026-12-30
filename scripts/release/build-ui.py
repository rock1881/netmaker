#!/usr/bin/env python3
"""Build the direction selector on the reviewed upstream Netmaker UI image."""
import argparse
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--tag', default='netmaker-ui:v1.8.5-acl')
parser.add_argument('--platform', default='linux/amd64')
args = parser.parse_args()

# The release archive is flat; in the repository the inputs live elsewhere.
src = Path(__file__).resolve().parent
if not (src / 'patch-ui.py').exists():
    src = src.parents[1] / 'local/acl-direction'
base = next(line.split()[1] for line in (src / 'Dockerfile.ui').read_text().splitlines() if line.startswith('FROM '))

container = subprocess.check_output(['docker', 'create', '--platform', args.platform, base], text=True).strip()
try:
    with tempfile.TemporaryDirectory(prefix='netmaker-ui-') as directory:
        work = Path(directory)
        out = work / 'out'
        subprocess.run(['docker', 'cp', f'{container}:/usr/share/nginx/html/assets', str(work)], check=True)
        subprocess.run([sys.executable, str(src / 'patch-ui.py'), str(work / 'assets'), str(out)], check=True)
        shutil.copy2(src / 'Dockerfile.ui', out / 'Dockerfile')
        subprocess.run(['docker', 'build', '--platform', args.platform, '-t', args.tag, str(out)], check=True)
finally:
    subprocess.run(['docker', 'rm', container], check=True, stdout=subprocess.DEVNULL)
print('Built', args.tag)
