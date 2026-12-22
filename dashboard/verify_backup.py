import argparse, hashlib,json
from pathlib import Path
p=argparse.ArgumentParser()
p.add_argument('--compare-live',action='store_true')
a=p.parse_args()
root=Path(__file__).resolve().parent/'backup'
entries=json.loads((root/'manifest.json').read_text())
for name,o in entries.items():
    expected=(o['bytes'],o['sha256'])
    for f in [root/name,*([Path.home()/'.lmstudio'/o['source_relative']] if a.compare_live else [])]:
        if f.is_symlink() or not f.is_file():raise SystemExit('FAIL '+name)
        b=f.read_bytes()
        if (len(b),hashlib.sha256(b).hexdigest())!=expected:raise SystemExit('FAIL '+name)
    print('PASS',name)
