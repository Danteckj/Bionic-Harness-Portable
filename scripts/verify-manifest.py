#!/usr/bin/env python3
"""Check only release files, not private state. --create explicitly uses Git index."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
NAME = 'MANIFEST.sha256.json'
DISALLOWED = {'.git', '.internal', 'state', 'pilot-state', 'evidence', 'backup', 'backups', '__pycache__', '.venv', 'credentials'}
EXCLUDED_FILES = {'runtime.json', 'host-profile.json', 'checks.json', 'ng-mcp.json', 'receipt.json', 'supervisor-active.json', 'supervisor-recovery-latest.json'}
SENSITIVE = [re.compile(rb'-----BEGIN (?:OPENSSH|RSA|EC|DSA|ENCRYPTED) PRIVATE KEY-----'),
             re.compile(rb'\b(?:github_pat_[A-Za-z0-9_]{40,}|gh[pousr]_[A-Za-z0-9]{35,}|AKIA[A-Z0-9]{16}|sk-proj-[A-Za-z0-9_-]{40,})\b'),
             re.compile(rb'(?i)https?://[^\s/<>]+:[^\s/@<>]+@[^\s/<>]+')]


def fail(reason):
    raise SystemExit(reason)


def file_bytes(name):
    if not isinstance(name, str) or name == NAME or '\\' in name:
        fail('Invalid manifest path')
    rel = PurePosixPath(name)
    if rel.is_absolute() or str(rel) != name or any(x in ('.','..','') or x in DISALLOWED for x in rel.parts):
        fail(f'Unsafe release path: {name}')
    if rel.name in EXCLUDED_FILES or rel.suffix.lower() in {'.gguf','.safetensors','.sqlite','.db','.pem','.key','.pfx','.zip','.orig'}:
        fail(f'Private or unsupported release file: {name}')
    p = ROOT.joinpath(*rel.parts)
    if any(x.is_symlink() for x in [p,*p.parents] if x != ROOT.parent and ROOT in (x,*x.parents)) or not p.is_file():
        fail(f'Missing or linked source file: {name}')
    b = p.read_bytes()
    if len(b)>10_000_000: fail(f'Oversized release file: {name}')
    if any(x.search(b) for x in SENSITIVE): fail(f'Potential credential pattern: {name}')
    return b


def git_index():
    return [n.decode() for n in subprocess.check_output(['git', 'ls-files', '-z'], cwd=ROOT).split(b'\0') if n and n.decode()!=NAME]


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--create', action='store_true', help='Build manifest from explicitly staged Git paths')
    a=p.parse_args()
    out=ROOT/NAME
    if a.create:
        paths=git_index()
        if not paths: fail('No release files staged')
        v={x:hashlib.sha256(file_bytes(x)).hexdigest() for x in sorted(paths)}
        out.write_text(json.dumps(v,indent=2,ensure_ascii=False)+'\n')
    else:
        v=json.loads(out.read_text())
    if not isinstance(v,dict) or not v: fail('Manifest invalid')
    for x,expected in v.items():
        if hashlib.sha256(file_bytes(x)).hexdigest()!=expected: fail(f'Checksum mismatch: {x}')
    print(f'PASS: {len(v)} release files; manifest verified, credential-pattern check passed.')

if __name__=='__main__': main()
