#!/usr/bin/env python3
"""Install or roll back only the owned optional Bionic Harness Current skill."""
import argparse,hashlib,os,shutil,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parent
SRC=ROOT/'skills'/'harness-current'/'SKILL.md'
def dig(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=['install','verify','rollback'])
 ns=p.parse_args()
 skills=Path.home()/'.lmstudio'/'skills'
 if skills.is_symlink() or not skills.is_dir():raise SystemExit('Existing Bionic shared skill directory required; use supported app Settings → Skills')
 target=skills/'bionic-harness-current'
 f=target/'SKILL.md'
 if target.is_symlink() or f.is_symlink():raise SystemExit('Unexpected filesystem link; no change')
 if ns.action=='install':
  if target.exists():
   if f.is_file() and dig(f)==dig(SRC):return print('already installed, exact bytes')
   raise SystemExit('Name is occupied by different content; no change')
  target.mkdir(mode=0o700)
  with f.open('xb') as out:out.write(SRC.read_bytes())
  f.chmod(0o600)
  print('installed exact local skill',dig(f))
 elif ns.action=='verify':
  print('verified' if f.is_file() and dig(f)==dig(SRC) else 'not verified')
  if not(f.is_file() and dig(f)==dig(SRC)):sys.exit(3)
 else:
  if not target.is_dir() or sorted(x.name for x in target.iterdir())!=['SKILL.md'] or dig(f)!=dig(SRC):
   raise SystemExit('Will not remove missing, changed, or non-owned skill.')
  f.unlink();target.rmdir();print('removed only exact owned skill; remove only own MCP entry via Bionic UI separately')
if __name__=='__main__':main()
