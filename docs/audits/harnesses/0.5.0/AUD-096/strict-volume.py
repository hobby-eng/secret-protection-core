import json,subprocess as s,tempfile,os
from pathlib import Path as P
e=P(os.environ['E'])
deps=[]
for line in (e/'build.jsonl').read_text().splitlines():
 d=json.loads(line)
 if d['reason']!='compiler-artifact':continue
 for f in d['filenames']:
  if f.endswith(('.rlib','.so')):
   deps+=['-L','dependency='+str(P(f).parent)]
   if d['target']['name'] in ('zeroize','libc','landlock','subtle'):
    deps+=['--extern',d['target']['name']+'='+f]
exe=e/'strict-volume'
s.run(['rustc','--edition=2024','--test','-Ccodegen-units=1','--crate-name','audit_volume',*deps,'-o',exe,'-'],input=P('src/lib.rs').read_bytes()+(e/'strict-volume.rs').read_bytes(),cwd='src',check=True)
with tempfile.TemporaryDirectory(dir=e) as own, tempfile.TemporaryDirectory(dir='/dev/shm') as other:
 result=s.run([exe,'pending_after_replacement','--test-threads=1','--nocapture'],env=dict(os.environ,AUDIT_PRIMARY=own,AUDIT_OTHER=other),cwd=own,timeout=10)
 raise SystemExit(result.returncode)
