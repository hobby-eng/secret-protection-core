from pathlib import Path as P
import os,sys,re,json,subprocess as s
e=P(os.environ['E'])
deps=[]
for line in (e/'optimized.jsonl').read_text().splitlines():
 d=json.loads(line)
 if d['reason']!='compiler-artifact':continue
 for f in d['filenames']:
  if f.endswith(('.so','.rlib')):
   deps+=['-L','dependency='+str(P(f).parent)]
   if f.endswith('.rlib') and d['target']['name'] in ('libc','secret_protection_core'):
    deps+=['--extern',d['target']['name']+'='+f]
src=P('examples/abort_on_panic.rs').read_text()
mark='        let waiting = std::sync::Arc::clone(&screen);'
assert src.count(mark)==1
for case in ('normal','error','no-writer'):
 modified=src
 if case=='error':
  modified=src.replace(mark,'        std::io::Result::<()>::Err(std::io::ErrorKind::WouldBlock.into()).unwrap();\n'+mark)
 if case=='no-writer':
  modified=src.replace('std::thread::spawn(move || waiting.write(&"waiting words ".repeat(2000)));','drop(waiting);')
 exe=e/('panic-'+case)
 s.run(['rustc','--edition=2024','--crate-name','audit_panic','-Cpanic=abort','-Clto','-Copt-level=2',*deps,'-o',exe,'-'],input=modified.encode(),check=True)
 log=(e/'local-debug.log').read_text()
 iso=re.search(r'Running tests/isolation/main.rs \((.+?)\)\n(.+?)\n +Running ',log,re.S)
 args=[iso[1]]
 for name in re.findall(r'^test (.*) \.\.\. ',iso[2],re.M):
  if not name.startswith('a build that aborts'):args.extend(['--skip',name])
 run=s.run(args,capture_output=True,env=dict(os.environ,SECRET_PROTECTION_CORE_ABORT_EXAMPLE=str(exe)),timeout=22)
 line=next(x for x in run.stdout.decode().splitlines() if x.startswith('test a build that aborts'))
 print(case,run.returncode,line,flush=True)
 if run.returncode:print(run.stderr.decode(errors="replace")[-400:])
 if case=='normal':assert run.returncode==0 and line.endswith('... ok')
 if case=='no-writer':assert run.returncode!=0 and line.endswith('FAILED')
 if case=='error':failed=run.returncode!=0 and line.endswith('FAILED')
assert failed,'stopped accepted an unrelated setup panic'
