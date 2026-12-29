from pathlib import Path as P
import os,re,subprocess as sp,tempfile
e=P(os.environ['E'])
t=P('src/files/options.rs').read_text()
def fn(src,mark,end='\n    }'):
 i=src.index(mark)
 return src[i:src.index(end,i)+len(end)]
code='use std::{fs, path::{Path,PathBuf},io,time::{Duration,Instant},sync::atomic::{AtomicU32,AtomicBool,Ordering}};\n'
for m in ['fn fixture_root(', 'fn fixture_in(']: code+=fn(P('src/lib.rs').read_text(),m)+'\n'
for m in ['fn scratch(', 'fn open_now(', 'fn open_by(', 'fn held_open_in(']:code+=fn(t,m)+'\n'
code+=fn(P('tests/support/run.rs').read_text(),'fn unpaused<T>','\n}')+r'''
fn main(){
 let folder=fs::canonicalize(scratch("open")).unwrap();
 let held=fs::File::open(&folder).unwrap();
 fs::remove_dir(&folder).unwrap();
 assert!(held_open_in(&folder));
 drop(held);
 assert!(!held_open_in(&folder));
 let second=fs::canonicalize(scratch("open")).unwrap();
 let another=fs::File::open(&second).unwrap();
 println!("reuse={} unrelated_handle_reported={}",folder==second,held_open_in(&folder));
 assert!(held_open_in(&folder));
 drop(another);fs::remove_dir(second).unwrap();
 let start=Instant::now();
 let (returned,_)=unpaused(|_|{std::thread::sleep(Duration::from_millis(98));start.elapsed()});
 println!("illustrative return={returned:?} with helper={:?}",start.elapsed());
}'''
exe=e/'reuse'
sp.run(['rustc','--edition=2024','-o',exe,'-'],input=code.encode(),check=True)
with tempfile.TemporaryDirectory(dir=e) as tmp:sp.run([exe],env=dict(os.environ,TMPDIR=tmp),check=True)
