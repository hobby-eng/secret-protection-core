# Functional replay of the Windows decision logic, with a disappearing local path.
from pathlib import Path as P
import os,subprocess as sp
e=P(os.environ['E'])
w=P('src/os/windows/place.rs').read_text()
s=P('src/files.rs').read_text()
def one(t,m,sep):
 a=t.index(m)
 return t[a:t.index(sep,a)+len(sep)]
prefix=r'''
use std::{io,path::{Path,PathBuf},cell::Cell};
thread_local! {static STATE:Cell<(&'static str,u32)>=const{Cell::new(("",0))};}
type Identity=(u64,u64);
fn moved()->io::Error {io::ErrorKind::Other.into()}
fn followed(_p:&Path)->io::Result<Identity>{
 let (mode,i)=STATE.with(|c| {let (m,n)=c.get();c.set((m,n+1)); (m,n)});
 if mode=="stay" || (i==0 && mode!="gone") {Err(io::ErrorKind::NotFound.into())} else {Ok((1,2))}
}
fn metadata(path:&Path)->io::Result<std::fs::Metadata>{
 let (mode,i)=STATE.with(|c|c.get());
 if mode=="twice" && i==2 {return Err(io::ErrorKind::NotFound.into())}
 std::fs::symlink_metadata(path)
}
#[derive(Clone,Debug)]struct Parent(Option<Identity>);
#[derive(Debug)]struct Empty{made_in:Parent,path:PathBuf,folder:bool}
impl Parent{
'''
code=prefix+'\n'.join(one(w,'    '+k,'\n    }') for k in ('pub(crate) fn at(folder:', 'pub(crate) fn is(&self, other:', 'pub(crate) fn holds(&self, path:', 'pub(crate) fn shows_empty(&self, path:', 'pub(crate) fn remove(&self, path:', 'pub(crate) fn holds_no_more(&self, path:', 'pub(crate) fn lost(&self, path:')).replace('std::fs::symlink_metadata(path)','metadata(path)').replace('crate::files::folder_of','folder_of')+'\n}\n'
code+='\n'.join(one(s,m,'\n}') for m in ('fn remove_empty(', 'fn folder_of(', 'fn remove_noted('))
code+=r'''
fn main(){
 for mode in ["stay","back","twice","gone"]{
    STATE.with(|c|c.set((mode,0)));
    let path=PathBuf::from("empty");
    if mode!="gone" {std::fs::write(&path,[]).unwrap();}
    let (left,again)=remove_noted(vec![Empty{made_in:Parent(Some((1,2))),path:path.clone(),folder:false}]);
    let exists=path.try_exists().unwrap();
    println!("mode={mode} left={} retry={} original_exists={exists}",left.len(),again.len());
    let n=usize::from(matches!(mode,"stay"|"back"));
    assert_eq!((left.len(),again.len(),exists),(n,n,mode!="gone"));
    if exists{std::fs::remove_file(&path).unwrap();}
 }
}
'''
(e/'decision.rs').write_text(code)
exe=e/'decision'
sp.run(['rustc','--edition=2024','-o',exe,'-'],input=code.encode(),check=True)
import tempfile
with tempfile.TemporaryDirectory(dir=e) as scratch: sp.run([exe],cwd=scratch,check=True)
