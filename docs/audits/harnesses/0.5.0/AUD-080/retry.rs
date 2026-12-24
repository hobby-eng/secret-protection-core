use std::{fs,io,os::unix::fs::PermissionsExt,path::PathBuf};
use secret_protection_core::{publish_new_file,remove_left};
fn main() -> io::Result<()> {
 let base=PathBuf::from(std::env::args_os().nth(1).unwrap());
 fs::create_dir(&base)?;
 let mut holder=None;
 let outcome=publish_new_file(&base.join("example"), |_| {
   let dir=fs::read_dir(&base)?.next().unwrap()?.path();
   assert!(dir.is_dir());
   fs::set_permissions(&dir,fs::Permissions::from_mode(0o500))?;
   holder=Some(dir);
   Err(io::Error::other("synthetic writer failure"))
 });
 let dir=holder.unwrap();
 let a=remove_left();
 fs::set_permissions(&dir,fs::Permissions::from_mode(0o700))?;
 let b=remove_left();
 let remains=dir.join("example").exists();
 println!("publish={outcome:?} first={a:?} second={b:?} file_exists={remains}");
 if remains {fs::remove_file(dir.join("example"))?;}
 if dir.exists(){fs::remove_dir(&dir)?;}
 fs::remove_dir(base)?;
 assert!(outcome.is_err() && a.len()==1 && b.is_empty() && !remains);
 Ok(())
}
