from pathlib import Path as P
import os,subprocess as sp
e=P(os.environ['E'])
def run(code,case,*args):
 prog=e/('check-'+case)
 sp.run(['rustc','--edition=2024','--test','--crate-name','audit', '-Awarnings','-o',prog,'-'],input=code.encode(),check=True,env=dict(os.environ,CARGO_MANIFEST_DIR=str(P.cwd())))
 sp.run([prog,'--nocapture',*args],check=True,timeout=10)
text=P('tests/api_description.rs').read_text()
title='a_field_is_looked_for_beside_its_own_variant'
start=text.index('    assert_eq!(missing(whole),',text.index('fn '+title))
end=text.index('\n}',start)
cases=r'''
    let a=whole.replace("Late { at, why }","Late { why }");
    let other=a.clone()+"\n\n### Other\n\n@Other@: @Late { at }@";
    let quoted=a.clone()+"\n\n### @\"Failed\"@\n\n@Other@: @Late { at }@";
    let unclosed=whole.replace("Late { at, why }","Late { at, why");
    for (desc,s) in [("control",other),("quoted",quoted),("unclosed",unclosed)] {
      let diff=missing(&s.replace("@", "\x60"));
      println!("{desc} missing: {diff:?}");
      assert_eq!(diff.len(), usize::from(desc=="control"));
    }'''
run(text[:start]+cases+text[end:],'fields','--exact',title)
t=P('tests/support/inhibit.rs').read_text()
run(t+r'''
#[test]
fn control() {
 let cmd=||{let mut c=Command::new("/bin/sh");c.args(["-c","echo held; sleep 0.35"]);c};
 use std::io::Read;
 let before=Instant::now();
 let mut child=cmd().stdout(Stdio::piped()).spawn().unwrap();
 child.stdout.take().unwrap().read_exact(&mut [0;5]).unwrap();
 let receipt=before.elapsed();
 let threshold=Duration::from_millis(175);
 assert!(child.wait().unwrap().success() && receipt<threshold);
 let excluded=is_by(cmd,&io::ErrorKind::TimedOut.into(),threshold);
 println!("same script first line {receipt:?}, allowance {threshold:?}, excluded={excluded}");
 assert!(excluded);
}
''','inhibit','--exact','control')
t=P('tests/secret_memory.rs').read_text()
pos=t.index('    fn no_scope(')
run('use std::{io,process::Output,os::unix::process::ExitStatusExt};\n'+t[pos:t.index('\n    }',pos)+6]+r'''
#[test]
fn scope(){
 let reason=no_scope(Ok(Output{status:std::process::ExitStatus::from_raw(15),stdout:vec![],stderr:vec![]}));
 println!("preflight signal: {reason:?}");assert!(reason.is_some());
}''','scope')
