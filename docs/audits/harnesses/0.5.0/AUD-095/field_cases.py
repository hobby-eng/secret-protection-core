from pathlib import Path as P
import subprocess as s, os, json
e=P(os.environ['E'])
title='a_field_is_looked_for_beside_its_own_variant'
for version in ['HEAD','now']:
 name='tests/api_description.rs'
 text=P(name).read_text() if version=='now' else s.check_output(['git','show','HEAD:'+name]).decode()
 start=text.index('    assert_eq!(missing(whole),',text.index('fn '+title))
 end=text.index('\n}',start)
 cases=r'''
    let examples = [
        r#"Late { why: 7, .. } => "Late { at }""#,
        r#"Late { why: 7, .. } => "Late { x }""#,
        r#"Late { why: b'}', at }"#,
        r#"Late { why, .. }"#,
    ];
    let counts:Vec<usize> = examples.iter().map(|example| {
        let changed = whole.replace("Late { at, why }", example);
        println!("{changed} {:?}",missing(&changed));
        missing(&changed).len()
    }).collect();
    assert_eq!(counts, [1,1,0,1]);'''
 exe=e/('field-'+version)
 s.run(['rustc','--edition=2024','--test','-o',exe,'-'],env=dict(os.environ,CARGO_MANIFEST_DIR=str(P.cwd())),input=(text[:start]+cases+text[end:]).encode(),check=True)
 print(version,flush=True)
 result=s.run([exe,'--exact',title,'--nocapture'])
 if version=='now':raise SystemExit(result.returncode)
