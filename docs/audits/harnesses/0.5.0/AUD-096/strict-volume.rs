
#[test]
fn pending_after_replacement() {
    use std::{fs, path::PathBuf};
    use std::os::unix::fs::{MetadataExt, symlink};
    let dir = PathBuf::from(std::env::var_os("AUDIT_PRIMARY").unwrap());
    let alt = PathBuf::from(std::env::var_os("AUDIT_OTHER").unwrap());
    assert_ne!(dir.metadata().unwrap().dev(), alt.metadata().unwrap().dev());
    let root = dir.join("drive");
    let away = dir.join("away");
    let mut lost = 0;
    for options in [SaveOptions::new(), SaveOptions::new().stage_beside()] {
        for mode in ["same", "absent", "other"] {
            SaveOptions::new().make_folders(&root).unwrap();
            crate::os::refuse_what_is_made(true);
            let result = options.publish_file(&root.join("saved"), |_| Ok(()));
            crate::os::refuse_what_is_made(false);
            let Err(PublishError::LeftCopy{staging, ..}) = result else { panic!("{result:?}") };
            assert!(staging.exists() && staging.starts_with(&root));
            let folder = staging.is_dir();
            if mode != "same" {
                fs::rename(&root, &away).unwrap();
                if mode == "other" {
                    symlink(&alt, &root).unwrap();
                }
            }
            let left=remove_left();
            if mode != "same" {
                assert_eq!(left,[staging.clone()]);
                fs::write(alt.join("marker"), b"keep").unwrap();
                for _ in 0..3 {assert_eq!(remove_left(),[staging.clone()]);}
                assert_eq!(fs::read(alt.join("marker")).unwrap(), b"keep");
                fs::remove_file(alt.join("marker")).unwrap();
            }
            if mode != "same" {
                if mode == "other" {
                    fs::remove_file(&root).unwrap();
                }
                fs::rename(&away,&root).unwrap();
            }
            let still = staging.exists();
            let retry = remove_left();
            let remains=staging.try_exists().unwrap();
            assert!(!remains && retry.is_empty() && remove_left().is_empty());
            println!("mode={mode} folder={folder} reported={} still={still} retry={} remains={remains}",left.len(),retry.len());
            if mode == "same" {
                assert!(!still && left.is_empty());
            } else if mode == "absent" {
                assert!(still && !remains && left == [staging.clone()]);
            } else if still && remains && left.is_empty() && retry.is_empty() {
                lost += 1;
            }
            fs::remove_dir_all(&root).unwrap();
        }
    }
    assert_eq!(lost,0);
}

#[test]
fn pending_after_replacement_trial() {
    use std::{fs, path::PathBuf};
    use std::os::unix::fs::{MetadataExt, symlink};
    let dir = PathBuf::from(std::env::var_os("AUDIT_PRIMARY").unwrap());
    let alt = PathBuf::from(std::env::var_os("AUDIT_OTHER").unwrap());
    assert_ne!(dir.metadata().unwrap().dev(), alt.metadata().unwrap().dev());
    let root = dir.join("drive");
    let away = dir.join("away");
    let mut lost = 0;
    for options in [SaveOptions::new().allow_open_volume()] {
        for mode in ["same", "absent", "other"] {
            SaveOptions::new().make_folders(&root).unwrap();
            crate::os::MOUNT.set(crate::os::Mount {trial_stays: Some(std::io::ErrorKind::PermissionDenied), ..Default::default()});
            let result = options.try_folder(&root);
            crate::os::MOUNT.set(Default::default());
            let Err(PublishError::LeftCopy{staging, ..}) = result else { panic!("{result:?}") };
            assert!(staging.exists() && staging.starts_with(&root));
            let folder = staging.is_dir();
            if mode != "same" {
                fs::rename(&root, &away).unwrap();
                if mode == "other" {
                    symlink(&alt, &root).unwrap();
                }
            }
            let left=remove_left();
            if mode != "same" {
                assert_eq!(left,[staging.clone()]);
                fs::write(alt.join("marker"), b"keep").unwrap();
                for _ in 0..3 {assert_eq!(remove_left(),[staging.clone()]);}
                assert_eq!(fs::read(alt.join("marker")).unwrap(), b"keep");
                fs::remove_file(alt.join("marker")).unwrap();
            }
            if mode != "same" {
                if mode == "other" {
                    fs::remove_file(&root).unwrap();
                }
                fs::rename(&away,&root).unwrap();
            }
            let still = staging.exists();
            let retry = remove_left();
            let remains=staging.try_exists().unwrap();
            assert!(!remains && retry.is_empty() && remove_left().is_empty());
            println!("mode={mode} folder={folder} reported={} still={still} retry={} remains={remains}",left.len(),retry.len());
            if mode == "same" {
                assert!(!still && left.is_empty());
            } else if mode == "absent" {
                assert!(still && !remains && left == [staging.clone()]);
            } else if still && remains && left.is_empty() && retry.is_empty() {
                lost += 1;
            }
            fs::remove_dir_all(&root).unwrap();
        }
    }
    assert_eq!(lost,0);
}
