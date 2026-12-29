//! The runner adds the current make_folders method. Only the call to place_of is modeled.
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

type MadeAs = ();
#[derive(Default)]
struct Allowed;
struct Place;

impl Place {
    fn of(_: &Path, _: Allowed) -> io::Result<(Self, OsString)> {
        unreachable!("there is no earlier directory to roll back")
    }

    fn unmake_folder(&self, _: &OsString, _: MadeAs) -> io::Result<()> {
        unreachable!()
    }

    fn make_folder(&self, name: &OsString) -> io::Result<MadeAs> {
        std::fs::create_dir(name)
    }
}

struct Maker {
    concurrent: bool,
    left: bool,
}

impl Maker {
    fn place_of(&self, path: &Path) -> io::Result<(Place, OsString)> {
        if self.concurrent {
            std::fs::create_dir(path)?;
        }
        if self.left {
            let probe = path.with_extension("probe");
            std::fs::File::create_new(&probe)?;
            return Err(io::Error::other(format!(
                "probe left at {}",
                probe.display()
            )));
        }
        Ok((Place, path.as_os_str().into()))
    }
}

fn main() {
    for concurrent in [false, true] {
        for left in [false, true] {
            let path = PathBuf::from(format!("folder-{concurrent}-{left}"));
            let result = Maker { concurrent, left }.make_folders(&path);
            assert_eq!(path.with_extension("probe").exists(), left);
            assert_eq!(path.is_dir(), concurrent || !left);
            println!("concurrent={concurrent} probe retained={left} result={result:?}");
            if !left {
                assert_eq!(result.unwrap().len(), usize::from(!concurrent));
            } else if !concurrent {
                assert!(result.unwrap_err().to_string().contains("probe"));
            }
        }
    }
}
