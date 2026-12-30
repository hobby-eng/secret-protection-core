// The runner appends SaveOptions::make_folders verbatim. Only the result of making one
// component varies. Every example uses one component in an otherwise empty directory.
use std::io;
use std::path::{Path, PathBuf};
type MadeAs = ();
#[derive(Default)]
struct Allowed;
struct Place;
impl Place {
    fn of(_: &Path, _: Allowed) -> io::Result<(Self, String)> {
        unreachable!()
    }
    fn unmake_folder(&self, _: &str, _: MadeAs) -> io::Result<()> {
        unreachable!()
    }
}

#[derive(Clone, Copy)]
enum Maker {
    Success,
    Concurrent,
    Denied,
    FailedAfterCreation,
}
impl Maker {
    fn make_folder(self, path: &Path) -> io::Result<MadeAs> {
        if !matches!(self, Self::Denied) {
            std::fs::create_dir(path)?;
        }
        match self {
            Self::Success => Ok(()),
            Self::Concurrent => Err(io::ErrorKind::AlreadyExists.into()),
            Self::Denied => Err(io::ErrorKind::PermissionDenied.into()),
            Self::FailedAfterCreation => Err(io::Error::other("inspection failed, removal failed")),
        }
    }
}
fn main() {
    let first = Path::new("new");
    assert_eq!(Maker::Success.make_folders(first).unwrap(), [first]);
    assert!(
        Maker::Concurrent
            .make_folders(Path::new("another"))
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        Maker::Denied
            .make_folders(Path::new("denied"))
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    let last = Path::new("remains");
    let result = Maker::FailedAfterCreation.make_folders(last);
    println!("ordinary creation, concurrent creation and early refusal passed");
    println!(
        "late failure, directory present {}, result {result:?}",
        last.is_dir()
    );
    assert!(last.is_dir());
    assert!(matches!(result,Err(err) if err.kind()==io::ErrorKind::Other));
}
