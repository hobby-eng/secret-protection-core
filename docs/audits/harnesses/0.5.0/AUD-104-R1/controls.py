"""Build a Rust decision check on stdout, using the exact functions from the audited tree."""

import argparse
from hashlib import sha256
from pathlib import Path


def select(path, digest):
    data = Path(path).read_bytes()
    if sha256(data).hexdigest() != digest:
        raise SystemExit(f"{path} changed. Review the selected functions before moving the ranges.")
    lines = data.decode().splitlines()

    def part(*regions):
        return "".join("\n".join(lines[a - 1:b]) + "\n" for a, b in regions)

    return part


def listing():
    part = select(
        "src/os/files/mark.rs",
        "fb9289d476acc80442456bbabbc75c68c4220df1cdf2da6a1fd3a344cddbc3d3",
    )
    # The directory always lists one renamed file. Only the answer about its volume varies.
    return """
mod check {
    use std::{collections::BTreeMap, ffi::{CStr, CString}, fs::File, io, time::SystemTime};
    use std::sync::atomic::{AtomicBool, Ordering};

    type Identity = (u64, u64);
    fn identity_of(_: &std::fs::Metadata) -> Identity { (1, 1) }
    fn counts_names(_: &File) -> bool { false }
    struct Entry { name: CString, kind: u8, inode: u64 }
    struct Listing;
    impl Listing {
        fn of(_: File) -> io::Result<Self> { Ok(Self) }
        fn dir(&self) -> i32 { 3 }
        fn entries(&mut self) -> io::Result<Vec<Entry>> {
            Ok(vec![Entry { name: c"renamed".into(), kind: libc::DT_REG, inode: 3 }])
        }
    }
    static FAIL: AtomicBool = AtomicBool::new(false);
    fn is_fat(_: &File) -> io::Result<bool> {
        if FAIL.load(Ordering::Relaxed) {
            Err(io::Error::from_raw_os_error(libc::EIO))
        } else {
            Ok(true)
        }
    }
    """ + part((43, 89)) + """
        fn at(_: i32, _: &CStr) -> io::Result<Self> { Ok(sample(3)) }
    """ + part((241, 256), (264, 273)) + """
    }
    """ + part((419, 421), (518, 524), (531, 623)) + """
    fn sample(n: u64) -> Mark {
        Mark {
            number: (1, n), folder: false, born: Some(SystemTime::UNIX_EPOCH),
            written: None, len: if n == 2 { 0 } else { 13 }, names: Names::Any, now: false,
        }
    }
    fn see(n: u64, fail: bool) -> io::Result<Vec<bool>> {
        FAIL.store(fail, Ordering::Relaxed);
        listed_of(File::open(".")?, &[sample(n)], &[])
    }
    pub fn test() {
        assert_eq!(see(2, false).unwrap(), [true]);
        assert_eq!(see(3, true).unwrap(), [true]);
        let answer = see(2, true);
        println!("changed number with lookup failure: {answer:?}");
        assert!(!matches!(answer, Ok(ref v) if v == &[false]));
    }
}
fn main() { check::test() }
"""


def model():
    part = select(
        "src/files/under_another_name/sequences.rs",
        "15923ff0e0892da876acbaa25393c71dcf53ab41abd13a24f85a85509f4da2fd",
    )
    # Supply the state after the rename. Exercise the test's own decision about a missing warning.
    return """
use std::{collections::BTreeSet, path::PathBuf, fs};
#[derive(Copy, Clone, PartialEq)] enum Empties { Lasting, One }
#[derive(Copy, Clone)] struct Mount {
    numbers_go: bool, renumbers: bool, unknown_driver: bool, without_modes: bool, empties: Empties,
}
""" + part((12, 44), (70, 143), (298, 310), (319, 421)) + """
fn judge(refusal: bool, copy: bool, named: bool, how: Step) -> Option<String> {
    let mount = Mount {
        numbers_go: false, renumbers: false, unknown_driver: false, without_modes: false,
        empties: Empties::Lasting,
    };
    let names = if copy { vec!["other-1".to_owned()] } else { vec![] };
    let mut world = World {
        held: fs::File::open(".").unwrap(), place: PathBuf::from("."),
        what: What::File, name: "own".to_owned(),
        things: vec![Thing {
            names: names.clone(), counts: true, empty: false, reused: false, elsewhere: Seen::No,
        }],
        others: 1, numbers: BTreeSet::new(), again: false, told: false,
        at_name: Seen::Yes, refused: refusal,
    };
    if refusal { world.at_name.refused(); }
    world.judged(mount, how, named, &names)
}
fn main() {
    assert!(judge(true, true, true, Unlisted).is_none());
    assert!(judge(true, false, false, Unlisted).is_some());
    assert!(judge(true, true, false, Clean).is_some());
    assert!(judge(false, true, false, Unlisted).is_none());
    let result = judge(true, true, false, Unlisted);
    println!("refusal + hidden rename + no warning: {result:?}");
    assert!(result.is_some(), "accepted a missing warning although the volume refused");
}
"""


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=["listing", "model"])
    args = parser.parse_args()
    print(listing() if args.case == "listing" else model())
