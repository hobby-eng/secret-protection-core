//! What `open_regular_file` answers for a folder named without and with a separator at the end.
//! The guide promises `NotAFile` for each (docs/API.md, "Open an ordinary file").
use secret_protection_core::open_regular_file;

fn main() {
    let paths: &[&str] = if cfg!(windows) {
        &[r"C:\Windows", r"C:\Windows\", r"C:\", r"C:\no such folder\"]
    } else {
        &["/usr", "/usr/", "/", "/no such folder/"]
    };
    for path in paths {
        println!("{path}: {:?}", open_regular_file(path).err());
    }
}
