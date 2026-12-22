//! AUD-071 probe: private folders and saves under a parent folder with the set-group-ID bit.
//! Makes a 2700 folder in the given scratch folder, then calls the public API there.
use std::os::unix::fs::PermissionsExt;

fn main() {
    let scratch = std::path::PathBuf::from(std::env::args_os().nth(1).expect("a scratch folder"));
    let parent = scratch.join("sgid-parent");
    std::fs::create_dir(&parent).unwrap();
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o2700)).unwrap();
    let mode = std::fs::metadata(&parent).unwrap().permissions().mode() & 0o7777;
    println!("parent mode {mode:o}");
    std::fs::create_dir(parent.join("plain")).unwrap();
    let plain = std::fs::metadata(parent.join("plain")).unwrap().permissions().mode() & 0o7777;
    println!("a folder made in it by std: mode {plain:o}");
    let folder = secret_protection_core::new_private_folder(&parent.join("folder"));
    println!("new_private_folder: {folder:?}");
    let saved = secret_protection_core::publish_new_file(&parent.join("file"), |file| {
        std::io::Write::write_all(file, b"public")
    });
    println!("publish_new_file: {saved:?}");
    let file = secret_protection_core::new_private_file(&parent.join("plain-file")).map(|_| ());
    println!("new_private_file: {file:?}");
    let writable = secret_protection_core::WritableFolder::create(parent.join("writable")).map(|folder| folder.is_private());
    println!("WritableFolder::create, is_private: {writable:?}");
    let mut left: Vec<String> = std::fs::read_dir(&parent).unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned()).collect();
    left.sort();
    println!("left in the parent: {left:?}");
    // The control: the same calls under a parent without the bit.
    let control = scratch.join("control-parent");
    std::fs::create_dir(&control).unwrap();
    std::fs::set_permissions(&control, std::fs::Permissions::from_mode(0o700)).unwrap();
    println!("control new_private_folder: {:?}", secret_protection_core::new_private_folder(&control.join("folder")));
    println!("control publish_new_file: {:?}", secret_protection_core::publish_new_file(&control.join("file"), |file| std::io::Write::write_all(file, b"public")));
}
