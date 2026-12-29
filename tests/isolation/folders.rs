//! Folders granted for writing, and the check of what else is open after isolation, each in a
//! role of its own: a granted folder takes the new files the program makes, nothing outside it
//! does, and shared memory made before isolation is named as a way out.

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use secret_protection_core::{
    Isolation, Options, SaveOptions, StagedFolder, WritableFolder, open_channels, publish_new_file,
    publish_new_folder,
};

use super::saves::{
    NO_NAMES, failed_by_its_writer, moves_no_name_between_folders, names_in, writer_fails,
};
use super::{ROLE, run, support};

/// The folder of the test a role works in, which the test removes after it.
const PLACE: &str = "SECRET_PROTECTION_CORE_TEST_PLACE";

pub(crate) fn checks() {
    run(
        "a granted folder takes new files and folders, and nothing outside it does",
        || role_ends_well("folders"),
    );
    run(
        "a folder that is no longer empty is not granted, and writes stay closed",
        || role_ends_well("stale-folder"),
    );
    run(
        "shared memory made before isolation is named until it is gone",
        || role_ends_well("shared-memory"),
    );
    run(
        "a file reserved before isolation is filled after it",
        || {
            role_leaves("reserved-file", |place| {
                assert_eq!(fs::read(place.join("words")).unwrap(), b"public words");
                assert_eq!(fs::read(place.join("again")).unwrap(), b"public words");
            });
        },
    );
    run(
        "a granted folder is filled after isolation, which refuses to remove an empty one",
        || {
            role_leaves("filled-folder", |place| {
                let filled = place.join("filled");
                assert_eq!(fs::read(filled.join("words")).unwrap(), b"public words");
                assert_eq!(fs::read(filled.join("sub/more")).unwrap(), b"more words");
                assert_eq!(names_in(&filled), ["sub", "words"]);
                assert_eq!(names_in(&place.join("empty")), NO_NAMES);
            });
        },
    );
    #[cfg(target_os = "linux")]
    run(
        "folders granted with one thread stay open, and all_threads then reaches every thread",
        || role_ends_well("folders-then-threads"),
    );
    #[cfg(target_os = "linux")]
    run(
        "folders granted beside another thread keep the filter off it, all_threads or not",
        || role_ends_well("sibling-then-folders"),
    );
}

/// Runs `role` in a child of its own, in a new folder of the test that is removed after it.
fn role_ends_well(role: &str) {
    role_leaves(role, |_| {});
}

/// As [`role_ends_well`], with a look at what the role left in the folder, but where it could not
/// make its check and so left nothing.
fn role_leaves(role: &str, left: impl FnOnce(&Path)) {
    let place = std::env::temp_dir().join(format!("spc-folders-{}-{role}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&place).unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .env(ROLE, role)
        .env(PLACE, &place)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    support::role_ended(role, output.status, &output.stderr);
    if output.status.code() != Some(support::SKIPPED) {
        left(&place);
    }
    fs::remove_dir_all(&place).unwrap();
}

/// The roles [`role`] plays.
pub(crate) const ROLES: [&str; 5] = [
    "filled-folder",
    "folders",
    "reserved-file",
    "shared-memory",
    "stale-folder",
];

pub(crate) fn role(name: &str) {
    match name {
        "filled-folder" => filled_folder_role(),
        "folders" => folders_role(),
        "reserved-file" => reserved_file_role(),
        "shared-memory" => shared_memory_role(),
        "stale-folder" => stale_folder_role(),
        _ => panic!("no role {name}"),
    }
}

/// The `reserved-file` role: a process that may make and change no file any more fills the ones it
/// made before, one of them after a first writing that failed halfway.
fn reserved_file_role() {
    let place = place();
    let reserve = |name: &str| SaveOptions::new().reserve_file(&place.join(name)).unwrap();
    let start = open_channels().unwrap();
    let (mut words, mut again) = (reserve("words"), reserve("again"));
    let numbers = [words.channel().unwrap(), again.channel().unwrap()];
    let since = open_channels().unwrap();
    let unnamed = since.only_since(&start, &numbers[..1]).unwrap_err();
    let left: Vec<i32> = unnamed.channels.iter().map(|c| c.descriptor).collect();
    assert_eq!(left, numbers[1..], "{unnamed:?}");
    assert_eq!(since.only_since(&start, &numbers), Ok(()));
    let isolation = Isolation::enter();
    #[cfg(target_os = "linux")]
    if !landlock() {
        support::skip_role("the kernel has no Landlock");
    }
    assert!(isolation.no_file_changes, "{isolation:?}");
    refused(new_file(&place.join("new")), "a new file");
    let saved = words.fill(|file| file.write_all(b"public words")).unwrap();
    assert!(saved.is_private());
    let failed = again.fill(|file| {
        file.write_all(b"half of other words")?;
        Err(writer_fails())
    });
    assert!(failed_by_its_writer(&failed), "{failed:?}");
    again.fill(|file| file.write_all(b"public words")).unwrap();
}

/// The `filled-folder` role: a granted folder takes a whole folder's files after isolation, once a
/// first writing failed halfway and left nothing, and an empty one stays, as its removal is a
/// change of the folder above it.
fn filled_folder_role() {
    let place = place();
    let mut folder = WritableFolder::create(place.join("filled")).unwrap();
    let empty = WritableFolder::create(place.join("empty")).unwrap();
    let isolation = Isolation::enter_with_folders(Options::new(), &[&folder, &empty]);
    #[cfg(target_os = "linux")]
    if !landlock() {
        support::skip_role("the kernel has no Landlock");
    }
    assert!(isolation.folder_writes, "{isolation:?}");
    let write = |folder: &StagedFolder| {
        folder.new_file("words")?.write_all(b"public words")?;
        let sub = folder.new_folder("sub")?;
        sub.new_file("more")?.write_all(b"more words")
    };
    let failed = folder.fill(|folder| {
        write(folder)?;
        Err::<(), _>(writer_fails())
    });
    assert!(failed_by_its_writer(&failed), "{failed:?}");
    assert_eq!(names_in(folder.path()), NO_NAMES);
    folder.fill(write).unwrap();
    folder.remove().unwrap();
    refused(empty.remove(), "the removal of a granted folder");
}

fn place() -> PathBuf {
    PathBuf::from(std::env::var_os(PLACE).unwrap())
}

/// A new file for writing only, mode 0600: the one form a granted folder takes.
fn new_file(path: &Path) -> io::Result<fs::File> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// Asserts that the isolation refused `what`, for want of permission: another error, as for a name
/// that is taken or missing, is the test's own and shows nothing of the isolation.
fn refused<T: std::fmt::Debug>(result: io::Result<T>, what: &str) {
    let denied =
        (result.as_ref()).is_err_and(|error| error.kind() == io::ErrorKind::PermissionDenied);
    assert!(denied, "{what} was not refused: {result:?}");
}

/// [`refused`] for a move or a link from one folder into another, which Landlock may also answer
/// as one between file systems.
fn refused_between_folders(result: io::Result<()>, what: &str) {
    match result {
        Err(error) if error.kind() == io::ErrorKind::CrossesDevices => {}
        result => refused(result, what),
    }
}

/// The `folders` role.
fn folders_role() {
    use std::io::Write;
    let place = place();
    let granted = WritableFolder::create(place.join("granted")).unwrap();
    assert!(granted.is_private());
    assert_eq!(
        WritableFolder::create(granted.path()).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    // Made in a folder its group may write in: on macOS someone else could put another folder at
    // its path, which the sandbox would grant; Landlock on Linux grants the folder itself.
    let shared = place.join("shared");
    fs::create_dir(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o775)).unwrap();
    let inner = WritableFolder::create(shared.join("inner")).unwrap();
    assert_eq!(inner.is_private(), !cfg!(target_os = "macos"), "{inner:?}");
    // Made through a link in a folder that others may write in without the sticky bit: on macOS
    // someone else could point the link elsewhere; the folder itself is the user's.
    let open = place.join("open");
    fs::create_dir(&open).unwrap();
    fs::set_permissions(&open, fs::Permissions::from_mode(0o777)).unwrap();
    let target = place.join("target");
    fs::create_dir(&target).unwrap();
    std::os::unix::fs::symlink(&target, open.join("link")).unwrap();
    let linked = WritableFolder::create(open.join("link").join("linked")).unwrap();
    assert_eq!(
        linked.is_private(),
        !cfg!(target_os = "macos"),
        "{linked:?}"
    );
    // Made before isolation, as a program makes all its folders: granted by a later call, none.
    let later = WritableFolder::create(place.join("later")).unwrap();
    let spare = WritableFolder::create(place.join("spare")).unwrap();
    let outside = place.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("before"), b"made before isolation").unwrap();
    #[cfg(target_os = "linux")]
    let reading = fs::File::open(outside.join("before")).unwrap();
    #[cfg(target_os = "linux")]
    drop(opened_again(&reading).unwrap());
    let isolation = Isolation::enter_with_folders(Options::new(), &[&granted, &spare]);
    #[cfg(target_os = "linux")]
    if !landlock() {
        support::skip_role("the kernel has no Landlock");
    }
    assert!(
        isolation.folder_writes && isolation.no_file_changes,
        "{isolation:?}"
    );
    let again = Isolation::enter_with_folders(Options::new(), &[&later]);
    assert!(!again.folder_writes, "a later call's folder: {again:?}");
    refused(
        new_file(&later.path().join("new")),
        "a new file in a later folder",
    );
    let inside = granted.path();
    new_file(&inside.join("file"))
        .and_then(|mut file| file.write_all(b"written inside"))
        .unwrap();
    fs::DirBuilder::new()
        .mode(0o700)
        .create(inside.join("sub"))
        .unwrap();
    new_file(&inside.join("sub/nested")).unwrap();
    fs::rename(inside.join("sub/nested"), inside.join("sub/renamed")).unwrap();
    fs::remove_file(inside.join("sub/renamed")).unwrap();
    fs::remove_dir_all(inside.join("sub")).unwrap();
    saves(inside);
    refused(new_file(&outside.join("new")), "a new file outside");
    refused(new_file(&inside.join("../escaped")), "a new file by ..");
    refused(
        fs::DirBuilder::new()
            .mode(0o700)
            .create(outside.join("dir")),
        "a folder outside",
    );
    refused(fs::remove_file(outside.join("before")), "a removal outside");
    refused_between_folders(
        fs::rename(inside.join("file"), outside.join("taken-out")),
        "a move out of the folder",
    );
    refused_between_folders(
        fs::rename(outside.join("before"), inside.join("taken-in")),
        "a move into the folder",
    );
    // The empty one, so that only the rule can refuse it, not a folder that holds files.
    let removed = fs::remove_dir(spare.path()).unwrap_err();
    assert!(
        matches!(removed.raw_os_error(), Some(libc::EACCES | libc::EPERM)),
        "the removal of a granted folder itself: {removed}"
    );
    refused(
        fs::rename(inside, place.join("renamed-folder")),
        "a rename of the folder itself",
    );
    refused(
        std::os::unix::fs::symlink("/etc", inside.join("symlink")),
        "a symbolic link",
    );
    refused_between_folders(
        fs::hard_link(outside.join("before"), inside.join("pulled-in")),
        "a link to a file outside",
    );
    #[cfg(target_os = "linux")]
    linux_forms(inside, &reading);
}

/// Whether the kernel has Landlock.
#[cfg(target_os = "linux")]
fn landlock() -> bool {
    support::landlock_abi() >= 1
}

/// A file and a folder saved in the granted folder: each is staged in a private folder of the
/// save and named from there, a move between folders that Landlock allows from ABI 2 and
/// refuses before, where the save answers `Unsupported`.
fn saves(inside: &Path) {
    let file = publish_new_file(&inside.join("saved"), |file| file.write_all(b"saved"));
    let folder = publish_new_folder(&inside.join("saved-folder"), |staged| {
        staged
            .new_file("inner")
            .and_then(|mut file| file.write_all(b"inner"))
    });
    #[cfg(target_os = "linux")]
    let moves = support::landlock_abi() >= 2;
    #[cfg(not(target_os = "linux"))]
    let moves = true;
    if moves {
        file.unwrap();
        folder.unwrap();
        assert_eq!(fs::read(inside.join("saved")).unwrap(), b"saved");
        assert_eq!(
            fs::read(inside.join("saved-folder").join("inner")).unwrap(),
            b"inner"
        );
    } else {
        for saved in [file, folder] {
            assert!(
                saved.as_ref().is_err_and(moves_no_name_between_folders),
                "{saved:?}"
            );
        }
        assert!(
            !crate::there::is_there(inside.join("saved"))
                && !crate::there::is_there(inside.join("saved-folder"))
        );
    }
    // Nothing of either save stays beside them.
    let staged = fs::read_dir(inside)
        .unwrap()
        .map(|entry| entry.unwrap_or_else(|error| panic!("{}: {error}", inside.display())))
        .filter(|entry| entry.file_name().to_string_lossy().starts_with(".staging-"))
        .count();
    assert_eq!(staged, 0, "a private folder of a save stays");
}

/// Asserts that the call that returned `answer` was refused by the filter (EACCES).
#[cfg(target_os = "linux")]
fn filtered(answer: libc::c_long, what: &str) {
    let error = io::Error::last_os_error();
    assert_eq!(
        (answer, error.raw_os_error()),
        (-1, Some(libc::EACCES)),
        "{what}: {error}"
    );
}

/// What the filter lets through on Linux beyond the place: only the granted forms. `before` is a
/// file opened for reading before the isolation, which could then be opened again for writing.
#[cfg(target_os = "linux")]
fn linux_forms(inside: &Path, before: &fs::File) {
    use std::ffi::CString;
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    let name = |path: &Path| CString::new(path.as_os_str().as_bytes()).unwrap();
    let file = inside.join("file");
    fs::hard_link(&file, inside.join("link")).unwrap();
    fs::rename(inside.join("link"), inside.join("moved")).unwrap();
    refused(
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(inside.join("wide")),
        "a file others can read",
    );
    refused(
        fs::OpenOptions::new().write(true).open(&file),
        "an existing file opened for writing",
    );
    refused(
        fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .create(true)
            .mode(0o600)
            .open(inside.join("truncated")),
        "a truncating open",
    );
    refused(
        fs::DirBuilder::new()
            .mode(0o755)
            .create(inside.join("wide-dir")),
        "a folder others can read",
    );
    refused(
        fs::create_dir(inside.join("default-dir")),
        "a folder of mode 0777",
    );
    let (moved, file_name, folder) = (name(&inside.join("moved")), name(&file), name(inside));
    let linked = name(&inside.join("by-descriptor"));
    // SAFETY: each call reads NUL-terminated paths and integers that live for it.
    unsafe {
        let call = |flags: libc::c_uint| {
            libc::syscall(
                libc::SYS_renameat2,
                libc::AT_FDCWD,
                moved.as_ptr(),
                libc::AT_FDCWD,
                file_name.as_ptr(),
                flags,
            )
        };
        filtered(call(libc::RENAME_EXCHANGE), "an exchange of names");
        filtered(call(libc::RENAME_WHITEOUT), "a whiteout");
        let follow = libc::linkat(
            libc::AT_FDCWD,
            moved.as_ptr(),
            libc::AT_FDCWD,
            linked.as_ptr(),
            libc::AT_SYMLINK_FOLLOW,
        );
        filtered(follow.into(), "a link that follows symbolic links");
        let temporary = libc::open(folder.as_ptr(), libc::O_TMPFILE | libc::O_WRONLY, 0o600);
        filtered(temporary.into(), "an unnamed temporary file");
    }
    let reading = fs::File::open(&file).unwrap();
    // SAFETY: an open descriptor, an empty name and a NUL-terminated path that live for the call.
    let by_descriptor = unsafe {
        libc::linkat(
            reading.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_FDCWD,
            linked.as_ptr(),
            libc::AT_EMPTY_PATH,
        )
    };
    filtered(by_descriptor.into(), "a link by descriptor");
    // A descriptor opened for reading cannot be opened again for writing through /proc.
    refused(opened_again(&reading), "a reopening through /proc");
    refused(
        opened_again(before),
        "a reopening of a file opened before the isolation",
    );
}

/// The file `reading` has open, opened again for writing through /proc.
#[cfg(target_os = "linux")]
fn opened_again(reading: &fs::File) -> io::Result<fs::File> {
    use std::os::fd::AsRawFd;
    fs::OpenOptions::new()
        .write(true)
        .open(format!("/proc/self/fd/{}", reading.as_raw_fd()))
}

/// The `stale-folder` role: a file put into the folder before isolation keeps it from being
/// granted, and the filter then stays closed for it as everywhere.
fn stale_folder_role() {
    let granted = WritableFolder::create(place().join("granted")).unwrap();
    fs::write(granted.path().join("put-in"), b"before").unwrap();
    let isolation = Isolation::enter_with_folders(Options::new(), &[&granted]);
    assert!(!isolation.folder_writes, "{isolation:?}");
    refused(
        new_file(&granted.path().join("new")),
        "a new file in a stale folder",
    );
}

/// The `shared-memory` role: a shared mapping made before isolation is named by the check, this
/// crate's own secret memory is not, and once the mapping is gone the check passes.
fn shared_memory_role() {
    // What was open when the role started, as a parent may leave more than the streams open.
    let inherited: Vec<i32> = (open_channels().unwrap().channels.iter())
        .map(|channel| channel.descriptor)
        .collect();
    let length = 4096;
    // SAFETY: a new anonymous shared mapping, which this role alone uses and unmaps below.
    let shared = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            length,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_ANON,
            -1,
            0,
        )
    };
    assert_ne!(shared, libc::MAP_FAILED);
    // A file mapped shared but opened for reading can never be written through: no way out.
    let path = place().join("read-only");
    fs::write(&path, [0_u8; 4096]).unwrap();
    let reading = fs::File::open(&path).unwrap();
    // SAFETY: a new read-only shared mapping of a file opened for reading, kept to the end.
    let read_only = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            length,
            libc::PROT_READ,
            libc::MAP_SHARED,
            std::os::fd::AsRawFd::as_raw_fd(&reading),
            0,
        )
    };
    assert_ne!(read_only, libc::MAP_FAILED);
    drop(reading);
    // A file mapped shared for writing keeps reaching the file once its descriptor is closed.
    let written = place().join("written");
    fs::write(&written, [0_u8; 4096]).unwrap();
    let writing = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&written)
        .unwrap();
    // SAFETY: a new shared mapping of a file opened for reading and writing, kept to the end.
    let file_mapping = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            length,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            std::os::fd::AsRawFd::as_raw_fd(&writing),
            0,
        )
    };
    assert_ne!(file_mapping, libc::MAP_FAILED);
    drop(writing);
    let _isolation = Isolation::enter();
    let secret = secret_protection_core::Secret::with_capacity(32);
    // A build measured for coverage maps its profile file shared, to write counters there: a
    // way out the check rightly names, made by the build and not the program.
    let measured = |mapping: &secret_protection_core::SharedMapping| {
        cfg!(coverage) && mapping.name.ends_with(".profraw")
    };
    let found = open_channels().unwrap().only(&inherited).unwrap_err();
    assert!(found.complete, "{found:?}");
    assert!(found.channels.is_empty(), "{found:?}");
    let mut starts: Vec<usize> = (found.shared_mappings.iter())
        .filter(|mapping| !measured(mapping))
        .map(|mapping| mapping.start)
        .collect();
    starts.sort_unstable();
    let mut expected = [shared as usize, file_mapping as usize];
    expected.sort_unstable();
    assert_eq!(starts, expected, "{found:?}");
    // SAFETY: the mappings made above, which nothing refers to any more.
    assert_eq!(unsafe { libc::munmap(shared, length) }, 0);
    // SAFETY: as above.
    assert_eq!(unsafe { libc::munmap(file_mapping, length) }, 0);
    if let Err(left) = open_channels().unwrap().only(&inherited) {
        assert!(
            left.complete && left.channels.is_empty() && left.shared_mappings.iter().all(measured),
            "{left:?}"
        );
    }
    drop(secret);
}

/// The `sibling-then-folders` role: folders granted while another thread runs hold for the
/// calling thread alone, layer and filter. A later call with `all_threads` puts no layer in, as a
/// second one would close the folders, and so leaves the filter, whose folder rules count on the
/// layer, off the other thread too: that thread still opens sockets, and the report says so.
#[cfg(target_os = "linux")]
pub(crate) fn sibling_then_folders_role() {
    use secret_protection_core::{Protection, Reach};
    use std::sync::mpsc;
    let (ask, asked) = mpsc::channel::<()>();
    let (answer, answers) = mpsc::channel::<bool>();
    let sibling = std::thread::spawn(move || {
        while asked.recv().is_ok() {
            answer.send(crate::linux::makes_a_socket()).unwrap();
        }
    });
    let granted = WritableFolder::create(place().join("granted")).unwrap();
    let first = Isolation::enter_with_folders(Options::new(), &[&granted]);
    if !landlock() {
        support::skip_role("the kernel has no Landlock");
    }
    assert!(first.folder_writes && !first.whole_process, "{first:?}");
    let later = Isolation::enter_with(Options::new().all_threads());
    let reach = (later.measures().into_iter())
        .find(|measure| measure.protection == Protection::NoNewSockets)
        .map(|measure| measure.reach);
    assert_eq!(reach, Some(Reach::Thread), "{later:?}");
    assert!(!later.whole_process, "{later:?}");
    ask.send(()).unwrap();
    assert!(
        answers.recv().unwrap(),
        "the other thread lost its sockets: {later:?}"
    );
    new_file(&granted.path().join("after")).unwrap();
    drop(ask);
    sibling.join().unwrap();
}

/// The `folders-then-threads` role: folders granted while the process had one thread, then a
/// call with `all_threads` once another thread runs. The layer and the filter reached every
/// thread already, so nothing goes in again, the whole process holds and the folder stays open.
#[cfg(target_os = "linux")]
pub(crate) fn folders_then_threads_role() {
    use secret_protection_core::{Protection, Reach};
    let granted = WritableFolder::create(place().join("granted")).unwrap();
    let first = Isolation::enter_with_folders(Options::new(), &[&granted]);
    if !landlock() {
        support::skip_role("the kernel has no Landlock");
    }
    assert!(first.folder_writes && first.whole_process, "{first:?}");
    let (park, parked) = std::sync::mpsc::channel::<()>();
    let sibling = std::thread::spawn(move || {
        let _ = parked.recv();
    });
    let later = Isolation::enter_with(Options::new().all_threads());
    let reach = (later.measures().into_iter())
        .find(|measure| measure.protection == Protection::NoFileChanges)
        .map(|measure| measure.reach);
    assert_eq!(reach, Some(Reach::Process), "{later:?}");
    assert!(later.whole_process, "{later:?}");
    new_file(&granted.path().join("still-open")).unwrap();
    drop(park);
    sibling.join().unwrap();
}
