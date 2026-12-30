//! Each way to make something, at each kind of target and path: the answer, and whether all that was
//! there before is there as it was, and what was made is whole, private and alone.
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use secret_protection_core::{
    PublishError, SaveOptions, StagedFolder, WritableFolder, new_private_file, new_private_folder,
    publish_new_file, publish_new_folder, remove_left, rename_new,
};

const WORDS: &[u8] = b"public words";

type Shown = BTreeMap<PathBuf, (u32, u32, u64, u64, i64, Vec<u8>)>;

/// All that lies in `folder`, no link followed.
fn shown(folder: &Path) -> Shown {
    let mut all = Shown::new();
    let mut open = vec![folder.to_owned()];
    while let Some(at) = open.pop() {
        let Ok(entries) = fs::read_dir(&at) else { continue };
        for entry in entries {
            let path = entry.unwrap().path();
            let found = fs::symlink_metadata(&path).unwrap();
            let holds = if found.is_dir() {
                open.push(path.clone());
                Vec::new()
            } else if found.is_symlink() {
                fs::read_link(&path).unwrap().as_os_str().as_bytes().to_vec()
            } else if found.is_file() {
                fs::read(&path).unwrap_or_default()
            } else {
                Vec::new()
            };
            let size = if found.is_dir() { 0 } else { found.len() };
            let written = if found.is_dir() { 0 } else { found.mtime_nsec() };
            all.insert(path, (found.mode(), found.uid(), found.ino(), size, written, holds));
        }
    }
    all
}

fn fill(folder: &StagedFolder) -> std::io::Result<()> {
    folder.new_file("words")?.write_all(WORDS)?;
    folder.new_folder("inner")?.new_file("words")?.write_all(WORDS)
}

/// Each way: its name, and the answer as text (`Ok…` where it went through).
type Way = (&'static str, fn(&Path) -> String);

fn answer<T, E: std::fmt::Debug>(answer: Result<T, E>) -> String {
    match answer {
        Ok(_) => "Ok".to_owned(),
        Err(error) => format!("{error:?}"),
    }
}

const WAYS: [Way; 13] = [
    ("file", |p| answer(publish_new_file(p, |f| f.write_all(WORDS)))),
    ("folder", |p| answer(publish_new_folder(p, fill))),
    ("file beside", |p| answer(SaveOptions::new().stage_beside().publish_file(p, |f| f.write_all(WORDS)))),
    ("folder beside", |p| answer(SaveOptions::new().stage_beside().publish_folder(p, fill))),
    ("file open", |p| answer(SaveOptions::new().allow_open_volume().publish_file(p, |f| f.write_all(WORDS)))),
    ("folder reserve", |p| answer(SaveOptions::new().reserve_name().publish_folder(p, fill))),
    ("reserved", |p| match SaveOptions::new().reserve_file(p) {
        Ok(mut file) => answer(file.fill(|f| f.write_all(WORDS))),
        Err(error) => format!("{error:?}"),
    }),
    ("reserved open", |p| match SaveOptions::new().allow_open_volume().reserve_file(p) {
        Ok(mut file) => answer(file.fill(|f| f.write_all(WORDS))),
        Err(error) => format!("{error:?}"),
    }),
    ("granted", |p| match WritableFolder::create(p) {
        Ok(mut folder) => answer(folder.fill(fill)),
        Err(error) => format!("{error:?}"),
    }),
    ("make_folders", |p| match SaveOptions::new().make_folders(p) {
        Ok(made) => format!("Ok made {}", made.len()),
        Err(error) => format!("{error:?}"),
    }),
    ("private file", |p| answer(new_private_file(p).and_then(|mut f| f.write_all(WORDS)))),
    ("private folder", |p| answer(new_private_folder(p))),
    ("rename_new", |p| {
        let from = std::env::temp_dir().join("from");
        fs::write(&from, WORDS).unwrap();
        fs::set_permissions(&from, fs::Permissions::from_mode(0o600)).unwrap();
        let done = answer(rename_new(&from, p));
        let _ = fs::remove_file(&from);
        done
    }),
];

fn main() {
    let root = PathBuf::from(std::env::args_os().nth(1).expect("a folder"));
    fs::create_dir(&root).unwrap();
    let me = unsafe { libc::geteuid() };
    let mut wrong = 0;
    let mut runs = 0;

    // 1. Something is at the name.
    type Put = (&'static str, fn(&Path));
    let taken: [Put; 11] = [
        ("a file", |p| fs::write(p, b"theirs").unwrap()),
        ("a read-only file", |p| {
            fs::write(p, b"theirs").unwrap();
            fs::set_permissions(p, fs::Permissions::from_mode(0o400)).unwrap();
        }),
        ("a file with two names", |p| {
            fs::write(p, b"theirs").unwrap();
            fs::hard_link(p, p.with_extension("other")).unwrap();
        }),
        ("a link to a file", |p| {
            fs::write(p.with_extension("led-to"), b"theirs").unwrap();
            symlink(p.with_extension("led-to"), p).unwrap();
        }),
        ("a dangling link", |p| symlink(p.with_extension("gone"), p).unwrap()),
        ("a link in a loop", |p| symlink(p, p).unwrap()),
        ("a link to a folder", |p| {
            fs::create_dir(p.with_extension("led-to")).unwrap();
            symlink(p.with_extension("led-to"), p).unwrap();
        }),
        ("an empty folder", |p| fs::create_dir(p).unwrap()),
        ("a filled folder", |p| {
            fs::create_dir(p).unwrap();
            fs::write(p.join("theirs"), b"theirs").unwrap();
        }),
        ("a pipe", |p| {
            let name = std::ffi::CString::new(p.as_os_str().as_bytes()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        }),
        ("an empty file", |p| fs::write(p, b"").unwrap()),
    ];
    for (what, put) in taken {
        for end in ["", "/", "/."] {
            for (way, run) in WAYS {
                let place = root.join("place");
                fs::create_dir(&place).unwrap();
                fs::set_permissions(&place, fs::Permissions::from_mode(0o700)).unwrap();
                let path = place.join("saved");
                put(&path);
                let before = shown(&place);
                let given = PathBuf::from(format!("{}{end}", path.display()));
                let told = run(&given);
                let after = shown(&place);
                runs += 1;
                let is_folder = fs::metadata(&path).is_ok_and(|found| found.is_dir());
                let refused = if way == "make_folders" && is_folder {
                    told == "Ok made 0"
                } else {
                    !told.starts_with("Ok")
                };
                if !refused || before != after {
                    wrong += 1;
                    println!("WRONG taken by {what}{end}, {way}: {told}; same: {}", before == after);
                } else if end.is_empty() && matches!(way, "file" | "folder" | "reserved" | "granted") {
                    println!("taken by {what}, {way}: {}", told.replace(root.to_str().unwrap(), "ROOT"));
                }
                fs::remove_dir_all(&place).unwrap();
            }
        }
    }

    // 2. Nothing is at the name: each path that leads to it or to none.
    let long = "n".repeat(255);
    let too_long = "n".repeat(256);
    let far = format!("{}/x", vec!["d".repeat(200); 25].join("/"));
    let raw: &OsStr = OsStr::from_bytes(b"not \xff text\n\x1b[31m");
    let paths: Vec<&OsStr> = [
        "saved", "./saved", "sub/../saved", "linked/saved", "", ".", "..", "/", "saved/", "saved/.", "saved/..",
        "sub//saved", "missing/saved", "file/saved", "shut/saved", "unlisted/saved", "read-only/saved",
        "dead/saved", &long, &too_long, &far, " saved ", "-rf", "a:b", "CON", "saved.", "nul\0byte",
    ]
    .iter()
    .map(|path| OsStr::new(*path))
    .chain([raw])
    .collect();
    for path in &paths {
        for (way, run) in WAYS {
            let place = root.join("place");
            fs::create_dir(&place).unwrap();
            for (name, mode) in [("sub", 0o755), ("shut", 0o000), ("unlisted", 0o300), ("read-only", 0o500)] {
                fs::create_dir(place.join(name)).unwrap();
                fs::set_permissions(place.join(name), fs::Permissions::from_mode(mode)).unwrap();
            }
            fs::set_permissions(&place, fs::Permissions::from_mode(0o700)).unwrap();
            symlink("sub", place.join("linked")).unwrap();
            symlink("gone", place.join("dead")).unwrap();
            fs::write(place.join("file"), b"theirs").unwrap();
            std::env::set_current_dir(&place).unwrap();
            let before = shown(&place);
            let told = run(Path::new(path));
            let left = remove_left();
            fs::set_permissions(place.join("unlisted"), fs::Permissions::from_mode(0o700)).unwrap();
            let after = shown(&place);
            runs += 1;
            let new: Vec<_> = after.iter().filter(|(path, _)| !before.contains_key(*path)).collect();
            let kept = before.iter().all(|(path, was)| {
                after.get(path).is_some_and(|now| now == was) || path.ends_with("unlisted")
            });
            let went = told.starts_with("Ok");
            // What was made is private and holds the words, and nothing else is new.
            let right = new.iter().all(|(path, (mode, uid, _, _, _, holds))| {
                let folder = mode & 0o170000 == 0o040000;
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                mode & 0o777 == if folder { 0o700 } else { 0o600 }
                    && *uid == me
                    && (folder || holds == WORDS)
                    && !name.starts_with(".staging-")
            });
            if !kept || !right || !left.is_empty() || (!went && !new.is_empty()) || (went && new.is_empty() && told != "Ok made 0") {
                wrong += 1;
                println!("WRONG {path:?}, {way}: {told}; kept {kept}, right {right}, left {left:?}, new {:?}", new.iter().map(|(p, _)| p).collect::<Vec<_>>());
            } else if matches!(way, "file" | "folder" | "reserved" | "granted" | "make_folders") {
                let mut told = told.replace(root.to_str().unwrap(), "ROOT");
                told.truncate(150);
                let mut at = format!("{path:?}");
                at.truncate(40);
                println!("{at} {way}: {told}");
            }
            std::env::set_current_dir("/").unwrap();
            for name in ["shut", "read-only"] {
                fs::set_permissions(place.join(name), fs::Permissions::from_mode(0o700)).unwrap();
            }
            fs::remove_dir_all(&place).unwrap();
        }
    }

    // 3. Places that are no folder of ours.
    for path in ["/dev/null", "/etc/hostname", "/etc/spc-probe", "/proc/spc-probe", "/dev/shm/spc-probe-aud106", "/sys/spc-probe"] {
        for (way, run) in WAYS.iter().filter(|(way, _)| ["file", "folder", "reserved", "granted", "private file"].contains(way)) {
            let told = run(Path::new(path));
            let mut short = told.clone();
            short.truncate(120);
            println!("{path}, {way}: {short}");
            if told.starts_with("Ok") {
                let made = Path::new(path);
                fs::remove_dir_all(made).or_else(|_| fs::remove_file(made)).unwrap();
            }
        }
    }

    // 4. Umasks, and a writer that leaves nothing, puts another file, unlinks or renames its own.
    let place = root.join("place");
    fs::create_dir(&place).unwrap();
    fs::set_permissions(&place, fs::Permissions::from_mode(0o700)).unwrap();
    for mask in [0o000, 0o077, 0o177, 0o277, 0o377, 0o400, 0o777] {
        for (way, run) in WAYS {
            let path = place.join("saved");
            unsafe { libc::umask(mask) };
            let told = run(&path);
            unsafe { libc::umask(0o022) };
            let found = fs::symlink_metadata(&path).ok().map(|found| found.mode() & 0o7777);
            let names = fs::read_dir(&place).unwrap().count();
            // A folder that `WritableFolder::create` made stays, empty, where its `fill` is refused, as the guide says.
            let granted = way == "granted" && fs::read_dir(&path).is_ok_and(|mut inside| inside.next().is_none());
            if (told.starts_with("Ok") != found.is_some() && !granted) || names > 1 || found.is_some_and(|mode| mode & 0o077 != 0) {
                wrong += 1;
                println!("WRONG umask {mask:03o}, {way}: {told}, {found:?}, {names} names");
            } else if mask == 0o777 || mask == 0o277 {
                println!("umask {mask:03o}, {way}: {:.90}", told);
            }
            runs += 1;
            let _ = fs::remove_dir_all(&path).or_else(|_| fs::remove_file(&path));
            let _ = remove_left();
            for entry in fs::read_dir(&place).unwrap() {
                let entry = entry.unwrap().path();
                let _ = fs::set_permissions(&entry, fs::Permissions::from_mode(0o700));
                fs::remove_dir_all(&entry).or_else(|_| fs::remove_file(&entry)).unwrap();
            }
        }
    }
    let staged = |place: &Path| -> Option<PathBuf> {
        let folder = fs::read_dir(place).unwrap().map(|e| e.unwrap().path()).find(|p| p.to_string_lossy().contains(".staging-"))?;
        if folder.is_dir() { Some(fs::read_dir(&folder).unwrap().next()?.unwrap().path()) } else { Some(folder) }
    };
    let path = place.join("saved");
    let writers: [(&str, Box<dyn Fn(&mut fs::File) -> std::io::Result<()>>); 6] = [
        ("writes nothing", Box::new(|_| Ok(()))),
        ("puts /dev/null in its place", Box::new(|f| { f.write_all(WORDS)?; *f = fs::File::open("/dev/null")?; Ok(()) })),
        ("removes its file by name", Box::new(|f| { f.write_all(WORDS)?; fs::remove_file(staged(&place).unwrap()) })),
        ("renames its file away", Box::new(|f| { f.write_all(WORDS)?; fs::rename(staged(&place).unwrap(), place.join("away")) })),
        ("replaces its file by name", Box::new(|f| { f.write_all(WORDS)?; let at = staged(&place).unwrap(); fs::remove_file(&at)?; fs::write(&at, b"another") })),
        ("links its file at the target", Box::new(|f| { f.write_all(WORDS)?; fs::hard_link(staged(&place).unwrap(), place.join("saved")) })),
    ];
    for (what, write) in &writers {
        for (how, options) in [("private folder", SaveOptions::new()), ("beside", SaveOptions::new().stage_beside())] {
            let told = options.publish_file(&path, |file| write(file));
            let holds = fs::read(&path).map(|bytes| String::from_utf8_lossy(&bytes).into_owned()).ok();
            let mut names: Vec<_> = fs::read_dir(&place).unwrap().map(|e| e.unwrap().file_name()).collect();
            names.sort();
            println!("a writer that {what}, {how}: {told:?}; at the name {holds:?}; names {names:?}; left {:?}", remove_left());
            for entry in fs::read_dir(&place).unwrap() {
                let entry = entry.unwrap().path();
                fs::remove_dir_all(&entry).or_else(|_| fs::remove_file(&entry)).unwrap();
            }
            println!("   then left {:?}", remove_left());
        }
    }

    // 5. Many at once at one name: one goes through, and all that lies there is that one.
    for turn in 0..200 {
        let path = place.join("one");
        let answers: Vec<(usize, Result<(), PublishError>)> = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..8).map(|at| {
                let path = &path;
                scope.spawn(move || {
                    let words = [b'a' + u8::try_from(at).unwrap(); 64];
                    let options = SaveOptions::new();
                    let answer = match (turn + at) % 4 {
                        0 => publish_new_file(path, |f| f.write_all(&words)),
                        1 => options.stage_beside().publish_file(path, |f| f.write_all(&words)).map(drop),
                        2 => options.reserve_name().publish_file(path, |f| f.write_all(&words)).map(drop),
                        _ => publish_new_folder(path, |f| f.new_file("words")?.write_all(&words)),
                    };
                    (at, answer)
                })
            }).collect();
            threads.into_iter().map(|t| t.join().unwrap()).collect()
        });
        let went: Vec<_> = answers.iter().filter(|(_, answer)| answer.is_ok()).collect();
        let others = answers.iter().all(|(_, answer)| matches!(answer, Ok(()) | Err(PublishError::Taken(_))));
        let holds = fs::read(&path).or_else(|_| fs::read(path.join("words"))).unwrap();
        let names = fs::read_dir(&place).unwrap().count();
        runs += 1;
        if went.len() != 1 || !others || names != 1 || holds != [b'a' + u8::try_from(went[0].0).unwrap(); 64] {
            wrong += 1;
            println!("WRONG at once {turn}: {answers:?}, {names} names");
        }
        fs::remove_dir_all(&path).or_else(|_| fs::remove_file(&path)).unwrap();
    }
    println!("{runs} runs, {wrong} wrong, left {:?}", remove_left());
    fs::remove_dir_all(&root).unwrap();
}
