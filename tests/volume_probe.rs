//! Temporary: which system call of a save answers an error on a real volume, without this library.
#![cfg(target_os = "macos")]
#![allow(
    unsafe_code,
    clippy::all,
    clippy::pedantic,
    clippy::print_stdout,
    clippy::undocumented_unsafe_blocks,
    clippy::cast_possible_wrap,
    clippy::unwrap_used,
    clippy::panic,
    reason = "a measurement that goes again"
)]
use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

static SEEN: Mutex<BTreeMap<String, u32>> = Mutex::new(BTreeMap::new());

fn note(what: String) {
    *SEEN.lock().unwrap().entry(what).or_default() += 1;
}

fn c(text: &str) -> CString {
    CString::new(text).unwrap()
}

/// Does `call`; a failure is counted under `step`, with what up to 50 tries a millisecond apart say.
fn step(step: &str, mut call: impl FnMut() -> libc::c_int) -> io::Result<libc::c_int> {
    let done = call();
    if done >= 0 {
        return Ok(done);
    }
    let error = io::Error::last_os_error();
    let code = error.raw_os_error().unwrap();
    for again in 1..=50 {
        std::thread::sleep(Duration::from_millis(1));
        let done = call();
        if done >= 0 {
            note(format!("{step}: errno {code}, done by try {again}"));
            return Ok(done);
        }
        let now = io::Error::last_os_error().raw_os_error().unwrap();
        if now != code {
            note(format!(
                "{step}: errno {code}, then errno {now} by try {again}"
            ));
            return Err(error);
        }
    }
    note(format!("{step}: errno {code}, still after 50 tries"));
    Err(error)
}

fn open(step_name: &str, dir: libc::c_int, name: &CStr, flags: libc::c_int) -> io::Result<OwnedFd> {
    let flags = flags | libc::O_CLOEXEC | libc::O_NOFOLLOW;
    step(step_name, || unsafe {
        libc::openat(dir, name.as_ptr(), flags, 0o600)
    })
    .map(|fd| unsafe { OwnedFd::from_raw_fd(fd) })
}

fn look(step_name: &str, dir: libc::c_int, name: &CStr) -> io::Result<u64> {
    let mut found = std::mem::MaybeUninit::<libc::stat>::uninit();
    step(step_name, || unsafe {
        libc::fstatat(
            dir,
            name.as_ptr(),
            found.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    })?;
    Ok(unsafe { found.assume_init() }.st_ino)
}

fn save(place: &Path, round: u32) -> io::Result<()> {
    const DIR: libc::c_int = libc::O_RDONLY | libc::O_DIRECTORY;
    const NEW: libc::c_int = libc::O_RDWR | libc::O_CREAT | libc::O_EXCL;
    let folder = open(
        "open the folder",
        libc::AT_FDCWD,
        &c(place.to_str().unwrap()),
        DIR,
    )?;
    let dir = folder.as_raw_fd();
    let trial = c(&format!(".trial-{round:016x}"));
    let made = open("make the trial", dir, &trial, NEW)?;
    let _ = unsafe { libc::fchmod(made.as_raw_fd(), 0o600) };
    look("look at the trial", dir, &trial)?;
    step("remove the trial", || unsafe {
        libc::unlinkat(dir, trial.as_ptr(), 0)
    })?;
    drop(made);
    let own = c(&format!(".staging-{round:016x}"));
    step("make the private folder", || unsafe {
        libc::mkdirat(dir, own.as_ptr(), 0o700)
    })?;
    look("look at the private folder", dir, &own)?;
    let holder = open("open the private folder", dir, &own, DIR)?;
    let staged = c("staged");
    let file = open("make the file", holder.as_raw_fd(), &staged, NEW)?;
    let words = b"public words";
    step("write", || unsafe {
        libc::write(file.as_raw_fd(), words.as_ptr().cast(), words.len()) as libc::c_int
    })?;
    step("flush", || unsafe {
        libc::fcntl(file.as_raw_fd(), libc::F_FULLFSYNC)
    })?;
    let to = c(&format!("saved-{round}.txt"));
    let linked = unsafe { libc::linkat(holder.as_raw_fd(), staged.as_ptr(), dir, to.as_ptr(), 0) };
    if linked != 0 {
        note(format!(
            "link: errno {:?}",
            io::Error::last_os_error().raw_os_error()
        ));
    }
    let renamed = step("rename", || unsafe {
        libc::renameatx_np(
            holder.as_raw_fd(),
            staged.as_ptr(),
            dir,
            to.as_ptr(),
            libc::RENAME_EXCL,
        )
    });
    if renamed.is_err() {
        let (from, there) = (
            place.join(own.to_str().unwrap()),
            place.join(to.to_str().unwrap()),
        );
        let names = |folder: &Path| {
            std::fs::read_dir(folder)
                .map(|names| names.map(|name| name.unwrap().file_name()).count())
        };
        note(format!(
            "  after it: {:?} in the private folder, its name {:?}, the new one {:?}",
            names(&from).ok(),
            from.join("staged").exists(),
            there.exists()
        ));
        renamed?;
    }
    look("look at the saved", dir, &to)?;
    drop(file);
    step("remove the private folder", || unsafe {
        libc::unlinkat(dir, own.as_ptr(), libc::AT_REMOVEDIR)
    })?;
    look("look again", dir, &to)?;
    step("remove the saved", || unsafe {
        libc::unlinkat(dir, to.as_ptr(), 0)
    })?;
    Ok(())
}

/// Makes and removes folders with files, as the other tests do meanwhile.
fn others(place: &Path, round: u32) -> io::Result<()> {
    let folder = place.join(format!("others-{round}"));
    std::fs::create_dir(&folder)?;
    std::fs::write(folder.join("words"), b"public words")?;
    std::fs::write(folder.join("empty"), b"")?;
    std::fs::create_dir(folder.join("inner"))?;
    std::fs::remove_dir_all(&folder)
}

#[test]
#[ignore = "needs a volume without access rights"]
fn which_call_fails() {
    let volume = PathBuf::from(std::env::var_os("SECRET_PROTECTION_CORE_OPEN_VOLUME").unwrap());
    for (saving, meanwhile) in [(1, 0), (8, 0), (1, 7), (4, 4)] {
        let until = Instant::now() + Duration::from_secs(45);
        let rounds = Mutex::new((0_u32, 0_u32));
        std::thread::scope(|scope| {
            for thread in 0..saving + meanwhile {
                let (volume, rounds) = (&volume, &rounds);
                scope.spawn(move || {
                    let place = volume.join(format!("probe-{saving}-{meanwhile}-{thread}"));
                    std::fs::create_dir(&place).unwrap();
                    let (mut round, mut failed) = (0, 0);
                    while Instant::now() < until {
                        round += 1;
                        if thread < saving {
                            failed += u32::from(save(&place, round).is_err());
                        } else if let Err(error) = others(&place, round) {
                            note(format!("others: {error}"));
                        }
                    }
                    if thread < saving {
                        let mut all = rounds.lock().unwrap();
                        *all = (all.0 + round, all.1 + failed);
                    }
                    let _ = std::fs::remove_dir_all(&place);
                });
            }
        });
        let (round, failed) = *rounds.lock().unwrap();
        println!("PROBE {saving} saving, {meanwhile} others: {round} saves, {failed} failed");
        for (what, times) in std::mem::take(&mut *SEEN.lock().unwrap()) {
            println!("PROBE    {times} x {what}");
        }
    }
}
