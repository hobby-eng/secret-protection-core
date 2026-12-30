//! CHECK-API-008: what a public call does when the memory it asks for is refused.
//!
//! Memory comes from Rust's heap, and for the pages of a secret straight from the kernel, by `mmap`,
//! `mremap`, `mprotect` and `mlock`: this program takes the place of both, and counts what is asked.
//! Each operation runs in a process of its own: once to count, then once for each request with that
//! one refused (`once`), or that one and every later one (`after`). A process of its own also for
//! the count, as the library does some things only once in a process, and they ask for memory too.
//! The parent tells how each ended, and looks at the folder a save went to.
//!
//!     refused FOLDER once|after [OPERATION...]
//!
//! FOLDER is a new or empty folder on the file system to try. The exit code is 0 only where no
//! ending broke a rule and every control, an operation that breaks one on purpose, was caught.

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering::Relaxed};
use std::time::{Duration, Instant};

use secret_protection_core::*;

/// The request to refuse, counted from 1; 0 while nothing is counted, `u64::MAX` to count alone.
static REFUSE_AT: AtomicU64 = AtomicU64::new(0);
static MADE: AtomicU64 = AtomicU64::new(0);
/// Whether every later request is refused too.
static AND_AFTER: AtomicBool = AtomicBool::new(false);

struct Refusing;

/// Counts a request, and whether it is to be refused. The one that is refused first is told on
/// standard error at once, by a call that takes no memory, as the process may end by it.
fn refused(asked: &'static str) -> bool {
    let at = REFUSE_AT.load(Relaxed);
    if at == 0 {
        return false;
    }
    let this = MADE.fetch_add(1, Relaxed) + 1;
    if this == at {
        // SAFETY: write reads the bytes of a text that lives as long as the program.
        unsafe { libc::write(2, asked.as_ptr().cast(), asked.len()) };
    }
    this == at || (this > at && AND_AFTER.load(Relaxed))
}

const TOLD: &str = "refused: ";
const HEAP: &str = "refused: heap\n";

// SAFETY: every method hands its arguments to the system's allocator unchanged, or returns null,
// which the trait allows for an allocation that failed.
unsafe impl GlobalAlloc for Refusing {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if refused(HEAP) {
            return std::ptr::null_mut();
        }
        // SAFETY: the caller's own layout.
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if refused(HEAP) {
            return std::ptr::null_mut();
        }
        // SAFETY: the caller's own layout.
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, block: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        if refused(HEAP) {
            return std::ptr::null_mut();
        }
        // SAFETY: a block of the system's allocator with its layout.
        unsafe { System.realloc(block, layout, size) }
    }
    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        // SAFETY: a block of the system's allocator with its layout.
        unsafe { System.dealloc(block, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Refusing = Refusing;

/// The C library's calls for pages, under the names the library calls them by: a program's own
/// function of a name comes before the C library's.
mod pages {
    use libc::{c_int, c_long, c_void, off_t};

    fn no_memory() {
        // SAFETY: errno of this thread.
        unsafe { *libc::__errno_location() = libc::ENOMEM };
    }

    #[unsafe(no_mangle)]
    unsafe extern "C" fn mmap(
        address: *mut c_void,
        bytes: usize,
        rights: c_int,
        flags: c_int,
        file: c_int,
        offset: off_t,
    ) -> *mut c_void {
        if super::refused("refused: mmap\n") {
            no_memory();
            return libc::MAP_FAILED;
        }
        // SAFETY: the caller's own arguments; the call answers -1 where it fails, as MAP_FAILED.
        unsafe { libc::syscall(libc::SYS_mmap, address, bytes, rights, flags, file, offset) as *mut c_void }
    }

    #[unsafe(no_mangle)]
    unsafe extern "C" fn mremap(
        address: *mut c_void,
        bytes: usize,
        new_bytes: usize,
        flags: c_int,
        new_address: *mut c_void,
    ) -> *mut c_void {
        if super::refused("refused: mremap\n") {
            no_memory();
            return libc::MAP_FAILED;
        }
        // SAFETY: as above.
        unsafe { libc::syscall(libc::SYS_mremap, address, bytes, new_bytes, flags, new_address) as *mut c_void }
    }

    fn done(answer: c_long) -> c_int {
        if answer == 0 { 0 } else { -1 }
    }

    #[unsafe(no_mangle)]
    unsafe extern "C" fn mprotect(address: *mut c_void, bytes: usize, rights: c_int) -> c_int {
        if super::refused("refused: mprotect\n") {
            no_memory();
            return -1;
        }
        // SAFETY: as above.
        done(unsafe { libc::syscall(libc::SYS_mprotect, address, bytes, rights) })
    }

    #[unsafe(no_mangle)]
    unsafe extern "C" fn mlock(address: *const c_void, bytes: usize) -> c_int {
        if super::refused("refused: mlock\n") {
            no_memory();
            return -1;
        }
        // SAFETY: as above.
        done(unsafe { libc::syscall(libc::SYS_mlock, address, bytes) })
    }
}

// ---------------------------------------------------------------------------------------------
// The marked secret, and the search for it in the process's own memory.

const MARK: usize = 32;

/// The mark with every bit turned over: the program holds it in no other form, so that whatever
/// the search finds was left by a call. The mark itself is printable text.
static TURNED: [u8; MARK] = {
    let mut turned = [0; MARK];
    let mut at = 0;
    while at < MARK {
        turned[at] = !(b'!' + ((at * 37 + 11) % 90) as u8);
        at += 1;
    }
    turned
};

/// Where the mark stands while a call borrows it as a slice; wiped before the search.
static BORROWED: [AtomicU8; MARK] = [const { AtomicU8::new(0) }; MARK];

fn mark(at: usize) -> u8 {
    !std::hint::black_box(TURNED[at % MARK])
}

fn borrowed() -> &'static [u8] {
    for (at, byte) in BORROWED.iter().enumerate() {
        byte.store(mark(at), Relaxed);
    }
    // SAFETY: atomics of a byte are bytes, and nothing writes them while the slice is used.
    unsafe { std::slice::from_raw_parts(BORROWED.as_ptr().cast(), MARK) }
}

fn borrowed_text() -> &'static str {
    std::str::from_utf8(borrowed()).unwrap_or("")
}

fn is_mark(bytes: &[u8]) -> bool {
    bytes.len() == MARK && bytes.iter().enumerate().all(|(at, byte)| *byte == mark(at))
}

/// Gives the mark to a reading, a piece at a time, and keeps no copy.
struct Marked(usize);

impl Read for Marked {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        let count = into.len().min(MARK - self.0).min(7);
        for byte in &mut into[..count] {
            *byte = mark(self.0);
            self.0 += 1;
        }
        Ok(count)
    }
}

static mut MAPS: [u8; 1 << 18] = [0; 1 << 18];

/// How many quarters of the mark lie in the writable memory of this process: beside the stack of
/// the main thread, and in it. Allocates nothing, so that freed memory is searched as it was left.
fn left_in_memory() -> (usize, usize) {
    for byte in &BORROWED {
        byte.store(0, Relaxed);
    }
    let maps = &raw mut MAPS;
    let mut length = 0;
    // SAFETY: one thread reads the file into a buffer of its own, within its bounds.
    unsafe {
        let file = libc::open(c"/proc/self/maps".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
        assert!(file >= 0, "no list of the memory");
        while length < (1 << 18) {
            let into = maps.cast::<u8>().add(length).cast();
            let read = libc::read(file, into, (1 << 18) - length);
            if read <= 0 {
                break;
            }
            length += read as usize;
        }
        libc::close(file);
    }
    // SAFETY: the bytes just read; nothing writes them meanwhile.
    let maps = unsafe { std::slice::from_raw_parts(maps.cast::<u8>(), length) };
    let (mut beside, mut stack) = (0, 0);
    for line in maps.split(|byte| *byte == b'\n') {
        let mut parts = line.split(|byte| *byte == b' ');
        let (Some(range), Some(rights)) = (parts.next(), parts.next()) else {
            continue;
        };
        if !rights.starts_with(b"rw") {
            continue;
        }
        let mut ends = range.split(|byte| *byte == b'-').map(|hex| {
            hex.iter().fold(0_usize, |sum, digit| {
                sum * 16 + (*digit as char).to_digit(16).unwrap_or(0) as usize
            })
        });
        let (Some(start), Some(end)) = (ends.next(), ends.next()) else {
            continue;
        };
        let (mut found, mut page) = (0, start);
        while page < end {
            let from = page;
            while page < end && readable(page) {
                page += PAGE;
            }
            found += quarters(from, page);
            page += PAGE;
        }
        if line.ends_with(b"[stack]") {
            stack += found;
        } else {
            beside += found;
        }
    }
    (beside, stack)
}

const PAGE: usize = 4096;

/// Whether the page at `address` can be read. A thread's stack has its guard page inside the
/// mapping that the list calls readable, and a plain read there ends the process.
fn readable(address: usize) -> bool {
    // SAFETY: the kernel reads 8 bytes there or answers EFAULT; it knows no way -1 to set a mask,
    // so that the call changes nothing.
    unsafe {
        libc::syscall(libc::SYS_rt_sigprocmask, -1, address, 0_usize, 8_usize);
        *libc::__errno_location() != libc::EFAULT
    }
}

fn quarters(start: usize, end: usize) -> usize {
    let mut found = 0;
    let mut address = start;
    while address + 8 <= end {
        // SAFETY: pages of this process that were just found readable; no other thread runs.
        let byte = |at: usize| unsafe { std::ptr::read_volatile((address + at) as *const u8) };
        let first = !byte(0);
        for quarter in 0..MARK / 8 {
            let from = quarter * 8;
            if first == TURNED[from] && (1..8).all(|at| !byte(at) == TURNED[from + at]) {
                found += 1;
            }
        }
        address += 1;
    }
    found
}

// ---------------------------------------------------------------------------------------------
// The operations.

/// What an operation answered, kept as it came: nothing is formatted while memory is refused.
enum Said {
    Secret(SecretError),
    Io(io::Error),
    Publish(PublishError),
    Worker(WorkerError),
    Nothing,
    Wrong(&'static str),
}

impl From<SecretError> for Said {
    fn from(error: SecretError) -> Self {
        Self::Secret(error)
    }
}
impl From<io::Error> for Said {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}
impl From<PublishError> for Said {
    fn from(error: PublishError) -> Self {
        Self::Publish(error)
    }
}
impl From<WorkerError> for Said {
    fn from(error: WorkerError) -> Self {
        Self::Worker(error)
    }
}

fn holds(right: bool) -> Result<(), Said> {
    if right { Ok(()) } else { Err(Said::Wrong("not the bytes that were put in")) }
}

/// What the guides promise for a refused allocation of the operation.
#[derive(Clone, Copy, PartialEq)]
enum Promise {
    /// An error of the call, here one of these words, never the end of the process.
    Answers(&'static [&'static str]),
    /// The process may end, by an abort.
    MayEnd,
}
use Promise::{Answers, MayEnd};

/// What lies in the folder of an operation that saves.
#[derive(Clone, Copy, PartialEq)]
enum Saves {
    Nothing,
    /// A file `saved` with [`content`], where nothing was.
    File,
    /// The same where an old file lies already, which has to stay.
    OntoOld,
    /// A folder `saved` with two files.
    Folder,
    /// Empty folders `saved/inner`.
    Folders,
    /// A file `saved` that is made empty first and filled in place.
    Reserved,
}

struct Operation {
    name: &'static str,
    promise: Promise,
    saves: Saves,
    /// An operation that breaks a rule on purpose: what the parent has to say of it.
    control: Option<&'static str>,
    run: fn(&Path) -> Result<(), Said>,
}

const NO_MEMORY: Promise = Answers(&["NoMemory"]);
const OUT_OF_MEMORY: Promise = Answers(&["OutOfMemory", "NoMemory"]);

const CONTENT: usize = 3 * 5000;

fn content(at: usize) -> u8 {
    (at % 251) as u8
}

/// Writes the content in three pieces, so that a file written half can be told from a whole one.
fn write_content(file: &mut File) -> io::Result<()> {
    let mut piece = [0; 5000];
    for part in 0..3 {
        for (at, byte) in piece.iter_mut().enumerate() {
            *byte = content(part * 5000 + at);
        }
        file.write_all(&piece)?;
    }
    Ok(())
}

fn write_two(folder: &StagedFolder) -> io::Result<()> {
    write_content(&mut folder.new_file("first")?)?;
    write_content(&mut folder.new_folder("inner")?.new_file("second")?)
}

const LEAST: &[Guarantee] = &[];

macro_rules! operations {
    ($($name:ident $promise:expr, $saves:expr, $control:expr, |$folder:ident| $body:block)*) => {
        static OPERATIONS: &[Operation] = &[$(Operation {
            name: stringify!($name),
            promise: $promise,
            saves: $saves,
            control: $control,
            run: |$folder: &Path| -> Result<(), Said> { let _ = $folder; $body },
        }),*];
    };
}

operations! {
    secret_with_capacity MayEnd, Saves::Nothing, None, |_f| {
        let mut secret = Secret::with_capacity(5000);
        secret.push(borrowed())?;
        holds(is_mark(secret.as_bytes()))
    }
    secret_locked MayEnd, Saves::Nothing, None, |_f| {
        let mut secret = Secret::locked(MARK)?;
        holds(secret.is_locked())?;
        secret.push(borrowed())?;
        holds(is_mark(secret.as_bytes()))
    }
    secret_zeroed MayEnd, Saves::Nothing, None, |_f| {
        let mut secret = Secret::zeroed(MARK);
        for (at, byte) in secret.as_mut_bytes().iter_mut().enumerate() { *byte = mark(at); }
        holds(is_mark(secret.as_bytes()))
    }
    secret_try_with_capacity NO_MEMORY, Saves::Nothing, None, |_f| {
        let mut secret = Secret::try_with_capacity(5000)?;
        secret.push(borrowed())?;
        holds(is_mark(secret.as_bytes()))
    }
    secret_try_zeroed NO_MEMORY, Saves::Nothing, None, |_f| {
        let mut secret = Secret::try_zeroed(MARK)?;
        for (at, byte) in secret.as_mut_bytes().iter_mut().enumerate() { *byte = mark(at); }
        holds(is_mark(secret.as_bytes()))
    }
    secret_push_past_its_end NO_MEMORY, Saves::Nothing, None, |_f| {
        let mut secret = Secret::try_with_capacity(MARK)?;
        secret.push(borrowed())?;
        holds(matches!(secret.push(borrowed()), Err(SecretError::Full { .. })))?;
        holds(is_mark(secret.as_bytes()))
    }
    secret_read_from OUT_OF_MEMORY, Saves::Nothing, None, |_f| {
        let secret = Secret::read_from(Marked(0), 3 * MARK, LEAST)?;
        holds(is_mark(secret.as_bytes()))
    }
    secret_read_exact_from OUT_OF_MEMORY, Saves::Nothing, None, |_f| {
        let secret = Secret::read_exact_from(Marked(0), MARK, LEAST)?;
        holds(is_mark(secret.as_bytes()))
    }
    secret_two_at_once NO_MEMORY, Saves::Nothing, None, |_f| {
        let mut first = Secret::try_with_capacity(MARK)?;
        first.push(borrowed())?;
        let mut second = Secret::try_with_capacity(70_000)?;
        second.push(first.as_bytes())?;
        holds(is_mark(first.as_bytes()) && is_mark(second.as_bytes()))
    }
    closed_with_capacity MayEnd, Saves::Nothing, None, |_f| {
        let mut secret = ClosedSecret::with_capacity(5000);
        secret.push(borrowed())?;
        holds(secret.read(is_mark))
    }
    closed_locked MayEnd, Saves::Nothing, None, |_f| {
        let mut secret = ClosedSecret::locked(MARK)?;
        holds(secret.is_locked())?;
        secret.push(borrowed())?;
        holds(secret.read(is_mark))
    }
    closed_preferring_lock MayEnd, Saves::Nothing, None, |_f| {
        let mut secret = ClosedSecret::preferring_lock(MARK);
        secret.push(borrowed())?;
        holds(secret.read(is_mark))
    }
    closed_try_with_capacity NO_MEMORY, Saves::Nothing, None, |_f| {
        let mut secret = ClosedSecret::try_with_capacity(5000)?;
        secret.push(borrowed())?;
        secret.write(|bytes| bytes.reverse());
        secret.write(|bytes| bytes.reverse());
        holds(secret.read(is_mark))
    }
    closed_try_preferring_lock NO_MEMORY, Saves::Nothing, None, |_f| {
        let mut secret = ClosedSecret::try_preferring_lock(MARK)?;
        secret.push(borrowed())?;
        holds(secret.read(is_mark))
    }
    vec_with_capacity MayEnd, Saves::Nothing, None, |_f| {
        let mut values = SecretVec::<u8>::with_capacity(MARK);
        for at in 0..MARK { values.push(mark(at))?; }
        holds(is_mark(&values))
    }
    vec_locked MayEnd, Saves::Nothing, None, |_f| {
        let mut values = SecretVec::<u8>::locked(MARK)?;
        holds(values.is_locked())?;
        for at in 0..MARK { values.push(mark(at))?; }
        holds(is_mark(&values))
    }
    vec_try_with_capacity NO_MEMORY, Saves::Nothing, None, |_f| {
        let mut values = SecretVec::<u8>::try_with_capacity(MARK)?;
        for at in 0..MARK { values.push(mark(at))?; }
        holds(matches!(values.push(0), Err(SecretError::Full { .. })) && is_mark(&values))
    }
    vec_from_vec MayEnd, Saves::Nothing, None, |_f| {
        let mut plain = Vec::with_capacity(3 * MARK);
        for at in 0..MARK { plain.push(mark(at)); }
        let values = SecretVec::from_vec(plain);
        holds(is_mark(&values))
    }
    text_with_capacity MayEnd, Saves::Nothing, None, |_f| {
        let mut text = SecretText::with_capacity(MARK);
        text.push_str(borrowed_text())?;
        holds(is_mark(text.as_bytes()))
    }
    text_locked MayEnd, Saves::Nothing, None, |_f| {
        let mut text = SecretText::locked(MARK)?;
        holds(text.is_locked())?;
        text.push_str(borrowed_text())?;
        holds(is_mark(text.as_bytes()))
    }
    text_copy_of MayEnd, Saves::Nothing, None, |_f| {
        let text = SecretText::copy_of(borrowed_text());
        holds(is_mark(text.as_bytes()))
    }
    text_try_with_capacity NO_MEMORY, Saves::Nothing, None, |_f| {
        let mut text = SecretText::try_with_capacity(2 * MARK)?;
        text.push_str(borrowed_text())?;
        text.push('+')?;
        holds(write!(text, "{}", 7).is_ok())?;
        text.truncate(MARK);
        holds(is_mark(text.as_bytes()))?;
        holds(is_mark(text.into_secret().as_bytes()))
    }
    text_push_past_its_end NO_MEMORY, Saves::Nothing, None, |_f| {
        let mut text = SecretText::try_with_capacity(MARK)?;
        text.push_str(borrowed_text())?;
        holds(text.push_str(borrowed_text()).is_err() && text.push('+').is_err())?;
        holds(write!(text, "{}", borrowed_text()).is_err() && is_mark(text.as_bytes()))
    }
    work_area_new Answers(&["nothing"]), Saves::Nothing, None, |_f| {
        let Some(mut area) = WorkArea::new(5000) else { return Err(Said::Nothing) };
        for (at, byte) in area.as_mut_slice().iter_mut().take(MARK).enumerate() { *byte = mark(at); }
        holds(is_mark(&area.as_slice()[..MARK]))
    }
    work_area_locked NO_MEMORY, Saves::Nothing, None, |_f| {
        let mut area = WorkArea::locked(MARK)?;
        holds(area.is_locked())?;
        for (at, byte) in area.as_mut_slice().iter_mut().take(MARK).enumerate() { *byte = mark(at); }
        holds(is_mark(&area.as_slice()[..MARK]))
    }
    line_typed MayEnd, Saves::Nothing, None, |_f| {
        let mut line = SecretLine::with_capacity(MARK);
        for at in 0..MARK { line.push(mark(at) as char)?; }
        holds(is_mark(line.as_str().as_bytes()))
    }
    nfkd_write NO_MEMORY, Saves::Nothing, None, |_f| {
        let text = Nfkd::of(borrowed_text()).write()?;
        holds(is_mark(text.as_bytes()))
    }

    save_new_file MayEnd, Saves::File, None, |folder| {
        Ok(publish_new_file(&folder.join("saved"), write_content)?)
    }
    save_onto_an_old_file MayEnd, Saves::OntoOld, None, |folder| {
        Ok(publish_new_file(&folder.join("saved"), write_content)?)
    }
    save_that_stops MayEnd, Saves::File, None, |folder| {
        publish_new_file(&folder.join("saved"), |file| {
            file.write_all(&[1; 100])?;
            Err(io::ErrorKind::Interrupted.into())
        })?;
        Err(Said::Wrong("a save whose writing failed was called done"))
    }
    save_on_an_open_volume MayEnd, Saves::File, None, |folder| {
        let options = SaveOptions::new().allow_open_volume();
        options.publish_file(&folder.join("saved"), write_content)?;
        Ok(())
    }
    save_with_a_reserved_name MayEnd, Saves::File, None, |folder| {
        SaveOptions::new().reserve_name().publish_file(&folder.join("saved"), write_content)?;
        Ok(())
    }
    save_staged_beside MayEnd, Saves::File, None, |folder| {
        SaveOptions::new().stage_beside().publish_file(&folder.join("saved"), write_content)?;
        Ok(())
    }
    save_new_folder MayEnd, Saves::Folder, None, |folder| {
        Ok(publish_new_folder(&folder.join("saved"), write_two)?)
    }
    save_reserved_file MayEnd, Saves::Reserved, None, |folder| {
        let mut file = SaveOptions::new().reserve_file(&folder.join("saved"))?;
        file.fill(write_content)?;
        Ok(())
    }
    save_trial_of_a_folder MayEnd, Saves::Nothing, None, |folder| {
        SaveOptions::new().try_folder(folder)?;
        Ok(())
    }
    make_folders MayEnd, Saves::Folders, None, |folder| {
        let made = SaveOptions::new().make_folders(&folder.join("saved/inner"))?;
        holds(made.len() == 2)
    }

    worker_start_and_call MayEnd, Saves::Nothing, None, |_f| {
        let mut worker = Worker::start(Options::new(), &[])?;
        let answer = worker.call(borrowed(), MARK)?;
        holds(is_mark(answer.as_bytes()))?;
        holds(worker.end())
    }

    control_a_plain_vector NO_MEMORY, Saves::Nothing, Some("mark left in memory"), |_f| {
        let mut plain = Vec::with_capacity(4 * MARK);
        for at in 0..4 * MARK { plain.push(mark(at)); }
        holds(plain.len() == 4 * MARK)
    }
    control_ends NO_MEMORY, Saves::Nothing, Some("ended the process"), |_f| {
        holds(vec![1_u8; 100].len() == 100)
    }
    control_panics NO_MEMORY, Saves::Nothing, Some("panicked"), |_f| {
        let mut plain = Vec::<u8>::new();
        plain.try_reserve(100).expect("room");
        Ok(())
    }
    control_hangs NO_MEMORY, Saves::Nothing, Some("did not end"), |_f| {
        while Vec::<u8>::new().try_reserve(100).is_err() || MADE.load(Relaxed) > 0 {
            std::thread::sleep(Duration::from_millis(5));
            if REFUSE_AT.load(Relaxed) == u64::MAX { break; }
        }
        Ok(())
    }
    control_another_answer NO_MEMORY, Saves::Nothing, Some("another answer"), |_f| {
        match Vec::<u8>::new().try_reserve(100) { Ok(()) => Ok(()), Err(_) => Err(SecretError::NotLocked.into()) }
    }
    control_writes_in_place MayEnd, Saves::File, Some("half written"), |folder| {
        let mut file = File::create(folder.join("saved"))?;
        file.write_all(&[0; 5000])?;
        holds(vec![1_u8; 100].len() == 100)?;
        file.set_len(0)?;
        write_content(&mut File::create(folder.join("saved"))?)?;
        Ok(())
    }
    control_loses_the_old_file MayEnd, Saves::OntoOld, Some("old file is lost"), |folder| {
        fs::remove_file(folder.join("saved"))?;
        Err(io::Error::from(io::ErrorKind::AlreadyExists).into())
    }
    control_an_untold_copy MayEnd, Saves::File, Some("nothing tells"), |folder| {
        let _ = File::create(folder.join(".staging-0123456789abcdef"))?;
        let mut plain = Vec::<u8>::new();
        plain.try_reserve(100).map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
        Err(io::Error::from(io::ErrorKind::Other).into())
    }
}

// ---------------------------------------------------------------------------------------------
// The child.

const CHILD: &str = "REFUSED_OPERATION";

/// A failed save in one word.
fn name_of(error: &PublishError) -> String {
    match error {
        PublishError::Taken(_) => "Taken".to_owned(),
        PublishError::Stopped => "Stopped".to_owned(),
        PublishError::Io(error) => format!("Io({:?})", error.kind()),
        PublishError::LeftCopy { cause, .. } => format!("LeftCopy/{}", name_of(cause)),
        PublishError::LeftStagingLink { .. } => "LeftStagingLink".to_owned(),
        PublishError::LeftReservation { cause, .. } => format!("LeftReservation/{}", name_of(cause)),
        _ => "another-error".to_owned(),
    }
}

fn child(asked: &str, folder: &Path) -> ExitCode {
    let mut parts = asked.split(':');
    let operation = parts.next().and_then(|name| OPERATIONS.iter().find(|one| one.name == name));
    let at = parts.next().and_then(|at| at.parse::<u64>().ok());
    let (Some(operation), Some(at)) = (operation, at) else {
        return ExitCode::from(2);
    };
    AND_AFTER.store(parts.next() == Some("after"), Relaxed);
    MADE.store(0, Relaxed);
    // A limit of 1 byte is Linux's own sign for "no dump, and no program that takes dumps either":
    // else each process that ends here would start the system's crash reporter.
    let none = libc::rlimit { rlim_cur: 1, rlim_max: 1 };
    // SAFETY: a call on a limit of this process, with a value that lives through it.
    unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) };
    REFUSE_AT.store(if at == 0 { u64::MAX } else { at }, Relaxed);
    let answer = (operation.run)(folder);
    REFUSE_AT.store(0, Relaxed);
    let made = MADE.load(Relaxed);
    let (beside, stack) = left_in_memory();
    let said = match &answer {
        Ok(()) => "fine".to_owned(),
        Err(Said::Secret(error)) => format!("{error:?}"),
        Err(Said::Io(error)) => format!("Io({:?}) {error:?}", error.kind()),
        Err(Said::Publish(error)) => format!("{} {error:?}", name_of(error)),
        Err(Said::Worker(WorkerError::Start(error))) => format!("Start({:?}) {error:?}", error.kind()),
        Err(Said::Worker(error)) => format!("{error:?}"),
        Err(Said::Nothing) => "nothing".to_owned(),
        Err(Said::Wrong(what)) => format!("WRONG {what}"),
    };
    println!("made {made}");
    println!("left {beside} {stack}");
    println!("said {}", said.replace('\n', " "));
    if operation.saves != Saves::Nothing || operation.name == "save_trial_of_a_folder" {
        println!("then {}", look(folder, operation.saves).others.join(" "));
        println!("cleanup {:?}", remove_left());
    }
    ExitCode::SUCCESS
}

// ---------------------------------------------------------------------------------------------
// The parent.

struct Look {
    /// What lies at the final name: `absent`, `whole`, `old`, or what is wrong with it.
    name: String,
    /// Everything else in the folder.
    others: Vec<String>,
    /// What gives another user a right.
    open: Vec<String>,
    /// The bytes written to what lies beside the name.
    bytes: u64,
}

fn whole(path: &Path) -> bool {
    fs::read(path).is_ok_and(|bytes| {
        bytes.len() == CONTENT && bytes.iter().enumerate().all(|(at, byte)| *byte == content(at))
    })
}

const OLD: &[u8] = b"the old file\n";

fn look(folder: &Path, saves: Saves) -> Look {
    let saved = folder.join("saved");
    let name = if fs::symlink_metadata(&saved).is_err() {
        "absent".to_owned()
    } else {
        let right = match saves {
            Saves::File | Saves::OntoOld | Saves::Reserved => whole(&saved),
            Saves::Folder => whole(&saved.join("first")) && whole(&saved.join("inner/second")),
            Saves::Folders => saved.join("inner").is_dir(),
            Saves::Nothing => false,
        };
        if right {
            "whole".to_owned()
        } else if fs::read(&saved).is_ok_and(|bytes| bytes == OLD) {
            "old".to_owned()
        } else if saves == Saves::Folders && fs::read_dir(&saved).is_ok_and(|mut all| all.next().is_none()) {
            "the first folder, empty".to_owned()
        } else {
            let length = fs::metadata(&saved).map_or(0, |of| of.len());
            format!("half written ({length} bytes)")
        }
    };
    let (mut others, mut open, mut bytes) = (Vec::new(), Vec::new(), 0);
    for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
        let path = entry.path();
        if entry.file_name() != "saved" {
            others.push(entry.file_name().to_string_lossy().into_owned());
            bytes += written(&path);
        }
        others_rights(&path, &mut open);
    }
    others.sort();
    Look { name, others, open, bytes }
}

/// The bytes in the file, or in all files below the folder.
fn written(path: &Path) -> u64 {
    match fs::symlink_metadata(path) {
        Ok(of) if of.is_dir() => {
            fs::read_dir(path).into_iter().flatten().flatten().map(|entry| written(&entry.path())).sum()
        }
        Ok(of) => of.len(),
        Err(_) => 0,
    }
}

/// Names what gives another user a right, at `path` and below it.
fn others_rights(path: &Path, open: &mut Vec<String>) {
    let Ok(of) = fs::symlink_metadata(path) else {
        return;
    };
    if of.permissions().mode() & 0o077 != 0 {
        open.push(path.file_name().unwrap_or_default().to_string_lossy().into_owned());
    }
    if of.is_dir() {
        for entry in fs::read_dir(path).into_iter().flatten().flatten() {
            others_rights(&entry.path(), open);
        }
    }
}

/// How one run ended, and the rules it broke.
struct Ending {
    how: String,
    broken: Vec<String>,
    /// What lies beside the name, and the bytes written to it.
    left: usize,
    bytes: u64,
    made: u64,
    stack: bool,
}

fn run(operation: &Operation, at: u64, mode: &str, base: &Path) -> io::Result<Ending> {
    let folder = base.join(format!("{}-{at}", operation.name));
    fs::create_dir(&folder)?;
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o700))?;
    if operation.saves == Saves::OntoOld {
        fs::write(folder.join("saved"), OLD)?;
    }
    let mut running = Command::new(std::env::current_exe()?)
        .env(CHILD, format!("{}:{at}:{mode}", operation.name))
        .arg(&folder)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let limit = Instant::now() + Duration::from_secs(if operation.control.is_some() { 2 } else { 20 });
    let status = loop {
        if let Some(status) = running.try_wait()? {
            break Some(status);
        }
        if Instant::now() > limit {
            running.kill()?;
            running.wait()?;
            break None;
        }
        std::thread::sleep(Duration::from_millis(1));
    };
    let (mut out, mut error) = (String::new(), String::new());
    if status.is_some() {
        running.stdout.take().map(|mut from| from.read_to_string(&mut out)).transpose()?;
        running.stderr.take().map(|mut from| from.read_to_string(&mut error)).transpose()?;
    }
    let kind = error.lines().find_map(|line| line.strip_prefix(TOLD)).unwrap_or("nothing").to_owned();
    let error: Vec<&str> = error.lines().filter(|line| !line.starts_with(TOLD)).collect();
    let error = error.join(" ");
    let line = |name: &str| {
        out.lines().find_map(|line| line.strip_prefix(name)).unwrap_or_default().trim().to_owned()
    };
    let (made, said, cleanup) = (line("made").parse().unwrap_or(0), line("said"), line("cleanup"));
    let left: Vec<usize> = line("left").split(' ').filter_map(|count| count.parse().ok()).collect();
    let mut broken = Vec::new();
    let returned = status.is_some_and(|status| status.code() == Some(0));
    let how = match status {
        None => {
            broken.push("did not end".to_owned());
            "did not end".to_owned()
        }
        Some(status) if returned => {
            let _ = status;
            // The first word: `fine`, an error's name, or for an I/O error its kind.
            said.split([' ', '{']).next().unwrap_or_default().to_owned()
        }
        Some(status) if status.code() == Some(101) => {
            broken.push(format!("panicked: {}", error.trim()));
            "panicked".to_owned()
        }
        Some(status) if status.signal() == Some(libc::SIGABRT) => {
            // Stated in the guide: pages that cannot be opened for a use end the process.
            let not_opened = kind == "mprotect" && operation.name.starts_with("closed_");
            if operation.promise != MayEnd && !not_opened {
                broken.push(format!("ended the process: {}", error.trim()));
            }
            if error.contains("memory allocation of") {
                "ended as Rust does".to_owned()
            } else if error.contains("failed to set up alternative stack") {
                // The standard library's own end, where a thread that it starts gets no memory for
                // the stack of its signal handler.
                "ended as Rust does at a thread's start".to_owned()
            } else if not_opened {
                "ended, the pages not opened".to_owned()
            } else {
                broken.push(format!("aborted for another reason: {}", error.trim()));
                "aborted".to_owned()
            }
        }
        Some(status) => {
            broken.push(format!("ended by {status}: {}", error.trim()));
            status.to_string()
        }
    };
    if left.first().is_some_and(|count| *count > 0) {
        broken.push(format!("mark left in memory, {} quarters of it", left[0]));
    }
    if said.starts_with("WRONG") {
        broken.push(said.clone());
    }
    if returned && at > 0 && said != "fine" && let Answers(words) = operation.promise
        && !words.iter().any(|word| said.contains(word))
        && !(kind == "mlock" && said.contains("NotLocked"))
    {
        broken.push(format!("another answer: {said}"));
    }
    let now = look(&folder, operation.saves);
    if operation.saves != Saves::Nothing {
        let old = operation.saves == Saves::OntoOld;
        let right = match (returned, said == "fine", old) {
            (_, _, true) => now.name == "old",
            (true, true, _) => now.name == "whole",
            (true, false, _) => now.name == "absent",
            // A save's name holds all or nothing. A reserved file may keep written bytes, as the
            // guide says, and of folders that are made one by one the first may stay alone.
            (false, ..) => {
                now.name == "absent"
                    || now.name == "whole"
                    || operation.saves == Saves::Reserved
                    || (operation.saves == Saves::Folders && now.name == "the first folder, empty")
            }
        };
        if !right {
            let what = if old && now.name == "absent" { "the old file is lost" } else { &now.name };
            broken.push(format!("at the name: {what}, after `{how}` ({said})"));
        }
    }
    if operation.control.is_none() && operation.saves != Saves::OntoOld {
        broken.extend(now.open.iter().map(|name| format!("others may open {name}")));
    }
    if returned {
        for other in line("then").split(' ').filter(|other| !other.is_empty()) {
            if !said.contains(other) && !cleanup.contains(other) && now.others.iter().any(|one| one == other) {
                broken.push(format!("nothing tells of {other}, which stays"));
            } else if !said.contains(other) {
                broken.push(format!("the answer `{said}` does not name {other}; the cleanup said {cleanup}"));
            }
        }
    }
    let ending = Ending {
        how: match (at, operation.saves) {
            (0, Saves::Nothing) => how,
            (0, _) => format!("{how}, {} at the name", now.name),
            (_, Saves::Nothing) => format!("{kind}: {how}"),
            _ => format!("{kind}: {how}, {} at the name", now.name),
        },
        broken,
        left: now.others.len(),
        bytes: now.bytes,
        made,
        stack: left.get(1).is_some_and(|count| *count > 0),
    };
    if ending.broken.is_empty() || operation.control.is_some() {
        fs::remove_dir_all(&folder)?;
    }
    Ok(ending)
}

fn main() -> ExitCode {
    // A worker is this same program, started again; it gives back what it was sent.
    if serve(MARK, |request| {
        let mut answer = Secret::with_capacity(request.len());
        let _ = answer.push(request);
        answer
    }) {
        return ExitCode::SUCCESS;
    }
    let given: Vec<String> = std::env::args().skip(1).collect();
    let Some(folder) = given.first().map(PathBuf::from) else {
        eprintln!("refused FOLDER once|after [OPERATION...]");
        return ExitCode::from(2);
    };
    if let Ok(asked) = std::env::var(CHILD) {
        return child(&asked, &folder);
    }
    let mode = given.get(1).map_or("once", String::as_str);
    let only = given.get(2..).unwrap_or_default();
    let (mut runs, mut broken, mut missed) = (0, Vec::new(), Vec::new());
    println!("Refused: {mode}\n");
    println!("| Operation | Requests | Without a refusal | What was refused, and how the runs ended | Ended with something beside the name | Rules broken |");
    println!("| --- | --- | --- | --- | --- | --- |");
    for operation in OPERATIONS {
        if !only.is_empty() && !only.iter().any(|name| name == operation.name) {
            continue;
        }
        // A panic takes memory for its message: with all of it refused there is none to be seen.
        if mode == "after" && operation.name == "control_panics" {
            continue;
        }
        let mut ends = BTreeMap::<String, u32>::new();
        let (mut rules, mut left, mut filled, mut stack) = (Vec::new(), 0, 0, 0);
        let first = match run(operation, 0, mode, &folder) {
            Ok(first) => first,
            Err(error) => {
                println!("cannot run {}: {error}", operation.name);
                return ExitCode::from(2);
            }
        };
        runs += 1;
        rules.extend(first.broken.iter().map(|rule| format!("not refused: {rule}")));
        for at in 1..=first.made {
            match run(operation, at, mode, &folder) {
                Ok(ending) => {
                    runs += 1;
                    if ending.how.contains(": ended") && ending.left > 0 {
                        left += 1;
                        filled += u32::from(ending.bytes > 0);
                    }
                    stack += u32::from(ending.stack);
                    rules.extend(ending.broken.iter().map(|rule| format!("request {at}, {}: {rule}", ending.how)));
                    *ends.entry(ending.how).or_default() += 1;
                }
                Err(error) => {
                    println!("cannot run {}: {error}", operation.name);
                    return ExitCode::from(2);
                }
            }
        }
        let ends: Vec<String> = ends.iter().map(|(how, count)| format!("{count} × {how}")).collect();
        let mut note = String::new();
        if stack > 0 {
            let _ = write!(note, "; the mark on the stack in {stack}");
        }
        println!(
            "| `{}` | {} | {} | {}{note} | {left}, {filled} with written bytes | {} |",
            operation.name,
            first.made,
            first.how,
            ends.join(", "),
            rules.len(),
        );
        match operation.control {
            Some(wanted) if !rules.iter().any(|rule| rule.contains(wanted)) => {
                missed.push(format!("{}: `{wanted}` not said, but {rules:?}", operation.name));
            }
            Some(_) => {}
            None => broken.extend(rules.into_iter().map(|rule| format!("{}: {rule}", operation.name))),
        }
    }
    println!("\n{runs} processes run.\n");
    println!("Rules broken by the library's operations: {}", broken.len());
    for rule in &broken {
        println!("- {rule}");
    }
    println!("\nControls that were not caught: {}", missed.len());
    for control in &missed {
        println!("- {control}");
    }
    if broken.is_empty() && missed.is_empty() { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}
