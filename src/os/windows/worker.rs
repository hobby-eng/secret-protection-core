// long: one launcher and one worker of the Windows pipe protocol, read best whole.
//! The worker process on Windows: started in an AppContainer without capabilities, and without
//! one handle of its parent's. The two talk through a named pipe that the worker opens by name.

use std::fs::File;
use std::io::{self, Read, Write};
use std::mem::size_of;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;
use std::sync::Arc;
use std::time::Duration;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Security::{PSID, SID_AND_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ, FILE_WRITE_DATA};
use windows_sys::core::{HRESULT, PCWSTR};

use super::Descriptor;
use super::census::{ProcessHandle, WorkerPipe};
use crate::worker::{PIPE_PREFIX, Until};

/// What a worker may do with its pipe: read it and write to it, and no more, such as making a
/// further instance of it.
const CLIENT_ACCESS: u32 = FILE_GENERIC_READ | FILE_WRITE_DATA;
/// The pipe's buffers, each way.
const PIPE_BUFFER: u32 = 64 << 10;
/// How long a worker keeps trying its pipe while another process holds it.
const PATIENCE: Duration = Duration::from_secs(1);
/// The variables of this process that a worker gets beside its own: without them Windows starts
/// no process in an AppContainer, whose own folder it then puts in the place of the last three.
/// Windows on ARM64 adds `PROCESSOR_ARCHITECTURE`, the processor's name, itself.
const SYSTEM_VARIABLES: [&str; 4] = ["SystemRoot", "LOCALAPPDATA", "TEMP", "TMP"];

/// The parent's end of a worker: its pipe, as one handle to write to and one to read from, and
/// the process.
pub(crate) struct WorkerProcess {
    to: Option<WorkerPipe>,
    from: Option<WorkerPipe>,
    /// Shared with the watchdog of a call, which needs no handle of its own.
    process: Arc<ProcessHandle>,
    id: u32,
    launch_nonce: u128,
}

impl WorkerProcess {
    /// Starts this program again in its own AppContainer: no capabilities, no console, no handle
    /// inherited, and an environment containing [`SYSTEM_VARIABLES`] and the worker variable with
    /// its options, pipe name and launch nonce. The program file must be readable by less
    /// privileged app containers (Program Files is), or Windows refuses to start it. No worker on
    /// the terminal here.
    pub(crate) fn start(
        setting: &str,
        terminal: bool,
        deadline: Option<std::time::Instant>,
    ) -> io::Result<Self> {
        use std::os::windows::ffi::OsStrExt;
        if terminal {
            return Err(io::ErrorKind::Unsupported.into());
        }
        // The profile, the pipe and CreateProcessW are calls that cannot be cut short: the deadline
        // is read before them, before the worker is created and runs, and in `accept` after.
        if passed(deadline) {
            return Err(late());
        }
        // A step that failed after the deadline counts as late, whatever its own error, which its
        // text keeps; the one place that turns errors so. Each step starts only in time.
        let late_once_passed = |error: io::Error| late_past(deadline, error);
        let in_time = || {
            if passed(deadline) {
                Err(late())
            } else {
                Ok(())
            }
        };
        let program = std::env::current_exe().map_err(late_once_passed)?;
        let path: Vec<u16> = program.as_os_str().encode_wide().chain([0]).collect();
        in_time()?;
        let name = container_name(&path);
        // Held until the worker's process exists: see [`Turn`].
        let turn = Turn::take(&name, deadline)?;
        #[cfg(test)]
        tests::after_the_turn();
        // A turn that came past the deadline starts nothing more.
        in_time()?;
        let container = Container::of(&name).map_err(late_once_passed)?;
        in_time()?;
        let (pipe, pipe_name) = listen(&container)
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("the worker's pipe was not made: {error}"),
                )
            })
            .map_err(late_once_passed)?;
        in_time()?;
        let launch_nonce = random_u128().map_err(late_once_passed)?;
        let (process, id) = container
            .start(
                &path,
                &format!("{setting},{pipe_name},{launch_nonce:032x}"),
                deadline,
            )
            .map_err(late_once_passed)?;
        drop(turn);
        let mut worker = Self {
            to: None,
            from: None,
            process: Arc::new(ProcessHandle::new(process)),
            id,
            launch_nonce,
        };
        let process: HANDLE = worker.process.as_raw_handle().cast();
        let accepted = accept(&pipe, process, id, deadline).and_then(|()| pipe.try_clone());
        match accepted.map_err(late_once_passed).and_then(|second| {
            if passed(deadline) {
                Err(late())
            } else {
                Ok(second)
            }
        }) {
            Ok(second) => {
                worker.to = Some(WorkerPipe::new(pipe));
                worker.from = Some(WorkerPipe::new(second));
                Ok(worker)
            }
            Err(error) => {
                drop(pipe);
                worker.finish(crate::os::GRACE);
                Err(error)
            }
        }
    }

    /// Runs `work` under one watchdog for the whole exchange, which ends the worker at the deadline
    /// or at a cancel, so that its reads and writes wait without one each.
    pub(crate) fn exchanging<'a, T>(
        &mut self,
        until: Until<'a>,
        work: impl FnOnce(&mut Self, Until<'a>) -> io::Result<T>,
    ) -> io::Result<T> {
        if until.unbounded() {
            return work(self, until);
        }
        let watched = Arc::clone(&self.process);
        within(&watched, until, || work(self, Until::default()))
    }

    /// Reads all of `buffer` from the worker; at the deadline, or at a cancel, ends the worker and
    /// fails with `TimedOut` or the cancel's error.
    pub(crate) fn read_exact_until(
        &mut self,
        buffer: &mut [u8],
        until: Until<'_>,
    ) -> io::Result<()> {
        let from = self.from.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
        within(&self.process, until, || from.read_exact(buffer))
    }

    /// Writes all of `data` to the worker, ended early as [`Self::read_exact_until`] is.
    pub(crate) fn write_all_until(&mut self, data: &[u8], until: Until<'_>) -> io::Result<()> {
        let to = self.to.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
        within(&self.process, until, || {
            to.write_all(data)?;
            to.flush()
        })
    }

    /// [`Self::observe_threads_now`], ended early as [`Self::read_exact_until`] is.
    pub(crate) fn observe_threads(&mut self, until: Until<'_>) -> io::Result<()> {
        let watched = Arc::clone(&self.process);
        within(&watched, until, || self.observe_threads_now())
    }

    /// The pipe client has already been matched to this worker's PID. Keep its exact
    /// process object live throughout each kernel inventory before sending the roster.
    fn observe_threads_now(&mut self) -> io::Result<()> {
        use super::threads::{Phase, inventory};
        use windows_sys::Win32::Foundation::WAIT_TIMEOUT;
        use windows_sys::Win32::System::Threading::WaitForSingleObject;
        let process = self.process.as_raw_handle().cast();
        let running = || {
            // SAFETY: the parent owns this process handle with synchronization rights.
            if unsafe { WaitForSingleObject(process, 0) } == WAIT_TIMEOUT {
                Ok(())
            } else {
                Err(io::Error::from(io::ErrorKind::BrokenPipe))
            }
        };
        let from = self.from.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
        let to = self.to.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
        running()?;
        to.write_all(&self.launch_nonce.to_le_bytes())?;
        for phase in [Phase::Access, Phase::Integrity] {
            let mut request = [0; 4];
            from.read_exact(&mut request)?;
            if request != phase.tag() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            running()?;
            let ids = inventory(self.id, None).unwrap_or_default();
            running()?;
            let mut reply = Vec::with_capacity(4 + 4 * ids.len());
            reply.extend_from_slice(&(ids.len() as u32).to_le_bytes());
            for id in ids {
                reply.extend_from_slice(&id.to_le_bytes());
            }
            to.write_all(&reply)?;
        }
        Ok(())
    }

    /// The handles of the pipes still open and of the process, sorted.
    pub(crate) fn channels(&self) -> Vec<i32> {
        let mut held: Vec<i32> = [&self.to, &self.from]
            .into_iter()
            .flatten()
            .map(WorkerPipe::number)
            .chain([self.process.as_raw_handle().addr()])
            .map(|handle| i32::try_from(handle).unwrap_or(i32::MAX))
            .collect();
        held.sort_unstable();
        held
    }

    /// Closes both pipes: a worker that waits to read ends, and so does one that waits to write.
    pub(crate) fn close(&mut self) {
        self.to = None;
        self.from = None;
    }

    /// Closes both pipes and waits for the worker; one still running after `grace` is ended and
    /// given as long again. Returns whether the worker ended. A grace longer than
    /// 4,294,967,294 ms (about 49.7 days) is rounded up to `INFINITE` and waits without end.
    pub(crate) fn finish(&mut self, grace: Duration) -> bool {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
        use windows_sys::Win32::System::Threading::{TerminateProcess, WaitForSingleObject};
        self.close();
        let process = self.process.as_raw_handle().cast();
        // Rounded up, so that no wait ends before it.
        let grace = u32::try_from(grace.as_nanos().div_ceil(1_000_000)).unwrap_or(u32::MAX);
        // SAFETY: waits on, and if need be ends, the process whose handle this value owns. A
        // worker that ended between the wait and the termination refuses it: the second wait
        // decides.
        unsafe {
            WaitForSingleObject(process, grace) == WAIT_OBJECT_0 || {
                TerminateProcess(process, 1);
                WaitForSingleObject(process, grace) == WAIT_OBJECT_0
            }
        }
    }
}

/// Runs `work`; a watchdog ends the worker if `work` has not returned by the deadline, or when a
/// cancel comes, which it looks for every [`crate::worker::CANCEL_LOOK`], so that a pipe call
/// waiting on the worker fails, and the result is `TimedOut` or the cancel's error. One state
/// decides between the work and the watchdog: the work marks it done, or the watchdog marks why it
/// fired before it ends the worker, so a worker whose work ended in time is never ended for being
/// late. The clock decides after: work that returns at the deadline or past it is late, whatever
/// the state says, as on Unix; a cancel the watchdog marked counts where the work, which the
/// worker's end breaks, returned before the deadline.
fn within<T>(
    process: &OwnedHandle,
    until: Until<'_>,
    work: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    use std::sync::atomic::{AtomicU8, Ordering};
    use std::sync::mpsc::{RecvTimeoutError, channel};
    use windows_sys::Win32::System::Threading::TerminateProcess;
    const RUNNING: u8 = 0;
    const DONE: u8 = 1;
    const LATE: u8 = 2;
    const CANCELLED: u8 = 3;
    if until.unbounded() {
        return work();
    }
    let end = || {
        // SAFETY: ends the worker through a handle the caller owns, with that right.
        unsafe { TerminateProcess(process.as_raw_handle().cast(), 1) };
    };
    if passed(until.deadline) {
        end();
        return Err(late());
    }
    if until.cancelled() {
        end();
        return Err(crate::worker::cancelled());
    }
    let state = AtomicU8::new(RUNNING);
    let late_now = |error| late_past(until.deadline, error);
    let (done, waiting) = channel::<()>();
    let (result, finished) = std::thread::scope(|scope| {
        let (state, end) = (&state, &end);
        let watchdog = std::thread::Builder::new()
            .name("worker-deadline".into())
            .spawn_scoped(scope, move || {
                // Woken when the work ends; else at the deadline, or to look for a cancel.
                let fired = loop {
                    let wait = until.next_look(std::time::Instant::now());
                    let woken = match wait {
                        Some(wait) => waiting.recv_timeout(wait),
                        None => waiting.recv().map_err(|_| RecvTimeoutError::Disconnected),
                    };
                    if woken != Err(RecvTimeoutError::Timeout) {
                        return;
                    }
                    if passed(until.deadline) {
                        break LATE;
                    }
                    if until.cancelled() {
                        break CANCELLED;
                    }
                };
                if state
                    .compare_exchange(RUNNING, fired, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    end();
                }
            })
            .map_err(late_now)?;
        let result = work();
        // Marked before the watchdog is woken: once done, it ends nothing.
        let _ = state.compare_exchange(RUNNING, DONE, Ordering::AcqRel, Ordering::Acquire);
        let finished = std::time::Instant::now();
        drop(done);
        let _ = watchdog.join();
        Ok::<_, io::Error>((result, finished))
    })?;
    // The clock decides as well: work that ended past the deadline failed, even before the
    // watchdog ran.
    let late_by_clock = until.late_at(finished);
    match state.load(Ordering::Acquire) {
        LATE => Err(late()),
        _ if late_by_clock => {
            end();
            Err(late())
        }
        CANCELLED => Err(crate::worker::cancelled()),
        _ => result,
    }
}

/// `error`, as `TimedOut` keeping its text where `deadline` has passed: the one mapping of a
/// failure past the deadline, of the start, the startup report and its watchdog alike.
fn late_past(deadline: Option<std::time::Instant>, error: io::Error) -> io::Error {
    if passed(deadline) && error.kind() != io::ErrorKind::TimedOut {
        io::Error::new(io::ErrorKind::TimedOut, format!("{}: {error}", late()))
    } else {
        error
    }
}

/// Ends the suspended worker `process`, which never ran, after `error` stopped its start, and
/// waits up to 2 seconds for it to be gone, whatever the request to end it answered, as a worker
/// already gone refuses it: the error says so where its end cannot be confirmed. The one cleanup
/// of a start that failed.
fn ended_before_it_ran(process: &OwnedHandle, error: io::Error) -> io::Error {
    use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
    use windows_sys::Win32::System::Threading::{TerminateProcess, WaitForSingleObject};
    // SAFETY: a handle of the worker this call made, its creation handle or the limited one,
    // both with the rights to end it and wait for it, which the caller owns.
    let ended = unsafe {
        TerminateProcess(process.as_raw_handle(), 1);
        WaitForSingleObject(process.as_raw_handle(), 2000) == WAIT_OBJECT_0
    };
    if ended {
        error
    } else {
        io::Error::new(
            error.kind(),
            format!("{error}; the worker, which never ran, was not confirmed ended"),
        )
    }
}

/// Whether `deadline` has passed.
fn passed(deadline: Option<std::time::Instant>) -> bool {
    deadline.is_some_and(|deadline| std::time::Instant::now() >= deadline)
}

/// The error of a deadline that passed.
fn late() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "the worker did not answer in time")
}

// The system's generator, as std takes it, from bcryptprimitives.dll: a KnownDLL, which Windows
// loads only from System32. bcrypt.dll is none on Windows Server 2025, so a file of that name
// beside the program would load in its place.
#[cfg_attr(
    target_arch = "x86",
    link(
        name = "bcryptprimitives.dll",
        kind = "raw-dylib",
        modifiers = "+verbatim",
        import_name_type = "undecorated"
    )
)]
#[cfg_attr(
    not(target_arch = "x86"),
    link(
        name = "bcryptprimitives.dll",
        kind = "raw-dylib",
        modifiers = "+verbatim"
    )
)]
unsafe extern "system" {
    /// Fills `length` bytes at `data` with random bytes.
    fn ProcessPrng(data: *mut u8, length: usize) -> windows_sys::core::BOOL;
}

/// Generate independent values for the public pipe name and the private startup handshake.
fn random_u128() -> io::Result<u128> {
    let mut random = [0_u8; 16];
    // SAFETY: the call fills the sixteen bytes it is given.
    let filled = unsafe { ProcessPrng(random.as_mut_ptr(), random.len()) } != 0;
    if !filled {
        return Err(io::Error::other(
            "Windows could not generate worker startup randomness",
        ));
    }
    Ok(u128::from_le_bytes(random))
}

/// Makes the pipe of one worker and returns it with its name. Its access list takes this user,
/// in `container` or in none: Windows gives an app container what the user's entry and the
/// container's both give. It has one instance, so one process holds it at a time, and none
/// inherits it.
fn listen(container: &Container) -> io::Result<(OwnedHandle, String)> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        CreateNamedPipeW, PIPE_NOWAIT, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE,
    };
    // The parent's number first, so that a program that looks at the pipes, as a test of this
    // crate does, can tell its own before it opens one; then 128 random bits.
    let name = format!(
        "{PIPE_PREFIX}{:08x}.{:032x}",
        std::process::id(),
        random_u128()?
    );
    // The user and the container may read and write; the owner's own rights end at reading
    // this list; the low label lets a process of low integrity write.
    let access = format!(
        "D:P(A;;{CLIENT_ACCESS:#x};;;{})(A;;{CLIENT_ACCESS:#x};;;{})(A;;RC;;;OW)S:(ML;;NW;;;LW)",
        user()?,
        sid_text(container.sid)?
    );
    let access: Vec<u16> = access.encode_utf16().chain([0]).collect();
    let descriptor = Descriptor::of(access.as_ptr())?;
    let attributes = descriptor.attributes();
    let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
    // SAFETY: the name is NUL-terminated and the attributes live for the call, which returns a
    // new handle or INVALID_HANDLE_VALUE. A name that is taken is refused: one instance only.
    let pipe = unsafe {
        CreateNamedPipeW(
            wide.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            PIPE_BUFFER,
            PIPE_BUFFER,
            0,
            &attributes,
        )
    };
    let error = io::Error::last_os_error();
    drop(descriptor);
    if pipe == INVALID_HANDLE_VALUE {
        return Err(error);
    }
    // SAFETY: the handle was just made and nothing else owns it.
    Ok((unsafe { OwnedHandle::from_raw_handle(pipe.cast()) }, name))
}

/// Waits for the worker to open `pipe` and takes no one else: the process at the other end must
/// be number `id`. Another process that opens it first is put off, and the pipe listens again.
/// An error when the worker ends first or `deadline` passes. From then on the pipe waits for
/// reads and writes.
fn accept(
    pipe: &OwnedHandle,
    process: HANDLE,
    id: u32,
    deadline: Option<std::time::Instant>,
) -> io::Result<()> {
    use windows_sys::Win32::Foundation::{
        ERROR_NO_DATA, ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING, GetLastError, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, DisconnectNamedPipe, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE,
        PIPE_WAIT, SetNamedPipeHandleState,
    };
    use windows_sys::Win32::System::Threading::WaitForSingleObject;
    let pipe: HANDLE = pipe.as_raw_handle().cast();
    loop {
        // Checked on every turn, also after another process was put off: one that keeps taking
        // the pipe holds the start no longer than the deadline or the worker's life. The time
        // comes first: a worker that ended past the deadline is a late start.
        if passed(deadline) {
            return Err(late());
        }
        // SAFETY: asks, without waiting, whether the worker has ended.
        if unsafe { WaitForSingleObject(process, 0) } == WAIT_OBJECT_0 {
            return Err(io::Error::other("the worker did not open its pipe"));
        }
        // SAFETY: the pipe does not wait, so the call returns at once; the error is its own.
        // Such a pipe answers yes only to say that it listens again after a client was put off.
        let (listens, error) =
            unsafe { (ConnectNamedPipe(pipe, ptr::null_mut()) != 0, GetLastError()) };
        if !listens && (error == ERROR_PIPE_CONNECTED || error == ERROR_NO_DATA) {
            let mut client = 0;
            // SAFETY: the call writes the number of the process at the other end.
            let known = unsafe { GetNamedPipeClientProcessId(pipe, &mut client) } != 0;
            if known && client == id {
                break;
            }
            // Another process took the pipe, or took it and left: it is put off, and the pipe
            // listens for the worker again. Nothing was written to it.
            // SAFETY: ends the connection of this instance, which this process owns.
            if unsafe { DisconnectNamedPipe(pipe) } == 0 {
                return Err(pipe_error("put off another process"));
            }
            continue;
        }
        if !(listens || error == ERROR_PIPE_LISTENING) {
            return Err(io::Error::other("the worker did not open its pipe"));
        }
        std::thread::sleep(crate::os::STEP);
    }
    let waits = PIPE_READMODE_BYTE | PIPE_WAIT;
    // SAFETY: the call reads one mode word, which lives for the call.
    if unsafe { SetNamedPipeHandleState(pipe, &waits, ptr::null(), ptr::null()) } == 0 {
        return Err(pipe_error("wait for reads and writes"));
    }
    Ok(())
}

/// `error`, of its kind, with the `step` of the start that failed before its words.
fn named(step: &str, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{step}: {error}"))
}

/// The last error of the system, as the worker's pipe failed to `act`.
fn pipe_error(act: &str) -> io::Error {
    let error = io::Error::last_os_error();
    io::Error::new(
        error.kind(),
        format!("the worker's pipe did not {act}: {error}"),
    )
}

/// The SID of the user this process runs as, as text.
pub(super) fn user() -> io::Result<String> {
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut token = ptr::null_mut();
    // SAFETY: opens the token of this process for reading; closed below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // TOKEN_USER and the SID it points to: well within 128 bytes, in words aligned for the
    // pointer.
    let mut buffer = [0_u64; 16];
    let mut length = 0;
    // SAFETY: the call writes at most the buffer's length into it, and the length it needed.
    let read = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size_of::<[u64; 16]>() as u32,
            &mut length,
        )
    } != 0;
    let error = io::Error::last_os_error();
    // SAFETY: closes the token opened above, once.
    unsafe { CloseHandle(token) };
    if !read {
        return Err(error);
    }
    // SAFETY: the call filled the buffer with a TOKEN_USER whose SID lies inside it.
    sid_text(unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid })
}

/// A SID as the text an access list names it by.
pub(super) fn sid_text(sid: PSID) -> io::Result<String> {
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    let mut text: *mut u16 = ptr::null_mut();
    // SAFETY: the SID is valid; the call allocates a NUL-terminated string, freed below.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the string ends with a NUL and lives until it is freed, once, after its last use.
    unsafe {
        let length = (0..).take_while(|&at| *text.add(at) != 0).count();
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
        LocalFree(text.cast());
        Ok(sid)
    }
}

/// CreateAppContainerProfile of userenv.dll, as userenv.h declares it.
type CreateContainerProfile = unsafe extern "system" fn(
    PCWSTR,
    PCWSTR,
    PCWSTR,
    *const SID_AND_ATTRIBUTES,
    u32,
    *mut PSID,
) -> HRESULT;
/// DeriveAppContainerSidFromAppContainerName of userenv.dll, as userenv.h declares it.
type DeriveSid = unsafe extern "system" fn(PCWSTR, *mut PSID) -> HRESULT;

/// userenv.dll's two AppContainer calls, from System32 only, kept once found; a failure is tried
/// again at the next start. As imports they would be looked for beside the program first:
/// userenv.dll is no KnownDLL.
fn app_container_calls() -> io::Result<(CreateContainerProfile, DeriveSid)> {
    use std::sync::OnceLock;
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    };
    use windows_sys::core::w;
    static CALLS: OnceLock<(CreateContainerProfile, DeriveSid)> = OnceLock::new();
    if let Some(calls) = CALLS.get() {
        return Ok(*calls);
    }
    // SAFETY: the name ends with a NUL. The module is never freed, so its calls stay valid.
    let module = unsafe {
        LoadLibraryExW(
            w!("userenv.dll"),
            ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if module.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the names end with a NUL; each address is the call of that name, whose signature the
    // types above repeat.
    let create = unsafe { GetProcAddress(module, c"CreateAppContainerProfile".as_ptr().cast()) }
        .ok_or_else(io::Error::last_os_error)?;
    // SAFETY: as above.
    let derive = unsafe {
        GetProcAddress(
            module,
            c"DeriveAppContainerSidFromAppContainerName".as_ptr().cast(),
        )
    }
    .ok_or_else(io::Error::last_os_error)?;
    // SAFETY: function pointers of the signatures the calls have, as above.
    let calls = unsafe {
        (
            std::mem::transmute::<unsafe extern "system" fn() -> isize, CreateContainerProfile>(
                create,
            ),
            std::mem::transmute::<unsafe extern "system" fn() -> isize, DeriveSid>(derive),
        )
    };
    Ok(*CALLS.get_or_init(|| calls))
}

/// HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS): CreateAppContainerProfile's answer for a profile
/// that an earlier start made.
const PROFILE_EXISTS: HRESULT = 0x8007_00B7_u32.cast_signed();

/// The name of the AppContainer of the program at `path` (NUL-terminated UTF-16): one per program,
/// after the FNV-1a digest of its path.
fn container_name(path: &[u16]) -> String {
    let digest = path.iter().fold(0xcbf2_9ce4_8422_2325_u64, |hash, &unit| {
        (hash ^ u64::from(unit)).wrapping_mul(0x0100_0000_01b3)
    });
    format!("secret-protection-core.{digest:016x}")
}

/// An HRESULT as its number and, for a Win32 error, its words.
fn hresult_text(result: HRESULT) -> String {
    let bits = result.cast_unsigned();
    match i32::try_from(bits & 0xFFFF) {
        Ok(code) if bits & 0xFFFF_0000 == 0x8007_0000 => {
            format!("{bits:#010x}, {}", io::Error::from_raw_os_error(code))
        }
        _ => format!("{bits:#010x}"),
    }
}

/// How long a start waits for its [`Turn`] before it goes on without one: far longer than a start
/// holds it, the time to make a process.
const TURN_PATIENCE: Duration = Duration::from_secs(10);

/// A start's turn at its program's AppContainer profile and process creation: a mutex of the
/// user's session named after the container, so that its profile calls in the session do not
/// overlap (docs/TECHNICAL.md, "Launch and peer checks"). Without a turn in time, or with an
/// unusable mutex, the start goes on without one. It stays on the thread that took it, which alone
/// can release it.
struct Turn(Option<OwnedHandle>, std::marker::PhantomData<*const ()>);

impl Turn {
    /// Waits for the turn of the container `name`; an error only when `deadline` ends the wait
    /// first.
    fn take(name: &str, deadline: Option<std::time::Instant>) -> io::Result<Self> {
        use windows_sys::Win32::Foundation::{WAIT_ABANDONED, WAIT_OBJECT_0, WAIT_TIMEOUT};
        use windows_sys::Win32::System::Threading::{
            CreateMutexExW, MUTEX_MODIFY_STATE, SYNCHRONIZATION_SYNCHRONIZE, WaitForSingleObject,
        };
        let without = || Self(None, std::marker::PhantomData);
        let wide: Vec<u16> = format!("Local\\{name}").encode_utf16().chain([0]).collect();
        // SAFETY: the name ends with a NUL; a new mutex gets the default access list and is not
        // owned when made. The handle has only the rights to wait and release, which a mutex of
        // a higher integrity level gives too. The call returns a new handle, or null.
        let mutex = unsafe {
            CreateMutexExW(
                ptr::null(),
                wide.as_ptr(),
                0,
                SYNCHRONIZATION_SYNCHRONIZE | MUTEX_MODIFY_STATE,
            )
        };
        if mutex.is_null() {
            return Ok(without());
        }
        // SAFETY: the handle was just made and nothing else owns it.
        let mutex = unsafe { OwnedHandle::from_raw_handle(mutex.cast()) };
        let left =
            deadline.map(|deadline| deadline.saturating_duration_since(std::time::Instant::now()));
        let deadline_first = left.is_some_and(|left| left < TURN_PATIENCE);
        let wait = left.map_or(TURN_PATIENCE, |left| left.min(TURN_PATIENCE));
        // Rounded up, as a wait may end a tick early; below INFINITE, which it is far from.
        let wait = u32::try_from(wait.as_nanos().div_ceil(1_000_000)).unwrap_or(u32::MAX - 1);
        // SAFETY: waits on the mutex whose handle this call owns. An abandoned mutex is owned too:
        // the start that held it ended, and this one makes the profile again or finds it.
        match unsafe { WaitForSingleObject(mutex.as_raw_handle(), wait) } {
            WAIT_OBJECT_0 | WAIT_ABANDONED => Ok(Self(Some(mutex), std::marker::PhantomData)),
            WAIT_TIMEOUT if deadline_first => Err(late()),
            _ => Ok(without()),
        }
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        if let Some(mutex) = &self.0 {
            // SAFETY: releases, on the thread that took it, the mutex this value holds, once.
            unsafe { windows_sys::Win32::System::Threading::ReleaseMutex(mutex.as_raw_handle()) };
        }
    }
}

/// The SID of the program's AppContainer, freed when dropped, and whether this start made its
/// profile: the start's errors name it.
struct Container {
    sid: PSID,
    made: bool,
    /// What Windows answered the creation call, for a test: only `S_OK` shows the profile made
    /// here.
    #[cfg(test)]
    answer: HRESULT,
}

impl Container {
    /// The AppContainer named `name`, made at the program's first start. Called in the start's
    /// [`Turn`].
    fn of(name: &str) -> io::Result<Self> {
        #[cfg(test)]
        tests::profile_called();
        let (create_profile, derive_sid) = app_container_calls()
            .map_err(|error| named("Windows gave no AppContainer calls", error))?;
        Self::through(name, create_profile, derive_sid)
    }

    /// [`Container::of`] through the two calls given, Windows' own or a test's.
    fn through(
        name: &str,
        create_profile: CreateContainerProfile,
        derive_sid: DeriveSid,
    ) -> io::Result<Self> {
        let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
        let mut sid = ptr::null_mut();
        // SAFETY: the names are NUL-terminated; the call writes the container's SID into `sid`,
        // which `Container` frees. A profile made by an earlier start answers PROFILE_EXISTS.
        let profile = unsafe {
            create_profile(
                name.as_ptr(),
                name.as_ptr(),
                name.as_ptr(),
                ptr::null(),
                0,
                &mut sid,
            )
        };
        if profile >= 0 {
            return Ok(Self {
                sid,
                made: true,
                #[cfg(test)]
                answer: profile,
            });
        }
        if profile != PROFILE_EXISTS {
            return Err(io::Error::other(format!(
                "Windows made no AppContainer profile for the worker: {}",
                hresult_text(profile)
            )));
        }
        // SAFETY: as above, for the profile that exists.
        let derived = unsafe { derive_sid(name.as_ptr(), &mut sid) };
        if derived >= 0 {
            Ok(Self {
                sid,
                made: false,
                #[cfg(test)]
                answer: profile,
            })
        } else {
            Err(io::Error::other(format!(
                "Windows gave no SID of the worker's AppContainer: {}",
                hresult_text(derived)
            )))
        }
    }

    /// What became of the profile, for an error of the start.
    fn profile(&self) -> &'static str {
        if self.made {
            "its AppContainer profile made by this start"
        } else {
            "its AppContainer profile there before"
        }
    }

    /// Starts the program at `path` in this AppContainer, without capabilities, without one
    /// handle of this process's and without standard streams, with the worker's variable and
    /// [`SYSTEM_VARIABLES`] as its environment. Returns the process and its number. It starts
    /// suspended and runs only once its token's default list is the start-up list, its handle is
    /// the limited one, the creation handle closed, and the deadline has not passed; otherwise it
    /// is ended, never having run. The handle of its first thread is closed as it starts.
    fn start(
        &self,
        path: &[u16],
        setting: &str,
        deadline: Option<std::time::Instant>,
    ) -> io::Result<(OwnedHandle, u32)> {
        use windows_sys::Win32::System::Threading::{CREATE_SUSPENDED, ResumeThread};
        if passed(deadline) {
            return Err(late());
        }
        // A failure past the deadline is turned late by the caller, its text kept.
        let (process, thread, id) = self.create(path, setting, CREATE_SUSPENDED, deadline)?;
        let not_readied = |handle: &OwnedHandle, error: io::Error| {
            ended_before_it_ran(
                handle,
                io::Error::new(
                    error.kind(),
                    format!("the worker, made suspended, was not readied: {error}"),
                ),
            )
        };
        let limited = match self
            .give_start_up_list(&process)
            .and_then(|()| limited_process(&process))
        {
            Ok(limited) => limited,
            Err(error) => return Err(not_readied(&process, error)),
        };
        // The creation handle, with every right, is closed before the worker runs: from here
        // on the parent holds only the limited one, which waits for the worker and ends it.
        drop(process);
        if passed(deadline) {
            return Err(not_readied(&limited, late()));
        }
        // SAFETY: the first thread of the suspended worker, whose handle this call owns.
        let resumed = unsafe { ResumeThread(thread.as_raw_handle()) } != u32::MAX;
        let resume_error = io::Error::last_os_error();
        // The thread's handle, with every right too, goes as the worker starts.
        drop(thread);
        if resumed {
            Ok((limited, id))
        } else {
            Err(not_readied(&limited, resume_error))
        }
    }

    /// Gives the token of the suspended worker `process` the start-up list as its default list,
    /// and checks that it reads back so.
    fn give_start_up_list(&self, process: &OwnedHandle) -> io::Result<()> {
        use windows_sys::Win32::Security::{TOKEN_ADJUST_DEFAULT, TOKEN_QUERY};
        use windows_sys::Win32::System::Threading::OpenProcessToken;
        let access = super::start_up_access(&sid_text(self.sid)?);
        let mut token = ptr::null_mut();
        // SAFETY: the worker's full process handle, which the caller owns; the call writes the
        // token's handle, closed below.
        let opened = unsafe {
            OpenProcessToken(
                process.as_raw_handle(),
                TOKEN_ADJUST_DEFAULT | TOKEN_QUERY,
                &mut token,
            )
        } != 0;
        if !opened {
            return Err(io::Error::last_os_error());
        }
        let set = super::restrict_default(token, access.as_ptr());
        // SAFETY: closes the token's handle opened above, once.
        unsafe { CloseHandle(token) };
        if set {
            Ok(())
        } else {
            Err(io::Error::other(
                "the worker's token did not take its start-up access list",
            ))
        }
    }

    /// Makes the worker's process with `flags` beside the launcher's own. The process and its
    /// first thread get, from their creation, the access lists the worker later sets on itself:
    /// no other process of the user can open them in between and keep that handle.
    fn create(
        &self,
        path: &[u16],
        setting: &str,
        flags: u32,
        deadline: Option<std::time::Instant>,
    ) -> io::Result<(OwnedHandle, OwnedHandle, u32)> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::System::Threading::{
            CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DETACHED_PROCESS,
            EXTENDED_STARTUPINFO_PRESENT, PROCESS_INFORMATION, STARTUPINFOEXW,
        };
        let made = |returns: bool| -> io::Result<_> {
            Ok((
                Attributes::new(self.sid, returns)?,
                Descriptor::of(super::PROCESS_ACCESS)?,
                Descriptor::of(super::THREAD_ACCESS)?,
            ))
        };
        let own = (crate::worker::WORKER, std::ffi::OsString::from(setting));
        let kept = SYSTEM_VARIABLES.map(|name| Some((name, std::env::var_os(name)?)));
        let mut variables: Vec<_> = kept.into_iter().flatten().chain([own]).collect();
        // Windows wants the block sorted by name, whatever the case of the letters.
        variables.sort_by_key(|(name, _)| name.to_ascii_uppercase());
        let mut environment: Vec<u16> = Vec::new();
        for (name, value) in &variables {
            environment.extend(name.encode_utf16().chain([u16::from(b'=')]));
            environment.extend(value.encode_wide().chain([0]));
        }
        environment.push(0);
        let mut information = PROCESS_INFORMATION::default();
        // A Windows that knows no second word of the policy refuses it, before 1703 already as
        // the attributes are made, later as the start: the start is made again without it. Only
        // such a refusal does that, as a wrong length, a parameter or a request not supported;
        // another error ends the start, which a retry would make without the word for no cause.
        const REFUSED_WORD: [i32; 3] = [24, 50, 87];
        let refuses_word = |error: &io::Error| {
            error
                .raw_os_error()
                .is_some_and(|code| REFUSED_WORD.contains(&code))
        };
        let mut returns = RETURNS_MITIGATION != 0;
        let started = loop {
            let (attributes, process_list, thread_list) = match made(returns) {
                Ok(made) => made,
                Err(error) if returns && refuses_word(&error) => {
                    returns = false;
                    continue;
                }
                Err(error) => {
                    return Err(named(
                        "the worker's process attributes were not made",
                        error,
                    ));
                }
            };
            let (process_attributes, thread_attributes) =
                (process_list.attributes(), thread_list.attributes());
            let mut startup = STARTUPINFOEXW::default();
            startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
            startup.lpAttributeList = attributes.list;
            let mut command: Vec<u16> = [u16::from(b'"')]
                .into_iter()
                .chain(path[..path.len() - 1].iter().copied())
                .chain([u16::from(b'"'), 0])
                .collect();
            // The last look at the deadline before the process exists.
            if passed(deadline) {
                return Err(late());
            }
            // SAFETY: every pointer is valid for the call: the NUL-terminated path, the command
            // line, which the call may change, the two security attributes, the environment block
            // ending in two NULs, and the startup information with its attribute list. No handle
            // is inherited.
            let started = unsafe {
                CreateProcessW(
                    path.as_ptr(),
                    command.as_mut_ptr(),
                    &process_attributes,
                    &thread_attributes,
                    0,
                    EXTENDED_STARTUPINFO_PRESENT
                        | CREATE_UNICODE_ENVIRONMENT
                        | DETACHED_PROCESS
                        | flags,
                    environment.as_mut_ptr().cast(),
                    ptr::null(),
                    &startup.StartupInfo,
                    &mut information,
                )
            } != 0;
            let refused = io::Error::last_os_error();
            if !started && returns && refuses_word(&refused) {
                returns = false;
                continue;
            }
            break started.then_some(()).ok_or(refused);
        };
        if let Err(error) = started {
            return Err(io::Error::new(
                error.kind(),
                format!(
                    "Windows made no process for the worker, {}: {error}",
                    self.profile()
                ),
            ));
        }
        // SAFETY: CreateProcess returned two handles that nothing else owns.
        let (process, thread) = unsafe {
            (
                OwnedHandle::from_raw_handle(information.hProcess.cast()),
                OwnedHandle::from_raw_handle(information.hThread.cast()),
            )
        };
        Ok((process, thread, information.dwProcessId))
    }
}

/// Retain only the rights used to wait for and terminate the worker; a failure leaves the worker
/// to the start's cleanup ([`ended_before_it_ran`]).
fn limited_process(process: &OwnedHandle) -> io::Result<OwnedHandle> {
    use windows_sys::Win32::Foundation::DuplicateHandle;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };
    let mut limited = ptr::null_mut();
    // SAFETY: both process pseudo handles name the caller. The source is owned throughout;
    // the new handle is noninheritable, with the explicit access mask.
    unsafe {
        let caller = GetCurrentProcess();
        if DuplicateHandle(
            caller,
            process.as_raw_handle().cast(),
            caller,
            &mut limited,
            PROCESS_SYNCHRONIZE | PROCESS_TERMINATE,
            0,
            0,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedHandle::from_raw_handle(limited.cast()))
    }
}

impl Drop for Container {
    fn drop(&mut self) {
        // SAFETY: frees the SID the profile call allocated, once.
        unsafe { windows_sys::Win32::Security::FreeSid(self.sid) };
    }
}

/// The attribute list of a worker's start, deleted when dropped, which happens only for a list
/// that was initialized. The worker gets its AppContainer, of the less privileged kind, without
/// ALL APPLICATION PACKAGES, and from its creation the mitigation policies it would otherwise set
/// on itself after its start-up code: no child process, no extension points, no unknown image.
/// Its job it still makes itself, as the isolation of any process does, which reads the job's
/// limits back.
struct Attributes {
    list: windows_sys::Win32::System::Threading::LPPROC_THREAD_ATTRIBUTE_LIST,
    _memory: Vec<u64>,
    _values: Box<Values>,
}

/// What the attributes point to, which lives as long as the list.
struct Values {
    capabilities: windows_sys::Win32::Security::SECURITY_CAPABILITIES,
    packages: u32,
    mitigations: [u64; 2],
    children: u32,
}

/// How many attributes a worker's start has.
const ATTRIBUTES: u32 = 4;

/// PROCESS_CREATION_MITIGATION_POLICY_*_ALWAYS_ON of winbase.h for the policies the worker also
/// sets on itself: extension points disabled (bit 32), and no remote image (52), none with a low
/// label (56), System32's copy first (60).
const CREATION_MITIGATIONS: u64 = (1 << 32) | (1 << 52) | (1 << 56) | (1 << 60);

/// The second word of the policy, `PROCESS_CREATION_MITIGATION_POLICY2_*` of winbase.h, which a
/// process gets only at its creation: on x86-64 CET's shadow stacks always on, in compatibility
/// mode (bit 28), and on ARM64 pointer authentication of return addresses always on (bit 44).
/// Windows gives them where the processor has them, and the worker reads back what it got.
#[cfg(target_arch = "x86_64")]
const RETURNS_MITIGATION: u64 = 1 << 28;
#[cfg(target_arch = "aarch64")]
const RETURNS_MITIGATION: u64 = 1 << 44;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const RETURNS_MITIGATION: u64 = 0;

impl Attributes {
    /// The attributes of a worker's start, with the protection of return addresses where
    /// `returns`, as a second word of the mitigation policy.
    fn new(container: PSID, returns: bool) -> io::Result<Self> {
        use windows_sys::Win32::Security::SECURITY_CAPABILITIES;
        use windows_sys::Win32::System::Threading::{
            InitializeProcThreadAttributeList,
            PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
            PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, UpdateProcThreadAttribute,
        };
        use windows_sys::Win32::System::WindowsProgramming::{
            PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT,
            PROCESS_CREATION_CHILD_PROCESS_RESTRICTED,
        };
        let values = Box::new(Values {
            capabilities: SECURITY_CAPABILITIES {
                AppContainerSid: container,
                Capabilities: ptr::null_mut(),
                CapabilityCount: 0,
                Reserved: 0,
            },
            packages: PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT,
            mitigations: [CREATION_MITIGATIONS, RETURNS_MITIGATION],
            children: PROCESS_CREATION_CHILD_PROCESS_RESTRICTED,
        });
        let mut size = 0;
        // SAFETY: with no list, the call only answers the size of a list of the attributes.
        unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), ATTRIBUTES, 0, &mut size) };
        let mut memory = vec![0_u64; size.div_ceil(8)];
        let list = memory.as_mut_ptr().cast();
        // SAFETY: the memory has the size the first call asked for.
        if unsafe { InitializeProcThreadAttributeList(list, ATTRIBUTES, 0, &mut size) } == 0 {
            // Not initialized: there is nothing to delete.
            return Err(io::Error::last_os_error());
        }
        let attributes = Self {
            list,
            _memory: memory,
            _values: values,
        };
        let value = &*attributes._values;
        let entries: [(u32, *const core::ffi::c_void, usize); ATTRIBUTES as usize] = [
            (
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                (&raw const value.capabilities).cast(),
                size_of::<SECURITY_CAPABILITIES>(),
            ),
            (
                PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
                (&raw const value.packages).cast(),
                size_of::<u32>(),
            ),
            (
                PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
                (&raw const value.mitigations).cast(),
                if returns {
                    size_of::<[u64; 2]>()
                } else {
                    size_of::<u64>()
                },
            ),
            (
                PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
                (&raw const value.children).cast(),
                size_of::<u32>(),
            ),
        ];
        for (attribute, pointer, length) in entries {
            // SAFETY: the list is initialized with room for every attribute; each points into
            // the boxed values, which live as long as the list.
            let updated = unsafe {
                UpdateProcThreadAttribute(
                    list,
                    0,
                    attribute as usize,
                    pointer,
                    length,
                    ptr::null_mut(),
                    ptr::null(),
                )
            } != 0;
            if !updated {
                // The error of the update, read before the drop of the list replaces it.
                return Err(io::Error::last_os_error());
            }
        }
        Ok(attributes)
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: deletes a list that `new` initialized, once.
        unsafe { windows_sys::Win32::System::Threading::DeleteProcThreadAttributeList(self.list) };
    }
}

/// A worker is started without one handle of its parent's. What the program opened itself by
/// the time it serves is not listed here.
pub(crate) fn starts_clean() -> bool {
    true
}

/// A worker is started without a console.
pub(crate) fn leave_terminal() -> bool {
    true
}

/// Has the program `command` starts have no console ([`crate::detach_from_terminal`]), so that
/// Ctrl+C at this one's does not reach it and it reads none of its keys.
pub(crate) fn detach_from_terminal(
    command: &mut std::process::Command,
) -> &mut std::process::Command {
    use std::os::windows::process::CommandExt;
    use windows_sys::Win32::System::Threading::DETACHED_PROCESS;
    command.creation_flags(DETACHED_PROCESS)
}

/// The worker's pipe, its input and its output in one. Dropping it closes the pipe: the parent
/// sees the end at once, however long the worker lives on.
pub(crate) struct WorkerStreams(File);

impl WorkerStreams {
    pub(crate) fn enter(&mut self, options: crate::Options) -> io::Result<crate::Isolation> {
        super::enter_with_census(options, crate::Outcome::NotRequested, |phase| {
            self.write_all(&phase.tag())?;
            crate::worker::read_roster(self, super::threads::MAX_THREADS)
        })
    }
}

impl io::Read for WorkerStreams {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.read(buffer)
    }
}

impl io::Write for WorkerStreams {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// Opens the worker's pipe by the name its parent gave it. A name that is no worker's pipe is
/// refused.
pub(crate) fn worker_streams(channel: &str) -> io::Result<WorkerStreams> {
    use windows_sys::Win32::Foundation::ERROR_PIPE_BUSY;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, OPEN_EXISTING, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
    };
    let (name, nonce) = channel.split_once(',').ok_or(io::ErrorKind::InvalidData)?;
    let expected = u128::from_str_radix(nonce, 16).map_err(|_| io::ErrorKind::InvalidData)?;
    let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let deadline = std::time::Instant::now() + PATIENCE;
    let pipe = loop {
        // SAFETY: the name is NUL-terminated; the call returns a new handle or
        // INVALID_HANDLE_VALUE. The other end may learn who this process is, and no more.
        let pipe = unsafe {
            CreateFileW(
                name.as_ptr(),
                CLIENT_ACCESS,
                0,
                ptr::null(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                ptr::null_mut(),
            )
        };
        if pipe != INVALID_HANDLE_VALUE {
            break pipe;
        }
        // Busy: another process holds the pipe until the parent puts it off.
        let error = io::Error::last_os_error();
        let busy = error.raw_os_error() == i32::try_from(ERROR_PIPE_BUSY).ok();
        if !busy || std::time::Instant::now() >= deadline {
            return Err(error);
        }
        std::thread::sleep(crate::os::STEP);
    };
    // SAFETY: the handle was just opened and nothing else owns it.
    let mut file = unsafe { File::from_raw_handle(pipe.cast()) };
    verify_server(&file)?;
    verify_nonce(&mut file, expected)?;
    Ok(WorkerStreams(file))
}

/// Bind the server to this particular launch even if the original parent exits and
/// Windows reuses its PID. The nonce is independent of the publicly visible pipe name.
fn verify_nonce(input: &mut impl Read, expected: u128) -> io::Result<()> {
    let mut received = [0; 16];
    input.read_exact(&mut received)?;
    if u128::from_le_bytes(received) == expected {
        Ok(())
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

/// The launcher supplies security evidence. Its pipe must still belong to the process
/// that created this worker. No access to the parent's process or tokens is needed.
fn verify_server(pipe: &File) -> io::Result<()> {
    use windows_sys::Wdk::System::Threading::{NtQueryInformationProcess, ProcessBasicInformation};
    use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, PROCESS_BASIC_INFORMATION};
    let mut basic = PROCESS_BASIC_INFORMATION::default();
    let mut size = 0;
    let mut server = 0;
    // SAFETY: query only this process through its pseudo-handle, and the already-open
    // client handle. Both output buffers have the types and sizes required by the APIs.
    let verified = unsafe {
        NtQueryInformationProcess(
            GetCurrentProcess(),
            ProcessBasicInformation,
            (&raw mut basic).cast(),
            size_of::<PROCESS_BASIC_INFORMATION>() as u32,
            &mut size,
        ) == 0
            && size as usize == size_of::<PROCESS_BASIC_INFORMATION>()
            && GetNamedPipeServerProcessId(pipe.as_raw_handle().cast(), &mut server) != 0
            && server != 0
            && server as usize == basic.InheritedFromUniqueProcessId
    };
    if verified {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "worker pipe server does not match its launcher",
        ))
    }
}

/// The start's checks, with its hooks on the calling thread only.
#[cfg(test)]
pub(super) mod tests {
    use super::{limited_process, verify_nonce};
    use std::cell::Cell;
    use std::time::{Duration, Instant};

    thread_local! {
        /// How long a start sleeps once it has its turn.
        static PAUSE_AFTER_TURN: Cell<Duration> = const { Cell::new(Duration::ZERO) };
        /// How many times a start came to the AppContainer's profile.
        static PROFILE_CALLS: Cell<u32> = const { Cell::new(0) };
    }

    pub(super) fn after_the_turn() {
        std::thread::sleep(PAUSE_AFTER_TURN.get());
    }

    pub(super) fn profile_called() {
        PROFILE_CALLS.set(PROFILE_CALLS.get() + 1);
    }

    /// A start whose turn comes past its deadline is late, and calls nothing of the profile.
    #[test]
    fn a_turn_past_the_deadline_makes_no_profile_call() {
        PAUSE_AFTER_TURN.set(Duration::from_millis(300));
        let deadline = Instant::now() + Duration::from_millis(100);
        let started = super::WorkerProcess::start("0,0", false, Some(deadline));
        PAUSE_AFTER_TURN.set(Duration::ZERO);
        let error = started.err().expect("a late start");
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(PROFILE_CALLS.get(), 0);
    }

    /// A SID of the null authority, allocated as Windows allocates the profile's, for a stand-in
    /// call to give back.
    fn some_sid(out: *mut super::PSID) {
        use windows_sys::Win32::Security::{AllocateAndInitializeSid, SID_IDENTIFIER_AUTHORITY};
        let authority = SID_IDENTIFIER_AUTHORITY { Value: [0; 6] };
        // SAFETY: writes a new SID, which the container frees, into `out`.
        let made = unsafe { AllocateAndInitializeSid(&authority, 1, 0, 0, 0, 0, 0, 0, 0, 0, out) };
        assert_ne!(made, 0);
    }

    thread_local! {
        /// How many times a stand-in derive call was asked.
        static DERIVED: Cell<u32> = const { Cell::new(0) };
    }

    unsafe extern "system" fn makes(
        _: super::PCWSTR,
        _: super::PCWSTR,
        _: super::PCWSTR,
        _: *const super::SID_AND_ATTRIBUTES,
        _: u32,
        sid: *mut super::PSID,
    ) -> super::HRESULT {
        some_sid(sid);
        0
    }

    unsafe extern "system" fn finds(
        _: super::PCWSTR,
        _: super::PCWSTR,
        _: super::PCWSTR,
        _: *const super::SID_AND_ATTRIBUTES,
        _: u32,
        _: *mut super::PSID,
    ) -> super::HRESULT {
        super::PROFILE_EXISTS
    }

    unsafe extern "system" fn refuses(
        _: super::PCWSTR,
        _: super::PCWSTR,
        _: super::PCWSTR,
        _: *const super::SID_AND_ATTRIBUTES,
        _: u32,
        _: *mut super::PSID,
    ) -> super::HRESULT {
        // HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED).
        0x8007_0005_u32.cast_signed()
    }

    unsafe extern "system" fn derives(_: super::PCWSTR, sid: *mut super::PSID) -> super::HRESULT {
        DERIVED.set(DERIVED.get() + 1);
        some_sid(sid);
        0
    }

    unsafe extern "system" fn derives_none(
        _: super::PCWSTR,
        _: *mut super::PSID,
    ) -> super::HRESULT {
        DERIVED.set(DERIVED.get() + 1);
        // E_FAIL.
        0x8000_4005_u32.cast_signed()
    }

    /// A profile the call makes is this start's, and its SID the call's; one that is there, found
    /// by its name, is not; a refusal of either call is the start's error, which names it.
    #[test]
    fn a_container_tells_whether_its_start_made_the_profile() {
        let name = "secret-protection-core.stand-in";
        DERIVED.set(0);
        let made = super::Container::through(name, makes, derives).unwrap();
        assert!(made.made && !made.sid.is_null() && made.answer == 0);
        assert_eq!(
            made.profile(),
            "its AppContainer profile made by this start"
        );
        assert_eq!(DERIVED.get(), 0);
        let found = super::Container::through(name, finds, derives).unwrap();
        assert!(!found.made && !found.sid.is_null() && found.answer == super::PROFILE_EXISTS);
        assert_eq!(found.profile(), "its AppContainer profile there before");
        assert_eq!(DERIVED.get(), 1);
        let underived = super::Container::through(name, finds, derives_none).err();
        assert_eq!(
            underived.map(|error| error.to_string()),
            Some("Windows gave no SID of the worker's AppContainer: 0x80004005".to_owned())
        );
        let refused = super::Container::through(name, refuses, derives).err();
        let refused = refused.map(|error| error.to_string()).unwrap_or_default();
        assert!(
            refused.starts_with("Windows made no AppContainer profile for the worker: 0x80070005"),
            "{refused}"
        );
        assert_eq!(DERIVED.get(), 2);
    }

    /// Deletes the AppContainer profile `name` through userenv.dll from System32.
    fn delete_profile(name: &str) -> std::io::Result<()> {
        use windows_sys::Win32::System::LibraryLoader::{
            GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
        };
        use windows_sys::core::w;
        type Delete = unsafe extern "system" fn(super::PCWSTR) -> super::HRESULT;
        // SAFETY: the name ends with a NUL; the module stays loaded.
        let module = unsafe {
            LoadLibraryExW(
                w!("userenv.dll"),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: the name ends with a NUL; the address is the call of that name.
        let delete =
            unsafe { GetProcAddress(module, c"DeleteAppContainerProfile".as_ptr().cast()) }
                .ok_or_else(std::io::Error::last_os_error)?;
        let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
        // SAFETY: DeleteAppContainerProfile takes one NUL-terminated name, as userenv.h declares.
        let deleted = unsafe {
            std::mem::transmute::<unsafe extern "system" fn() -> isize, Delete>(delete)(
                name.as_ptr(),
            )
        };
        if deleted >= 0 {
            Ok(())
        } else {
            Err(std::io::Error::other(super::hresult_text(deleted)))
        }
    }

    /// Runs `delete` where one of the `answers` that Windows gave the creation calls of a test is
    /// `S_OK`, which alone shows the profile made there; `None` stands for a start that got no
    /// container. What the deletion gave, where it ran.
    fn delete_if_made(
        answers: &[Option<super::HRESULT>],
        delete: impl FnOnce() -> std::io::Result<()>,
    ) -> Option<std::io::Result<()>> {
        answers.contains(&Some(0)).then(delete)
    }

    /// A profile is deleted once where a creation call of the test got `S_OK`, a start's later
    /// error included, and never where the profile was there before, the call was refused, or
    /// Windows answered another success, which does not say the call made it.
    #[test]
    fn only_a_profile_made_here_is_deleted() {
        let refused = Some(0x8007_0005_u32.cast_signed());
        for (answers, deletions) in [
            (&[Some(0)][..], 1),
            // The start that made it failed after, at its pipe or process; others found it.
            (&[Some(0), Some(super::PROFILE_EXISTS), None][..], 1),
            (&[Some(super::PROFILE_EXISTS)][..], 0),
            (&[refused, None][..], 0),
            // S_FALSE.
            (&[Some(1)][..], 0),
        ] {
            let calls = Cell::new(0);
            let deleted = delete_if_made(answers, || {
                calls.set(calls.get() + 1);
                Ok(())
            });
            assert_eq!(calls.get(), deletions, "{answers:?}");
            assert_eq!(deleted.is_some(), deletions == 1, "{answers:?}");
        }
    }

    /// Ends a suspended process this test made, and waits for it, 10 seconds at most.
    fn end_suspended(process: &std::os::windows::io::OwnedHandle) -> std::io::Result<()> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
        use windows_sys::Win32::System::Threading::{TerminateProcess, WaitForSingleObject};
        let process = process.as_raw_handle().cast();
        // SAFETY: ends the suspended process this test made, through its own handle.
        if unsafe { TerminateProcess(process, 1) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: waits on that process's handle, which lives for the call.
        if unsafe { WaitForSingleObject(process, 10_000) } != WAIT_OBJECT_0 {
            return Err(std::io::Error::other(
                "the process did not end in 10 seconds",
            ));
        }
        Ok(())
    }

    /// The first starts of a program, at the same moment, make its AppContainer profile one at a
    /// time in their turns, as the profile calls for one name, made together, undo each other:
    /// one call makes it, as Windows answers, the others find it, and each makes its pipe and its
    /// process in it, a process kept suspended, then ended and waited for. Each start keeps
    /// Windows' answer to its creation call as soon as it has it, whatever comes after; the
    /// profile, of a random name no program has, is deleted only as one of those answers shows it
    /// this test's.
    #[test]
    fn the_first_starts_make_their_profile_in_turn() -> std::io::Result<()> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::System::Threading::CREATE_SUSPENDED;
        const STARTS: usize = 8;
        let program = std::env::current_exe()?;
        let path: Vec<u16> = program.as_os_str().encode_wide().chain([0]).collect();
        let name = format!("secret-protection-core.test-{:032x}", super::random_u128()?);
        let together = std::sync::Barrier::new(STARTS);
        let start = || -> (Option<super::HRESULT>, std::io::Result<()>) {
            together.wait();
            let turn = match super::Turn::take(&name, None) {
                Ok(turn) => turn,
                Err(error) => return (None, Err(error)),
            };
            let container = match super::Container::of(&name) {
                Ok(container) => container,
                Err(error) => return (None, Err(error)),
            };
            let answer = Some(container.answer);
            let created = super::listen(&container).and_then(|(_pipe, pipe_name)| {
                let setting = format!("0,0,{pipe_name},0");
                container.create(&path, &setting, CREATE_SUSPENDED, None)
            });
            drop(turn);
            (
                answer,
                created.and_then(|(process, _thread, _id)| end_suspended(&process)),
            )
        };
        let started: Vec<(Option<super::HRESULT>, std::io::Result<()>)> =
            std::thread::scope(|scope| {
                let threads: Vec<_> = (0..STARTS).map(|_| scope.spawn(start)).collect();
                threads
                    .into_iter()
                    .map(|thread| {
                        thread
                            .join()
                            .unwrap_or_else(|_| (None, Err(std::io::Error::other("a panic"))))
                    })
                    .collect()
            });
        let answers: Vec<Option<super::HRESULT>> =
            started.iter().map(|(answer, _)| *answer).collect();
        let deleted = delete_if_made(&answers, || delete_profile(&name));
        assert!(
            started.iter().all(|(_, ended)| ended.is_ok()),
            "{started:?}"
        );
        let made = answers.iter().filter(|answer| **answer == Some(0)).count();
        let found = answers
            .iter()
            .filter(|answer| **answer == Some(super::PROFILE_EXISTS))
            .count();
        assert_eq!((made, found), (1, STARTS - 1), "{answers:x?}");
        deleted.unwrap_or_else(|| Err(std::io::Error::other("no start made the profile")))
    }

    /// The worker's process and first thread hold their restricted lists before the worker runs
    /// one instruction (it stays suspended here).
    #[test]
    fn a_worker_is_made_with_its_access_lists() -> std::io::Result<()> {
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED, GetLastError};
        use windows_sys::Win32::System::Threading::{
            CREATE_SUSPENDED, OpenProcess, PROCESS_VM_READ, TerminateProcess,
        };
        // An enabled debug privilege would open the worker whatever its list. It goes before the
        // worker is made, so that a failed check leaves no suspended process behind.
        drop_debug_privilege();
        let program = std::env::current_exe()?;
        let path: Vec<u16> = program.as_os_str().encode_wide().chain([0]).collect();
        let name = super::container_name(&path);
        let turn = super::Turn::take(&name, None)?;
        let container = super::Container::of(&name)?;
        let (process, thread, id) =
            container.create(&path, "0,0,none,0", CREATE_SUSPENDED, None)?;
        drop(turn);
        let start_up = container.give_start_up_list(&process);
        let attributes = token_attributes(&process);
        let policies = creation_policies(&process);
        let holds = |object: &std::os::windows::io::OwnedHandle, access| {
            super::super::with_access_list(access, |wanted| {
                super::super::access_reads_back(object.as_raw_handle().cast(), wanted)
            })
        };
        let process_holds = holds(&process, super::super::PROCESS_ACCESS);
        let thread_holds = holds(&thread, super::super::THREAD_ACCESS);
        // Another process of the same user, here this test opening it by number, cannot read its
        // memory.
        // SAFETY: asks for a new handle by number and closes one it gets.
        let (opened, error) = unsafe {
            let opened = OpenProcess(PROCESS_VM_READ, 0, id);
            let error = GetLastError();
            if !opened.is_null() {
                CloseHandle(opened);
            }
            (!opened.is_null(), error)
        };
        // SAFETY: ends the suspended process this test made, through its own handle.
        unsafe { TerminateProcess(process.as_raw_handle().cast(), 1) };
        assert!(
            process_holds,
            "the process was made without its access list"
        );
        assert!(
            thread_holds,
            "the first thread was made without its access list"
        );
        assert!(
            !opened && error == ERROR_ACCESS_DENIED,
            "another process of the user could open the worker's memory (opened {opened}, error \
             {error})"
        );
        // A less privileged AppContainer's token has the attribute WIN://NOALLAPPPKG; the
        // policies are those the worker would set on itself, each read as one DWORD.
        let less_privileged = attributes
            .as_ref()
            .is_ok_and(|names| names.iter().any(|name| name == "WIN://NOALLAPPPKG"));
        let wanted = [
            super::super::NO_EXTENSION_POINTS,
            super::super::KNOWN_IMAGES,
            super::super::NO_CHILD_PROCESSES,
        ];
        let mitigated = policies
            .iter()
            .zip(wanted)
            .all(|(read, flags)| read.is_some_and(|read| read & flags == flags));
        assert!(
            start_up.is_ok() && less_privileged && mitigated,
            "start-up list {start_up:?}; token attributes {attributes:?}; extension-point, \
             image-load and child-process policies {policies:?}, wanted {wanted:?}"
        );
        Ok(())
    }

    /// The names of the security attributes of the worker's token, read in the layout the kernel
    /// returns (TOKEN_SECURITY_ATTRIBUTES_INFORMATION, whose names are counted strings), not that
    /// of winnt.h's claim structures.
    fn token_attributes(process: &std::os::windows::io::OwnedHandle) -> io::Result<Vec<String>> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::Security::{
            GetTokenInformation, TOKEN_QUERY, TokenSecurityAttributes,
        };
        use windows_sys::Win32::System::Threading::OpenProcessToken;
        #[repr(C)]
        struct Counted {
            length: u16,
            _maximum: u16,
            buffer: *const u16,
        }
        #[repr(C)]
        struct Attribute {
            name: Counted,
            _value_type: u16,
            _reserved: u16,
            _flags: u32,
            _value_count: u32,
            _values: *const core::ffi::c_void,
        }
        #[repr(C)]
        struct Information {
            _version: u16,
            _reserved: u16,
            count: u32,
            first: *const Attribute,
        }
        let mut token = std::ptr::null_mut();
        // SAFETY: the worker's full process handle; the call writes the token's handle, closed
        // below.
        if unsafe { OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buffer = vec![0_u64; 512];
        let mut length = 0;
        // SAFETY: the call writes at most the buffer's length into it, and the length it needed.
        let read = unsafe {
            GetTokenInformation(
                token,
                TokenSecurityAttributes,
                buffer.as_mut_ptr().cast(),
                std::mem::size_of_val(buffer.as_slice()) as u32,
                &mut length,
            )
        } != 0;
        let error = io::Error::last_os_error();
        // SAFETY: closes the token's handle opened above, once.
        unsafe { CloseHandle(token) };
        if !read {
            return Err(error);
        }
        // SAFETY: the call filled the buffer with the attributes and the counted strings of their
        // names, all inside it.
        unsafe {
            let information = &*buffer.as_ptr().cast::<Information>();
            if information.first.is_null() {
                return Ok(Vec::new());
            }
            let attributes =
                std::slice::from_raw_parts(information.first, information.count as usize);
            Ok(attributes
                .iter()
                .map(|attribute| {
                    let name = &attribute.name;
                    if name.buffer.is_null() {
                        return String::new();
                    }
                    let units =
                        std::slice::from_raw_parts(name.buffer, usize::from(name.length) / 2);
                    String::from_utf16_lossy(units)
                })
                .collect())
        }
    }

    /// The extension-point, image-load and child-process policies of the worker `process`, each
    /// as its DWORD of flags, or `None` where it cannot be read.
    fn creation_policies(process: &std::os::windows::io::OwnedHandle) -> [Option<u32>; 3] {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::Threading::{
            GetProcessMitigationPolicy, ProcessChildProcessPolicy,
            ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy,
        };
        [
            ProcessExtensionPointDisablePolicy,
            ProcessImageLoadPolicy,
            ProcessChildProcessPolicy,
        ]
        .map(|policy| {
            let mut read = 0_u32;
            // SAFETY: the policy writes one DWORD; the handle is the worker's full one.
            let got = unsafe {
                GetProcessMitigationPolicy(
                    process.as_raw_handle(),
                    policy,
                    (&raw mut read).cast(),
                    size_of::<u32>(),
                )
            } != 0;
            got.then_some(read)
        })
    }

    /// Removes the debug privilege from the token of this test process, as the isolation tests
    /// do: a program that holds it opens any process whatever its access list, and the test
    /// runner of a CI machine may hold it. It stays removed from then on, for this process and
    /// the children it starts.
    pub(in crate::os::windows) fn drop_debug_privilege() {
        use std::ptr;
        use windows_sys::Win32::Foundation::{
            CloseHandle, ERROR_NOT_ALL_ASSIGNED, ERROR_SUCCESS, GetLastError, LUID,
        };
        use windows_sys::Win32::Security::{
            AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_DEBUG_NAME,
            SE_PRIVILEGE_REMOVED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        let mut token = ptr::null_mut();
        // SAFETY: opens the token of this process to change its privileges; closed below.
        let opened =
            unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &mut token) };
        assert_ne!(opened, 0);
        let mut privileges = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: LUID::default(),
                Attributes: SE_PRIVILEGE_REMOVED,
            }],
        };
        // SAFETY: the name is NUL-terminated; the call writes the privilege's number.
        let found = unsafe {
            LookupPrivilegeValueW(
                ptr::null(),
                SE_DEBUG_NAME,
                &mut privileges.Privileges[0].Luid,
            )
        };
        assert_ne!(found, 0);
        // SAFETY: the list lives for the call, which is asked for no earlier state.
        let adjusted = unsafe {
            AdjustTokenPrivileges(token, 0, &privileges, 0, ptr::null_mut(), ptr::null_mut())
        };
        // SAFETY: reads this thread's last error, which AdjustTokenPrivileges set.
        let error = unsafe { GetLastError() };
        // SAFETY: closes the token opened above, once.
        unsafe { CloseHandle(token) };
        // ERROR_NOT_ALL_ASSIGNED: the token does not hold the privilege.
        assert!(
            adjusted != 0 && matches!(error, ERROR_SUCCESS | ERROR_NOT_ALL_ASSIGNED),
            "error {error}"
        );
    }

    /// The variable that has [`waits_when_asked`] wait, for so many seconds.
    const WAIT_SECONDS: &str = "SPC_TEST_WINDOWS_WAIT_SECONDS";

    /// Waits the seconds [`WAIT_SECONDS`] names, in the process [`Waiting::start`] starts; in the
    /// test run itself, which does not set it, it ends at once.
    #[test]
    fn waits_when_asked() {
        if let Some(seconds) = std::env::var_os(WAIT_SECONDS) {
            let seconds: u64 = seconds.to_str().unwrap().parse().unwrap();
            std::thread::sleep(Duration::from_secs(seconds));
        }
    }

    /// This test program run again for [`waits_when_asked`] alone, waiting 30 seconds at most,
    /// which stands in for a worker that does not answer. The test owns the very process it
    /// ends, and the drop ends it, if it still runs, and waits for its end, on every way out.
    struct Waiting(std::os::windows::io::OwnedHandle);

    impl Waiting {
        fn start() -> std::io::Result<Self> {
            // The test's name, as the harness lists it: the module's path without the crate's.
            let (_, module) = module_path!().split_once("::").unwrap();
            let child = std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", &format!("{module}::waits_when_asked")])
                .args(["--test-threads=1", "--quiet"])
                .env(WAIT_SECONDS, "30")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()?;
            Ok(Self(child.into()))
        }

        /// Its state after a wait of `wait` milliseconds at most: `WAIT_OBJECT_0` once it ended.
        fn state(&self, wait: u32) -> u32 {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::System::Threading::WaitForSingleObject;
            // SAFETY: waits on the handle this guard owns, at most the time given.
            unsafe { WaitForSingleObject(self.0.as_raw_handle().cast(), wait) }
        }

        /// Whether it ended with 1, the code the watchdog's end gives, which the role's own end
        /// after its wait, 0, is not.
        fn ended_by_the_watchdog(&self) -> bool {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::System::Threading::GetExitCodeProcess;
            let mut code = 0;
            // SAFETY: reads the exit code of the process this guard owns into the local.
            let read = unsafe { GetExitCodeProcess(self.0.as_raw_handle().cast(), &mut code) };
            read != 0 && code == 1
        }
    }

    impl Drop for Waiting {
        fn drop(&mut self) {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::System::Threading::TerminateProcess;
            // SAFETY: ends the process this guard started, through the handle it owns; one that
            // ended already is left as it is.
            unsafe { TerminateProcess(self.0.as_raw_handle().cast(), 2) };
            self.state(10_000);
        }
    }

    /// Has `work` run past its deadline, given to it, which must end the worker and the call as
    /// `TimedOut`, whatever `cancel` says by then. A machine under load may be past a short
    /// deadline before the work begins, which shows nothing of the work: a longer one is tried
    /// then.
    fn is_late(
        cancel: Option<&std::sync::atomic::AtomicBool>,
        work: impl Fn(&Waiting, Instant),
    ) -> std::io::Result<()> {
        use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
        for far in [100, 1000, 5000] {
            let worker = Waiting::start()?;
            let deadline = Instant::now() + Duration::from_millis(far);
            let until = crate::worker::Until::new(Some(deadline), cancel);
            let mut ran = false;
            let ended = super::within(&worker.0, until, || {
                ran = true;
                work(&worker, deadline);
                Ok(())
            });
            let error = ended.unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::TimedOut, "{error}");
            assert_eq!(
                worker.state(5000),
                WAIT_OBJECT_0,
                "the late worker was not ended"
            );
            assert!(worker.ended_by_the_watchdog());
            if ran {
                return Ok(());
            }
        }
        panic!("the work never ran before its deadline");
    }

    /// The clock decides a deadline: work that ends in time leaves the worker running; work that
    /// ends past it fails with `TimedOut` and ends the worker. A waiting process stands in for it.
    #[test]
    fn a_deadline_goes_by_the_clock() -> std::io::Result<()> {
        use crate::worker::Until;
        use windows_sys::Win32::Foundation::WAIT_TIMEOUT;
        let worker = Waiting::start()?;
        let quick = super::within(
            &worker.0,
            Until::new(Some(Instant::now() + Duration::from_secs(10)), None),
            || Ok(7),
        );
        assert_eq!(quick?, 7);
        assert_eq!(
            worker.state(0),
            WAIT_TIMEOUT,
            "a worker whose work ended in time was ended"
        );
        is_late(None, |_, deadline| {
            let left = deadline.saturating_duration_since(Instant::now());
            std::thread::sleep(left + Duration::from_millis(300));
        })
    }

    /// A cancel ends the worker that the work waits on, within a look of the flag turning true and
    /// never before, and the work's result is the cancel, also before a deadline; work that ends
    /// before the flag keeps its result and the worker. The flag turns true only some looks after
    /// the work says that it runs. A waiting process stands in for the worker, a new one for each
    /// cancel.
    #[test]
    fn a_cancel_ends_the_worker_and_its_work() -> std::io::Result<()> {
        use crate::worker::Until;
        use std::sync::atomic::{AtomicBool, Ordering};
        use windows_sys::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
        for far in [None, Some(Duration::from_secs(60))] {
            let worker = Waiting::start()?;
            let flag = AtomicBool::new(false);
            let until = Until::new(far.map(|far| Instant::now() + far), Some(&flag));
            assert_eq!(super::within(&worker.0, until, || Ok(7))?, 7);
            assert_eq!(
                worker.state(0),
                WAIT_TIMEOUT,
                "work that ended first ended the worker"
            );
            let (begun, begins) = std::sync::mpsc::channel();
            let (cancelled, back, was_set, set) = std::thread::scope(|scope| {
                let (flag, waited_on) = (&flag, &worker);
                let set = scope.spawn(move || {
                    // An error where the work never ran, as its end of the channel is gone then.
                    begins.recv().ok()?;
                    std::thread::sleep(crate::worker::CANCEL_LOOK * 8);
                    let now = Instant::now();
                    flag.store(true, Ordering::SeqCst);
                    Some(now)
                });
                let cancelled = super::within(&worker.0, until, move || {
                    let _ = begun.send(());
                    // A pipe read that the end of the worker breaks: here a wait for that end.
                    Ok(waited_on.state(10_000))
                });
                // As the work's result comes: the join below waits for the flag, and for a thread
                // that may be held up after it.
                let back = Instant::now();
                (cancelled, back, flag.load(Ordering::SeqCst), set.join())
            });
            let set = set.unwrap().expect("the work never ran");
            let took = back.saturating_duration_since(set);
            let error = cancelled.unwrap_err();
            assert!(was_set, "{far:?}: ended before the flag was set: {error}");
            assert_eq!(error.to_string(), "the call was cancelled", "{far:?}");
            assert!(took < Duration::from_secs(5), "{took:?}");
            assert_eq!(
                worker.state(0),
                WAIT_OBJECT_0,
                "the cancelled worker was not ended"
            );
            assert!(worker.ended_by_the_watchdog());
        }
        Ok(())
    }

    /// What ends a call already as it starts ends the worker and leaves the work undone: a flag
    /// that is set, and before it a deadline that has passed.
    #[test]
    fn a_call_that_is_over_as_it_starts_does_no_work() -> std::io::Result<()> {
        use crate::worker::Until;
        use std::sync::atomic::AtomicBool;
        use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
        let set = AtomicBool::new(true);
        let now = Instant::now();
        for (deadline, late) in [
            (None, false),
            (Some(now + Duration::from_secs(60)), false),
            (Some(now), true),
        ] {
            let worker = Waiting::start()?;
            let mut ran = false;
            let ended = super::within(&worker.0, Until::new(deadline, Some(&set)), || {
                ran = true;
                Ok(())
            });
            let error = ended.unwrap_err();
            assert_eq!(
                error.kind() == std::io::ErrorKind::TimedOut,
                late,
                "{error}"
            );
            assert!(
                late || error.to_string() == "the call was cancelled",
                "{error}"
            );
            assert!(!ran, "{error}");
            assert_eq!(worker.state(5000), WAIT_OBJECT_0);
            assert!(worker.ended_by_the_watchdog());
        }
        Ok(())
    }

    /// A deadline that ends the work decides, though a cancel comes before the call returns: the
    /// flag turns true once the deadline has ended the worker, and the call is `TimedOut`. A
    /// waiting process stands in for the worker, and the work waits for its end, as a pipe call
    /// that the worker's end breaks does.
    #[test]
    fn a_deadline_before_a_cancel_decides() -> std::io::Result<()> {
        use std::sync::atomic::{AtomicBool, Ordering};
        use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
        let flag = AtomicBool::new(false);
        is_late(Some(&flag), |worker, _| {
            assert_eq!(worker.state(10_000), WAIT_OBJECT_0);
            flag.store(true, Ordering::SeqCst);
        })
    }

    #[test]
    fn a_launch_nonce_is_required_before_the_first_roster() {
        let nonce = 1234u128;
        assert!(verify_nonce(&mut nonce.to_le_bytes().as_slice(), nonce).is_ok());
        let refused = |mut sent: &[u8]| verify_nonce(&mut sent, nonce).unwrap_err().kind();
        let other = (nonce + 1).to_le_bytes();
        assert_eq!(refused(&other), io::ErrorKind::PermissionDenied);
        let cut = &nonce.to_le_bytes()[..15];
        assert_eq!(refused(cut), io::ErrorKind::UnexpectedEof);
    }

    use std::io;
    use std::os::windows::io::{AsHandle, AsRawHandle};
    use std::process::{Command, Stdio};
    use windows_sys::Wdk::Foundation::{NtQueryObject, ObjectBasicInformation};
    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, GetLastError, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{
        GetProcessId, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, WaitForSingleObject,
    };
    use windows_sys::Win32::System::WindowsProgramming::PUBLIC_OBJECT_BASIC_INFORMATION;

    #[test]
    fn retained_handle_has_exactly_the_two_worker_lifecycle_rights() -> io::Result<()> {
        let mut child = Command::new(std::env::current_exe()?)
            .arg("--list")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let full = child.as_handle().try_clone_to_owned()?;
        let limited = limited_process(&full)?;
        let handle = limited.as_raw_handle().cast();
        // SAFETY: the process handle is alive for this metadata query.
        let id = unsafe { GetProcessId(full.as_raw_handle().cast()) };
        assert_eq!(id, child.id());
        // SAFETY: the duplicated handle is valid. Access denial is checked immediately.
        let (id, error) = unsafe { (GetProcessId(handle), GetLastError()) };
        assert_eq!(id, 0);
        assert_eq!(error, ERROR_ACCESS_DENIED);

        let mut basic = PUBLIC_OBJECT_BASIC_INFORMATION::default();
        let mut bytes = 0;
        // SAFETY: the handle is live and both output buffers fit their documented types.
        let result = unsafe {
            NtQueryObject(
                handle,
                ObjectBasicInformation,
                (&raw mut basic).cast(),
                std::mem::size_of_val(&basic) as u32,
                &mut bytes,
            )
        };
        assert!(result >= 0, "NtQueryObject status {result:#x}");
        assert_eq!(basic.GrantedAccess, PROCESS_TERMINATE | PROCESS_SYNCHRONIZE);

        assert!(child.wait()?.success());
        // SAFETY: the owned process handle remains valid after its child has finished.
        assert_eq!(unsafe { WaitForSingleObject(handle, 0) }, WAIT_OBJECT_0);
        Ok(())
    }
}
