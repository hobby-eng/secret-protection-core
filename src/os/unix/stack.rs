//! Threads whose stack lives in protected pages, on Unix: made, waited for and wiped.
#![allow(
    unsafe_code,
    reason = "pthread_create with a stack of the crate's own pages, and the join before they are \
              wiped, are foreign functions"
)]

use std::io;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(not(target_vendor = "apple"))]
use libc::pthread_attr_setstack;

use super::page_size;
use crate::os::Pages;

// libc declares it for every Unix but Apple's, whose C library has it too.
#[cfg(target_vendor = "apple")]
unsafe extern "C" {
    fn pthread_attr_setstack(
        attributes: *mut libc::pthread_attr_t,
        stack: *mut libc::c_void,
        size: libc::size_t,
    ) -> libc::c_int;
}

/// A guarded stack of at least `bytes` and what protects it, refused where that lacks a property
/// in `required`.
fn protected_stack(
    bytes: usize,
    required: crate::StackProperties,
) -> Result<(Pages, usize, crate::StackProperties), crate::StackError> {
    use crate::StackError;
    // The system's least size first, then whole pages, which it may not be.
    let size = bytes
        .max(libc::PTHREAD_STACK_MIN)
        .checked_next_multiple_of(page_size())
        .ok_or(StackError::Size)?;
    let stack =
        Pages::stack(size).ok_or_else(|| StackError::System(io::ErrorKind::OutOfMemory.into()))?;
    let has = crate::StackProperties {
        locked: stack.is_locked(),
        out_of_dumps: stack.is_out_of_dumps(),
        out_of_children: stack.is_out_of_children(),
    };
    if has.covers(required) {
        Ok((stack, size, has))
    } else {
        Err(StackError::NotProtected(has))
    }
}

/// What a thread on a protected stack runs, and what came of it.
struct StackJob<F, R> {
    work: Option<F>,
    result: Option<std::thread::Result<R>>,
    /// What protects the stack; one that is not locked is counted once the work starts on it.
    has: crate::StackProperties,
    /// Whether the work has ended and left its result, for a starter that does not wait.
    ended: AtomicBool,
}

impl<F: FnOnce(crate::StackProperties) -> R, R> StackJob<F, R> {
    const fn new(work: F, has: crate::StackProperties) -> Self {
        Self {
            work: Some(work),
            result: None,
            has,
            ended: AtomicBool::new(false),
        }
    }

    /// Runs the job on the first `size` bytes of `stack`, on a new thread.
    ///
    /// # Safety
    ///
    /// `job` and `stack` must stay as they are, untouched by any other thread, until
    /// [`join_stack`] returns for the thread given back; `ended` alone may be read before.
    unsafe fn start(job: *mut Self, stack: &Pages, size: usize) -> io::Result<libc::pthread_t> {
        extern "C" fn run<F: FnOnce(crate::StackProperties) -> R, R>(
            job: *mut libc::c_void,
        ) -> *mut libc::c_void {
            let job = job.cast::<StackJob<F, R>>();
            // SAFETY: the caller of `start` keeps the job alive until the join returns, and only
            // this thread touches these fields of it meanwhile; `ended`, which another may read,
            // is borrowed by itself.
            let (work, result, has, ended) = unsafe {
                (
                    &mut (*job).work,
                    &mut (*job).result,
                    (*job).has,
                    &(*job).ended,
                )
            };
            if let Some(work) = work.take() {
                if !has.locked {
                    crate::memory::count_unlocked(crate::memory::Unlocked::Stack);
                }
                *result = Some(std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                    || work(has),
                )));
            }
            ended.store(true, Ordering::Release);
            ptr::null_mut()
        }
        // SAFETY: the attribute is initialized before use and destroyed once; the pages of the
        // stack and the job outlive the thread, as the caller promises.
        let (made, thread) = unsafe {
            let mut attributes: libc::pthread_attr_t = std::mem::zeroed();
            let mut thread: libc::pthread_t = std::mem::zeroed();
            let mut made = libc::pthread_attr_init(&mut attributes);
            if made == 0 {
                made = pthread_attr_setstack(&mut attributes, stack.start.as_ptr().cast(), size);
                if made == 0 {
                    made = libc::pthread_create(&mut thread, &attributes, run::<F, R>, job.cast());
                }
                libc::pthread_attr_destroy(&mut attributes);
            }
            (made, thread)
        };
        if made == 0 {
            Ok(thread)
        } else {
            Err(io::Error::from_raw_os_error(made))
        }
    }
}

/// Waits for a thread on a protected stack to end, then wipes the stack.
///
/// # Safety
///
/// `thread` runs on `stack`, started by [`StackJob::start`] and not joined yet.
unsafe fn join_stack(thread: libc::pthread_t, stack: &mut Pages) {
    // SAFETY: a thread not joined yet, as the caller promises.
    if unsafe { libc::pthread_join(thread, ptr::null_mut()) } != 0 {
        // The thread may still run on the stack and write to its job: neither may be given back.
        std::process::abort();
    }
    // The thread has ended: nothing else reaches the stack, whose frames may hold bytes that
    // were never written.
    stack.wipe_any();
}

/// Runs `work` on a new Unix thread with a guarded stack of at least `bytes` and wipes it
/// after joining. Lock, dump and fork protections depend on the allocation. The callback
/// runs only if the stack has every property in `required`, and is told those it has.
pub(crate) fn run_on_stack<R: Send, F: FnOnce(crate::StackProperties) -> R + Send>(
    bytes: usize,
    required: crate::StackProperties,
    work: F,
) -> Result<(R, crate::StackProperties), crate::StackError> {
    use crate::StackError;
    let (mut stack, size, has) = protected_stack(bytes, required)?;
    let mut job = StackJob::new(work, has);
    // SAFETY: the job and the stack live in this frame, which waits for the thread below. No
    // thread runs on the stack where none was made: its pages hold nothing, and touching them
    // could fail.
    let thread =
        unsafe { StackJob::start(&raw mut job, &stack, size) }.map_err(StackError::System)?;
    // SAFETY: the thread just made.
    unsafe { join_stack(thread, &mut stack) };
    match job.result {
        Some(Ok(value)) => Ok((value, has)),
        Some(Err(panic)) => std::panic::resume_unwind(panic),
        None => Err(StackError::System(io::Error::other(
            "the thread did not run the work",
        ))),
    }
}

/// Work on its way to a thread of its own, its type left behind.
type SpawnedWork<R> = Box<dyn FnOnce(crate::StackProperties) -> R + Send>;
type SpawnedJob<R> = StackJob<SpawnedWork<R>, R>;

/// A thread on a protected stack that its starter does not wait for: joined once, by
/// [`StackThread::join`] or when dropped, and its stack wiped then.
pub(crate) struct StackThread<R> {
    /// The thread, its job and its stack, until the join.
    running: Option<(libc::pthread_t, ptr::NonNull<SpawnedJob<R>>, Pages)>,
    has: crate::StackProperties,
}

// SAFETY: the job behind the pointer is the thread's own until the join, which any thread may make
// once; its result, sent from the thread, is `Send`.
unsafe impl<R: Send> Send for StackThread<R> {}
// SAFETY: a shared reference reads the properties and the job's atomic flag alone.
unsafe impl<R: Send> Sync for StackThread<R> {}

/// Starts `work` on a new thread as [`run_on_stack`] runs it, without waiting for it. The work and
/// what is shared with the thread go on the heap, and an error comes back where it has no room.
pub(crate) fn spawn_on_stack<R: Send + 'static>(
    bytes: usize,
    required: crate::StackProperties,
    work: impl FnOnce(crate::StackProperties) -> R + Send + 'static,
) -> Result<StackThread<R>, crate::StackError> {
    let full = || crate::StackError::System(io::ErrorKind::OutOfMemory.into());
    let (stack, size, has) = protected_stack(bytes, required)?;
    let work: SpawnedWork<R> = crate::os::boxed(work).ok_or_else(full)?;
    let job = crate::os::boxed(StackJob::new(work, has)).ok_or_else(full)?;
    let job = ptr::NonNull::from(Box::leak(job));
    // SAFETY: the job, leaked, and the stack stay until the join, and nothing touches them before.
    match unsafe { StackJob::start(job.as_ptr(), &stack, size) } {
        Ok(thread) => Ok(StackThread {
            running: Some((thread, job, stack)),
            has,
        }),
        Err(error) => {
            // SAFETY: no thread got the job, leaked above and given back once.
            drop(unsafe { Box::from_raw(job.as_ptr()) });
            Err(crate::StackError::System(error))
        }
    }
}

impl<R> StackThread<R> {
    pub(crate) fn properties(&self) -> crate::StackProperties {
        self.has
    }

    pub(crate) fn is_finished(&self) -> bool {
        self.running.as_ref().is_none_or(|(_, job, _)| {
            // SAFETY: the job stays until the join, which takes it out of `running`; its thread
            // borrows this field only as shared.
            unsafe { &(*job.as_ptr()).ended }.load(Ordering::Acquire)
        })
    }

    pub(crate) fn join(mut self) -> std::thread::Result<R> {
        self.end()
            .unwrap_or_else(|| Err(Box::new("the thread did not run the work")))
    }

    /// Waits for the thread, wipes its stack and gives the work's result; `None` once that was
    /// done, and in a child of `fork`, where there is no such thread and no such stack.
    fn end(&mut self) -> Option<std::thread::Result<R>> {
        let (thread, job, mut stack) = self.running.take()?;
        if !stack.here() {
            std::mem::forget(stack);
            return None;
        }
        // SAFETY: the thread of this handle, taken out of it for this one join.
        unsafe { join_stack(thread, &mut stack) };
        // SAFETY: the thread has ended; the job was leaked for it and is given back once.
        unsafe { Box::from_raw(job.as_ptr()) }.result
    }
}

impl<R> Drop for StackThread<R> {
    fn drop(&mut self) {
        // What the work returned or its panic goes unread.
        drop(self.end());
    }
}
