//! FUN002: a thread's stack as Android 15 gives it, whose C library counts the guard of 16 KiB as stack. A
//! mapping whose lowest 16 KiB refuse every access is handed to `pthread_attr_setstack`, and
//! `pthread_getattr_np` reports it whole. Each position of the frames runs in a child of its own.
//! The argument is the size of the guard: with none, some children end by SIGSEGV; with 4096, none does.
use std::os::unix::process::ExitStatusExt;
use std::process::Command;

const STACK: usize = 128 << 10;

#[inline(never)]
fn deeper(frames: usize) {
    let pad = std::hint::black_box([0_u8; 16]);
    if frames == 0 {
        secret_protection_core::clear_stack_bytes(usize::MAX);
    } else {
        deeper(frames - 1);
    }
    std::hint::black_box(&pad);
}

extern "C" fn run(frames: *mut libc::c_void) -> *mut libc::c_void {
    deeper(frames as usize);
    std::ptr::null_mut()
}

fn one(guard: usize, shift: usize, frames: usize) {
    unsafe {
        let base = libc::mmap(
            std::ptr::null_mut(),
            STACK,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_ne!(base, libc::MAP_FAILED);
        assert_eq!(libc::mprotect(base, guard, libc::PROT_NONE), 0);
        let mut attributes: libc::pthread_attr_t = std::mem::zeroed();
        assert_eq!(libc::pthread_attr_init(&mut attributes), 0);
        assert_eq!(libc::pthread_attr_setstack(&mut attributes, base, STACK - shift), 0);
        let mut thread: libc::pthread_t = std::mem::zeroed();
        assert_eq!(libc::pthread_create(&mut thread, &attributes, run, frames as *mut _), 0);
        assert_eq!(libc::pthread_join(thread, std::ptr::null_mut()), 0);
    }
}

fn main() {
    let arguments: Vec<usize> = std::env::args().skip(1).map(|a| a.parse().unwrap()).collect();
    if let [guard, shift, frames] = arguments[..] {
        return one(guard, shift, frames);
    }
    let guard = arguments.first().copied().unwrap_or(16 << 10);
    let program = std::env::current_exe().unwrap();
    let (mut children, mut killed) = (0, Vec::new());
    for shift in (0..65).map(|step| step * 64) {
        for frames in 0..4_usize {
            let status = Command::new(&program)
                .args([guard, shift, frames].map(|number| number.to_string()))
                .status()
                .unwrap();
            children += 1;
            if let Some(signal) = status.signal() {
                killed.push((shift, frames, signal));
            } else {
                assert!(status.success());
            }
        }
    }
    println!("guard {guard}, children: {children}, ended by a signal: {}: {killed:?}", killed.len());
}
