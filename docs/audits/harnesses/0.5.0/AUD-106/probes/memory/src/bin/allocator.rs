//! Whether a program with `ZeroingAllocator` hands the C library any block that still holds a mark:
//! `free` and `realloc` of the C library are looked at as the program calls them. glibc only.
use std::ffi::c_void;
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

#[cfg(feature = "zeroing")]
#[global_allocator]
static ALLOCATOR: secret_protection_core::ZeroingAllocator = secret_protection_core::ZeroingAllocator;

const MARK: [u8; 16] = *b"AUD106-made-up-!";
static FREED: AtomicUsize = AtomicUsize::new(0);
static MARKED: AtomicUsize = AtomicUsize::new(0);
static MOVED: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" {
    fn __libc_free(block: *mut c_void);
    fn __libc_realloc(block: *mut c_void, bytes: usize) -> *mut c_void;
    fn malloc_usable_size(block: *mut c_void) -> usize;
}

#[unsafe(no_mangle)]
unsafe extern "C" fn free(block: *mut c_void) {
    if !block.is_null() {
        let bytes = unsafe { malloc_usable_size(block) };
        let held = unsafe { std::slice::from_raw_parts(block.cast::<u8>(), bytes) };
        FREED.fetch_add(1, Relaxed);
        if held.windows(16).any(|word| word == MARK) {
            MARKED.fetch_add(1, Relaxed);
        }
    }
    unsafe { __libc_free(block) }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn realloc(block: *mut c_void, bytes: usize) -> *mut c_void {
    MOVED.fetch_add(1, Relaxed);
    unsafe { __libc_realloc(block, bytes) }
}

#[repr(align(4096))]
struct Page([u8; 4096]);

fn main() {
    let count = |what: &str, work: fn()| {
        let before = [&FREED, &MARKED, &MOVED].map(|n| n.load(Relaxed));
        work();
        let after = [&FREED, &MARKED, &MOVED].map(|n| n.load(Relaxed));
        println!("{what}: {} freed, {} of them with the mark, {} reallocations of the system's", after[0] - before[0], after[1] - before[1], after[2] - before[2]);
    };
    count("a vector that grows from 16 bytes to 1 MiB", || {
        let mut text = Vec::new();
        while text.len() < 1 << 20 { text.extend_from_slice(&MARK); }
        black_box(&text);
    });
    count("a vector cut and shrunk to fit", || {
        let mut text = MARK.repeat(100);
        text.truncate(16);
        text.shrink_to_fit();
        black_box(&text);
    });
    count("spare room after a cut", || {
        let mut text = MARK.repeat(100);
        text.clear();
        black_box(&text);
    });
    count("a box aligned to a page", || {
        let mut page = Box::new(Page([0; 4096]));
        for piece in page.0.chunks_exact_mut(16) { piece.copy_from_slice(&MARK); }
        black_box(&page);
    });
    count("strings, a map and a formatted text", || {
        let text = String::from_utf8(MARK.to_vec()).unwrap();
        let map: std::collections::HashMap<String, String> = (0..50).map(|n| (format!("{n}{text}"), text.clone())).collect();
        black_box(&map);
    });
}
