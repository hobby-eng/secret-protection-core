//! What `ZeroingAllocator` wipes: a block that Rust code frees, and one that a C library takes with
//! `malloc` and frees, as OpenSSL or libsodium do. Each block holds a pattern that is no secret, is
//! freed, and is then read through its old address, which glibc's allocator keeps mapped.
use std::ffi::c_void;

use secret_protection_core::ZeroingAllocator;

#[global_allocator]
static ALLOCATOR: ZeroingAllocator = ZeroingAllocator;

unsafe extern "C" {
    fn malloc(size: usize) -> *mut c_void;
    fn free(pointer: *mut c_void);
}

const SIZE: usize = 4096;

/// How many bytes of the pattern are left between the first 64 bytes, where the allocator keeps its
/// lists, and the end.
fn left(block: *const u8) -> usize {
    // SAFETY: a probe on purpose: the block is freed but still mapped, as nothing was given back.
    (64..SIZE).filter(|&at| unsafe { block.add(at).read_volatile() } == 0xA5).count()
}

fn main() {
    let rust = vec![0xA5_u8; SIZE];
    let old = rust.as_ptr();
    drop(std::hint::black_box(rust));
    let of_rust = left(old);
    // SAFETY: a block of SIZE bytes, written whole and freed once.
    let block = unsafe { malloc(SIZE) }.cast::<u8>();
    assert!(!block.is_null());
    unsafe { block.write_bytes(0xA5, SIZE) };
    let block = std::hint::black_box(block);
    unsafe { free(block.cast()) };
    let of_c = left(block);
    println!("left after Rust's free: {of_rust} of {}; after C's free: {of_c}", SIZE - 64);
}
