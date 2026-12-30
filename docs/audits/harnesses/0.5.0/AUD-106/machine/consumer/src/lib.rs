//! The paths of a secret through `secret-protection-core`, each in a function of its own that no
//! compiler inlines or renames, so that its machine code can be found and read in a release build.
//! The functions named `control_` hold a planted fault each: a check that does not report them
//! reports nothing.

use std::hint::black_box;
use std::mem::MaybeUninit;

use secret_protection_core::{Secret, SecretText, SecretVec, equal_bytes, with_cleared_stack};

/// # Safety
/// `bytes` points to `length` readable bytes.
unsafe fn slice<'a>(bytes: *const u8, length: usize) -> &'a [u8] {
    // SAFETY: the caller's promise.
    unsafe { std::slice::from_raw_parts(bytes, length) }
}

/// Two slices of any length: the lengths are public, the bytes secret.
///
/// # Safety
/// Each pointer has its length of readable bytes behind it.
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn secret_path_equal_bytes(
    a: *const u8,
    a_length: usize,
    b: *const u8,
    b_length: usize,
) -> bool {
    // SAFETY: the caller's promise.
    unsafe { equal_bytes(slice(a, a_length), slice(b, b_length)) }
}

/// Two values of 16 bytes, a length the compiler knows and may unroll or vectorize.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn secret_path_equal_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    equal_bytes(a, b)
}

/// Two values of 32 bytes, as a tag or a checksum.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn secret_path_equal_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    equal_bytes(a, b)
}

/// The contents of a `Secret` against bytes from outside.
///
/// # Safety
/// `b` points to `length` readable bytes.
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn secret_path_equal_secret(a: &Secret, b: *const u8, length: usize) -> bool {
    // SAFETY: the caller's promise.
    equal_bytes(a.as_bytes(), unsafe { slice(b, length) })
}

/// The drop of a `Secret`, which wipes its pages.
///
/// # Safety
/// `secret` holds a live value, which nothing uses afterwards.
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn secret_path_drop_secret(secret: *mut Secret) {
    // SAFETY: the caller's promise.
    unsafe { secret.drop_in_place() }
}

/// The drop of a `SecretText`.
///
/// # Safety
/// `text` holds a live value, which nothing uses afterwards.
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn secret_path_drop_text(text: *mut SecretText) {
    // SAFETY: the caller's promise.
    unsafe { text.drop_in_place() }
}

/// The drop of a `SecretVec` of numbers, such as the numbers of words.
///
/// # Safety
/// `values` holds a live value, which nothing uses afterwards.
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn secret_path_drop_vec(values: *mut SecretVec<u16>) {
    // SAFETY: the caller's promise.
    unsafe { values.drop_in_place() }
}

/// The drop of a `SecretVec` of keys, values larger than a register.
///
/// # Safety
/// `keys` holds a live value, which nothing uses afterwards.
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn secret_path_drop_keys(keys: *mut SecretVec<[u8; 32]>) {
    // SAFETY: the caller's promise.
    unsafe { keys.drop_in_place() }
}

/// Work with a copy of the key on its own stack, as a computation keeps one: `black_box` is what
/// uses it. Returns the length, no part of the key.
#[inline(always)]
fn work(key: &[u8]) -> usize {
    let mut copy = [0_u8; 64];
    let length = key.len().min(64);
    copy[..length].copy_from_slice(&key[..length]);
    black_box(&mut copy);
    length
}

/// `with_cleared_stack` around that work, the key captured by reference.
///
/// # Safety
/// `key` points to `length` readable bytes.
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn secret_path_cleared_stack(key: *const u8, length: usize) -> usize {
    // SAFETY: the caller's promise.
    let key = unsafe { slice(key, length) };
    with_cleared_stack(|| work(key))
}

/// The same with the key captured by value and given back by value, which the guide says leaves no
/// second copy in the frames of the call in an optimized build.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn secret_path_cleared_stack_value(key: &[u8; 32], out: &mut MaybeUninit<[u8; 32]>) {
    let key = *key;
    out.write(with_cleared_stack(move || {
        let mut key = key;
        black_box(&mut key);
        key
    }));
}

/// Planted fault: a comparison that stops at the first difference.
///
/// # Safety
/// Each pointer has `length` readable bytes behind it.
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn control_leaky_equal(a: *const u8, b: *const u8, length: usize) -> bool {
    // SAFETY: the caller's promise.
    let (a, b) = unsafe { (slice(a, length), slice(b, length)) };
    for at in 0..length {
        if a[at] != b[at] {
            return false;
        }
    }
    true
}

/// Planted fault: the same work with nothing that clears its stack.
///
/// # Safety
/// `key` points to `length` readable bytes.
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn control_uncleared_stack(key: *const u8, length: usize) -> usize {
    // SAFETY: the caller's promise.
    work(unsafe { slice(key, length) })
}

/// Planted fault: a wipe with ordinary writes before the memory is given back, which the compiler
/// may drop, as nothing reads them.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn control_lost_wipe(key: &[u8; 32]) -> u8 {
    let mut copy = Box::new(*key);
    black_box(&mut copy);
    let first = copy[0] & 1;
    copy.fill(0);
    first
}

pub mod secret_marks;
pub mod timing;
