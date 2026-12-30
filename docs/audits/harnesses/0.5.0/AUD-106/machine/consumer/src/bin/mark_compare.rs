//! CHECK-SEC-013, the paths: Memcheck reports each branch and each address that depends on a byte
//! marked secret. Run it under Valgrind with `leaky` first, which must be reported, then with
//! `equal`, the library's comparisons.

use std::hint::black_box;

use machine_consumer::secret_marks::{mark_public, mark_secret};
use machine_consumer::{
    control_leaky_equal, secret_path_equal_16, secret_path_equal_32, secret_path_equal_bytes,
    secret_path_equal_secret,
};
use secret_protection_core::Secret;

/// The answer as a public value: it may be compared and shown.
fn told(answer: bool) -> bool {
    let answer = black_box(answer);
    // SAFETY: a `bool` is one byte, which lives for the call.
    mark_public(unsafe { std::slice::from_raw_parts((&raw const answer).cast::<u8>(), 1) });
    answer
}

fn bytes(length: usize) -> Vec<u8> {
    (0..length).map(|at| (at * 7 + 3) as u8).collect()
}

fn leaky() {
    let (a, mut b) = (bytes(32), bytes(32));
    b[9] ^= 1;
    mark_secret(&a);
    // SAFETY: two live vectors of 32 bytes.
    assert!(!told(unsafe {
        control_leaky_equal(a.as_ptr(), b.as_ptr(), 32)
    }));
}

fn equal() -> usize {
    let mut compared = 0;
    for length in [0_usize, 1, 2, 15, 16, 17, 31, 32, 33, 64, 1000] {
        // Nowhere, or in the byte named.
        for differs in [
            None,
            Some(0),
            Some(length / 2),
            Some(length.wrapping_sub(1)),
        ] {
            let (a, mut b) = (bytes(length), bytes(length));
            if let Some(byte) = differs.and_then(|at| b.get_mut(at)) {
                *byte ^= 0x40;
            }
            let equal = a == b;
            let mut held = Secret::with_capacity(length);
            held.push(&a).expect("it has the room");
            mark_secret(&a);
            mark_secret(&b);
            mark_secret(held.as_bytes());
            // SAFETY: live buffers with their own lengths.
            let answers = unsafe {
                [
                    secret_path_equal_bytes(a.as_ptr(), length, b.as_ptr(), length),
                    secret_path_equal_secret(&held, b.as_ptr(), length),
                ]
            };
            for answer in answers {
                assert_eq!(told(answer), equal);
                compared += 1;
            }
            if let (Ok(a), Ok(b)) = (a.as_slice().try_into(), b.as_slice().try_into()) {
                assert_eq!(told(secret_path_equal_16(a, b)), equal);
                compared += 1;
            }
            if let (Ok(a), Ok(b)) = (a.as_slice().try_into(), b.as_slice().try_into()) {
                assert_eq!(told(secret_path_equal_32(a, b)), equal);
                compared += 1;
            }
        }
    }
    compared
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("leaky") => leaky(),
        Some("equal") => println!("{} comparisons of marked bytes", equal()),
        _ => {
            eprintln!("leaky or equal");
            std::process::exit(2);
        }
    }
}
