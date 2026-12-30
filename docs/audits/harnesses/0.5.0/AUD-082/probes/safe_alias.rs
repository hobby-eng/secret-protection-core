//! A program of safe code alone: one thread makes a secret, holds it and looks whether it is as it was
//! made; the other keeps lists of vectors, which the allocator maps one by one (MALLOC_MMAP_THRESHOLD_ in
//! the environment), and looks whether they hold what it wrote. Where the kernel refuses secret memory at
//! mmap, a vector can lose its memory and the secret take the place. Synthetic data.
//!     safe_alias SECRET_BYTES VECTOR_BYTES SECONDS
//! Ends with 3 where an ordinary vector holds bytes of the secret, 4 where the secret holds the other
//! thread's bytes, 0 where nothing was lost; a memory that is gone ends it by SIGSEGV.
use secret_protection_core::Secret;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

static DONE: AtomicBool = AtomicBool::new(false);
static SECRETS: AtomicU64 = AtomicU64::new(0);
const SECRET: u8 = 0x53;
const VECTOR: u8 = 0xA5;

fn main() {
    let number = |at| std::env::args().nth(at).unwrap().parse::<usize>().unwrap();
    let (secret, vector, seconds) = (number(1), number(2), number(3));
    // The first secret before any thread, as the guide asks for: from then on the crate takes secret memory.
    drop(Secret::with_capacity(1));
    let start = Instant::now();
    let maker = std::thread::spawn(move || {
        let words = vec![SECRET; secret];
        while !DONE.load(Ordering::Relaxed) {
            let mut held = Secret::with_capacity(secret);
            held.push(&words).unwrap();
            SECRETS.fetch_add(1, Ordering::Relaxed);
            std::thread::sleep(Duration::from_millis(1));
            let others = held.as_bytes().iter().filter(|byte| **byte != SECRET).count();
            if others > 0 {
                println!("the secret holds {others} bytes that it was not given, first {:#x}", held.as_bytes().iter().find(|byte| **byte != SECRET).unwrap());
                std::process::exit(4);
            }
        }
    });
    let mut vectors = 0_u64;
    while start.elapsed() < Duration::from_secs(seconds as u64) {
        // Half of the lists are filled as they are made, half once all their memory is there.
        let late = vectors % 128 != 0;
        let mut list: Vec<Vec<u8>> = Vec::with_capacity(64);
        for _ in 0..64 {
            list.push(if late { Vec::with_capacity(vector) } else { vec![VECTOR; vector] });
            vectors += 1;
        }
        list.iter_mut().for_each(|bytes| bytes.resize(vector, VECTOR));
        std::thread::sleep(Duration::from_micros(300));
        for bytes in &list {
            let seen = bytes.iter().filter(|byte| **byte == SECRET).count();
            if seen > 0 {
                println!("an ordinary vector holds {seen} bytes of the secret");
                std::process::exit(3);
            }
        }
    }
    DONE.store(true, Ordering::Relaxed);
    maker.join().unwrap();
    println!("nothing lost: {vectors} vectors, {} secrets", SECRETS.load(Ordering::Relaxed));
}
