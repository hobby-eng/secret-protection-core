//! What `available_memory` says beside what an allocation meets, for AUD-098-FUN006.
//!
//! `rooms group MIB`: in a control group, a work area of MIB written whole, and what of the process
//! then lies in swap. `rooms lock MIB`, `rooms plain MIB`: an ordinary vector of MIB, after
//! `Options::lock_all_memory` or without it. The program asserts that the figure holds the size
//! asked, so what follows happens within it.
use secret_protection_core::{Isolation, Options, WorkArea, available_memory};

fn status(name: &str) -> String {
    let text = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    text.lines()
        .find_map(|line| line.strip_prefix(name))
        .unwrap_or("unread")
        .trim()
        .to_owned()
}

fn told(bytes: usize) {
    let told = available_memory();
    println!("available_memory {told:?}, asked for {bytes}");
    assert!(
        told.is_some_and(|room| room > bytes as u64),
        "the figure holds what is asked for"
    );
}

fn main() {
    let mut words = std::env::args().skip(1);
    let how = words.next().unwrap_or_default();
    let bytes = words
        .next()
        .and_then(|mib| mib.parse::<usize>().ok())
        .unwrap_or(8)
        << 20;
    match how.as_str() {
        "group" => {
            told(bytes);
            let mut area = WorkArea::new(bytes).expect("a work area");
            for page in area.as_mut_slice().chunks_mut(4096) {
                page.fill(1);
            }
            println!(
                "written, locked {}, in swap {}",
                area.is_locked(),
                status("VmSwap:")
            );
        }
        "lock" | "plain" => {
            if how == "lock" {
                let isolation = Isolation::enter_with(Options::new().lock_all_memory());
                println!("memory_locked {}", isolation.memory_locked);
            }
            told(bytes);
            let bytes = vec![1_u8; bytes];
            println!("allocated {}", bytes.len());
        }
        other => panic!("{other}: group, lock or plain"),
    }
}
