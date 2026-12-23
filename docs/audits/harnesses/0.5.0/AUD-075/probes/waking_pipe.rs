//! Whether the strict check still passes once `on_stop_signal` has registered its work: on Linux a
//! futex wakes the thread, on macOS a pipe, both of whose ends stay open and have no name to give.
use secret_protection_core::{Keep, close_inherited, on_stop_signal, open_channels};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // SAFETY: first in main; nothing in the process owns a descriptor from 3 on yet.
    let kept = unsafe { close_inherited(Keep::Nothing) }?;
    let expected: Vec<i32> = [0, 1, 2].into_iter().chain(kept).collect();
    let start = open_channels()?;
    println!("before the registration: {:?}", start.only(&expected));
    on_stop_signal(|_| {})?;
    let now = open_channels()?;
    println!("after it, only:          {:?}", now.only(&expected));
    println!("after it, only_since:    {:?}", now.only_since(&start, &expected));
    Ok(())
}
