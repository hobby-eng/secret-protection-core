//! AUD-075 probe: a program that answers Ctrl+C itself, by this library's own handlers, and holds
//! `KeepAwake`. Synthetic; no secret.
use secret_protection_core::{KeepAwake, StopHandling, on_stop_signal, stop_signal};
use std::io::Write;

fn main() {
    StopHandling::new().restart_calls().install().unwrap();
    on_stop_signal(|signal| {
        println!("handled {signal:?}, going on");
        let _ = std::io::stdout().flush();
    })
    .unwrap();
    let awake = KeepAwake::new("AUD-075 synthetic probe");
    println!("hold: {}", if awake.is_ok() { "given" } else { "refused" });
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).unwrap();
    println!(
        "still running after {:?}; the value is still held: {}",
        stop_signal(),
        awake.is_ok()
    );
    let _ = std::io::stdout().flush();
    line.clear();
    std::io::stdin().read_line(&mut line).unwrap();
    drop(awake);
    println!("dropped");
}
