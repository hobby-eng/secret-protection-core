//! What `StopHandling::install` makes of a signal that the launcher had set to be ignored.
//! `nohup nohup-probe install` against the control `nohup nohup-probe plain`, each sent SIGHUP.
use secret_protection_core::{StopHandling, stop_signal};
use std::time::{Duration, Instant};

fn main() -> std::io::Result<()> {
    let installs = std::env::args().nth(1).as_deref() == Some("install");
    if installs {
        StopHandling::new().install()?;
    }
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(2) {
        if let Some(signal) = stop_signal() {
            println!("recorded {signal:?} after {} ms", start.elapsed().as_millis());
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    println!("ran its 2 s to the end, nothing recorded");
    Ok(())
}
