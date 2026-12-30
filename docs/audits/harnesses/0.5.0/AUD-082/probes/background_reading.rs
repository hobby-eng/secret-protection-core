//! FUN004: reads one hidden line, for background_reading.py. With the argument `handled` it first installs
//! `StopHandling` and the work of `on_stop_signal`.
use secret_protection_core::{SecretLine, StopHandling, on_stop_signal, read_hidden_line};

fn main() {
    if std::env::args().nth(1).as_deref() == Some("handled") {
        StopHandling::new().install().unwrap();
        on_stop_signal(|signal| {
            eprintln!("work ran for {signal:?}");
            std::process::exit(signal.exit_status().into());
        })
        .unwrap();
    }
    let mut line = SecretLine::with_capacity(64);
    let end = read_hidden_line("Password: ", &mut line);
    eprintln!("the reading ended: {end:?}");
}
