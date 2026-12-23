//! Disposable Unix test process. Standard input comes only from the companion test.
#![forbid(unsafe_code)]

use secret_protection_core::{
    CtrlC, HiddenInput, StopHandling, restore_terminal_on_signal, run_passing_stop_signals,
    suspend_requested,
};
use std::io::{self, Write};
use std::process::Command;
use std::time::Duration;

fn main() -> io::Result<()> {
    let mode = std::env::args().nth(1).expect("test case");
    if mode == "command" {
        StopHandling::new().install()?;
        println!("ready");
        io::stdout().flush()?;
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        assert!(suspend_requested());
        let _end = run_passing_stop_signals(&mut Command::new("/bin/true"))?;
        println!("after {}", suspend_requested());
    } else {
        let mut input = HiddenInput::open(CtrlC::Signal)?;
        let restore = std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(30));
            restore_terminal_on_signal();
            println!("restored");
            io::stdout().flush().unwrap();
        });
        let kind = match mode.as_str() {
            "key" => input.key_within(Duration::from_secs(2)).unwrap_err().kind(),
            "char" => input.next_char().unwrap_err().kind(),
            _ => panic!("unknown case"),
        };
        restore.join().unwrap();
        assert_eq!(kind, io::ErrorKind::Interrupted);
        input.restore()?;
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        println!("after {line:?}");
    }
    Ok(())
}
