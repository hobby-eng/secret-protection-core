// Probe: what one Ctrl+Z does to a program that reads keys, or waits for a command, on a thread
// other than the main one. Run by suspend_loop.py, which gives it a pseudo-terminal as standard
// input, sends the signal and counts the stops.
// Roles: read-main, read-thread, read-protected, command-main, command-thread, each with
// "-interrupt" for Suspend::AsInterrupt, "-hidden" for Suspend::RequestWhileHidden.
use std::io::ErrorKind::Interrupted;
use std::os::unix::process::CommandExt;

use secret_protection_core as spc;

/// Reads keys until `q`, answering each request to stop as the documentation says; how often it
/// had to.
fn read() -> String {
    let mut asked = 0;
    let mut input = spc::HiddenInput::open(spc::CtrlC::Signal).unwrap();
    println!("ready");
    let end = loop {
        match input.next_char() {
            Ok(Some('q')) => break "q read",
            Ok(_) => {}
            Err(error) if error.kind() == Interrupted && spc::suspend_requested() => {
                input.restore().unwrap();
                spc::suspend_now();
                asked += 1;
                input = spc::HiddenInput::open(spc::CtrlC::Signal).unwrap();
                if asked == 100_000 {
                    break "given up";
                }
            }
            Err(error) => panic!("{error}"),
        }
    };
    format!("{end}, suspend_now called {asked} times")
}

/// Waits for a command that stops itself once, then ends with 3.
fn command() -> String {
    println!("ready");
    let mut command = std::process::Command::new("sh");
    command.args(["-c", "kill -STOP $$; exit 3"]).process_group(0);
    let end = spc::run_passing_stop_signals(&mut command).unwrap();
    format!(
        "the command ended with {}, by a signal: {:?}; recorded for the program: {:?}",
        end.code(),
        end.signal(),
        spc::stop_signal()
    )
}

fn main() {
    let role = std::env::args().nth(1).unwrap();
    let suspend = if role.contains("interrupt") {
        spc::Suspend::AsInterrupt
    } else if role.contains("hidden") {
        spc::Suspend::RequestWhileHidden
    } else {
        spc::Suspend::Request
    };
    spc::StopHandling::new().suspend(suspend).install().unwrap();
    let work = if role.starts_with("read") { read } else { command };
    let said = if role.contains("thread") {
        std::thread::spawn(work).join().unwrap()
    } else if role.contains("protected") {
        spc::run_on_protected_stack(1 << 20, spc::StackProperties::default(), work).unwrap().value
    } else {
        work()
    };
    println!("{said}");
}
