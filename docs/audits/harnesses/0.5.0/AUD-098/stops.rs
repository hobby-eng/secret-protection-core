//! Runs a command as a job of a shell would: MODE is what Ctrl+Z does, COMMAND what runs.
//! With `screen` a private screen with a made-up text is up meanwhile.
use secret_protection_core::{
    PrivateScreen, StopHandling, Suspend, run_passing_stop_signals, stop_signal,
};
use std::process::Command;
fn main() {
    let words: Vec<String> = std::env::args().skip(1).collect();
    let suspend = match words[0].as_str() {
        "none" => None,
        "unhandled" => Some(Suspend::Unhandled),
        "request" => Some(Suspend::Request),
        "hidden" => Some(Suspend::RequestWhileHidden),
        "interrupt" => Some(Suspend::AsInterrupt),
        other => panic!("no such mode: {other}"),
    };
    if let Some(suspend) = suspend {
        StopHandling::new().suspend(suspend).install().unwrap();
    }
    let screen = (words[1] == "screen").then(|| {
        let screen = PrivateScreen::enter().unwrap();
        screen.write("MADE UP TEXT").unwrap();
        screen
    });
    let mut command = Command::new(&words[2]);
    command.args(&words[3..]);
    println!("ready");
    let end = run_passing_stop_signals(&mut command);
    drop(screen);
    println!("end {end:?}, signal {:?}", stop_signal());
}
