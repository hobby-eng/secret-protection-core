//! `terminal REPORT CASE`: a hidden line or a private screen, and what came of it, added to the file
//! REPORT, for `terminal.py`.
use secret_protection_core::{
    Isolation, Options, PrivateScreen, SecretLine, read_hidden_line, restore_terminal_on_signal,
};
use std::io::Write;

fn main() {
    let words: Vec<String> = std::env::args().collect();
    let mut report = std::fs::OpenOptions::new().append(true).create(true).open(&words[1]).unwrap();
    if words[2] == "screen" {
        let screen = PrivateScreen::enter().unwrap();
        // What a handler of a signal does.
        restore_terminal_on_signal();
        let kind = screen.write("made-up").map_err(|error| error.kind());
        drop(screen);
        return writeln!(report, "{kind:?}").unwrap();
    }
    let _isolation = (words[2] == "leaving").then(|| Isolation::enter_with(Options::new().leave_terminal()));
    let mut line = SecretLine::with_capacity(64);
    let end = read_hidden_line("Made-up word: ", &mut line).map_err(|error| error.kind());
    writeln!(report, "{end:?} {:?}", line.as_str()).unwrap();
}
