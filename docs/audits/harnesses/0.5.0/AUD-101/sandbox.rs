//! What `sandbox.py` starts at a shell's prompt: `sandbox line` reads a hidden line, `sandbox screen` shows a
//! private screen for a moment, `sandbox left` reads keys whose shell is gone. The answer goes to the file `REPORT`.
use secret_protection_core::{CtrlC, HiddenInput, PrivateScreen, SecretLine, read_hidden_line};
use std::time::Duration;

fn main() {
    let said = match std::env::args().nth(1).as_deref() {
        Some("line") => {
            let mut line = SecretLine::with_capacity(64);
            read_hidden_line("", &mut line).map(|_| line.as_str().to_owned())
        }
        Some("screen") => PrivateScreen::enter().and_then(|screen| {
            screen.write("shown words")?;
            std::thread::sleep(Duration::from_millis(300));
            screen.leave().map(|()| "left".to_owned())
        }),
        Some("left") => {
            let mut input = HiddenInput::open(CtrlC::Signal).unwrap();
            std::fs::write(std::env::var("REPORT").unwrap(), "reads").unwrap();
            loop {
                match input.key_within(Duration::from_millis(100)) {
                    Ok(true) => break input.next_char().map(|key| format!("{key:?}")),
                    Ok(false) => {}
                    Err(error) => break Err(error),
                }
            }
        }
        _ => panic!("a case"),
    };
    let said = said.unwrap_or_else(|error| format!("refused: {error}"));
    std::fs::write(std::env::var("REPORT").unwrap(), said).unwrap();
}
