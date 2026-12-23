//! What a build that aborts on a panic leaves on the terminal, where the program sets its own panic
//! hook before the first hidden reading (`first`), after it (`late`), and after it with
//! `StopHandling` installed (`handlers`). Build it with `-C panic=abort` against a library built so,
//! as the release profile is, and run it with late_hook.py.
use secret_protection_core::{CtrlC, HiddenInput, PrivateScreen, StopHandling};

fn own_hook() {
    std::panic::set_hook(Box::new(|_| eprintln!("the program's own hook")));
}

fn main() {
    let kind = std::env::args().nth(1).unwrap_or_default();
    if kind == "handlers" {
        StopHandling::new().install().unwrap();
    }
    if kind == "first" {
        own_hook();
    }
    let _hidden = HiddenInput::open(CtrlC::Key).unwrap();
    if kind != "first" {
        own_hook();
    }
    let screen = PrivateScreen::enter().unwrap();
    screen.write("public words\n").unwrap();
    panic!("on purpose");
}
