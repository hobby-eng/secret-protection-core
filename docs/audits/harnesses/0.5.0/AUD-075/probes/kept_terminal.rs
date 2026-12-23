//! What the strict check says while this crate keeps copies of the terminal's descriptor that no
//! method names. On a terminal: `python3 -c 'import pty; pty.spawn(["./kept_terminal"])'`.
use secret_protection_core::{CtrlC, HiddenEcho, HiddenInput, TerminalState, open_channels};

fn told(when: &str) {
    match open_channels().unwrap().only(&[0, 1, 2]) {
        Ok(()) => println!("{when}: passes"),
        Err(left) => println!(
            "{when}: refused, unexpected {:?}, complete {}",
            left.channels.iter().map(|c| (c.descriptor, c.kind)).collect::<Vec<_>>(),
            left.complete
        ),
    }
}

fn main() -> std::io::Result<()> {
    told("at the start          ");
    let state = TerminalState::save()?;
    told("a TerminalState kept  ");
    drop(state);
    let echo = HiddenEcho::hide()?;
    told("a HiddenEcho lives    ");
    echo.restore()?;
    let input = HiddenInput::open(CtrlC::Key)?;
    told("a HiddenInput is open ");
    drop(input);
    told("after them            ");
    Ok(())
}
