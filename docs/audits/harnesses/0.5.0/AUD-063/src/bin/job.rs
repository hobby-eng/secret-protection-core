//! Private process-group fixture for check-job.py. Never suspend a caller's job.
use secret_protection_core as spc;
use std::{fs, io, process};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The controller owns a new session and starts this child alone in a new group.
    let parent = std::env::var("SPC_TEST_CONTROLLER")?.parse::<u32>()?;
    let stat = fs::read_to_string("/proc/self/stat")?;
    let mut fields = stat
        .rsplit_once(')')
        .ok_or("missing comm")?
        .1
        .split_whitespace();
    let ids = fields
        .by_ref()
        .skip(1)
        .take(3)
        .map(str::parse::<u32>)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(ids, [parent, process::id(), parent]);
    assert_ne!(parent, process::id());

    let reading = spc::Reading::new().dropped(0);
    for mode in [spc::CtrlC::Key, spc::CtrlC::Signal] {
        let error = spc::HiddenInput::open_with(mode, reading)
            .err()
            .ok_or("unexpected terminal")?;
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }
    let mut line = spc::SecretLine::with_capacity(8);
    line.push('x')?;
    let error = spc::read_hidden_line_with("", &mut line, reading)
        .err()
        .ok_or("unexpected successful read")?;
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert!(line.as_secret().as_bytes().is_empty());

    spc::StopHandling::new().restart_calls().install()?;
    assert!(!spc::suspend_requested());
    spc::suspend_now();
    assert!(!spc::suspend_requested());
    println!("refusals, empty line, restartable handlers and resume passed");
    Ok(())
}
