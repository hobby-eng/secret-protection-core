//! A whole hidden line on the process's own standard streams, each pointed at a pseudo-terminal,
//! in processes of their own: what every way to end it answers and leaves in the line, which
//! terminal has the prompt, and which one gives the size.

use std::io::{ErrorKind, Write as _};
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::{LineEnd, SecretLine, read_hidden_line};
use crate::os::{
    StreamTo, alone, before_the_restore, for_reading, gives_keys, pseudo_terminal, shown,
    sized_terminal,
};

#[test]
fn a_line_not_taken_is_told_and_leaves_nothing_in_a_process_of_its_own() {
    alone(
        module_path!(),
        "a_line_not_taken_is_told_and_leaves_nothing",
    );
}

/// Ctrl+C, a line too long, a control key, a key not told for certain, and a terminal closed after
/// a good line, before it was put back, where the system says so: each is the answer, and none of what was typed stays in the
/// line. The prompt shows, then the line break after it, and nothing else.
#[test]
#[ignore = "run in a process of its own by the check above"]
fn a_line_not_taken_is_told_and_leaves_nothing() {
    let (controller, terminal) = pseudo_terminal();
    let controller = Arc::new(Mutex::new(Some(std::fs::File::from(controller))));
    let _input = StreamTo::new(libc::STDIN_FILENO, terminal.as_raw_fd());
    let _output = StreamTo::new(libc::STDOUT_FILENO, terminal.as_raw_fd());
    let read = |typed: &str| {
        let mut line = SecretLine::with_capacity(4);
        let answer = std::thread::scope(|scope| {
            scope.spawn(|| {
                let start = Instant::now();
                while !gives_keys(&terminal) && start.elapsed() < crate::patience::COMING {
                    std::thread::sleep(Duration::from_millis(1));
                }
                let mut keys = controller.lock().unwrap();
                keys.as_mut().unwrap().write_all(typed.as_bytes()).unwrap();
            });
            read_hidden_line("Password: ", &mut line)
        });
        (answer, line.as_str().to_owned())
    };
    for (typed, ended, left) in [
        ("word\r", Ok(LineEnd::Entered), "word"),
        ("word\x03", Ok(LineEnd::Cancelled), ""),
        ("\x04", Ok(LineEnd::EndOfInput), ""),
        ("\x1a", Ok(LineEnd::EndOfInput), ""),
        ("words\r", Err(ErrorKind::InvalidInput), ""),
        ("wor\t\r", Err(ErrorKind::InvalidData), ""),
        ("wor\x1bOl\r", Err(ErrorKind::InvalidData), ""),
    ] {
        let (answer, line) = read(typed);
        let answer = answer.map_err(|error| error.kind());
        assert_eq!((answer, &*line), (ended, left), "{typed:?}");
        let shows = shown(controller.lock().unwrap().as_ref().unwrap());
        assert_eq!(shows, "Password: \r\r\n", "{typed:?}");
    }
    let closes = Arc::clone(&controller);
    before_the_restore(move || drop(closes.lock().unwrap().take()));
    let (answer, line) = read("word\r");
    if cfg!(target_vendor = "apple") {
        // Which takes settings for a closed terminal too: the line was typed whole.
        assert_eq!((answer.unwrap(), &*line), (LineEnd::Entered, "word"));
    } else {
        // The system's own refusal of the settings.
        assert!(answer.unwrap_err().raw_os_error().is_some());
        assert_eq!(line, "");
    }
}

#[test]
fn the_prompt_goes_to_the_terminal_that_is_read_in_a_process_of_its_own() {
    alone(
        module_path!(),
        "the_prompt_goes_to_the_terminal_that_is_read",
    );
}

/// Standard input open for reading alone, so that the prompt goes elsewhere: to standard output
/// where that is the same terminal, though standard error, asked first, is another one; to that
/// other one where there is nothing better; and nowhere where there is none.
#[test]
#[ignore = "run in a process of its own by the check above"]
fn the_prompt_goes_to_the_terminal_that_is_read() {
    let (controller, terminal) = pseudo_terminal();
    let (other_controller, other) = pseudo_terminal();
    let reads = for_reading(&terminal);
    let nowhere = std::fs::File::open("/dev/null").unwrap();
    let _input = StreamTo::new(libc::STDIN_FILENO, reads.as_raw_fd());
    for (output, error, first, second) in [
        (terminal.as_raw_fd(), other.as_raw_fd(), "Password: ", ""),
        (nowhere.as_raw_fd(), other.as_raw_fd(), "", "Password: "),
        (nowhere.as_raw_fd(), nowhere.as_raw_fd(), "", ""),
    ] {
        let to_output = StreamTo::new(libc::STDOUT_FILENO, output);
        let to_error = StreamTo::new(libc::STDERR_FILENO, error);
        let mut open = crate::HiddenInput::open(crate::CtrlC::Signal).unwrap();
        open.write("Password: ").unwrap();
        open.restore().unwrap();
        drop((to_output, to_error));
        assert_eq!(
            (&*shown(&controller), &*shown(&other_controller)),
            (first, second)
        );
    }
}

#[test]
fn the_size_is_that_of_the_first_stream_with_one_in_a_process_of_its_own() {
    alone(
        module_path!(),
        "the_size_is_that_of_the_first_stream_with_one",
    );
}

/// Standard error, then standard output, then standard input: the first that is a terminal.
#[test]
#[ignore = "run in a process of its own by the check above"]
fn the_size_is_that_of_the_first_stream_with_one() {
    let (input, output, error) = (sized_terminal(10), sized_terminal(20), sized_terminal(30));
    let nowhere = std::fs::File::open("/dev/null").unwrap();
    let _input = StreamTo::new(libc::STDIN_FILENO, input.1.as_raw_fd());
    let mut sizes = Vec::new();
    for (to_output, to_error) in [
        (output.1.as_raw_fd(), error.1.as_raw_fd()),
        (output.1.as_raw_fd(), nowhere.as_raw_fd()),
        (nowhere.as_raw_fd(), nowhere.as_raw_fd()),
    ] {
        let to_output = StreamTo::new(libc::STDOUT_FILENO, to_output);
        let to_error = StreamTo::new(libc::STDERR_FILENO, to_error);
        sizes.push(crate::terminal_size());
        drop((to_output, to_error));
    }
    assert_eq!(sizes, [Some((30, 24)), Some((20, 24)), Some((10, 24))]);
}
