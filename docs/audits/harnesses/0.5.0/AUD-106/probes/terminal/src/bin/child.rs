//! A program at a pseudo-terminal, driven by drive.py: made-up bytes only. What it found goes to
//! descriptor 3, the word to go on comes from descriptor 4.
use secret_protection_core as spc;
use spc::*;
use std::io::{Read, Write};
use std::os::fd::FromRawFd;

fn say(text: &str) {
    let mut out = unsafe { std::fs::File::from_raw_fd(3) };
    out.write_all(text.as_bytes()).unwrap();
    out.write_all(b"\n").unwrap();
    std::mem::forget(out);
}

fn wait_word() {
    let mut input = unsafe { std::fs::File::from_raw_fd(4) };
    let mut byte = [0];
    let _ = input.read(&mut byte);
    std::mem::forget(input);
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// What the next reader of the terminal would get within `ms` after the end, without waiting for a
/// line: the terminal is asked with FIONREAD and poll, then read.
fn leftovers(ms: i32) -> usize {
    let mut all = 0;
    loop {
        let mut p = libc::pollfd { fd: 0, events: libc::POLLIN, revents: 0 };
        let n = unsafe { libc::poll(&mut p, 1, ms) };
        if n <= 0 || p.revents & libc::POLLIN == 0 {
            return all;
        }
        let mut buf = [0u8; 65536];
        let got = unsafe { libc::read(0, buf.as_mut_ptr().cast(), buf.len()) };
        if got <= 0 {
            return all;
        }
        all += got as usize;
    }
}

extern "C" fn on_signal(_: libc::c_int) {
    restore_terminal_on_signal();
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args[1].as_str();
    let cap: usize = args.get(2).and_then(|a| a.parse().ok()).unwrap_or(256);
    match mode {
        "line" => {
            let mut line = SecretLine::with_capacity(cap);
            say("start");
            let end = read_hidden_line("Password: ", &mut line);
            say(&format!("{:?} {}", end.map_err(|e| e.kind()), hex(line.as_str().as_bytes())));
        }
        "lines" => {
            // One line after another, until the end of the input.
            say("start");
            loop {
                let mut line = SecretLine::with_capacity(cap);
                let end = read_hidden_line("", &mut line);
                let ended = !matches!(end, Ok(LineEnd::Entered) | Err(_));
                say(&format!("{:?} {}", end.map_err(|e| e.kind()), hex(line.as_str().as_bytes())));
                if ended {
                    break;
                }
            }
        }
        "line-stop" => {
            StopHandling::new().install().unwrap();
            let mut line = SecretLine::with_capacity(cap);
            say("start");
            let end = read_hidden_line("Password: ", &mut line);
            say(&format!("{:?} {:?}", end.map_err(|e| e.kind()), stop_signal()));
        }
        "state" => {
            let state = TerminalState::save().unwrap();
            say("ready");
            wait_word();
            let r = state.restore();
            say(&format!("{:?}", r.map_err(|e| e.to_string())));
            say(&format!("left {}", leftovers(300)));
        }
        "echo" => {
            let echo = HiddenEcho::hide().unwrap();
            say("ready");
            wait_word();
            let r = echo.restore();
            say(&format!("{:?}", r.map_err(|e| e.to_string())));
            say(&format!("left {}", leftovers(300)));
        }
        "input" => {
            let input = HiddenInput::open(CtrlC::Key).unwrap();
            say("ready");
            wait_word();
            let r = input.restore();
            say(&format!("{:?}", r.map_err(|e| e.to_string())));
            say(&format!("left {}", leftovers(300)));
        }
        "signal" => {
            let input = HiddenInput::open(CtrlC::Key).unwrap();
            unsafe { libc::signal(libc::SIGUSR1, on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t) };
            say("ready");
            wait_word();
            unsafe { libc::raise(libc::SIGUSR1) };
            say("signalled");
            say(&format!("left {}", leftovers(300)));
            drop(input);
        }
        "exit" => {
            let input = HiddenInput::open(CtrlC::Key).unwrap();
            say("ready");
            wait_word();
            let r = restore_terminal_before_exit();
            say(&format!("{:?}", r.map_err(|e| e.to_string())));
            say(&format!("left {}", leftovers(300)));
            std::mem::forget(input);
            std::process::exit(0);
        }
        "panic" => {
            let _screen = PrivateScreen::enter().unwrap();
            let _input = HiddenInput::open(CtrlC::Key).unwrap();
            say("ready");
            wait_word();
            panic!("on purpose");
        }
        "abort" => {
            StopHandling::new().install().unwrap();
            let _screen = PrivateScreen::enter().unwrap();
            let _input = HiddenInput::open(CtrlC::Key).unwrap();
            say("ready");
            wait_word();
            std::process::abort();
        }
        "screen" => {
            let screen = PrivateScreen::enter().unwrap();
            screen.write("made-up words").unwrap();
            say("ready");
            wait_word();
            say(&format!("{:?}", screen.leave().map_err(|e| e.to_string())));
        }
        _ => panic!("mode"),
    }
    let _ = spc::terminal_size();
}
