// Probe: does `suspend_now` stop the job when it is called on a thread other than the main one?
// Usage: suspend_threads            runs every case below as a child in a process group of its own
//        suspend_threads child CASE  the child itself
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use secret_protection_core as spc;

unsafe extern "C" {
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn kill(pid: i32, signal: i32) -> i32;
}
const WNOHANG: i32 = 1;
const WUNTRACED: i32 = 2;
const SIGCONT: i32 = 18;
const ROUNDS: usize = 200;

/// Calls `suspend_now` ROUNDS times; how often the handler took the signal instead.
fn suspends() -> usize {
    let mut taken = 0;
    for _ in 0..ROUNDS {
        spc::suspend_now();
        // Cleared by suspend_now before it stops the job: set again only by the handler.
        std::thread::sleep(Duration::from_micros(200));
        if spc::suspend_requested() || spc::stop_signal().is_some() {
            taken += 1;
            spc::forget_cancel();
        }
    }
    taken
}

fn child(case: &str) {
    let suspend = if case.contains("interrupt") {
        spc::Suspend::AsInterrupt
    } else if case.contains("hidden") {
        spc::Suspend::RequestWhileHidden
    } else {
        spc::Suspend::Request
    };
    spc::StopHandling::new().suspend(suspend).install().unwrap();
    let taken = if case.contains("thread") {
        std::thread::spawn(suspends).join().unwrap()
    } else {
        suspends()
    };
    println!("handler took it {taken} of {ROUNDS}");
}

fn main() {
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() == Some("child") {
        return child(&args.next().unwrap());
    }
    for case in ["main", "thread", "main-hidden", "thread-hidden", "main-interrupt", "thread-interrupt"] {
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["child", case])
            .stdin(Stdio::null())
            .process_group(0)
            .spawn()
            .unwrap();
        let id = child.id() as i32;
        let (mut stops, start) = (0, Instant::now());
        let end = loop {
            let mut status = 0;
            let waited = unsafe { waitpid(id, &mut status, WNOHANG | WUNTRACED) };
            if waited == 0 {
                std::thread::sleep(Duration::from_micros(100));
                if start.elapsed() > Duration::from_secs(10) {
                    unsafe { kill(id, 9) };
                }
                continue;
            }
            if status & 0xff == 0x7f {
                stops += 1;
                unsafe { kill(id, SIGCONT) };
                continue;
            }
            break status;
        };
        println!("{case}: stops {stops} of {ROUNDS}, end status {end}, {:?}\n", start.elapsed());
    }
}
