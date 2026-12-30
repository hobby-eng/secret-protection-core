//! How long after the stop of its command a program is told of the one Ctrl+Z that both get, and
//! how long a sleep of 20 ms takes there, for AUD-102-FUN007. No argument, or the number of tries:
//! the terminal's side. `session` plays the shell, `program` the program, which handles SIGTSTP,
//! `idle` a command that sleeps and `spawns` one that starts a short program again and again. It
//! only measures: exit 0 once all is told.
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::time::{Duration, Instant};

static START: OnceLock<Instant> = OnceLock::new();
/// When the handler ran and when the command was seen stopped, in microseconds; 0 for not yet.
static TOLD: AtomicU64 = AtomicU64::new(0);
static STOPPED: AtomicU64 = AtomicU64::new(0);

fn now() -> u64 {
    START.get().unwrap().elapsed().as_micros() as u64
}

extern "C" fn told(_: libc::c_int) {
    let _ = TOLD.compare_exchange(0, now(), SeqCst, SeqCst);
}

fn me(args: &[&str]) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command.args(args);
    command
}

fn until_set(at: &AtomicU64) {
    let start = Instant::now();
    while at.load(SeqCst) == 0 && start.elapsed() < Duration::from_secs(3) {
        std::thread::sleep(Duration::from_micros(200));
    }
}

fn shown(name: &str, mut all: Vec<f64>) -> String {
    all.sort_by(f64::total_cmp);
    match (all.get(all.len() / 2), all.last()) {
        (Some(half), Some(most)) => format!("{name}: median {half:.2}, most {most:.2} ms"),
        _ => format!("{name}: none"),
    }
}

fn program(kind: &str, tries: usize) {
    let handler = told as extern "C" fn(libc::c_int) as libc::sighandler_t;
    // SAFETY: signal takes a number and a handler that only stores a time.
    unsafe { libc::signal(libc::SIGTSTP, handler) };
    let (mut late, mut slept) = (Vec::new(), Vec::new());
    for _ in 0..tries {
        TOLD.store(0, SeqCst);
        STOPPED.store(0, SeqCst);
        let mut child = (me(&[kind])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn())
        .unwrap();
        child.stdout.as_mut().unwrap().read_exact(&mut [0]).unwrap();
        let id = child.id();
        let watcher = std::thread::spawn(move || {
            // SAFETY: a zeroed siginfo_t is valid; waitid writes it for the call and reaps nothing.
            let info = unsafe {
                let mut info: libc::siginfo_t = std::mem::zeroed();
                let ends = libc::WSTOPPED | libc::WEXITED | libc::WNOWAIT;
                while libc::waitid(libc::P_PID, id, &raw mut info, ends) != 0 {}
                info
            };
            if info.si_code == libc::CLD_STOPPED {
                STOPPED.store(now(), SeqCst);
            }
        });
        println!("key");
        until_set(&TOLD);
        let begin = Instant::now();
        std::thread::sleep(Duration::from_millis(20));
        slept.push(begin.elapsed().as_secs_f64() * 1000.0);
        until_set(&STOPPED);
        let (told, stopped) = (TOLD.load(SeqCst), STOPPED.load(SeqCst));
        child.kill().unwrap();
        // SAFETY: continues what the key stopped in this program's own group.
        unsafe { libc::kill(0, libc::SIGCONT) };
        watcher.join().unwrap();
        child.wait().unwrap();
        if told != 0 && stopped != 0 {
            late.push((told as f64 - stopped as f64) / 1000.0);
        }
    }
    let (seen, late) = (late.len(), shown("told after the stop", late));
    println!(
        "{seen} of {tries} | {late} | {}",
        shown("a sleep of 20 ms", slept)
    );
}

/// Makes the terminal of standard input this session's, and the program below it the one in front.
fn session(kind: &str, tries: &str) {
    let mut program = me(&["program", kind, tries]);
    // SAFETY: only calls that a child may make between fork and exec, with integers.
    unsafe {
        libc::signal(libc::SIGTTOU, libc::SIG_IGN);
        program.pre_exec(|| {
            libc::setpgid(0, 0);
            libc::tcsetpgrp(0, libc::getpid());
            libc::signal(libc::SIGTTOU, libc::SIG_DFL);
            libc::signal(libc::SIGTSTP, libc::SIG_DFL);
            Ok(())
        });
    }
    assert!(program.status().unwrap().success());
}

fn on_a_terminal(kind: &str, tries: &str) {
    // SAFETY: posix_openpt and open make descriptors owned once here; the others take them; ptsname
    // gives a name that open reads at once, on the only thread that asks for one.
    let (mut controller, terminal) = unsafe {
        let controller = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        assert!(controller >= 0);
        assert_eq!(
            (libc::grantpt(controller), libc::unlockpt(controller)),
            (0, 0)
        );
        let terminal = libc::open(libc::ptsname(controller), libc::O_RDWR | libc::O_NOCTTY);
        assert!(terminal >= 0);
        for one in [controller, terminal] {
            libc::fcntl(one, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        (
            File::from_raw_fd(controller),
            OwnedFd::from_raw_fd(terminal),
        )
    };
    // macOS lets a session's first process end only once its terminal's output is read.
    let mut output = controller.try_clone().unwrap();
    std::thread::spawn(move || while matches!(output.read(&mut [0; 256]), Ok(1..)) {});
    let mut shell = me(&["session", kind, tries]);
    shell.stdin(terminal).stdout(Stdio::piped());
    // SAFETY: only calls that a child may make between fork and exec, with integers.
    unsafe {
        shell.pre_exec(|| {
            libc::setsid();
            assert_eq!(libc::ioctl(0, libc::TIOCSCTTY as _, 0), 0);
            Ok(())
        });
    }
    let mut shell = shell.spawn().unwrap();
    for line in BufReader::new(shell.stdout.take().unwrap()).lines() {
        match line.unwrap().as_str() {
            "key" => controller.write_all(&[0x1a]).unwrap(),
            line => println!("command {kind}: {line}"),
        }
    }
    assert!(shell.wait().unwrap().success());
}

fn main() {
    START.get_or_init(Instant::now);
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["idle"] => {
            println!();
            std::thread::sleep(Duration::from_secs(60));
        }
        ["spawns"] => {
            println!();
            loop {
                Command::new("/bin/sleep")
                    .arg("0.01")
                    .stdout(Stdio::null())
                    .status()
                    .unwrap();
            }
        }
        ["program", kind, tries] => program(kind, tries.parse().unwrap()),
        ["session", kind, tries] => session(kind, tries),
        ref rest => {
            for kind in ["idle", "spawns"] {
                on_a_terminal(kind, rest.first().unwrap_or(&"20"));
            }
        }
    }
}
