// Probe of the change proposed for `stop_job`: the way it is done now ("old") against a stop of the
// rest of the group with SIGTSTP ignored here, then one of this process by `raise` ("new"), called
// on the main thread, on a second one, and with SIGTSTP blocked in the main thread.
// Usage: stop_fix            runs every case as a child in a process group of its own
//        stop_fix child WAY WHERE | stop_fix sleeper    the child, and another program of its job
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const ROUNDS: usize = 100;
static TAKEN: AtomicUsize = AtomicUsize::new(0);

extern "C" fn on_stop(_: libc::c_int) {
    TAKEN.fetch_add(1, Ordering::SeqCst);
}

fn set(action: libc::sighandler_t, before: *mut libc::sigaction) {
    unsafe {
        let mut new: libc::sigaction = std::mem::zeroed();
        new.sa_sigaction = action;
        libc::sigemptyset(&raw mut new.sa_mask);
        assert_eq!(libc::sigaction(libc::SIGTSTP, &raw const new, before), 0);
    }
}

fn old_way() {
    unsafe {
        let mut before: libc::sigaction = std::mem::zeroed();
        set(libc::SIG_DFL, &raw mut before);
        if libc::kill(0, libc::SIGTSTP) != 0 {
            libc::raise(libc::SIGTSTP);
        }
        libc::sigaction(libc::SIGTSTP, &raw const before, std::ptr::null_mut());
    }
}

fn new_way() {
    unsafe {
        let mut before: libc::sigaction = std::mem::zeroed();
        // The others of the job: here the signal is dropped, whichever thread it would be for.
        set(libc::SIG_IGN, &raw mut before);
        libc::kill(0, libc::SIGTSTP);
        // This process by its own thread, which stops on its way out of the call.
        set(libc::SIG_DFL, std::ptr::null_mut());
        libc::raise(libc::SIGTSTP);
        libc::sigaction(libc::SIGTSTP, &raw const before, std::ptr::null_mut());
    }
}

fn child(way: &str, place: &str) {
    set(on_stop as extern "C" fn(libc::c_int) as libc::sighandler_t, std::ptr::null_mut());
    let mut sleeper = Command::new(std::env::current_exe().unwrap())
        .arg("sleeper")
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    println!("sleeper {}", sleeper.id());
    let stop = if way == "old" { old_way } else { new_way };
    let work = move || {
        for _ in 0..ROUNDS {
            stop();
            // Long enough for a signal left over to be seen by a handler put back too early.
            std::thread::sleep(Duration::from_micros(300));
        }
    };
    if place == "main" {
        work();
    } else {
        let thread = std::thread::spawn(work);
        if place == "blocked" {
            unsafe {
                let mut one: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&raw mut one);
                libc::sigaddset(&raw mut one, libc::SIGTSTP);
                libc::pthread_sigmask(libc::SIG_BLOCK, &raw const one, std::ptr::null_mut());
            }
        }
        thread.join().unwrap();
    }
    drop(sleeper.stdin.take());
    sleeper.wait().unwrap();
    println!("handler ran {} times", TAKEN.load(Ordering::SeqCst));
}

fn state(pid: i32) -> char {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    stat.rsplit(')').next().and_then(|rest| rest.trim().chars().next()).unwrap_or('?')
}

fn main() {
    use std::io::{BufRead, BufReader, Read};
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match arguments.first().map(String::as_str) {
        Some("child") => return child(&arguments[1], &arguments[2]),
        Some("sleeper") => {
            // SIGTSTP at its default, as another program of the job has it.
            let _ = std::io::stdin().read(&mut [0; 1]);
            return;
        }
        _ => {}
    }
    for way in ["old", "new"] {
        for place in ["main", "thread", "blocked"] {
            let mut started = Command::new(std::env::current_exe().unwrap())
                .args(["child", way, place])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .process_group(0)
                .spawn()
                .unwrap();
            let id = started.id() as i32;
            let mut said = BufReader::new(started.stdout.take().unwrap());
            let mut line = String::new();
            said.read_line(&mut line).unwrap();
            let sleeper: i32 = line.trim().rsplit(' ').next().unwrap().parse().unwrap();
            let (mut stops, mut other, start) = (0, 0, Instant::now());
            let mut alone: Option<Instant> = None;
            loop {
                let mut status = 0;
                let waited = unsafe { libc::waitpid(id, &mut status, libc::WNOHANG | libc::WUNTRACED) };
                if waited == 0 {
                    std::thread::sleep(Duration::from_micros(100));
                    if start.elapsed() > Duration::from_secs(10) {
                        unsafe { libc::kill(-id, libc::SIGKILL) };
                    }
                    // Without a stop of the child nothing continues the other program: do it here,
                    // once it is clear that the child does not stop too.
                    if state(sleeper) == 'T' && state(id) != 'T' {
                        let since = *alone.get_or_insert_with(Instant::now);
                        if since.elapsed() > Duration::from_millis(5) {
                            unsafe { libc::kill(sleeper, libc::SIGCONT) };
                            alone = None;
                        }
                    } else {
                        alone = None;
                    }
                    continue;
                }
                if status & 0xff == 0x7f {
                    stops += 1;
                    let end = Instant::now() + Duration::from_millis(20);
                    while state(sleeper) != 'T' && Instant::now() < end {
                        std::thread::sleep(Duration::from_micros(50));
                    }
                    other += usize::from(state(sleeper) == 'T');
                    unsafe { libc::kill(-id, libc::SIGCONT) };
                    continue;
                }
                break;
            }
            let mut rest = String::new();
            said.read_to_string(&mut rest).unwrap();
            println!(
                "{way:3} {place:7}: {ROUNDS} calls, {stops} stops of the program, {other} with the other program stopped too; {}; {:?}",
                rest.trim(),
                start.elapsed()
            );
        }
    }
}
