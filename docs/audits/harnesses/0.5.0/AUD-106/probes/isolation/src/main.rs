//! What a program is told just after a thread of its own ended: role after role, each in a
//! process of its own.
use secret_protection_core as spc;
use std::process::Command;

fn threads() -> String {
    std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find(|line| line.starts_with("Threads:"))
        .unwrap_or("?")
        .replace('\t', " ")
}

/// Ends a thread the way `kind` says; the caller then goes straight on.
fn thread_ended(kind: &str) {
    match kind {
        "none" => {}
        "join" => std::thread::spawn(|| {}).join().unwrap(),
        "scope" => std::thread::scope(|scope| {
            scope.spawn(|| {});
        }),
        "scope-join" => std::thread::scope(|scope| {
            scope.spawn(|| {}).join().unwrap();
        }),
        "stack" => {
            spc::run_on_protected_stack(1 << 20, Default::default(), || ()).unwrap();
        }
        "command" => {
            spc::StopHandling::new().install().unwrap();
            spc::run_passing_stop_signals(&mut Command::new("/bin/true")).unwrap();
        }
        other => panic!("{other}"),
    }
}

fn child(role: &str, kind: &str) {
    match role {
        "enter" => {
            thread_ended(kind);
            let found = spc::Isolation::enter();
            let whole = found.whole_process;
            let network = found.empty_network;
            // Whether a second call, once the kernel has let go of the thread, repairs it.
            std::thread::sleep(std::time::Duration::from_millis(20));
            let again = spc::Isolation::enter();
            println!(
                "whole={whole} network={network}; again: whole={} network={}",
                again.whole_process, again.empty_network
            );
        }
        "require" => {
            thread_ended(kind);
            match spc::Isolation::enter_requiring_process_wide(
                spc::Options::new(),
                &[spc::Protection::WholeProcess],
            ) {
                Ok(_) => println!("whole=Ok {}", threads()),
                Err(missing) => println!("whole=Err {missing}"),
            }
        }
        "secret" => {
            thread_ended(kind);
            let first = spc::Secret::with_capacity(32);
            std::thread::sleep(std::time::Duration::from_millis(20));
            let second = spc::Secret::with_capacity(32);
            let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
            let secretmem = maps.lines().filter(|line| line.contains("/secretmem")).count();
            println!(
                "secretmem={} locked={}{} children={}{} {}",
                secretmem,
                first.is_locked() as u8,
                second.is_locked() as u8,
                first.is_out_of_children() as u8,
                second.is_out_of_children() as u8,
                threads()
            );
        }
        // The first secret of a process that runs no thread but one of the library's own.
        "own-thread" => {
            let secret = match kind {
                "none" => spc::Secret::with_capacity(32),
                "stack" => {
                    spc::run_on_protected_stack(1 << 20, Default::default(), || {
                        spc::Secret::with_capacity(32)
                    })
                    .unwrap()
                    .value
                }
                _ => {
                    spc::StopHandling::new().install().unwrap();
                    spc::on_stop_signal(|_| ()).unwrap();
                    spc::Secret::with_capacity(32)
                }
            };
            let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
            println!(
                "secretmem={} locked={}",
                maps.lines().filter(|line| line.contains("/secretmem")).count(),
                secret.is_locked()
            );
        }
        other => panic!("{other}"),
    }
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["child", role, kind] => child(role, kind),
        ["all", rounds] => {
            let rounds: usize = rounds.parse().unwrap();
            for kind in ["none", "stack", "on-stop-signal"] {
                let output = Command::new(std::env::current_exe().unwrap())
                    .args(["child", "own-thread", kind])
                    .output()
                    .unwrap();
                let said = String::from_utf8_lossy(&output.stdout);
                println!("first secret, {kind}: {} [{}]", said.trim(), output.status);
            }
            for role in ["enter", "require", "secret"] {
                for kind in ["none", "join", "scope", "stack", "command"] {
                    let mut seen = std::collections::BTreeMap::<String, usize>::new();
                    for _ in 0..rounds {
                        let output = Command::new(std::env::current_exe().unwrap())
                            .args(["child", role, kind])
                            .output()
                            .unwrap();
                        let said = String::from_utf8_lossy(&output.stdout).trim().to_owned();
                        *seen.entry(format!("{said} [{}]", output.status)).or_default() += 1;
                    }
                    println!("{role} after {kind}:");
                    for (said, count) in seen {
                        println!("  {count:4} x {said}");
                    }
                }
            }
        }
        _ => eprintln!("isolation-probe all ROUNDS"),
    }
}
