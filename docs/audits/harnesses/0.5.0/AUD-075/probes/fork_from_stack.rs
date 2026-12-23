//! AUD-075, fixes: a program started by `fork` while a protected stack is in use, from the stack
//! and from another thread. On Linux with glibc the child of `detach_from_terminal` ends by SIGSEGV
//! (wait status 139) either way, and the start reports no error; a plain `Command` goes through
//! `posix_spawn` there and works.

use secret_protection_core::{StackProperties, detach_from_terminal, run_on_protected_stack};
use std::process::Command;
fn main() {
    let run = |detached: bool| {
        let mut command = Command::new("/bin/true");
        if detached {
            detach_from_terminal(&mut command);
        }
        command.status()
    };
    println!("ordinary thread, detached: {:?}", run(true));
    let on = |detached| {
        run_on_protected_stack(1 << 20, StackProperties::default(), move || run(detached))
            .unwrap()
            .value
    };
    println!("protected stack, plain: {:?}", on(false));
    println!("protected stack, detached: {:?}", on(true));
    let other = run_on_protected_stack(1 << 20, StackProperties::default(), || {
        std::thread::scope(|s| s.spawn(|| run(true)).join().unwrap())
    })
    .unwrap()
    .value;
    println!("from another thread meanwhile, detached: {other:?}");
}
