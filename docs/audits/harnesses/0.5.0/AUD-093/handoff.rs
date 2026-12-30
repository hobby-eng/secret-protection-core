// Deterministic command registration. No system calls to deliver signals.
// The driver appends the original pass_stop_signals_to inside registration.
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering::SeqCst};
static DURING: AtomicBool = AtomicBool::new(false);
static PENDING: AtomicBool = AtomicBool::new(false);
static REGISTERED: AtomicBool = AtomicBool::new(false);
static PASSES: AtomicU32 = AtomicU32::new(0);

fn pass_on(_: u8) -> bool {
    if REGISTERED.load(SeqCst) {
        PASSES.fetch_add(1, SeqCst);
        true
    } else {
        false
    }
}

fn event() {
    let has_recipient = REGISTERED.load(SeqCst);
    PENDING.store(true, SeqCst);
    if has_recipient {
        // Count the first batch as drained before registration returns.
        pass_on(1);
    }
}

mod signals {
    pub fn stop_signal() -> Option<u8> {
        super::PENDING.load(super::SeqCst).then_some(1)
    }
}
mod relay {
    pub fn start(_: i32) -> std::io::Result<()> {
        super::REGISTERED.store(true, super::SeqCst);
        if super::DURING.load(super::SeqCst) {
            super::event();
        }
        Ok(())
    }

    pub fn stop() {
        super::REGISTERED.store(false, super::SeqCst);
    }
}

fn main() {
    for step in ["none", "earlier", "during", "later", "two"] {
        PENDING.store(false, SeqCst);
        PASSES.store(0, SeqCst);
        DURING.store(step == "during", SeqCst);
        if step == "earlier" || step == "two" {
            event();
        }
        registration::pass_stop_signals_to(Some(5)).unwrap();
        if step == "later" || step == "two" {
            event();
        }
        let count = PASSES.load(SeqCst);
        let wanted = match step {
            "none" => 0,
            "two" => 2,
            _ => 1,
        };
        println!("{step} input {wanted} forwarding requests {count}");
        registration::pass_stop_signals_to(None).unwrap();
        assert_eq!(PASSES.load(SeqCst), count);
        if step != "during" {
            assert_eq!(count, wanted);
        }
    }
}

mod registration {
    use super::{AtomicBool, AtomicI32, pass_on};
    use std::{io, sync::atomic::Ordering};

    mod libc {
        #[allow(
            non_camel_case_types,
            reason = "match the platform type in the excerpt"
        )]
        pub type pid_t = i32;
    }
    static REFUSED: AtomicBool = AtomicBool::new(false);
    static COMMAND: AtomicI32 = AtomicI32::new(0);
    static COMMAND_OWNER: AtomicI32 = AtomicI32::new(0);
    fn own(_: &AtomicI32) {}
    fn number_of(x: u8) -> u8 {
        x
    }
    include_registration!();
}
