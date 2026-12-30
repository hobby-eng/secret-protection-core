//! The part of CHECK-API-006 about what is printed: puts a marked secret into every public type
//! that takes one, prints the value (`{:?}`, `{:#?}`, and `{}` where it has one), makes panics
//! happen beside the secret, and searches all that comes out for the mark, as text, as numbers and
//! as hexadecimal digits.
//!
//!     prints
//!
//! Two lists come out: what the library prints itself, which must hold no part of the mark, and
//! what the standard library prints when a caller cuts the borrowed text at a wrong place, which
//! is recorded as it is. The exit code is 0 only where the first list is clean and every control
//! was found.

use std::fmt::{Debug, Display, Write as _};
use std::io;
use std::process::{Command, ExitCode};
use std::time::Duration;

use secret_protection_core::*;

/// Letters and digits, no four of them twice, that occur nowhere else in what is printed.
const MARK: &str = "Zq7Kv3Xw9Jr5Tb1Ym8Hd4Gc6Fn2Lp0Ws";

/// The forms in which `text` shows four bytes of the mark that follow each other.
fn shows(text: &str) -> Vec<&'static str> {
    let mut forms = Vec::new();
    let mut found = |form: &'static str, piece: String| {
        if text.contains(&piece) && !forms.contains(&form) {
            forms.push(form);
        }
    };
    for bytes in MARK.as_bytes().windows(4) {
        let join = |each: &dyn Fn(&u8) -> String, between: &str| {
            bytes.iter().map(each).collect::<Vec<_>>().join(between)
        };
        found("text", join(&|byte| (*byte as char).to_string(), ""));
        found("characters", join(&|byte| format!("'{}'", *byte as char), ", "));
        for between in [", ", ",", " ", ",\n    ", ",\n        "] {
            found("numbers", join(&|byte| byte.to_string(), between));
        }
        for between in ["", " ", ":", ", ", ", 0x", "\\x"] {
            found("hexadecimal", join(&|byte| format!("{byte:02x}"), between));
            found("hexadecimal", join(&|byte| format!("{byte:02X}"), between));
        }
    }
    forms
}

struct Printed(Vec<(String, String)>);

impl Printed {
    fn debug(&mut self, name: &str, value: &impl Debug) {
        self.0.push((name.to_owned(), format!("{value:?}\n{value:#?}")));
    }
    fn display(&mut self, name: &str, value: &(impl Debug + Display)) {
        self.0.push((name.to_owned(), format!("{value}\n{value:#}\n{value:?}\n{value:#?}")));
    }
}

fn secret() -> Secret {
    let mut secret = Secret::with_capacity(MARK.len());
    let _ = secret.push(MARK.as_bytes());
    secret
}

fn values(printed: &mut Printed) {
    printed.debug("Secret", &secret());
    let mut closed = ClosedSecret::with_capacity(MARK.len());
    let _ = closed.push(MARK.as_bytes());
    printed.debug("ClosedSecret", &closed);
    closed.read(|_| printed.debug("ClosedSecret", &"while it is read"));
    printed.debug("SecretVec<u8>", &SecretVec::from_vec(MARK.as_bytes().to_vec()));
    printed.debug("SecretVec<String>", &SecretVec::from_vec(vec![MARK.to_owned(); 2]));
    printed.debug("SecretText", &SecretText::copy_of(MARK));
    printed.debug("SecretText::from_secret", &SecretText::from_secret(secret()));
    let mut wrong = Secret::with_capacity(MARK.len() + 1);
    let _ = wrong.push(&[0xff]).and_then(|()| wrong.push(MARK.as_bytes()));
    printed.debug("SecretText::from_secret refused", &SecretText::from_secret(wrong));
    if let Some(mut area) = WorkArea::new(MARK.len()) {
        area.as_mut_slice()[..MARK.len()].copy_from_slice(MARK.as_bytes());
        printed.debug("WorkArea", &area);
    }
    let mut line = SecretLine::with_capacity(MARK.len());
    for character in MARK.chars() {
        printed.debug("SecretLine::push", &line.push(character));
        let key = Keystroke::Char(character);
        let bytes = key.to_bytes();
        let shown = format!("{key:?} {key:#?} {bytes:?} {bytes:#?}");
        // One character is no mark: the two print the same whatever the key was.
        let other = Keystroke::Char('\u{416}');
        let same = shown == format!("{other:?} {other:#?} {0:?} {0:#?}", other.to_bytes());
        let told = if same { "the same for each key" } else { MARK };
        printed.debug("Keystroke, KeystrokeBytes", &told);
    }
    printed.debug("SecretLine", &line);
    printed.debug("SecretLine::push refused", &line.push('x'));
    printed.debug("Nfkd", &Nfkd::of(MARK));
    printed.debug("Nfkd::write", &Nfkd::of(MARK).write());
    printed.debug("CallEnd", &CallEnd::Answered(secret()));

    let mut full = Secret::with_capacity(1);
    if let Err(error) = full.push(MARK.as_bytes()) {
        printed.display("SecretError", &error);
    }
    let whole = Secret::read_from(MARK.as_bytes(), MARK.len(), &[]);
    printed.debug("Secret::read_from", &whole);
    let over = Secret::read_from(MARK.as_bytes(), 8, &[]);
    printed.debug("Secret::read_from past its end", &over);
    if let Err(error) = over {
        printed.display("Secret::read_from past its end", &error);
    }
    let short = Secret::read_exact_from(MARK.as_bytes(), MARK.len() + 1, &[]);
    printed.debug("Secret::read_exact_from short", &short);
    let fails = Secret::read_from(io::Read::chain(MARK.as_bytes(), Failing), 99, &[]);
    printed.debug("Secret::read_from that fails", &fails);

    let mut filter = TerminalFilter::new();
    filter.filter(TerminalStream::Output, MARK.as_bytes(), |_| {});
    let unfinished = format!("\x1b[?1049h\x1b[{MARK}");
    filter.filter(TerminalStream::Error, unfinished.as_bytes(), |_| {});
    filter.delivered(TerminalStream::Error, true);
    printed.debug("TerminalFilter", &filter);

    match run_on_protected_stack(256 << 10, StackProperties::default(), secret) {
        Ok(run) => printed.debug("StackRun<Secret>", &run),
        Err(error) => printed.display("StackError", &error),
    }
    let work = |_| (secret(), std::thread::sleep(Duration::from_millis(20))).0;
    match spawn_on_protected_stack(256 << 10, StackProperties::default(), work) {
        Ok(thread) => {
            printed.debug("ProtectedThread<Secret>", &thread);
            printed.debug("ProtectedThread::join", &thread.join());
        }
        Err(error) => printed.display("StackError", &error),
    }
    let answer = strict(&[Guarantee::Locked], 64 << 10, secret);
    printed.debug("strict", &answer);

    match Worker::start(Options::new(), &[]) {
        Ok(mut worker) => {
            let answer = worker.call(MARK.as_bytes(), MARK.len());
            let same = answer.as_ref().is_ok_and(|answer| answer.as_bytes() == MARK.as_bytes());
            printed.debug("the worker gave the secret back", &same);
            printed.debug("Worker::call", &answer);
            printed.debug("Worker", &worker);
            let over = worker.call(MARK.as_bytes(), 3);
            printed.debug("Worker::call, an answer too long", &over);
            if let Err(error) = over {
                printed.display("Worker::call, an answer too long", &error);
            }
        }
        Err(error) => printed.display("WorkerError", &error),
    }
}

struct Failing;

impl io::Read for Failing {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::ErrorKind::ConnectionReset.into())
    }
}

/// A panic beside the secret: its name, whether the message is the standard library's about text
/// that the caller cut himself, and what makes it.
type Panic = (&'static str, bool, fn());

const PANICS: &[Panic] = &[
    ("a reading of a ClosedSecret that panics", false, || {
        let mut closed = ClosedSecret::with_capacity(MARK.len());
        let _ = closed.push(MARK.as_bytes());
        closed.read(|_| panic!("the work's own words"))
    }),
    ("work on a cleared stack that panics", false, || {
        with_cleared_stack(|| {
            let secret = secret();
            assert!(secret.as_bytes().is_empty(), "the work's own words");
        });
    }),
    ("a secret pushed into a full buffer, unwrapped", false, || {
        Secret::with_capacity(1).push(MARK.as_bytes()).unwrap();
    }),
    ("bytes that are no text, unwrapped", false, || {
        let mut wrong = Secret::with_capacity(MARK.len() + 1);
        let _ = wrong.push(&[0xff]).and_then(|()| wrong.push(MARK.as_bytes()));
        SecretText::from_secret(wrong).unwrap();
    }),
    ("text that must be bytes, unwrapped as an error", false, || {
        SecretText::from_secret(secret()).unwrap_err();
    }),
    ("a line that is full, unwrapped", false, || {
        let mut line = SecretLine::with_capacity(4);
        MARK.chars().for_each(|character| line.push(character).unwrap());
    }),
    ("a secret in strict work whose pages cannot be locked, unwrapped", false, || {
        let answer = strict(&[Guarantee::Locked], 64 << 10, || {
            let first = secret();
            // The stack of this work is locked by now, and from here on nothing else can be.
            let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            // SAFETY: a call on a limit of this process, with a value that lives through it.
            unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &none) };
            (first, Secret::with_capacity(1 << 20))
        });
        answer.unwrap();
    }),
    ("a secret that no memory can hold", false, || {
        let first = secret();
        println!("{}", Secret::with_capacity(usize::MAX / 2).capacity() + first.capacity());
    }),
    ("bytes of a Secret cut past their end", false, || {
        println!("{}", secret().as_bytes()[..std::hint::black_box(99)].len());
    }),
    ("an element of a SecretVec past its end", false, || {
        let values = SecretVec::from_vec(vec![MARK.to_owned(); 2]);
        println!("{}", values[std::hint::black_box(7)].len());
    }),
    ("a WorkArea filled with bytes of another length", false, || {
        if let Some(mut area) = WorkArea::new(9) {
            area.as_mut_slice().copy_from_slice(MARK.as_bytes());
        }
    }),
    ("text of a SecretText cut past its end", true, || {
        println!("{}", SecretText::copy_of(MARK)[..std::hint::black_box(99)].len());
    }),
    ("text of a SecretText cut inside a character", true, || {
        let text = SecretText::copy_of(&format!("\u{416}{MARK}"));
        println!("{}", text[..std::hint::black_box(1)].len());
    }),
    ("text of a SecretLine cut past its end", true, || {
        let mut line = SecretLine::with_capacity(MARK.len());
        MARK.chars().for_each(|character| line.push(character).unwrap());
        println!("{}", line.as_str()[std::hint::black_box(99)..].len());
    }),
];

fn main() -> ExitCode {
    // A worker is this same program, started again; it gives back what it was sent.
    if serve(99, |request| {
        let mut answer = Secret::with_capacity(request.len());
        let _ = answer.push(request);
        answer
    }) {
        return ExitCode::SUCCESS;
    }
    if let Some(at) = std::env::args().nth(1).and_then(|at| at.parse::<usize>().ok()) {
        PANICS[at].2();
        return ExitCode::from(3);
    }

    let mut printed = Printed(Vec::new());
    values(&mut printed);
    let mut allowed = Vec::new();
    let mut silent = 0;
    let Ok(program) = std::env::current_exe() else { return ExitCode::from(2) };
    for (at, (name, of_std, _)) in PANICS.iter().enumerate() {
        let Ok(ended) = Command::new(&program).arg(at.to_string()).output() else {
            return ExitCode::from(2);
        };
        let mut said = String::new();
        let _ = write!(said, "{}", String::from_utf8_lossy(&ended.stdout));
        let _ = write!(said, "{}", String::from_utf8_lossy(&ended.stderr));
        let refused = said.contains("memory allocation of") && name.contains("no memory");
        if !(said.contains("panicked at") || refused) || ended.status.success() {
            println!("NO PANIC: {name}: {said}");
            silent += 1;
        }
        let list = if *of_std { &mut allowed } else { &mut printed.0 };
        list.push((format!("panic: {name}"), said));
    }

    println!("What the library and its values print, {} pieces:", printed.0.len());
    let mut shown = 0;
    let mut told = Vec::new();
    for (name, text) in &printed.0 {
        let forms = shows(text);
        let line = text.lines().find(|line| !line.trim().is_empty()).unwrap_or_default();
        let line = format!("- {name}: `{}`", line.chars().take(150).collect::<String>());
        if !told.contains(&line) || !forms.is_empty() {
            println!("{line}{}", if forms.is_empty() { "" } else { "  <- SHOWS THE MARK" });
        }
        told.push(line);
        shown += usize::from(!forms.is_empty());
    }
    println!("\nWhat the standard library prints of text that the caller cuts at a wrong place:");
    for (name, text) in &allowed {
        println!("- {name}: the mark as {:?}: `{}`", shows(text), text.trim().replace('\n', " "));
    }

    let controls = [
        format!("{:?}", MARK),
        format!("{:?}", MARK.as_bytes()),
        format!("{:#?}", vec![MARK.as_bytes().to_vec()]),
        format!("{:02x?}", MARK.as_bytes()),
        format!("{:?}", MARK.chars().collect::<Vec<_>>()),
        MARK.bytes().fold(String::new(), |all, byte| all + &format!("{byte:02X}")),
    ];
    let missed = controls.iter().filter(|text| shows(text).is_empty()).count();
    let clean = shows("the mark is not here: 90, 113, 55, 76, Zq7 5a7137, 'Z', 'q', '7'").is_empty();
    println!("\n{shown} pieces show the mark; {silent} panics did not happen;");
    println!("{missed} of {} controls were missed; a clean text is clean: {clean}", controls.len());
    if shown + silent + missed == 0 && clean { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}
