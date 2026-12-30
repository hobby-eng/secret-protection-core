//! A program that calls every type and function that docs/API.md describes for Linux, so that the
//! linker keeps them all: what CHECK-API-006 reads for the points at which it can panic or end.
//! Each call sits in a function of its own, whose name tells the call, so that a point which the
//! compiler moved into it is still told apart.
//!
//! It is built to be read, not to be run: without an argument it only lists the calls.

use std::error::Error;
use std::ffi::OsStr;
use std::fmt::{Debug, Display, Write as _};
use std::fs::File;
use std::hash::Hash;
use std::hint::black_box;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::NonNull;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use secret_protection_core::*;

/// What the program was given: where a caller's value comes from that the compiler cannot know.
fn given() -> String {
    std::env::args_os()
        .nth(2)
        .and_then(|given| given.into_string().ok())
        .unwrap_or_default()
}

fn number() -> usize {
    given().len()
}

fn path() -> PathBuf {
    given().into()
}

/// The guarantees a caller asks for, as many as it was given.
fn guarantees() -> Vec<Guarantee> {
    let all = [
        Guarantee::Locked,
        Guarantee::OutOfDumps,
        Guarantee::OutOfChildren,
    ];
    all.into_iter().take(number()).collect()
}

fn protections() -> Vec<Protection> {
    Protection::ALL.iter().copied().take(number()).collect()
}

fn shown(value: &impl Debug) {
    let _ = writeln!(io::sink(), "{value:?} {value:#?}");
}

fn told(error: &(impl Error + Display)) {
    let _ = writeln!(io::sink(), "{error} {error:?} {:?}", error.source());
}

fn same<T: Clone + PartialEq + Debug>(value: &T) {
    let mut other = value.clone();
    other.clone_from(value);
    black_box(other == *value && !other.ne(value));
    shown(&other);
}

fn hashed(value: &impl Hash) {
    let mut state = std::hash::DefaultHasher::new();
    value.hash(&mut state);
    black_box(std::hash::Hasher::finish(&state));
}

fn answered<T: Debug>(answer: &io::Result<T>) {
    shown(answer);
}

fn options() -> Options {
    let mut options = Options::new();
    let number = number();
    if number & 1 != 0 {
        options = options.refuse_file_locks().refuse_sendmsg();
    }
    if number & 2 != 0 {
        options = options.signals_to_self_only().all_threads();
    }
    if number & 4 != 0 {
        options = options.lock_all_memory().leave_terminal();
    }
    if number & 8 != 0 {
        options = options.refuse_dynamic_code().microsoft_signed_only();
    }
    options.limit_memory(u32::try_from(number).unwrap_or(0))
}

fn save_options() -> SaveOptions {
    let mut options = SaveOptions::new();
    let number = number();
    if number & 1 != 0 {
        options = options.allow_open_volume();
    }
    if number & 2 != 0 {
        options = options.reserve_name();
    }
    if number & 4 != 0 {
        options = options.stage_beside();
    }
    options
}

fn reading() -> Reading {
    let keys = match number() {
        0 => ControlKeys::Refuse,
        1 => ControlKeys::Keep,
        _ => ControlKeys::Drop,
    };
    let reading = Reading::new()
        .cleared_stack(number())
        .stack_margin(number())
        .dropped(number())
        .control_keys(keys);
    black_box((
        reading.cleared_stack_bytes(),
        reading.stack_margin_bytes(),
        reading.dropped_bytes(),
        reading.control_key_handling(),
    ));
    same(&reading);
    same(&reading.control_key_handling());
    reading
}

fn properties() -> StackProperties {
    let number = number();
    StackProperties {
        locked: number & 1 != 0,
        out_of_dumps: number & 2 != 0,
        out_of_children: number & 4 != 0,
    }
}

fn publish_told(error: &PublishError) {
    told(error);
    if let PublishError::LeftCopy { staging, cause } = error {
        shown(staging);
        told(cause);
    }
}

fn fill_folder(folder: &StagedFolder) -> io::Result<usize> {
    shown(folder);
    black_box(folder.path());
    folder.new_file(given())?.write_all(given().as_bytes())?;
    let inner = folder.new_folder(given())?;
    inner.new_file(OsStr::new("inner"))?.sync_all()?;
    Ok(number())
}

fn write_file(file: &mut File) -> io::Result<()> {
    file.write_all(given().as_bytes())
}

/// Names each call and gives it a function of its own, which the compiler leaves as one.
macro_rules! calls {
    ($($name:ident $body:block)*) => {
        $(#[inline(never)] fn $name() $body)*
        static CALLS: &[(&str, fn())] = &[$((stringify!($name), $name)),*];
    };
}

calls! {
    a_planted_panic {
        // A control of the check: its list must hold this index and these words.
        let text = given();
        black_box(text.as_bytes()[number() / 2]);
        black_box(text.find('/').expect("planted: a control of the check"));
    }
    secret_buffers {
        let mut secret = Secret::with_capacity(number());
        shown(&secret.push(given().as_bytes()));
        secret.truncate(number());
        black_box((secret.as_bytes(), secret.as_str(), secret.capacity()));
        secret.as_mut_bytes().fill(1);
        black_box((secret.is_locked(), secret.is_out_of_dumps(), secret.is_out_of_children()));
        shown(&secret);
        shown(&secret.require(&guarantees()));
        shown(&Secret::locked(number()));
        shown(&Secret::zeroed(number()));
        shown(&Secret::try_with_capacity(number()));
        shown(&Secret::try_zeroed(number()));
    }
    secret_read_from {
        answered(&Secret::read_from(given().as_bytes(), number(), &guarantees()));
        answered(&Secret::read_exact_from(given().as_bytes(), number(), &guarantees()));
        if let Ok(file) = File::open(path()) {
            answered(&Secret::read_from(&file, number(), &guarantees()));
            answered(&Secret::read_exact_from(&file, number(), &guarantees()));
        }
    }
    closed_secret {
        let mut secret = ClosedSecret::with_capacity(number());
        shown(&secret.push(given().as_bytes()));
        secret.truncate(number());
        black_box(secret.read(|bytes| bytes.len()));
        secret.write(|bytes| bytes.fill(1));
        black_box((secret.len(), secret.is_empty(), secret.capacity(), secret.is_closed()));
        black_box((secret.is_locked(), secret.is_out_of_dumps(), secret.is_out_of_children()));
        shown(&secret);
        shown(&secret.require(&guarantees()));
        shown(&ClosedSecret::locked(number()));
        shown(&ClosedSecret::preferring_lock(number()));
        shown(&ClosedSecret::try_with_capacity(number()));
        shown(&ClosedSecret::try_preferring_lock(number()));
    }
    secret_vec {
        let mut values = SecretVec::<u64>::with_capacity(number());
        shown(&values.push(number() as u64));
        values.truncate(number());
        black_box((values.len(), values.is_empty(), values.capacity(), values.iter().sum::<u64>()));
        values.iter_mut().for_each(|value| *value = 1);
        black_box((values.is_locked(), values.is_out_of_dumps(), values.is_out_of_children()));
        shown(&values);
        shown(&values.require(&guarantees()));
        shown(&SecretVec::<u16>::locked(number()));
        shown(&SecretVec::<String>::try_with_capacity(number()));
        shown(&SecretVec::from_vec(vec![given(); number()]));
    }
    secret_text {
        let mut text = SecretText::with_capacity(number());
        shown(&text.push('a'));
        shown(&text.push_str(&given()));
        shown(&(text.write_str(&given()), text.write_char('b')));
        shown(&write!(text, "{}", number()));
        text.truncate(number());
        black_box((&*text, text.capacity(), text.as_secret()));
        black_box((text.is_locked(), text.is_out_of_dumps(), text.is_out_of_children()));
        shown(&text);
        shown(&text.require(&guarantees()));
        shown(&SecretText::locked(number()));
        shown(&SecretText::try_with_capacity(number()));
        shown(&SecretText::from_secret(SecretText::copy_of(&given()).into_secret()));
    }
    work_area {
        if let Some(mut area) = WorkArea::new(number()) {
            area.as_mut_slice().fill(1);
            black_box(area.as_slice());
            area.wipe();
            black_box((area.is_locked(), area.is_out_of_dumps(), area.is_out_of_children()));
            shown(&area);
            shown(&area.require(&guarantees()));
        }
        shown(&WorkArea::locked(number()));
    }
    secret_line {
        let mut line = SecretLine::with_capacity(number());
        for character in given().chars() {
            shown(&line.push(character));
            let frame = Keystroke::Char(character).to_bytes();
            shown(&frame);
            if let Some(key) = Keystroke::from_bytes(frame.as_bytes()) {
                same(&key);
                shown(&line.apply(key));
            }
        }
        shown(&line.apply(Keystroke::RemoveLast));
        line.remove_last();
        black_box((line.characters(), line.as_secret(), line.as_str()));
        shown(&line);
        line.clear();
        black_box(Keystroke::from_bytes(given().as_bytes()));
    }
    secret_errors {
        for error in [
            SecretError::Full { capacity: number() },
            SecretError::NotLocked,
            SecretError::NoMemory,
            SecretError::NotGuaranteed(Guarantee::Locked),
        ] {
            told(&error);
            same(&error);
        }
    }
    zeroing_allocator {
        use std::alloc::{GlobalAlloc, Layout};
        let allocator = black_box(ZeroingAllocator::default());
        if let Ok(layout) = Layout::array::<u8>(number().max(1)) {
            // SAFETY: one block of this allocator, of a layout with a size, grown and given back.
            unsafe {
                let block = allocator.alloc(layout);
                if !block.is_null() {
                    let block = allocator.realloc(block, layout, layout.size() + 1);
                    if !block.is_null()
                        && let Ok(grown) = Layout::array::<u8>(layout.size() + 1)
                    {
                        allocator.dealloc(block, grown);
                    }
                }
                let block = allocator.alloc_zeroed(layout);
                if !block.is_null() {
                    allocator.dealloc(block, layout);
                }
            }
        }
    }
    fork_patience {
        black_box(raise_fork_patience(Duration::from_millis(number() as u64)));
        black_box(LEAST_FORK_PATIENCE);
    }
    nfkd {
        let text = given();
        let nfkd = Nfkd::of(&text);
        shown(&nfkd);
        black_box(nfkd.bytes());
        shown(&nfkd.write());
    }
    compare {
        black_box(equal_bytes(given().as_bytes(), path().as_os_str().as_encoded_bytes()));
    }
    display {
        black_box(displayable(&given()));
        black_box(displayable_os(path().as_os_str()));
        black_box(given().chars().any(undisplayable));
    }
    terminal_filter {
        for mut filter in [
            TerminalFilter::new(),
            TerminalFilter::one_screen(),
            TerminalFilter::without_private_screen(),
            TerminalFilter::default(),
        ] {
            for stream in [TerminalStream::Output, TerminalStream::Error] {
                filter.filter(stream, given().as_bytes(), |piece| {
                    black_box(piece);
                });
                filter.delivered(stream, number() > 1);
                for (left, bytes) in filter.left_up() {
                    black_box(bytes);
                    same(&left);
                    hashed(&left);
                }
                filter.given_back(stream);
            }
            shown(&filter);
        }
    }
    stack_clearing {
        with_cleared_stack(|| black_box(number()));
        with_cleared_stack_once(|| with_cleared_stack_once(|| black_box(number())));
        clear_stack();
        black_box(clear_stack_bytes(number()));
        black_box(clear_stack_steps::<Step1K>(number(), STACK_END_MARGIN_BYTES));
        black_box(clear_stack_steps::<Step2K>(number(), STACK_END_MARGIN_BYTES));
        black_box(clear_stack_steps::<Step4K>(number(), STACK_END_MARGIN_BYTES));
        black_box(clear_stack_steps::<Step8K>(CLEARED_STACK_BYTES, number()));
        black_box(clear_stack_steps::<Step16K>(Step16K::BYTES, number()));
        black_box(with_cleared_stack_steps::<Step4K, { 2 * CLEARING_CUSHION_BYTES }, _>(
            number(),
            number(),
            number,
        ));
        same(&Step1K);
        same(&Step2K);
        same(&Step4K);
        same(&Step8K);
        same(&Step16K);
    }
    protected_stacks {
        match run_on_protected_stack(number(), properties(), number) {
            Ok(run) => {
                shown(&run);
                same(&run.properties);
            }
            Err(error) => told(&error),
        }
        shown(&run_on_protected_stack_with(number(), properties(), |has| has.locked));
        match spawn_on_protected_stack(number(), properties(), |has| has.locked) {
            Ok(thread) => {
                shown(&thread);
                black_box((thread.properties(), thread.is_finished()));
                shown(&thread.join());
            }
            Err(error) => told(&error),
        }
    }
    strict_work {
        let asked = guarantees();
        let answer = strict(&asked, number(), || {
            black_box((strict_active(), strict_refused(), strict_required()));
            Secret::with_capacity(number()).capacity()
        });
        shown(&answer);
        if let Err(error) = answer {
            told(&error);
        }
    }
    isolation {
        let isolation = Isolation::enter();
        same(&isolation);
        black_box(isolation.has(Protection::NoCoreDumps));
        for measure in isolation.measures() {
            same(&measure);
            same(&measure.protection);
            same(&measure.outcome);
            same(&measure.reach);
            hashed(&measure.protection);
            hashed(&measure.outcome);
            black_box((measure.protection.to_string(), isolation.outcome(measure.protection)));
        }
        shown(&Isolation::default());
        shown(&isolation.require(&protections()));
        shown(&isolation.require_process_wide(&protections()));
    }
    isolation_with {
        shown(&Isolation::enter_with(options()));
        same(&options());
        if let Err(missing) = Isolation::enter_requiring(options(), &protections()) {
            told(&missing);
            same(&missing);
            black_box((missing.missing, missing.isolation));
        }
        shown(&Isolation::enter_requiring_process_wide(options(), &protections()));
        shown(&Isolation::enter_for_window());
    }
    granted_folder {
        match WritableFolder::create(path()) {
            Ok(mut folder) => {
                shown(&folder);
                black_box((folder.path(), folder.is_private(), folder.still_new()));
                black_box((folder.channel(), folder.as_raw_fd(), folder.as_fd().as_raw_fd()));
                shown(&Isolation::enter_with_folders(options(), &[&folder]));
                if let Err(error) = folder.fill(fill_folder) {
                    publish_told(&error);
                }
                answered(&folder.remove());
            }
            answer => shown(&answer),
        }
    }
    channels {
        match open_channels() {
            Ok(open) => {
                same(&open);
                shown(&open.only(&[0, 1, 2]));
                shown(&open.only_since(&open, &[0, 1, 2]));
                for channel in &open.channels {
                    same(channel);
                    same(&channel.kind);
                    black_box((channel.descriptor, channel.writable));
                }
                for mapping in &open.shared_mappings {
                    same(mapping);
                    black_box((mapping.start, mapping.length, &mapping.name));
                }
                black_box(open.complete);
            }
            answer => shown(&answer),
        }
        for keep in [Keep::Nothing, Keep::ReadOnly] {
            same(&keep);
            // SAFETY: this program, which is not run so, owns no descriptor here.
            if let Err(error) = unsafe { close_inherited(keep) } {
                told(&error);
                same(&error);
            }
        }
    }
    swap {
        match unencrypted_swap() {
            Ok(areas) => shown(&areas),
            Err(error) => {
                told(&error);
                same(&error);
            }
        }
        if let Ok(state) = swap_state() {
            shown(&state);
        }
        shown(&hibernation_possible());
        black_box(swap_forbidden());
        same(&restart_without_swap(&given()));
    }
    awake {
        match KeepAwake::new(&given()) {
            Ok(awake) => {
                shown(&awake);
                black_box(awake.channel());
            }
            answer => shown(&answer),
        }
    }
    free_memory {
        black_box((available_memory(), lockable_bytes()));
        let counts = unlocked_counts();
        same(&counts);
        black_box((counts.buffers, counts.work_areas, counts.stacks));
        shown(&UnlockedCounts::default());
    }
    dumps_and_windows {
        black_box((core_dumps_off(), hardened_signature()));
        // SAFETY: Linux, which offers no such call, touches no window.
        same(&unsafe { exclude_from_capture(NonNull::dangling()) });
    }
    worker {
        match Worker::start(options(), &protections()) {
            Ok(mut worker) => {
                shown(&worker);
                shown(&worker.isolation());
                black_box((worker.channels(), worker.given_up()));
                answered(&worker.call(given().as_bytes(), number()));
                let deadline = Duration::from_millis(number() as u64);
                answered(&worker.call_within(given().as_bytes(), number(), deadline));
                worker.set_end_grace(Worker::LEAST_END_GRACE);
                black_box(worker.end());
            }
            Err(error) => told(&error),
        }
    }
    worker_other_ways {
        let deadline = Duration::from_millis(number() as u64);
        if let Ok(mut worker) = Worker::start_within(options(), &protections(), deadline) {
            let cancel = AtomicBool::new(number() > 1);
            for deadline in [None, Some(deadline)] {
                let request = given();
                let answer =
                    worker.call_cancellable(request.as_bytes(), number(), &cancel, deadline);
                if let Ok(CallEnd::Answered(secret)) = &answer {
                    shown(secret);
                }
                answered(&answer);
                answered(&worker.call_cancellable_by_repeat(
                    request.as_bytes(),
                    number(),
                    &cancel,
                    deadline,
                ));
            }
        }
        shown(&Worker::start_on_terminal(options(), &protections()));
    }
    hidden_line {
        let mut line = SecretLine::with_capacity(number());
        let answer = read_hidden_line(&given(), &mut line);
        if let Ok(end) = &answer {
            same(end);
        }
        answered(&answer);
        answered(&read_hidden_line_with(&given(), &mut line, reading()));
    }
    hidden_input {
        same(&CtrlC::Key);
        for ctrl_c in [CtrlC::Key, CtrlC::Signal] {
            if let Ok(mut keys) = HiddenInput::open_with(ctrl_c, reading()) {
                shown(&keys);
                answered(&keys.key_within(Duration::from_millis(number() as u64)));
                answered(&keys.next_char());
                answered(&keys.write(&given()));
                answered(&keys.restore());
            }
        }
        shown(&HiddenInput::open(CtrlC::Key));
    }
    script_lines {
        answered(&read_secret_line(number()));
        answered(&read_secret_line_with(number(), reading()));
    }
    standard_input {
        match StandardInput::open() {
            Ok(mut input) => {
                shown(&input);
                black_box(input.channel());
                answered(&input.read(&mut [0; 16]));
                answered(&Secret::read_from(input, number(), &guarantees()));
            }
            answer => shown(&answer),
        }
    }
    terminal_state {
        if let Ok(state) = TerminalState::save() {
            shown(&state);
            answered(&state.restore());
        }
        if let Ok(echo) = HiddenEcho::hide() {
            shown(&echo);
            answered(&echo.restore());
        }
    }
    controlling_terminal {
        black_box(leads_session());
        if let Err(kept) = give_up_terminal() {
            told(&kept);
            same(&kept);
        }
        answered(&detach_from_terminal(&mut Command::new(given())).status());
    }
    private_screen {
        answered(&PrivateScreen::prepare());
        match PrivateScreen::enter() {
            Ok(screen) => {
                shown(&screen);
                black_box((screen.channel(), PrivateScreen::is_up()));
                answered(&screen.write(&given()));
                answered(&screen.clear());
                answered(&screen.leave());
            }
            answer => shown(&answer),
        }
        black_box((PrivateScreen::shows_output(), terminal_size()));
        restore_terminal_on_signal();
        black_box(terminal_acts_on_sequences());
        answered(&restore_terminal_before_exit());
    }
    control_sequences {
        if let Ok(sequences) = ControlSequences::enable() {
            shown(&sequences);
            black_box((sequences.on_stdout(), sequences.on_stderr()));
            answered(&sequences.restore());
        }
    }
    writing_a_secret {
        answered(&write_secret(&given()));
        answered(&write_secret_to_stderr(&given()));
    }
    stop_signals {
        for suspend in [
            Suspend::Request,
            Suspend::RequestWhileHidden,
            Suspend::AsInterrupt,
            Suspend::Unhandled,
        ] {
            same(&suspend);
            let mut handling = StopHandling::new().suspend(suspend);
            if number() > 1 {
                handling = handling.restart_calls().unblock_signals();
            }
            shown(&handling.clone());
            answered(&handling.install());
        }
        shown(&StopHandling::default());
        answered(&on_stop_signal(|signal| {
            same(&signal);
            hashed(&signal);
            black_box((signal.exit_status(), signal.is_cancel()));
            cleanup_done();
        }));
        record_cancel();
        black_box((stop_signal(), repeated_stop_signal(), suspend_requested()));
        forget_cancel();
        suspend_now();
    }
    commands {
        if let Ok(program) = own_program()
            && let Ok(end) = run_passing_stop_signals(Command::new(program).arg(given()))
        {
            same(&end);
            black_box((end.code(), end.signal(), end.killed()));
            black_box((end.stop_signal(), end.signal_refused()));
        }
        answered(&run_passing_stop_signals(&mut Command::new(given())));
    }
    saving {
        if let Err(error) = publish_new_file(&path(), write_file) {
            publish_told(&error);
        }
        if let Err(error) = publish_new_folder(&path(), fill_folder) {
            publish_told(&error);
        }
        told(&PublishError::from(io::Error::other("sample")));
        shown(&remove_left());
    }
    saving_with_options {
        let options = save_options();
        shown(&options.clone());
        shown(&SaveOptions::default());
        if let Ok(saved) = options.publish_file(&path(), write_file) {
            same(&saved);
            black_box(saved.is_private());
        }
        shown(&save_options().publish_folder(&path(), fill_folder));
        shown(&save_options().try_folder(&path()));
        answered(&save_options().make_folders(&path()));
    }
    reserved_file {
        match save_options().reserve_file(&path()) {
            Ok(mut file) => {
                shown(&file);
                black_box((file.path(), file.is_private(), file.channel()));
                black_box((file.as_raw_fd(), file.as_fd().as_raw_fd()));
                shown(&file.fill(write_file));
                answered(&file.remove());
            }
            answer => shown(&answer),
        }
    }
    files_by_name {
        match open_regular_file(path()) {
            Ok(file) => shown(&file),
            Err(error) => told(&error),
        }
        told(&OpenFileError::from(io::Error::other("sample")));
        same(&path_place(path()));
        hashed(&path_place(Path::new("sample")));
        answered(&new_private_file(&path()));
        answered(&new_private_folder(&path()));
        answered(&rename_new(&path(), Path::new("sample")));
    }
}

fn main() {
    // A worker is this same program, started again.
    if serve(number(), |request| {
        let mut answer = Secret::with_capacity(request.len());
        let _ = answer.push(request);
        answer
    }) {
        return;
    }
    let asked = std::env::args_os().nth(1);
    for (name, call) in CALLS {
        match &asked {
            None => println!("{name}"),
            Some(asked) if asked == OsStr::new(name) => call(),
            Some(_) => {}
        }
    }
}
