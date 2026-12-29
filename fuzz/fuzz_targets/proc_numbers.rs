//! The numbers the crate reads from the kernel's text: the room a memory control group leaves, from
//! its files of cgroup v2 or v1, the mount's ID in fdinfo, a value in kB of meminfo or a status
//! file, and a status file's count of threads and effective capabilities. The first byte picks the
//! form. Raw: the rest is the text of every file, a group's four apart at each 0xFF byte, which
//! must not panic a reader. Built: seven eight-byte numbers, little-endian, and then the name of
//! the thread, which the program chooses, are written as the kernel writes them, and each answer is
//! worked out from the numbers, not from the text.
#![no_main]

use libfuzzer_sys::fuzz_target;
use secret_protection_core::fuzzing;

/// Bits of the first byte: a built text, cgroup v1, a group without a limit, one whose use is not
/// there to read, one without `memory.stat`'s line of the file cache, and one whose limit, of
/// cgroup v2, is the one from which the kernel swaps.
const BUILT: u8 = 1;
const V1: u8 = 2;
const NO_LIMIT: u8 = 4;
const NO_USE: u8 = 8;
const NO_CACHE: u8 = 16;
const HIGH: u8 = 32;

fuzz_target!(|bytes: &[u8]| {
    let Some((&form, rest)) = bytes.split_first() else {
        return;
    };
    if form & BUILT == 0 {
        raw(rest);
        return;
    }
    let (numbers, name) = rest.split_at(rest.len().min(7 * 8));
    let numbers = numbers.as_chunks::<8>().0;
    let mut numbers = numbers.iter().map(|&number| u64::from_le_bytes(number));
    let mut number = || numbers.next().unwrap_or_default();
    group(form, [number(), number(), number()]);
    let id = number();
    let info = format!("pos:\t0\nflags:\t0100000\nmnt_id:\t{id}\nino:\t{form}\n");
    assert_eq!(fuzzing::mount_id(info.as_bytes()), Some(id), "{info}");
    status(name, number(), number(), number());
});

/// Every reader on text of any form.
fn raw(text: &[u8]) {
    let files: Vec<_> = (text.split(|&byte| byte == 0xff))
        .map(|file| Some(file.to_vec()))
        .collect();
    let _ = fuzzing::cgroup_room(false, &files);
    let _ = fuzzing::cgroup_room(true, &files);
    let _ = fuzzing::mount_id(text);
    let _ = fuzzing::kib_field(text, b"MemAvailable:");
    let _ = fuzzing::status_numbers(text);
}

/// A group's room: its limit less what it uses, but for the file cache the kernel can drop, never
/// below nothing; none without a limit, and nothing where the use cannot be read. Lines whose
/// names only begin or end as the ones read stand before them.
fn group(form: u8, [limit, used, cache]: [u64; 3]) {
    let has = |bit| form & bit == 0;
    let line = |name: &str| match has(NO_CACHE) {
        true => format!("{name} {cache}\n"),
        false => String::new(),
    };
    let usage = has(NO_USE).then(|| format!("{used}\n").into_bytes());
    let v1 = !has(V1);
    // The page counter's greatest value, which v1 shows for a group without a limit.
    let limit = if v1 && !has(NO_LIMIT) {
        i64::MAX.cast_unsigned() / 4096 * 4096
    } else {
        limit
    };
    let (files, limited) = if v1 {
        let stat = format!(
            "cache 1\ninactive_file 2\nhierarchical_memory_limit {limit}\ntotal_inactive_file_x 3\n{}",
            line("total_inactive_file")
        );
        (vec![Some(stat.into_bytes()), usage], limit < 1 << 62)
    } else {
        let max = if has(NO_LIMIT) {
            format!("{limit}\n")
        } else {
            "max\n".to_owned()
        };
        let stat = format!(
            "anon 1\ntotal_inactive_file 2\ninactive_file_x 3\n{}",
            line("inactive_file")
        );
        let mut files = vec![
            Some(max.into_bytes()),
            usage,
            Some(stat.into_bytes()),
            Some(b"max\n".to_vec()),
        ];
        if !has(HIGH) {
            files.swap(0, 3);
        }
        (files, has(NO_LIMIT))
    };
    let dropped = if has(NO_CACHE) { i128::from(cache) } else { 0 };
    let held = (i128::from(used) - dropped).max(0);
    let left = if has(NO_USE) {
        (i128::from(limit) - held).max(0)
    } else {
        0
    };
    let expected = limited.then(|| u64::try_from(left).unwrap());
    assert_eq!(fuzzing::cgroup_room(v1, &files), expected, "{files:?}");
}

/// A status file under a thread's `name`, in which the kernel writes a line break and a backslash
/// as two letters each: nothing in it stands for a line below.
fn status(name: &[u8], kib: u64, threads: u64, capabilities: u64) {
    let mut text = b"Name:\t".to_vec();
    for &byte in name {
        match byte {
            b'\n' => text.extend(b"\\n"),
            b'\\' => text.extend(b"\\\\"),
            _ => text.push(byte),
        }
    }
    text.extend(
        format!(
            "\nState:\tR (running)\nVmLckx:\t7 kB\nVmLck:\t{kib:>8} kB\nThreads:\t{threads}\n\
             CapPrm:\t{:016x}\nCapEff:\t{capabilities:016x}\n",
            !capabilities
        )
        .bytes(),
    );
    let bytes = u128::from(kib) * 1024;
    let read = fuzzing::kib_field(&text, b"VmLck:");
    assert_eq!(read, u64::try_from(bytes).ok());
    // Bit 14, CAP_IPC_LOCK of linux/capability.h.
    let locks = capabilities & 0x4000 != 0;
    let expected = (usize::try_from(threads).ok(), locks);
    assert_eq!(fuzzing::status_numbers(&text), expected);
}
