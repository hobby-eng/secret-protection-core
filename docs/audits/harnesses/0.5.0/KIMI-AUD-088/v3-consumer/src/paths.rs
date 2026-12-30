//! `#[inline(never)]` wrappers around public secret paths so release LTO code is emitted per path.

use std::ffi::OsStr;
use std::hint::black_box;

use secret_protection_core::{
    ClosedSecret, Nfkd, Secret, SecretLine, SecretText, SecretVec, TerminalFilter, TerminalStream,
    clear_stack_bytes, displayable, displayable_os, equal_bytes, with_cleared_stack,
};

#[inline(never)]
/// Public-path wrapper `path_equal_bytes_32` for machine-code, panic and stack-size extracts.
pub fn path_equal_bytes_32() -> u64 {
    let a = black_box([0x5a_u8; 32]);
    let b = black_box([0x5a_u8; 32]);
    u64::from(equal_bytes(&a, &b))
}

#[inline(never)]
/// Public-path wrapper `path_equal_bytes_4096` for machine-code, panic and stack-size extracts.
pub fn path_equal_bytes_4096() -> u64 {
    let a = black_box([0x33_u8; 4096]);
    let mut b = black_box([0x33_u8; 4096]);
    b[4095] = 0x34;
    u64::from(equal_bytes(&a, &b))
}

#[inline(never)]
/// Public-path wrapper `path_secret_push_truncate` for machine-code, panic and stack-size extracts.
pub fn path_secret_push_truncate() -> u64 {
    let mut s = Secret::with_capacity(256);
    for chunk in 0..4_u8 {
        let _ = s.push(black_box(&[chunk.wrapping_add(1); 40]));
    }
    let n = s.as_bytes().iter().map(|&b| u64::from(b)).sum::<u64>();
    s.truncate(black_box(50));
    s.as_mut_bytes().fill(black_box(0x11));
    n.wrapping_add(s.as_bytes().len() as u64)
}

#[inline(never)]
/// Public-path wrapper `path_secret_read_from` for machine-code, panic and stack-size extracts.
pub fn path_secret_read_from() -> u64 {
    let data = black_box([0x2b_u8; 8192]);
    match Secret::read_from(&data[..], 16384, &[]) {
        Ok(s) => s.as_bytes().iter().map(|&b| u64::from(b)).sum(),
        Err(_) => u64::MAX,
    }
}

#[inline(never)]
/// Public-path wrapper `path_secret_text_push` for machine-code, panic and stack-size extracts.
pub fn path_secret_text_push() -> u64 {
    let mut t = match SecretText::try_with_capacity(128) { Ok(t) => t, Err(_) => SecretText::with_capacity(128) };
    for ch in ['a', '\u{301}', 'é', 'z', '\u{4e00}'] {
        let _ = t.push(black_box(ch));
    }
    let _ = t.push_str(black_box("ab\u{301}c"));
    t.truncate(black_box(11));
    let n: u64 = t.as_secret().as_bytes().iter().map(|&b| u64::from(b)).sum();
    n.wrapping_add(t.capacity() as u64)
}

#[inline(never)]
/// Public-path wrapper `path_secret_vec_u64` for machine-code, panic and stack-size extracts.
pub fn path_secret_vec_u64() -> u64 {
    let mut v = match SecretVec::<u64>::try_with_capacity(16) { Ok(v) => v, Err(_) => SecretVec::with_capacity(16) };
    for i in 0..10_u64 {
        let _ = v.push(black_box(i.wrapping_mul(0x9e37_79b9)));
    }
    let mut acc = 0_u64;
    for &x in v.iter() {
        acc ^= black_box(x);
    }
    v.truncate(black_box(4));
    acc.wrapping_add(v.len() as u64)
}

#[inline(never)]
/// Public-path wrapper `path_closed_secret` for machine-code, panic and stack-size extracts.
pub fn path_closed_secret() -> u64 {
    let mut c = match ClosedSecret::try_with_capacity(128) { Ok(c) => c, Err(_) => ClosedSecret::with_capacity(128) };
    let _ = c.push(black_box(&[0x41_u8; 64]));
    c.write(|bytes| {
        for b in bytes.iter_mut() {
            *b ^= 0x5a;
        }
    });
    c.truncate(black_box(32));
    c.read(|bytes| bytes.iter().map(|&b| u64::from(b)).fold(0_u64, |a, b| a ^ b))
}

#[inline(never)]
/// Public-path wrapper `path_nfkd_write` for machine-code, panic and stack-size extracts.
pub fn path_nfkd_write() -> u64 {
    let input = black_box("\u{00e9}e\u{0301}\u{212b}\u{fb01}\u{00a0}\u{1e0b}\u{0323}\u{0304}");
    let counted = Nfkd::of(input).bytes();
    match Nfkd::of(input).write() {
        Ok(s) => counted as u64 ^ s.as_bytes().iter().map(|&b| u64::from(b)).sum::<u64>(),
        Err(_) => u64::MAX - 1,
    }
}

#[inline(never)]
/// Public-path wrapper `path_terminal_filter` for machine-code, panic and stack-size extracts.
pub fn path_terminal_filter() -> u64 {
    let data = black_box(b"\x1b]0;title\x07hello\x1b[31mred\x1b[0m\x1b[?1049hpage\x1b[?1049l");
    let mut f = TerminalFilter::new();
    let mut out = Vec::new();
    f.filter(TerminalStream::Output, data, |p| out.extend_from_slice(p));
    f.delivered(TerminalStream::Output, true);
    let left = f.left_up().len();
    for (stream, _) in f.left_up() {
        f.given_back(stream);
    }
    (out.len() + left).wrapping_add(out.iter().map(|&b| usize::from(b)).sum::<usize>()) as u64
}

#[inline(never)]
/// Public-path wrapper `path_terminal_filter_variants` for machine-code, panic and stack-size extracts.
pub fn path_terminal_filter_variants() -> u64 {
    let data = black_box(b"a\x1b[?1049hb\x1b[m");
    let mut f = TerminalFilter::without_private_screen();
    let mut n = 0_usize;
    f.filter(TerminalStream::Error, data, |p| n += p.len());
    let mut g = TerminalFilter::one_screen();
    g.filter(TerminalStream::Output, data, |p| n += p.len());
    (n + f.left_up().len() + g.left_up().len()) as u64
}

#[inline(never)]
/// Public-path wrapper `path_secret_line` for machine-code, panic and stack-size extracts.
pub fn path_secret_line() -> u64 {
    let mut l = SecretLine::with_capacity(64);
    for ch in ['p', 'ä', 's', 's'] {
        let _ = l.push(black_box(ch));
    }
    l.remove_last();
    let _ = l.push(black_box('z'));
    let n = l.characters();
    let sum = l.as_str().bytes().map(u64::from).sum::<u64>();
    let _ = l.as_secret().as_bytes();
    l.clear();
    n as u64 ^ sum
}

#[inline(never)]
/// Public-path wrapper `path_displayable` for machine-code, panic and stack-size extracts.
pub fn path_displayable() -> u64 {
    let s = displayable(black_box("a\u{202e}b\\\u{5c}u{41}\u{7}"));
    let os = displayable_os(black_box(OsStr::new("x\u{feff}y")));
    (s.len() + os.len()) as u64
}

#[inline(never)]
/// Public-path wrapper `path_with_cleared_stack` for machine-code, panic and stack-size extracts.
pub fn path_with_cleared_stack() -> u64 {
    with_cleared_stack(|| {
        let local = black_box([0x77_u8; 512]);
        local.iter().map(|&b| u64::from(b)).sum::<u64>()
    })
}

#[inline(never)]
/// Public-path wrapper `path_clear_stack_bytes` for machine-code, panic and stack-size extracts.
pub fn path_clear_stack_bytes() -> u64 {
    let depth = clear_stack_bytes(black_box(16 * 1024));
    depth as u64
}
