//! What passes `TerminalFilter`, read by a judge written apart from it: anything but text, tab,
//! line feed, carriage return, backspace and the sequences the guide names is a fault.
use secret_protection_core::{TerminalFilter, TerminalStream};

/// The first thing in `out` that the guide does not let through.
fn fault(out: &[u8], switches: bool) -> Option<String> {
    let text = match std::str::from_utf8(out) {
        Ok(t) => t,
        Err(e) => return Some(format!("no UTF-8: {e}")),
    };
    let c: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < c.len() {
        let k = c[i];
        i += 1;
        match k {
            '\t' | '\n' | '\r' | '\u{8}' => {}
            '\u{1b}' => {
                if c.get(i) != Some(&'[') {
                    return Some(format!("ESC {:?}", c.get(i)));
                }
                i += 1;
                let from = i;
                while i < c.len() && ('\u{20}'..='\u{3f}').contains(&c[i]) {
                    i += 1;
                }
                let body: String = c[from..i].iter().collect();
                let Some(&last) = c.get(i) else {
                    return Some(format!("a sequence without its end: {body:?}"));
                };
                i += 1;
                let plain = body.chars().all(|k| k.is_ascii_digit() || k == ';');
                let colours = body.chars().all(|k| k.is_ascii_digit() || k == ';' || k == ':');
                let good = body.len() <= 64
                    && match last {
                        'm' => colours,
                        'A'..='H' | 'f' | 'J' | 'K' => plain,
                        'h' | 'l' => switches && body == "?1049",
                        _ => false,
                    };
                if !good {
                    return Some(format!("CSI {body:?} {last:?}"));
                }
            }
            k if (k as u32) < 0x20 || (0x7f..0xa0).contains(&(k as u32)) => {
                return Some(format!("control {:x}", k as u32));
            }
            _ => {}
        }
    }
    None
}

fn run(form: usize, writes: &[(&[u8], bool)]) -> (Vec<u8>, Vec<u8>, bool) {
    let mut f = match form {
        0 => TerminalFilter::new(),
        1 => TerminalFilter::one_screen(),
        _ => TerminalFilter::without_private_screen(),
    };
    let (mut a, mut b) = (Vec::new(), Vec::new());
    for (bytes, error) in writes {
        let stream = if *error { TerminalStream::Error } else { TerminalStream::Output };
        let into = if *error { &mut b } else { &mut a };
        f.filter(stream, bytes, |piece: &[u8]| into.extend_from_slice(piece));
        f.delivered(stream, true);
    }
    let up = !f.left_up().is_empty();
    (a, b, up)
}

/// xorshift, so that a run can be made again.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn main() {
    let mut faults = 0u64;
    let mut runs = 0u64;
    let mut check = |form: usize, writes: &[(&[u8], bool)]| {
        let (a, b, _) = run(form, writes);
        runs += 1;
        for out in [&a, &b] {
            // What is cut off at the end of the input is no fault: more could come.
            if let Some(why) = fault(out, form != 2) {
                faults += 1;
                if faults < 40 {
                    println!("form {form} {writes:?}: {why}: {out:?}");
                }
            }
        }
    };
    // Every state a prefix brings the filter to, then every byte, then a tail that would be acted on.
    let prefixes: &[&[u8]] = &[
        b"", b"\x1b", b"\x1b[", b"\x1b[3", b"\x1b[?", b"\x1b[?1049", b"\x1b[38:5", b"\x1b[38;5;1", b"\x1b[ ", b"\x1b[>",
        b"\x1b]", b"\x1b]52;c;", b"\x1b]0;t\x1b", b"\x1bP", b"\x1bP1$q", b"\x1bPx\x1b", b"\x1b_", b"\x1b^", b"\x1bX", b"\x1bk",
        b"\x1b(", b"\x1b#", b"\x1b%", b"\x1b ", b"\x1bO", b"\x1bN", b"\xc2", b"\xe2", b"\xe2\x80", b"\xf0", b"\xf0\x9f",
        b"\xf0\x9f\x98", b"\xc0", b"\xc1", b"\xe0", b"\xe0\x80", b"\xf0\x80", b"\xf0\x80\x80", b"\xf4", b"\xf8", b"\xff", b"\xed\xa0",
        b"\x9b", b"\x9b?", b"\x9d", b"\x90", b"\x98", b"\x9e", b"\x9f", b"\xc2\x9b", b"\xc2\x9d", b"\xc2\x90", b"\xc2\x9f0", b"\x1b]\xc2",
        b"\x1b]\xe2\x82", b"\x1b[\xc2", b"\x1b\xc2", b"\x1b\x1b", b"\x1b[\x1b", b"\x1b[\x18", b"\x1b[\x1a", b"\x1b]\x18", b"\x0e", b"\x0f", b"\x05", b"\x07",
        b"\x1b[1111111111111111111111111111111111111111111111111111111111111111",
        b"\x1b[11111111111111111111111111111111111111111111111111111111111111111",
    ];
    let tails: &[&[u8]] = &[
        b"", b"A", b"c", b"n", b"[2J", b"]0;title\x07", b"[6n", b"\x1b]0;t\x07", b"\x1b\\", b"\x1b[c", b"0;t\x07", b"52;c;YQ==\x07", b"\x9c", b"\x9c[5n", b"\xc2\x9c",
        b"\xc2\x9b6n", b"\x9b6n", b"\x80\x9b", b"\x9b\x9b", b"m", b"h", b"l", b"?1049h", b"?2004h", b"\x07\x1b[c", b"\x18\x1b[c", b"\x1a[c",
    ];
    for form in 0..3 {
        for prefix in prefixes {
            for byte in 0..=255u8 {
                for second in [None, Some(0x1b), Some(0x9b), Some(b'['), Some(b']'), Some(b'\\'), Some(0x80), Some(b'q'), Some(b'm')] {
                    for tail in tails {
                        let mut whole = prefix.to_vec();
                        whole.push(byte);
                        whole.extend(second);
                        whole.extend_from_slice(tail);
                        let cut = prefix.len();
                        check(form, &[(&whole, false)]);
                        check(form, &[(&whole[..cut], false), (b"plain", true), (&whole[cut..cut + 1], false), (&whole[cut + 1..], false)]);
                    }
                }
            }
        }
    }
    // Random bytes, those of sequences more often, cut anywhere, over both streams.
    let often: &[u8] = b"\x1b\x1b\x1b\x1b[[[]]P_^X\\?;:0123456789mhlJKHABCfncqrstu$ !\"'>=<\x07\x08\x09\x0a\x0d\x18\x1a\x0e\x0f\x9b\x9c\x9d\x90\xc2\xc2\xe2\x80\xf0\x9f\x98\x81\xff";
    let mut rng = Rng(0x9e3779b97f4a7c15);
    for _ in 0..1_500_000u32 {
        let form = rng.below(3);
        let mut writes: Vec<(Vec<u8>, bool)> = Vec::new();
        for _ in 0..1 + rng.below(5) {
            let len = rng.below(24);
            let bytes = (0..len)
                .map(|_| if rng.below(8) == 0 { rng.next() as u8 } else { often[rng.below(often.len())] })
                .collect();
            writes.push((bytes, rng.below(4) == 0));
        }
        let given: Vec<(&[u8], bool)> = writes.iter().map(|(w, e)| (&w[..], *e)).collect();
        // However it is cut, the same passes.
        check(form, &given);
        let joined = |of: bool| -> Vec<u8> { writes.iter().filter(|w| w.1 == of).flat_map(|w| w.0.clone()).collect() };
        let (o, e) = (joined(false), joined(true));
        let (a, b, _) = run(form, &given);
        let (a2, b2, _) = run(form, &[(&o, false), (&e, true)]);
        assert_eq!((&a, &b), (&a2, &b2), "cut {writes:?}");
        // What passed passes again as it is.
        let (again, _, _) = run(form, &[(&a, false)]);
        assert_eq!(again, a, "again {writes:?}");
    }
    println!("runs {runs} faults {faults}");
}
