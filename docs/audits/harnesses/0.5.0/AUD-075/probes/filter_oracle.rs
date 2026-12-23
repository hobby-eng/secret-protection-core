// An independent look at what TerminalFilter lets through: every ESC of the output begins one of
// the sequences the documentation lists, no other control passes, and the text is UTF-8 without C1.
// `filter_under_test.rs` is the crate's own src/terminal_filter.rs or a copy with one planted defect.
#![allow(dead_code)]
#[path = "filter_under_test.rs"] mod terminal_filter;
use terminal_filter::{TerminalFilter, TerminalStream};

fn listed(output: &[u8]) -> Result<(), String> {
    let mut at = 0;
    while at < output.len() {
        let byte = output[at];
        match byte {
            b'\t' | b'\n' | b'\r' | 0x08 | 0x20..=0x7e => at += 1,
            0x1b => {
                let rest = &output[at + 1..];
                if rest.first() != Some(&b'[') { return Err(format!("ESC without [ at {at}")); }
                let body_end = rest[1..].iter().position(|b| (0x40..=0x7e).contains(b)).ok_or("no final")? + 1;
                let (body, last) = (&rest[1..body_end], rest[body_end]);
                let drawn = b"mABCDEFGHfJK".contains(&last)
                    && body.iter().all(|b| b.is_ascii_digit() || *b == b';');
                let screen = body == b"?1049" && matches!(last, b'h' | b'l');
                if !(drawn || screen) {
                    return Err(format!("CSI {:?} {:?}", String::from_utf8_lossy(body), last as char));
                }
                at += 1 + body_end + 1;
            }
            0xc2..=0xf4 => {
                let length = if byte < 0xe0 { 2 } else if byte < 0xf0 { 3 } else { 4 };
                let whole = output.get(at..at + length).ok_or("cut character")?;
                let text = std::str::from_utf8(whole).map_err(|_| "no UTF-8".to_owned())?;
                let c = text.chars().next().unwrap();
                if ('\u{80}'..='\u{9f}').contains(&c) { return Err(format!("C1 {:x}", c as u32)); }
                at += length;
            }
            other => return Err(format!("byte {other:#x} at {at}")),
        }
    }
    Ok(())
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; self.0 }
    fn below(&mut self, most: usize) -> usize { (self.next() >> 11) as usize % most }
}

const PIECES: &[&[u8]] = &[
    b"\x1b", b"[", b"\x1b[", b"]", b"\x1b]", b"P", b"\\", b"\x1b\\", b"\x07", b"?1049", b"h", b"l", b"?", b"1;31",
    b"m", b"6n", b"c", b"\x9b", b"\x9d", b"\xc2", b"\xc2\x9b", b"\xc2\x9d", b"\xc2\x9c", b"\xc2\x9a", b"\xc2\x85", b"\xc2\x8d",
    b"\xe7\x9a\x84", b"\xf0\x9f\x94\x8d", b"\xe2\x80\xae", b"\xed\xa0\x80", b"\xc0\x9b", b"\xe0\x82\x9b", b"0", b";", b">", b"!", b" q", b"$p",
    b"text", b"\n", b"\r", b"\t", b"\x08", b"\x18", b"\x1a", b"\x00", b"\x7f", b"\x0e", b"\x0f", b"J", b"3J", b"H", b"K",
    b"11111111111111111111111111111111", b"X", b"^", b"_", b"Z", b"M", b"(0", b"#8",
];

fn main() {
    let rounds: usize = std::env::args().nth(1).and_then(|n| n.parse().ok()).unwrap_or(400_000);
    let mut rng = Rng(0x9FB2_1C65_1E98_DF25);
    let (mut seen, mut body_fails, mut passed_bytes) = (0usize, 0usize, 0usize);
    let mut first = None;
    let quiet = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    for _ in 0..rounds {
        let mut data = vec![rng.next() as u8];
        for _ in 0..rng.below(24) {
            if rng.below(8) == 0 { data.push(rng.next() as u8) } else { data.extend_from_slice(PIECES[rng.below(PIECES.len())]) }
        }
        // The fuzz target's own body.
        if std::panic::catch_unwind(|| terminal_filter::filter_any(&data)).is_err() { body_fails += 1; }
        // The same writes, cut the same way, looked at by the list alone.
        let mut filter = TerminalFilter::new();
        let mut out = [Vec::new(), Vec::new()];
        let (cut, rest) = (data[0], &data[1..]);
        for (index, write) in rest.chunks(usize::from(cut % 32) + 1).enumerate() {
            let slot = usize::from((cut >> (index % 8)) & 1 != 0);
            let stream = if slot == 0 { TerminalStream::Output } else { TerminalStream::Error };
            filter.filter(stream, write, |piece| out[slot].extend_from_slice(piece));
        }
        for all in &out {
            passed_bytes += all.len();
            if let Err(why) = listed(all) { seen += 1; first.get_or_insert((why, data.clone())); }
        }
    }
    std::panic::set_hook(quiet);
    println!("{rounds} inputs, {passed_bytes} bytes passed; the fuzz body failed {body_fails} times; the list was left {seen} times");
    if let Some((why, data)) = first { println!("  first: {why}; input {:?}", String::from_utf8_lossy(&data)); }
}
