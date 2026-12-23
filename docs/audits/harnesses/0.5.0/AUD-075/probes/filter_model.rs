// The private screens left up, against a model that reads the output itself: what switched each
// screen last, an enter counted also where the write did not reach the terminal whole, a leave not.
#![allow(dead_code)]
#[path = "filter_under_test.rs"] mod terminal_filter;
use terminal_filter::{TerminalFilter, TerminalStream};
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; self.0 }
    fn below(&mut self, most: usize) -> usize { (self.next() >> 11) as usize % most }
}
const PIECES: &[&[u8]] = &[b"\x1b[?1049h", b"\x1b[?1049l", b"\xc2\x9b?1049h", b"\xc2\x9b?1049l", b"\x1b[?10", b"49h", b"49l", b"\x1b]", b"\x07", b"\x1b\\", b"word", b"\x1b[2J", b"\x1b", b"[?1049h", b"\x1b[?1049;1h", b"\xe7\x9a\x84"];
fn switches(output: &[u8]) -> Vec<bool> {
    let mut found = Vec::new();
    for at in 0..output.len() {
        if output[at..].starts_with(b"\x1b[?1049h") { found.push(true) }
        if output[at..].starts_with(b"\x1b[?1049l") { found.push(false) }
    }
    found
}
fn main() {
    let mut rng = Rng(0x1234_5678_9ABC_DEF1);
    let (mut rounds, mut ups) = (0u64, 0u64);
    for _ in 0..200_000 {
        for one in [false, true] {
            let mut filter = if one { TerminalFilter::one_screen() } else { TerminalFilter::new() };
            let mut up = [false; 2];
            let mut by = TerminalStream::Error;
            for _ in 0..rng.below(10) + 1 {
                let (stream, slot) = if rng.below(2) == 0 { (TerminalStream::Output, 0) } else { (TerminalStream::Error, 1) };
                let mut write = Vec::new();
                for _ in 0..rng.below(5) { write.extend_from_slice(PIECES[rng.below(PIECES.len())]) }
                let mut out = Vec::new();
                filter.filter(stream, &write, |p| out.extend_from_slice(p));
                let whole = rng.below(3) != 0;
                filter.delivered(stream, whole);
                let seen = switches(&out);
                let now = if whole { seen.last().copied() } else { seen.contains(&true).then_some(true) };
                if let Some(now) = now { up[if one { 0 } else { slot }] = now; by = stream; }
                let left = filter.left_up();
                let expected: Vec<TerminalStream> = if one { up[0].then_some(by).into_iter().collect() } else {
                    [(TerminalStream::Output, up[0]), (TerminalStream::Error, up[1])].into_iter().filter(|(_, up)| *up).map(|(s, _)| s).collect() };
                assert_eq!(left.iter().map(|(s, _)| *s).collect::<Vec<_>>(), expected);
                rounds += 1; ups += left.len() as u64;
            }
        }
    }
    println!("{rounds} writes agreed with the model, {ups} screens named left up");
}
