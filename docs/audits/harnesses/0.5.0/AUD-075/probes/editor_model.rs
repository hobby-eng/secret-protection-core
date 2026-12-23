// What a hidden line should hold, worked out from the whole text with a look ahead, where the
// crate steps through it a key at a time: the reference for the editor and for its fuzz target.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; self.0 }
    fn below(&mut self, most: usize) -> usize { (self.next() >> 11) as usize % most }
}

/// The keys that count, in order: `text` without the escape sequences of arrow, function and mouse
/// keys. An Escape alone gives nothing, a control key inside a sequence ends it and counts.
fn keys(text: &[char]) -> Vec<char> {
    let (mut kept, mut at) = (Vec::new(), 0);
    while at < text.len() {
        if text[at] != '\u{1b}' { kept.push(text[at]); at += 1; continue; }
        at += 1;
        match text.get(at) {
            Some('[') => {
                at += 1;
                match text.get(at) {
                    Some('[') => { at += 1; if text.get(at).is_some_and(|c| !c.is_control()) { at += 1 } }
                    Some('M') => { at += 1; for _ in 0..3 { if text.get(at).is_some_and(|&c| c >= ' ') { at += 1 } else { break } } }
                    _ => {
                        while text.get(at).is_some_and(|c| (' '..='?').contains(c)) { at += 1 }
                        if text.get(at).is_some_and(|c| ('@'..='~').contains(c)) { at += 1 }
                    }
                }
            }
            Some('O') => {
                at += 1;
                while text.get(at).is_some_and(|c| ('0'..='?').contains(c)) { at += 1 }
                match text.get(at) {
                    Some('M') => { kept.push('\r'); at += 1 }
                    Some(c) if !c.is_control() => at += 1,
                    _ => {}
                }
            }
            Some(&c) if !c.is_control() => { kept.push(c); at += 1 }
            _ => {}
        }
    }
    kept
}

/// How the line ends and what it holds: every key typed is kept, with whether it found room.
fn expected(text: &[char], broken: bool, capacity: usize, controls: ControlKeys) -> (Result<LineEnd, std::io::ErrorKind>, String) {
    use std::io::ErrorKind;
    let mut typed: Vec<(char, bool)> = Vec::new();
    let held = |typed: &[(char, bool)]| typed.iter().filter(|key| key.1).map(|key| key.0).collect::<String>();
    for key in keys(text) {
        let whole = typed.iter().all(|key| key.1);
        match key {
            '\r' | '\n' => {
                let line = held(&typed);
                let end = if !whole { Err(ErrorKind::InvalidInput) }
                    else if controls == ControlKeys::Refuse && line.chars().any(char::is_control) { Err(ErrorKind::InvalidData) }
                    else { Ok(LineEnd::Entered) };
                return (end, line);
            }
            '\u{7f}' | '\u{8}' => { typed.pop(); }
            '\u{15}' => typed.clear(),
            '\u{3}' => return (Ok(LineEnd::Cancelled), held(&typed)),
            '\u{4}' | '\u{1a}' if typed.is_empty() => return (Ok(LineEnd::EndOfInput), String::new()),
            key if key.is_control() && controls == ControlKeys::Drop => {}
            key => { let room = whole && held(&typed).len() + key.len_utf8() <= capacity; typed.push((key, room)); }
        }
    }
    (if broken { Err(ErrorKind::InvalidData) } else { Ok(LineEnd::EndOfInput) }, held(&typed))
}

const PIECES: &[&str] = &["\u{1b}", "[", "\u{1b}[", "\u{1b}[A", "\u{1b}[1;5C", "\u{1b}[3~", "\u{1b}[[A", "\u{1b}[M !!", "\u{1b}O", "\u{1b}OP",
    "\u{1b}OM", "\r", "\n", "\u{7f}", "\u{8}", "\u{15}", "\u{3}", "\u{4}", "\u{1a}", "\t", "\u{0}", "a", "word", "é", "的", "🔍", "M", "O", "\u{85}", "\u{9b}", " ", "0;"];

fn main() {
    let rounds: usize = std::env::args().nth(1).and_then(|n| n.parse().ok()).unwrap_or(200_000);
    let mut rng = Rng(0x9FB2_1C65_1E98_DF25);
    let (mut target_fails, mut differs, mut first) = (0usize, 0usize, None);
    let quiet = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    for _ in 0..rounds {
        // Half the lines have room for all of it: random capacities alone refuse most of them.
        let mut data = vec![if rng.below(2) == 0 { 255 } else { rng.below(24) as u8 }, rng.next() as u8];
        let wide = data[1] & 1 == 1;
        for _ in 0..rng.below(10) {
            if rng.below(12) == 0 { data.push(rng.next() as u8); if wide { data.push(rng.next() as u8) } continue; }
            let piece = PIECES[rng.below(PIECES.len())];
            if wide { data.extend(piece.encode_utf16().flat_map(u16::to_le_bytes)) } else { data.extend(piece.bytes()) }
        }
        if std::panic::catch_unwind(|| target::run(&data)).is_err() { target_fails += 1; }
        let capacity = usize::from(data[0]);
        let controls = match (data[1] >> 1) % 3 { 0 => ControlKeys::Refuse, 1 => ControlKeys::Keep, _ => ControlKeys::Drop };
        let input = &data[2..];
        let ((ended, line), (text, broken)) = if wide {
            let units: Vec<u16> = input.as_chunks::<2>().0.iter().map(|&pair| u16::from_le_bytes(pair)).collect();
            let mut text = Vec::new();
            let mut broken = false;
            for character in char::decode_utf16(units.iter().copied()) { match character { Ok(c) => text.push(c), Err(_) => { broken = true; break } } }
            (fuzzing::edit_utf16(&units, capacity, controls), (text, broken))
        } else {
            let (valid, broken) = match std::str::from_utf8(input) { Ok(text) => (text, false), Err(e) => (std::str::from_utf8(&input[..e.valid_up_to()]).unwrap(), true) };
            (fuzzing::edit_utf8(input, capacity, controls), (valid.chars().collect(), broken))
        };
        let found = (ended.map_err(|error| error.kind()), line);
        let wanted = expected(&text, broken, capacity, controls);
        if found != wanted { differs += 1; first.get_or_insert((text.iter().collect::<String>(), found, wanted)); }
    }
    std::panic::set_hook(quiet);
    println!("{rounds} inputs; the fuzz body failed {target_fails} times; the line differed from the model {differs} times");
    if let Some((text, found, wanted)) = first { println!("  first: {text:?}: found {found:?}, expected {wanted:?}"); }
}
