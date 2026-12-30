//! Every code point that `undisplayable` names, one a line in hexadecimal.
fn main() {
    let mut out = String::new();
    for code in 0..=0x10ffffu32 {
        if let Some(c) = char::from_u32(code)
            && secret_protection_core::undisplayable(c)
        {
            out.push_str(&format!("{code:x}\n"));
        }
    }
    print!("{out}");
}
