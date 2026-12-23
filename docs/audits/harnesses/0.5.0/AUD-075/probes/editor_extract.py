"""Cuts the line editor out of src/input.rs, and the body of the fuzz target `editor`, into one
file that `rustc` builds alone. Arguments: the repository, the name of a planted defect or
`original`, the file to write. Only `Secret`, whose pages need the whole crate, is a stand-in."""
import pathlib, re, sys

repo, name, out = pathlib.Path(sys.argv[1]), sys.argv[2], pathlib.Path(sys.argv[3])
source = (repo / "src/input.rs").read_text()


def cut(first, last):
    start = source.index(first)
    return source[start:source.index(last, start)]


keys = cut("/// The sizes a reading of a secret works with", "/// What a window sends for one key of a secret field.")
line = cut("/// What a window sends for one key of a secret field.", "/// Reads a line typed on the terminal into `line`")
editor = cut("/// How far an escape sequence, as an arrow", "#[cfg(test)]\nmod tests {")
tests = source[source.index("#[cfg(test)]\nmod tests {"):]
code = keys + line + editor

defects = {
    "original": None,
    # The last character of an arrow's or a function key's sequence goes into the line.
    "e1_final_byte_enters": ("S::Control { .. } if ('\\u{40}'..='\\u{7e}').contains(&key) => (S::Outside, None),",
                             "S::Control { .. } if ('\\u{40}'..='\\u{7e}').contains(&key) => (S::Outside, Some(key)),"),
    # A mouse report counts one character too few, so its last one goes into the line.
    "e2_mouse_report_short": ("=> (S::Mouse(3), None),", "=> (S::Mouse(2), None),"),
    # The Linux console's F1 to F5 leave their letter.
    "e3_console_key_enters": ("S::Console | S::Shift => (S::Outside, None),", "S::Console | S::Shift => (S::Outside, Some(key)),"),
    # Backspace takes back two characters.
    "e4_backspace_takes_two": ("Some('\\u{7f}' | '\\u{8}') => line.remove_last(),",
                               "Some('\\u{7f}' | '\\u{8}') => { line.remove_last(); line.remove_last() }"),
    # Ctrl+U leaves the line as it was.
    "e5_clear_does_nothing": ("                line.clear();\n                over = 0;", "                over = 0;"),
    # A character beyond the first 65,536 is lost where the console sends it as two units.
    "e6_pair_lost": ("Some(Ok(character)) => Ok(Some(character)),", "Some(Ok(character)) => Ok(Some(if length == 2 { ' ' } else { character })),"),
}
change = defects[name]
if change:
    assert code.count(change[0]) == 1, (name, code.count(change[0]))
    code = code.replace(*change)

target = (repo / "fuzz/fuzz_targets/editor.rs").read_text()
target = target[target.index("fuzz_target!("):]
fuzzing = (repo / "src/fuzzing.rs").read_text()
entries = fuzzing[fuzzing.index("/// What `read_hidden_line` makes of `input` on a Unix terminal"):fuzzing.index("/// How much of the rest of a line too long")]
entries += fuzzing[fuzzing.index("#[cfg(any(unix, windows))]\nfn edit("):fuzzing.index("/// Where `swap_forbidden` looks for")]

out.write_text(f"""#![allow(dead_code, unused, unexpected_cfgs)]
extern crate self as secret_protection_core;
pub const STACK_END_MARGIN_BYTES: usize = 16 << 10;
pub mod protect {{
    // A stand-in for the crate's Secret: the same calls, in ordinary memory.
    #[derive(Debug, PartialEq, Eq)] pub enum SecretError {{ Full {{ capacity: usize }} }}
    pub struct Secret(Vec<u8>, usize);
    impl Secret {{
        pub fn with_capacity(bytes: usize) -> Self {{ Self(Vec::new(), bytes) }}
        pub fn push(&mut self, bytes: &[u8]) -> Result<(), SecretError> {{
            if bytes.len() > self.1 - self.0.len() {{ return Err(SecretError::Full {{ capacity: self.1 }}); }}
            self.0.extend_from_slice(bytes); Ok(())
        }}
        pub fn truncate(&mut self, bytes: usize) {{ self.0.truncate(bytes) }}
        pub fn as_bytes(&self) -> &[u8] {{ &self.0 }}
        pub fn as_str(&self) -> Result<&str, std::str::Utf8Error> {{ std::str::from_utf8(&self.0) }}
    }}
}}
pub mod input {{
    use std::io;
    use zeroize::Zeroize;
    use crate::protect::{{Secret, SecretError}};
    mod piped {{ pub const DROPPED_BYTES: usize = 64 << 10; }}
{code}
{tests}
}}
pub use input::{{ControlKeys, LineEnd, SecretLine}};
pub mod fuzzing {{
    use std::io;
    use crate::SecretLine;
{entries}
}}
mod target {{
    use std::io::ErrorKind;
    use secret_protection_core::{{ControlKeys, LineEnd, fuzzing}};
    macro_rules! fuzz_target {{ (|$bytes:ident: $kind:ty| $body:block) => {{ pub fn run($bytes: $kind) $body }}; }}
{target}
}}
include!("editor_model.rs");
""")
