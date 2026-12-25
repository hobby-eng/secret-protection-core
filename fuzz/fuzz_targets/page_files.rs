//! What `unencrypted_swap` makes of a REG_MULTI_SZ value of Windows that names the page files, as
//! UTF-16 in pairs of bytes: one path for each string that is not empty, with the object names'
//! prefix taken off. Of the page files in use each is the whole rest of its string; of those
//! configured each is a start of it, and what was cut from its end at most two sizes, each a space
//! and digits.
#![no_main]

use libfuzzer_sys::fuzz_target;
use secret_protection_core::fuzzing;

fuzz_target!(|bytes: &[u8]| {
    let multi: Vec<u16> = (bytes.as_chunks::<2>().0.iter())
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    let prefix: Vec<u16> = r"\??\".encode_utf16().collect();
    let strings: Vec<&[u16]> = (multi.split(|&unit| unit == 0))
        .filter(|text| !text.is_empty())
        .map(|text| text.strip_prefix(prefix.as_slice()).unwrap_or(text))
        .collect();
    assert_eq!(fuzzing::page_files(&multi, false), strings);
    let paths = fuzzing::page_files(&multi, true);
    assert_eq!(paths.len(), strings.len());
    for (path, text) in paths.iter().zip(strings) {
        assert!(text.starts_with(path), "{path:?} {text:?}");
        let cut = String::from_utf16_lossy(&text[path.len()..]);
        let sizes: Vec<&str> = cut.split(' ').skip(1).collect();
        assert!(cut.is_empty() || (cut.starts_with(' ') && sizes.len() <= 2));
        assert!(
            sizes
                .iter()
                .all(|size| !size.is_empty() && size.bytes().all(|byte| byte.is_ascii_digit()))
        );
    }
});
