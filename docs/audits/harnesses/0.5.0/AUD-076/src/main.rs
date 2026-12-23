//! Compare Unicode normalization of public sample strings with a second implementation.
//! Every input line contains an original string, a tab and the expected NFKD string.
#![forbid(unsafe_code)]

use secret_protection_core::Nfkd;
use std::io::{self, BufRead};

fn main() -> io::Result<()> {
    let mut checked = 0;
    for pair in io::stdin().lock().lines() {
        let pair = pair?;
        let (sample, expected) = pair
            .split_once('\t')
            .ok_or_else(|| io::Error::other("missing expected text"))?;
        let counted = Nfkd::of(sample);
        let len = counted.bytes();
        let written = counted
            .write()
            .map_err(|_| io::Error::other("NFKD unavailable"))?;
        if len != expected.len() || written.as_bytes() != expected.as_bytes() {
            return Err(io::Error::other(format!("NFKD mismatch at case {checked}")));
        }
        checked += 1;
    }
    if checked == 0 {
        return Err(io::Error::other("empty reference stream"));
    }
    println!("{checked} Unicode strings matched in UTF-8 length and content");
    Ok(())
}

#[cfg(test)]
mod tests {
    use secret_protection_core::Secret;
    use std::io::{self, Read};

    /// A file-like reader that deliberately supplies short pieces of an ordinary input.
    struct Pieces<'a> {
        rest: &'a [u8],
        chunk: usize,
    }

    impl Read for Pieces<'_> {
        fn read(&mut self, room: &mut [u8]) -> io::Result<usize> {
            let n = room.len().min(self.chunk);
            self.rest.read(&mut room[..n])
        }
    }

    #[test]
    fn reading_in_pieces_preserves_the_bytes_across_buffer_boundaries() {
        for n in [
            0_usize, 1, 4095, 4096, 4097, 16383, 16384, 16385, 32768, 32769,
        ] {
            let data: Vec<u8> = (0..n).map(|i| i.to_le_bytes()[0]).collect();
            for chunk in [1, 7, 4096, 16384, 65536] {
                let reader = || Pieces { rest: &data, chunk };
                let counted = Secret::read_exact_from(reader(), n, &[]).unwrap();
                let bounded = Secret::read_from(reader(), n, &[]).unwrap();
                assert_eq!(counted.as_bytes(), data);
                assert_eq!(bounded.as_bytes(), data);
            }
        }
    }

    #[test]
    fn an_exact_reader_distinguishes_a_short_file_from_a_long_one() {
        for n in [1_usize, 4096, 16384, 16385] {
            let data = vec![0x42; n];
            for (size, kind) in [
                (n + 1, io::ErrorKind::UnexpectedEof),
                (n - 1, io::ErrorKind::FileTooLarge),
            ] {
                let error = Secret::read_exact_from(&data[..], size, &[]).unwrap_err();
                assert_eq!(error.kind(), kind);
            }
        }
    }
}
