//! Public client conformance checks. All input is synthetic.
#![forbid(unsafe_code)]
#![deny(warnings)]

use secret_protection_core::{PublishError, SaveOptions, Secret, read_secret_line, remove_left};
use std::io::{self, ErrorKind, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// Read consecutive lines from a real pipe, including the line after an overflow.
fn lines(capacity: usize) -> Result<()> {
    for _ in 0..64 {
        match read_secret_line(capacity) {
            Ok(Some(line)) => println!("line {:?}", line.as_bytes()),
            Ok(None) => {
                println!("end");
                return Ok(());
            }
            Err(error) if error.kind() == ErrorKind::InvalidInput => println!("too long"),
            Err(error) => return Err(error.into()),
        }
    }
    Err("missing end of input".into())
}

fn pipe_cases() -> Result<()> {
    let rows = ["", "ab", "é", "🙂", "名a", "\r", "trailing ", "a\0b"];
    let mut data = Vec::new();
    for ending in ["\n", "\r\n"] {
        for row in rows {
            data.extend_from_slice(row.as_bytes());
            data.extend_from_slice(ending.as_bytes());
        }
    }
    data.extend_from_slice("last\r".as_bytes());
    for capacity in 0..=12 {
        let mut expected = String::new();
        for raw in data.split_inclusive(|b| *b == b'\n') {
            if raw.len() > capacity {
                expected.push_str("too long\n");
            } else {
                let content = raw
                    .strip_suffix(b"\r\n")
                    .or_else(|| raw.strip_suffix(b"\n"))
                    .unwrap_or(raw);
                expected.push_str(&format!("line {content:?}\n"));
            }
        }
        expected.push_str("end\n");
        let mut child = Command::new(std::env::current_exe()?)
            .arg(capacity.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        child.stdin.take().ok_or("input pipe")?.write_all(&data)?;
        let answer = child.wait_with_output()?;
        assert!(answer.status.success());
        assert_eq!(answer.stdout, expected.as_bytes(), "capacity {capacity}");
    }
    println!("13 pipe streams, 221 lines, 13 EOF checks");
    Ok(())
}

/// Short but valid reads through a single retryable interruption.
struct Pieces<'a> {
    bytes: &'a [u8],
    at: usize,
    width: usize,
    interrupted: bool,
}

impl Read for Pieces<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if !self.interrupted && self.at >= self.bytes.len() / 2 {
            self.interrupted = true;
            return Err(ErrorKind::Interrupted.into());
        }
        let len = output.len().min(self.width).min(self.bytes.len() - self.at);
        output[..len].copy_from_slice(&self.bytes[self.at..self.at + len]);
        self.at += len;
        Ok(len)
    }
}

fn read_cases() -> Result<()> {
    let mut count = 0;
    for size in [
        0usize, 1, 31, 4095, 4096, 16383, 16384, 16385, 32767, 32768, 32769,
    ] {
        let data: Vec<u8> = (0..=250).cycle().take(size).collect();
        for width in [1, 17, 4096, 16384, 65536] {
            for bound in size.saturating_sub(1)..=size + 1 {
                for exact in [false, true] {
                    let mut reader = Pieces {
                        bytes: &data,
                        at: 0,
                        width,
                        interrupted: false,
                    };
                    let result = if exact {
                        Secret::read_exact_from(&mut reader, bound, &[])
                    } else {
                        Secret::read_from(&mut reader, bound, &[])
                    };
                    if size > bound {
                        assert_eq!(
                            result.err().map(|e| e.kind()),
                            Some(ErrorKind::FileTooLarge)
                        );
                    } else if exact && size < bound {
                        assert_eq!(
                            result.err().map(|e| e.kind()),
                            Some(ErrorKind::UnexpectedEof)
                        );
                    } else {
                        assert_eq!(result?.as_bytes(), data);
                    }
                    assert_eq!(reader.at, size.min(bound + 1));
                    count += 1;
                }
            }
        }
    }
    assert_eq!(count, 320);
    println!("{count} bounded and exact reads");
    Ok(())
}

fn files(root: &Path) -> Result<()> {
    for flags in 0..8 {
        let mut options = SaveOptions::new();
        if flags & 1 != 0 {
            options = options.allow_open_volume();
        }
        if flags & 2 != 0 {
            options = options.reserve_name();
        }
        if flags & 4 != 0 {
            options = options.stage_beside();
        }
        let first = root.join(format!("case-{flags}"));
        let dir = first.join("données");
        assert_eq!(options.make_folders(&dir)?, [first, dir.clone()]);
        assert!(options.make_folders(&dir)?.is_empty());
        let _ = options.try_folder(&dir)?;
        let dest = dir.join("résumé.txt");
        let rejected = options.publish_file(&dest, |f| {
            f.write_all(b"draft")?;
            Err(io::Error::other("cancel example"))
        });
        assert!(rejected.is_err());
        assert_eq!(std::fs::read_dir(&dir)?.count(), 0);
        {
            let unused = options.reserve_file(&dest)?;
            assert!(unused.path() == dest);
        }
        assert!(!dest.exists());
        let mut reserved = options.reserve_file(&dest)?;
        for size in [19, 1, 52] {
            assert!(
                reserved
                    .fill(|f| {
                        f.write_all(&vec![b'x'; size])?;
                        Err(io::Error::other("cancel example"))
                    })
                    .is_err()
            );
            assert_eq!(std::fs::metadata(&dest)?.len(), 0);
        }
        let _ = reserved.fill(|f| f.write_all(b"answer"))?;
        assert!(matches!(
            reserved.fill(|_| panic!("duplicate fill")),
            Err(PublishError::Taken(_))
        ));
        reserved.remove()?;
        assert_eq!(std::fs::read(&dest)?, b"answer");
        let folder = dir.join("result");
        let cancelled: std::result::Result<_, PublishError> =
            options.publish_folder(&folder, |out| {
                out.new_file("one")?.write_all(b"first")?;
                Err::<(), _>(io::Error::other("cancel folder"))
            });
        assert!(cancelled.is_err());
        assert!(!folder.exists());
        let (given, _) = options.publish_folder(&folder, |out| {
            out.new_file("two")?.write_all(b"next")?;
            Ok(73)
        })?;
        assert_eq!(given, 73);
        assert_eq!(std::fs::read(folder.join("two"))?, b"next");
        assert_eq!(
            options.reserve_file(&folder).err().map(|e| e.kind()),
            Some(ErrorKind::AlreadyExists)
        );
        assert!(remove_left().is_empty());
        assert!(remove_left().is_empty());
        assert_eq!(std::fs::read_dir(&dir)?.count(), 2);
    }
    println!("8 save configurations with retries");
    Ok(())
}

fn main() -> Result<()> {
    match std::env::args().nth(1).as_deref() {
        Some("streams") => {
            pipe_cases()?;
            read_cases()
        }
        Some("files") => files(Path::new(
            &std::env::var_os("PUBLIC_TRIAL").ok_or("missing trial")?,
        )),
        Some(value) => lines(value.parse()?),
        None => Err("choose streams or files".into()),
    }
}
