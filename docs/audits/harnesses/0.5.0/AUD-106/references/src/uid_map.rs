//! `/proc/self/uid_map`, user_namespaces(7): each line three numbers, the first ID inside, the first
//! outside and the length of the range, which the kernel writes as `%10u %10u %10u`. The library's
//! documentation adds nothing on lines of another form; its fuzz target passes a line of words over.

use secret_protection_core::fuzzing;

/// The number of 32 bits that `digits` writes.
fn number(digits: &str) -> Option<u64> {
    let mut value = 0;
    for digit in digits.chars() {
        value = value * 10 + u64::from("0123456789".find(digit)? as u32);
        if value > 0xffff_ffff {
            return None;
        }
    }
    (!digits.is_empty()).then_some(value)
}

/// What `id` maps to by the first range that holds it; `Err` where a line is neither of the kernel's
/// form nor free of digits, as nothing says what such a line means.
fn mapped(map: &str, id: u32) -> Result<Option<u32>, ()> {
    let mut found = None;
    for line in map.split('\n') {
        if !line.contains(|character: char| character.is_numeric()) {
            continue;
        }
        let fields: Vec<&str> = line.split(' ').filter(|field| !field.is_empty()).collect();
        let [inside, outside, count] = fields[..] else {
            return Err(());
        };
        let read = [inside, outside, count].map(number);
        let [Some(inside), Some(outside), Some(count)] = read else {
            return Err(());
        };
        let id = u64::from(id);
        if found.is_none() && inside <= id && id < inside + count {
            // The kernel refuses a range whose end lies past 32 bits, so no file holds one.
            found = Some(u32::try_from(outside + (id - inside)).map_err(|_| ())?);
        }
    }
    Ok(found)
}

/// A form, an ID and a map: its text where the form is even, else numbers to write it from.
pub fn compare(bytes: &[u8]) {
    let Some((&[form, a, b, c, d], rest)) = bytes.split_first_chunk::<5>() else {
        return;
    };
    let id = u32::from_le_bytes([a, b, c, d]);
    let map = if form % 2 == 0 {
        let Ok(text) = std::str::from_utf8(rest) else {
            return;
        };
        text.to_owned()
    } else {
        // Small numbers, so that ranges touch, hold the ID and lie over one another.
        let line = |range: &[u8; 3]| format!("{:>10} {:>10} {:>10}\n", range[0], range[1], range[2]);
        rest.as_chunks::<3>().0.iter().map(line).collect()
    };
    for id in [id, id % 256] {
        if let Ok(expected) = mapped(&map, id) {
            assert_eq!(fuzzing::uid_map(&map, id), expected, "{id} in {map:?}");
        }
    }
}

pub fn vectors() {
    let map = "         0       1000          1\n         1     100000      65536\n";
    for (id, expected) in [
        (0, Some(1000)),
        (1, Some(100_000)),
        (65536, Some(165_535)),
        (65537, None),
        (u32::MAX, None),
    ] {
        assert_eq!(mapped(map, id), Ok(expected), "{id}");
    }
    // The first namespace, whose one range leaves out the last number, and one without a map.
    assert_eq!(mapped("0 0 4294967295\n", u32::MAX - 1), Ok(Some(u32::MAX - 1)));
    assert_eq!(mapped("0 0 4294967295\n", u32::MAX), Ok(None));
    assert_eq!(mapped("", 0), Ok(None));
    assert_eq!(mapped("not a range\n5 6 1\n", 5), Ok(Some(6)));
    assert_eq!(mapped("0 0\n", 0), Err(()));
}
