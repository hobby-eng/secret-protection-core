//! [`available_memory`]: how much memory a new allocation can have now, as the system and the
//! limits the process is in tell it.

/// The bytes a new allocation can have now without the system swapping or ending the process: the
/// least of the system's free memory and the room left under each limit the process is in, as far
/// as the system tells them; `None` where it tells none, as on WebAssembly. An estimate of the
/// moment, as other processes take memory too; docs/API.md lists what each system counts. Read it
/// before isolation, which may refuse /proc and /sys.
pub fn available_memory() -> Option<u64> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let figures = {
        let status = std::fs::read("/proc/self/status").unwrap_or_default();
        let [data, address] = crate::os::data_and_address_limits();
        [
            std::fs::read("/proc/meminfo")
                .ok()
                .and_then(|meminfo| kib_field(&meminfo, b"MemAvailable:")),
            crate::swap::cgroup::memory_room(),
            room(data, kib_field(&status, b"VmData:")),
            room(address, kib_field(&status, b"VmSize:")),
        ]
    };
    #[cfg(target_vendor = "apple")]
    let figures = [crate::os::free_memory()];
    #[cfg(windows)]
    let figures = crate::os::memory_figures();
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        windows
    )))]
    let figures: [Option<u64>; 0] = [];
    figures.into_iter().flatten().min()
}

/// The room under a process limit, from its use: `None` without a limit; a use that cannot be
/// read takes the whole limit.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn room(limit: Option<u64>, used: Option<u64>) -> Option<u64> {
    let limit = limit?;
    Some(limit.saturating_sub(used.unwrap_or(limit)))
}

/// The value of a /proc line "Name:   1234 kB", in bytes.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn kib_field(text: &[u8], name: &[u8]) -> Option<u64> {
    let line = text
        .split(|&byte| byte == b'\n')
        .find_map(|line| line.strip_prefix(name))?;
    let value = std::str::from_utf8(line).ok()?.trim().strip_suffix(" kB")?;
    value.trim_end().parse::<u64>().ok()?.checked_mul(1024)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A field is read in kibibytes, by its whole name, and nothing else counts.
    #[test]
    fn a_proc_field_is_read_in_kibibytes() {
        let meminfo = b"MemTotal:  16 kB\nMemAvailable:    5242880 kB\nVmData:\t 8 kB\n";
        assert_eq!(kib_field(meminfo, b"MemAvailable:"), Some(5 << 30));
        assert_eq!(kib_field(meminfo, b"VmData:"), Some(8 << 10));
        assert_eq!(kib_field(meminfo, b"MemFree:"), None);
        for refused in [&b"X: 12\n"[..], b"X: -1 kB\n", b"X: 1 MB\n", b"X: kB\n"] {
            assert_eq!(kib_field(refused, b"X:"), None, "{refused:?}");
        }
        assert_eq!(kib_field(b"X: 18014398509481984 kB\n", b"X:"), None);
    }

    /// A limit leaves what its use does not take; none where there is no limit, and none where
    /// the use cannot be read.
    #[test]
    fn a_limit_leaves_what_its_use_does_not_take() {
        assert_eq!(room(Some(100), Some(30)), Some(70));
        assert_eq!(room(Some(100), Some(130)), Some(0));
        assert_eq!(room(Some(100), None), Some(0));
        assert_eq!(room(None, Some(30)), None);
    }

    /// The figure is no more than the system's free memory, where it gives one.
    #[test]
    fn the_figure_is_within_the_free_memory() {
        let figure = available_memory();
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let meminfo = std::fs::read("/proc/meminfo").unwrap();
            let free = kib_field(&meminfo, b"MemAvailable:").unwrap();
            // Others take or give memory between the two readings.
            assert!(
                figure.is_some_and(|figure| figure <= free + (64 << 20)),
                "{figure:?}"
            );
        }
        #[cfg(any(target_vendor = "apple", windows))]
        assert!(figure.is_some_and(|figure| figure > 0));
        #[cfg(target_arch = "wasm32")]
        assert_eq!(figure, None);
    }
}
