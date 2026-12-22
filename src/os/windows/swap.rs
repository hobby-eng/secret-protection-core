//! Whether Windows encrypts its page files, and which they are, from the registry's settings.

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::ptr;

use windows_sys::Win32::System::Registry::{
    HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RRF_RT_REG_MULTI_SZ, RegGetValueW,
};
use windows_sys::core::{PCWSTR, w};

use crate::{SwapError, SwapState};

/// The key whose `NtfsEncryptPagingFile` makes NTFS encrypt the page files, as `fsutil behavior set
/// encryptpagingfile 1` sets it.
const FILE_SYSTEM: PCWSTR = w!(r"SYSTEM\CurrentControlSet\Control\FileSystem");
/// The key where Group Policy's "Enable NTFS pagefile encryption" writes the same value.
const POLICIES: PCWSTR = w!(r"SYSTEM\CurrentControlSet\Policies");
/// Both places of the setting.
const PLACES: [PCWSTR; 2] = [FILE_SYSTEM, POLICIES];
/// The key that names the page files: `ExistingPageFiles`, those in use, and `PagingFiles`, those
/// configured.
const MEMORY: PCWSTR = w!(r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management");
/// ERROR_FILE_NOT_FOUND and ERROR_MORE_DATA of winerror.h, as RegGetValueW answers them.
const NOT_FOUND: u32 = 2;
const MORE_DATA: u32 = 234;
/// The most UTF-16 units a list of page files is read in: 16 paths of the longest length.
const MOST_UNITS: usize = 16 << 15;

/// What the page files are to the memory of the process: safe where the setting that encrypts
/// them is on and was so at this start, as it takes effect at the next; else those
/// in use (`ExistingPageFiles`, an empty list where none is), or where that value is not there
/// the ones configured. A setting that is not there is off; one whose key changed since the start
/// may not hold yet, and counts as off.
pub(crate) fn swap_state() -> Result<SwapState, SwapError> {
    let files = || {
        let named = match text_list(w!("ExistingPageFiles"))? {
            Some(named) => named,
            None => text_list(w!("PagingFiles"))?.unwrap_or_default(),
        };
        Ok(crate::swap::page_files(&named)
            .into_iter()
            .map(|path| PathBuf::from(OsString::from_wide(&path)))
            .collect())
    };
    crate::swap::page_file_state(files(), || Ok(encrypted()? && !changed_since_start()?))
}

/// Whether there is a hibernation file, which Windows writes all memory to
/// ([`crate::hibernation_possible`]).
pub(crate) fn hibernation_possible() -> Result<bool, SwapError> {
    use windows_sys::Wdk::System::SystemServices::NtPowerInformation;
    use windows_sys::Win32::System::Power::{SYSTEM_POWER_CAPABILITIES, SystemPowerCapabilities};
    // ntdll's call, not GetPwrCapabilities: powrprof.dll is no DLL Windows takes from System32
    // whoever asks, so a program that imported it could load another one from its own folder.
    // SAFETY: the struct holds integers alone, for which zero bytes are a value.
    let mut found: SYSTEM_POWER_CAPABILITIES = unsafe { std::mem::zeroed() };
    let size = size_of::<SYSTEM_POWER_CAPABILITIES>() as u32;
    // SAFETY: no input; fills the struct, of the size given, which lives for the call.
    let status = unsafe {
        NtPowerInformation(
            SystemPowerCapabilities,
            ptr::null(),
            0,
            (&raw mut found).cast(),
            size,
        )
    };
    if status < 0 {
        return Err(SwapError::Unreadable);
    }
    Ok(found.HiberFilePresent != 0)
}

/// Whether `NtfsEncryptPagingFile` is 1 wherever it is set, in [`FILE_SYSTEM`] and in
/// [`POLICIES`], and set in one at least: which of the two Windows takes where both are set is
/// not known here, so a 0 in either counts as off.
fn encrypted() -> Result<bool, SwapError> {
    let mut set = Vec::new();
    for place in PLACES {
        set.extend(setting(place)?);
    }
    Ok(!set.is_empty() && set.iter().all(|&value| value == 1))
}

/// `NtfsEncryptPagingFile` in the key `place`, `None` where neither the key nor the value is there.
fn setting(place: PCWSTR) -> Result<Option<u32>, SwapError> {
    let mut value = 0_u32;
    let mut bytes = size_of::<u32>() as u32;
    // SAFETY: NUL-terminated names, and a DWORD the call fills, whose size it is told.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            place,
            w!("NtfsEncryptPagingFile"),
            RRF_RT_REG_DWORD,
            ptr::null_mut(),
            (&raw mut value).cast(),
            &raw mut bytes,
        )
    };
    match status {
        0 => Ok(Some(value)),
        NOT_FOUND => Ok(None),
        _ => Err(SwapError::Unreadable),
    }
}

/// Whether either key of the setting was written since Windows started (see [`written_since`]).
fn changed_since_start() -> Result<bool, SwapError> {
    for place in PLACES {
        if written_since(place)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether the key `place` was written since Windows started, as its last write's time and the
/// start's, the time now less the time Windows has run, tell; false where the key is not there.
/// Any value of the key counts, so a change of another may make a setting already in force count
/// as off, and a clock set forward since the write, as by a time sync, may make a change not yet in
/// force count as older than the start.
fn written_since(place: PCWSTR) -> Result<bool, SwapError> {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Registry::{
        HKEY, KEY_QUERY_VALUE, RegCloseKey, RegOpenKeyExW, RegQueryInfoKeyW,
    };
    use windows_sys::Win32::System::SystemInformation::{GetSystemTimeAsFileTime, GetTickCount64};
    let ticks =
        |time: FILETIME| u64::from(time.dwHighDateTime) << 32 | u64::from(time.dwLowDateTime);
    let mut key: HKEY = ptr::null_mut();
    let mut written = FILETIME::default();
    let mut now = FILETIME::default();
    // SAFETY: opens the key for reading into `key`, closed below; the query writes the time of the
    // last write and nothing else, its other places null; the clock calls write and take nothing.
    let (read, running) = unsafe {
        match RegOpenKeyExW(HKEY_LOCAL_MACHINE, place, 0, KEY_QUERY_VALUE, &mut key) {
            0 => {}
            NOT_FOUND => return Ok(false),
            _ => return Err(SwapError::Unreadable),
        }
        let read = RegQueryInfoKeyW(
            key,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut written,
        ) == 0;
        RegCloseKey(key);
        GetSystemTimeAsFileTime(&mut now);
        (read, GetTickCount64())
    };
    if !read {
        return Err(SwapError::Unreadable);
    }
    Ok(crate::swap::written_since_start(
        ticks(written),
        ticks(now),
        running,
    ))
}

/// The REG_MULTI_SZ value `name` of [`MEMORY`], `None` where there is none.
fn text_list(name: PCWSTR) -> Result<Option<Vec<u16>>, SwapError> {
    let mut units = vec![0_u16; 1024];
    loop {
        let mut bytes = u32::try_from(units.len() * 2).map_err(|_| SwapError::Unreadable)?;
        // SAFETY: NUL-terminated names and a buffer of `bytes` bytes, which the call fills.
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                MEMORY,
                name,
                RRF_RT_REG_MULTI_SZ,
                ptr::null_mut(),
                units.as_mut_ptr().cast(),
                &raw mut bytes,
            )
        };
        match status {
            0 => {
                units.truncate(bytes as usize / 2);
                return Ok(Some(units));
            }
            NOT_FOUND => return Ok(None),
            MORE_DATA if units.len() < MOST_UNITS => units.resize(units.len() * 2, 0),
            _ => return Err(SwapError::Unreadable),
        }
    }
}
