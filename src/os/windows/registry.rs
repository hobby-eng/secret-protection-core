//! Registry keys, each read through a handle of its own that is closed after. A read through a
//! predefined key, such as `HKEY_LOCAL_MACHINE`, leaves that key open in the process for good, with
//! every right the user has to it: in the inventory of [`crate::open_channels`] a key open for
//! writing, which nobody asked for.

use std::ptr;

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::System::Registry::NtOpenKey;
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS, FILETIME, HANDLE, OBJ_CASE_INSENSITIVE,
    STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND, UNICODE_STRING,
};
use windows_sys::Win32::System::Registry::{
    HKEY, KEY_QUERY_VALUE, REG_ROUTINE_FLAGS, RRF_RT_REG_DWORD, RegCloseKey, RegGetValueW,
    RegOpenCurrentUser, RegOpenKeyExW, RegQueryInfoKeyW,
};

/// A key opened to read its values, closed at the drop.
pub(super) struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: closes the key this value opened, once.
        unsafe { RegCloseKey(self.0) };
    }
}

/// `text` as NUL-terminated UTF-16.
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

impl Key {
    /// The computer's key at `path` below `HKEY_LOCAL_MACHINE`, `None` where there is none, an
    /// error where it cannot be opened. By the name the system itself gives it, as every opening
    /// through advapi32 goes through the predefined key.
    pub(super) fn of_machine(path: &str) -> Result<Option<Self>, ()> {
        let mut name = wide(&format!(r"\Registry\Machine\{path}"));
        let bytes = u16::try_from(name.len() * 2).map_err(|_| ())?;
        let name = UNICODE_STRING {
            Length: bytes - 2,
            MaximumLength: bytes,
            Buffer: name.as_mut_ptr(),
        };
        let attributes = OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            ObjectName: &raw const name,
            Attributes: OBJ_CASE_INSENSITIVE,
            ..OBJECT_ATTRIBUTES::default()
        };
        let mut key: HANDLE = ptr::null_mut();
        // SAFETY: the attributes name a string that lives for the call, which writes a handle.
        match unsafe { NtOpenKey(&raw mut key, KEY_QUERY_VALUE, &raw const attributes) } {
            0 => Ok(Some(Self(key))),
            STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND => Ok(None),
            _ => Err(()),
        }
    }

    /// The user's key at `path` below `HKEY_CURRENT_USER`, as [`Key::of_machine`].
    pub(super) fn of_user(path: &str) -> Result<Option<Self>, ()> {
        let mut key: HKEY = ptr::null_mut();
        // SAFETY: writes a handle of the user's root key, which the caller closes.
        if unsafe { RegOpenCurrentUser(KEY_QUERY_VALUE, &raw mut key) } != ERROR_SUCCESS {
            return Err(());
        }
        let root = Self(key);
        let path = wide(path);
        // SAFETY: a live key and a NUL-terminated name; writes a handle.
        match unsafe { RegOpenKeyExW(root.0, path.as_ptr(), 0, KEY_QUERY_VALUE, &raw mut key) } {
            ERROR_SUCCESS => Ok(Some(Self(key))),
            ERROR_FILE_NOT_FOUND => Ok(None),
            _ => Err(()),
        }
    }

    /// The number in the value `name`, `None` where there is none, an error where it is no number
    /// or cannot be read.
    pub(super) fn number(&self, name: &str) -> Result<Option<u32>, ()> {
        let mut value = 0_u32;
        // SAFETY: a DWORD, of the size told, which the call fills.
        let read = unsafe { self.read(name, RRF_RT_REG_DWORD, (&raw mut value).cast(), 4) };
        read.map(|bytes| bytes.map(|_| value)).map_err(|_| ())
    }

    /// The units in the value `name`, of a kind of text (`RRF_RT_REG_*`), its last NUL included:
    /// `None` where there is none, an error where it is of another kind, longer than `most` units
    /// or cannot be read. An expandable value read as a plain one comes expanded.
    pub(super) fn units(
        &self,
        name: &str,
        kind: REG_ROUTINE_FLAGS,
        most: usize,
    ) -> Result<Option<Vec<u16>>, ()> {
        let mut units = vec![0_u16; 1024.min(most)];
        loop {
            let room = u32::try_from(units.len() * 2).map_err(|_| ())?;
            // SAFETY: a buffer of the size told, which the call fills.
            match unsafe { self.read(name, kind, units.as_mut_ptr().cast(), room) } {
                Ok(bytes) => {
                    return Ok(bytes.map(|bytes| {
                        units.truncate(bytes as usize / 2);
                        units
                    }));
                }
                Err(ERROR_MORE_DATA) if units.len() < most => {
                    units.resize((units.len() * 2).min(most), 0);
                }
                Err(_) => return Err(()),
            }
        }
    }

    /// Reads the value `name` into `room`: the bytes written, `None` where there is no such value.
    ///
    /// # Safety
    ///
    /// `room` is valid for writes of `bytes` bytes.
    unsafe fn read(
        &self,
        name: &str,
        kind: REG_ROUTINE_FLAGS,
        room: *mut std::ffi::c_void,
        mut bytes: u32,
    ) -> Result<Option<u32>, u32> {
        let name = wide(name);
        // SAFETY: a live key, a NUL-terminated name, and room for `bytes` bytes, as the caller
        // promises.
        match unsafe {
            RegGetValueW(
                self.0,
                ptr::null(),
                name.as_ptr(),
                kind,
                ptr::null_mut(),
                room,
                &raw mut bytes,
            )
        } {
            ERROR_SUCCESS => Ok(Some(bytes)),
            ERROR_FILE_NOT_FOUND => Ok(None),
            error => Err(error),
        }
    }

    /// When a value of the key was last written.
    pub(super) fn last_write(&self) -> Result<FILETIME, ()> {
        let mut written = FILETIME::default();
        // SAFETY: a live key; writes the time and nothing else, the other places null.
        let read = unsafe {
            RegQueryInfoKeyW(
                self.0,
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
                &raw mut written,
            )
        };
        if read == ERROR_SUCCESS {
            Ok(written)
        } else {
            Err(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Registry::RRF_RT_REG_SZ;

    /// Values every Windows has are read, of the computer and of the user, and one that is not
    /// there, a key that is not there and a value of another kind are told apart.
    #[test]
    fn keys_are_read_by_handles_of_their_own() {
        let key = Key::of_machine(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
            .unwrap()
            .unwrap();
        let build = key.units("CurrentBuild", RRF_RT_REG_SZ, 64).unwrap();
        let build = String::from_utf16(&build.unwrap()).unwrap();
        let digits = build.strip_suffix('\0').unwrap();
        assert!(digits.parse::<u32>().is_ok(), "{build:?}");
        assert_eq!(key.units("CurrentBuild", RRF_RT_REG_SZ, 2), Err(()));
        assert!(key.number("CurrentMajorVersionNumber").unwrap() >= Some(10));
        assert_eq!(key.number("CurrentBuild"), Err(()));
        assert_eq!(key.number("no such value"), Ok(None));
        assert!(key.last_write().unwrap().dwHighDateTime != 0);
        assert!(matches!(Key::of_machine(r"SYSTEM\no such\key"), Ok(None)));
        let user = Key::of_user("Environment").unwrap().unwrap();
        assert_eq!(user.units("no such value", RRF_RT_REG_SZ, 64), Ok(None));
        assert!(matches!(Key::of_user(r"Software\no such\key"), Ok(None)));
    }
}
