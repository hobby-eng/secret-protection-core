//! What macOS is set to do with memory as it sleeps ([`crate::hibernation_possible`]): the
//! `Hibernate Mode` of the power management's root in the I/O registry, where `pmset` puts it. The
//! kernel takes it into `kern.hibernatemode` only as it goes to sleep, so a Mac that has not slept
//! since its start reads 0 there. IOKit is loaded at the first question, as in [`super::awake`].

use std::ffi::{CStr, c_char, c_void};
use std::ptr;
use std::sync::OnceLock;

use super::awake::{UTF8, find, foundation, iokit};
use crate::SwapError;

/// The registry entry, by its path in the plane of power (`kIOPowerPlane`).
const ROOT: &[u8] = b"IOPower:/IOPowerConnection/IOPMrootDomain";
/// The setting (`kIOHibernateModeKey`), and a property the entry always has, which tells a setting
/// that is not there from one this process may not read, as its isolation keeps the registry closed.
const MODE: &CStr = c"Hibernate Mode";
const ALWAYS: &CStr = c"Supported Features";
/// `kCFNumberSInt64Type`.
const SIGNED_64: isize = 4;

/// `CFStringCreateWithCString`, `CFRelease`, `CFGetTypeID`, `CFNumberGetTypeID`,
/// `CFNumberGetValue`, `IORegistryEntryFromPath`, `IORegistryEntryCreateCFProperty` and
/// `IOObjectRelease`, as their headers declare them.
type CreateString = unsafe extern "C" fn(*const c_void, *const c_char, u32) -> *const c_void;
type Release = unsafe extern "C" fn(*const c_void);
type TypeOf = unsafe extern "C" fn(*const c_void) -> usize;
type NumberType = unsafe extern "C" fn() -> usize;
type NumberValue = unsafe extern "C" fn(*const c_void, isize, *mut c_void) -> u8;
type EntryFromPath = unsafe extern "C" fn(u32, *const c_char) -> u32;
type CreateProperty = unsafe extern "C" fn(u32, *const c_void, *const c_void, u32) -> *const c_void;
type ReleaseEntry = unsafe extern "C" fn(u32) -> i32;

struct Calls {
    create_string: CreateString,
    release: Release,
    type_of: TypeOf,
    number_type: NumberType,
    number_value: NumberValue,
    entry_from_path: EntryFromPath,
    create_property: CreateProperty,
    release_entry: ReleaseEntry,
}

/// The calls, loaded once; `None` where a framework or a call is missing.
fn calls() -> Option<&'static Calls> {
    static CALLS: OnceLock<Option<Calls>> = OnceLock::new();
    CALLS
        .get_or_init(|| {
            let (foundation, iokit) = (foundation()?, iokit()?);
            // SAFETY: each name is the C function of that framework with this signature, which
            // the framework's headers declare; the frameworks stay loaded for the process's life.
            unsafe {
                Some(Calls {
                    create_string: std::mem::transmute::<*mut c_void, CreateString>(find(
                        foundation,
                        c"CFStringCreateWithCString",
                    )?),
                    release: std::mem::transmute::<*mut c_void, Release>(find(
                        foundation,
                        c"CFRelease",
                    )?),
                    type_of: std::mem::transmute::<*mut c_void, TypeOf>(find(
                        foundation,
                        c"CFGetTypeID",
                    )?),
                    number_type: std::mem::transmute::<*mut c_void, NumberType>(find(
                        foundation,
                        c"CFNumberGetTypeID",
                    )?),
                    number_value: std::mem::transmute::<*mut c_void, NumberValue>(find(
                        foundation,
                        c"CFNumberGetValue",
                    )?),
                    entry_from_path: std::mem::transmute::<*mut c_void, EntryFromPath>(find(
                        iokit,
                        c"IORegistryEntryFromPath",
                    )?),
                    create_property: std::mem::transmute::<*mut c_void, CreateProperty>(find(
                        iokit,
                        c"IORegistryEntryCreateCFProperty",
                    )?),
                    release_entry: std::mem::transmute::<*mut c_void, ReleaseEntry>(find(
                        iokit,
                        c"IOObjectRelease",
                    )?),
                })
            }
        })
        .as_ref()
}

/// A Core Foundation object of this value's own, released on drop.
struct Object {
    object: *const c_void,
    release: Release,
}

impl Object {
    fn new(calls: &Calls, object: *const c_void) -> Option<Self> {
        // Made only for an object: one of nothing would be released on its drop, and CFRelease ends
        // the process there.
        (!object.is_null()).then(|| Self {
            object,
            release: calls.release,
        })
    }
}

impl Drop for Object {
    fn drop(&mut self) {
        // SAFETY: releases the object a create call gave, once.
        unsafe { (self.release)(self.object) };
    }
}

/// The registry entry, let go on drop.
struct Entry<'a> {
    calls: &'a Calls,
    entry: u32,
}

impl<'a> Entry<'a> {
    fn power_root(calls: &'a Calls) -> Option<Self> {
        // An `io_string_t`, 512 characters with their NUL.
        let mut path: [c_char; 512] = [0; 512];
        for (unit, &byte) in path.iter_mut().zip(ROOT) {
            *unit = byte.cast_signed();
        }
        // SAFETY: 0 names the default port, and the path is NUL-terminated and lives for the call.
        let entry = unsafe { (calls.entry_from_path)(0, path.as_ptr()) };
        (entry != 0).then(|| Self { calls, entry })
    }

    fn property(&self, name: &CStr) -> Option<Object> {
        // SAFETY: reads the NUL-terminated name, which lives for the call, into a new string.
        let name = unsafe { (self.calls.create_string)(ptr::null(), name.as_ptr(), UTF8) };
        let name = Object::new(self.calls, name)?;
        // SAFETY: the entry held and a string held; gives an object of the caller's, or null.
        let found =
            unsafe { (self.calls.create_property)(self.entry, name.object, ptr::null(), 0) };
        Object::new(self.calls, found)
    }
}

impl Drop for Entry<'_> {
    fn drop(&mut self) {
        // SAFETY: lets go of the entry `power_root` was given, once.
        unsafe { (self.calls.release_entry)(self.entry) };
    }
}

/// The mode the Mac is set to; `None` where it has no such setting, `Unreadable` where that cannot
/// be told.
pub(super) fn mode_set() -> Result<Option<i64>, SwapError> {
    let calls = calls().ok_or(SwapError::Unreadable)?;
    let root = Entry::power_root(calls).ok_or(SwapError::Unreadable)?;
    let Some(mode) = root.property(MODE) else {
        return match root.property(ALWAYS) {
            Some(_) => Ok(None),
            None => Err(SwapError::Unreadable),
        };
    };
    let mut value = 0_i64;
    // SAFETY: asks a live object for its type, and a number for its value, written into `value`.
    let read = unsafe {
        (calls.type_of)(mode.object) == (calls.number_type)()
            && (calls.number_value)(mode.object, SIGNED_64, (&raw mut value).cast()) != 0
    };
    if read {
        Ok(Some(value))
    } else {
        Err(SwapError::Unreadable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A property the entry does not have, as `Hibernate Mode` on a Mac without that setting, is
    /// none, and nothing is released for it.
    #[test]
    fn a_property_not_there_is_none() {
        let calls = calls().unwrap();
        let root = Entry::power_root(calls).unwrap();
        assert!(root.property(c"No Such Property").is_none());
        assert!(root.property(ALWAYS).is_some());
    }
}
