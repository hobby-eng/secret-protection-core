//! The functions of user32.dll that this crate calls, found when first needed rather than
//! imported. A program that imports user32.dll loads it as it starts, and so does its worker,
//! which starts from the same program: an AppContainer whose access to the desktop that loading
//! it connects to is not known, where it could fail to start. So only `StopHandling::install` and
//! `exclude_from_capture` load it, in the process that calls them.

use std::ffi::{CStr, c_void};
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::{HMODULE, HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{MSG, WNDCLASSEXW};
use windows_sys::core::{BOOL, PCWSTR, w};

/// What GetProcAddress hands over: a function of no particular signature.
type Found = unsafe extern "system" fn() -> isize;
type RegisterClass = unsafe extern "system" fn(*const WNDCLASSEXW) -> u16;
type CreateWindow = unsafe extern "system" fn(
    u32,
    PCWSTR,
    PCWSTR,
    u32,
    i32,
    i32,
    i32,
    i32,
    HWND,
    *mut c_void,
    HMODULE,
    *const c_void,
) -> HWND;
type DefaultProcedure = unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT;
type GetMessage = unsafe extern "system" fn(*mut MSG, HWND, u32, u32) -> BOOL;
type DispatchMessage = unsafe extern "system" fn(*const MSG) -> LRESULT;
type SetAffinity = unsafe extern "system" fn(HWND, u32) -> BOOL;
type GetAffinity = unsafe extern "system" fn(HWND, *mut u32) -> BOOL;

/// The calls, each with the signature WinUser.h gives it.
pub(super) struct User32 {
    pub(super) register_class: RegisterClass,
    pub(super) create_window: CreateWindow,
    pub(super) default_procedure: DefaultProcedure,
    pub(super) get_message: GetMessage,
    pub(super) dispatch_message: DispatchMessage,
    pub(super) set_display_affinity: SetAffinity,
    pub(super) get_display_affinity: GetAffinity,
}

/// user32.dll's calls, loaded from the system's folder once per process, and kept loaded for the
/// rest of it; `None` where it did not load or lacks one of them, the same at every later call.
pub(super) fn user32() -> Option<&'static User32> {
    static LOADED: OnceLock<Option<User32>> = OnceLock::new();
    LOADED.get_or_init(load).as_ref()
}

fn load() -> Option<User32> {
    use std::mem::transmute;
    // SAFETY: the name is NUL-terminated; the system's folder alone is searched, and nothing frees
    // the module, whose functions the process keeps.
    let module = unsafe {
        LoadLibraryExW(
            w!("user32.dll"),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if module.is_null() {
        return None;
    }
    let find = |name: &CStr| -> Option<Found> {
        // SAFETY: the module is loaded and the name NUL-terminated.
        unsafe { GetProcAddress(module, name.as_ptr().cast()) }
    };
    // SAFETY: each address is user32.dll's function of that name, and the type each takes is the
    // signature WinUser.h declares for it.
    unsafe {
        Some(User32 {
            register_class: transmute::<Found, RegisterClass>(find(c"RegisterClassExW")?),
            create_window: transmute::<Found, CreateWindow>(find(c"CreateWindowExW")?),
            default_procedure: transmute::<Found, DefaultProcedure>(find(c"DefWindowProcW")?),
            get_message: transmute::<Found, GetMessage>(find(c"GetMessageW")?),
            dispatch_message: transmute::<Found, DispatchMessage>(find(c"DispatchMessageW")?),
            set_display_affinity: transmute::<Found, SetAffinity>(find(
                c"SetWindowDisplayAffinity",
            )?),
            get_display_affinity: transmute::<Found, GetAffinity>(find(
                c"GetWindowDisplayAffinity",
            )?),
        })
    }
}
