//! The hidden window that takes the end of the session. Windows sends `WM_QUERYENDSESSION` and
//! `WM_ENDSESSION` to every top-level window at sign-out and shutdown; a program that loads
//! user32.dll, as this window does, no longer gets `CTRL_LOGOFF_EVENT` or `CTRL_SHUTDOWN_EVENT`
//! through its console handler, and a program without a console never did.

use std::io;
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::{HMODULE, HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::{
    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_PIN, GetModuleHandleExW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    MSG, WM_CLOSE, WM_ENDSESSION, WM_QUERYENDSESSION, WM_TIMER, WNDCLASSEXW, WS_OVERLAPPED,
};
use windows_sys::core::w;

use super::user32::{User32, user32};
use crate::signals::StopSignal;

/// WM_SYSTIMER of the system's own timers, which WinUser.h does not name: like `WM_TIMER`, a
/// message whose `lParam` `DispatchMessageW` may call.
const WM_SYSTIMER: u32 = 0x0118;

/// The class of the window, by which a test finds it: named with this crate's version, so that
/// two versions of the crate in one program each register a class of their own.
fn class_name() -> Vec<u16> {
    concat!(
        "secret-protection-core ",
        env!("CARGO_PKG_VERSION"),
        " session end"
    )
    .encode_utf16()
    .chain([0])
    .collect()
}

/// Makes the window, once per process, on a thread of its own that takes its messages for as long
/// as the process runs; an error where Windows makes no window, the same at every later call.
pub(super) fn watch_session_end() -> io::Result<()> {
    static MADE: OnceLock<Result<(), i32>> = OnceLock::new();
    let made = MADE.get_or_init(|| {
        let (ready, made) = std::sync::mpsc::sync_channel(1);
        let started = std::thread::Builder::new()
            .name("session-end".into())
            .spawn(move || {
                let made = user32().ok_or_else(|| {
                    io::Error::other("user32.dll, which makes the window, did not load")
                });
                let window = made.and_then(|user32| make_window(user32).map(|_| user32));
                let _ = ready.send(window.as_ref().map(|_| ()).map_err(raw));
                if let Ok(user32) = window {
                    take_messages(user32);
                }
            });
        match started {
            Ok(_) => made.recv().unwrap_or(Err(0)),
            Err(error) => Err(raw(&error)),
        }
    });
    made.map_err(|code| match code {
        0 => io::Error::other("the window that takes the end of the session was not made"),
        code => io::Error::from_raw_os_error(code),
    })
}

/// The system's code of `error`, 0 where it has none.
fn raw(error: &io::Error) -> i32 {
    error.raw_os_error().unwrap_or(0)
}

/// A top-level window, never shown, of [`class_name`], whose messages [`on_message`] takes;
/// messages that end the session reach top-level windows alone, not message-only ones. The class
/// belongs to the module that holds this code, the program or a DLL that links the crate.
fn make_window(user32: &User32) -> io::Result<HWND> {
    let name = class_name();
    let mut module: HMODULE = std::ptr::null_mut();
    // SAFETY: the address of a function of this module names it, and pins the module for the
    // rest of the process, as its thread and its class outlive any count a DLL that holds the
    // crate is given back by. The class names a procedure of this module, and a name that lives
    // for the calls.
    unsafe {
        let found = GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
            on_message as *const () as *const u16,
            &mut module,
        );
        if found == 0 {
            return Err(io::Error::last_os_error());
        }
        let class = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: Some(on_message),
            hInstance: module,
            lpszClassName: name.as_ptr(),
            ..Default::default()
        };
        if (user32.register_class)(&class) == 0 {
            return Err(io::Error::last_os_error());
        }
        let window = (user32.create_window)(
            0,
            name.as_ptr(),
            w!(""),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            module,
            std::ptr::null(),
        );
        if window.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(window)
        }
    }
}

/// Takes the window's messages for as long as the process runs: a WM_QUIT that another program of
/// the user posts to the thread, for which GetMessageW answers 0, is passed over, and only an
/// error of the call, -1, ends the loop. A message posted to the thread rather than to the window,
/// and a timer's message, `WM_TIMER` or `WM_SYSTIMER`, are passed over too, as only another
/// program could post them, the window setting no timer, and `DispatchMessageW` may call the
/// procedure a timer's message names in its `lParam`.
fn take_messages(user32: &User32) {
    let mut message = MSG::default();
    loop {
        // SAFETY: the calls read and write the message given, which lives for them.
        match unsafe { (user32.get_message)(&mut message, std::ptr::null_mut(), 0, 0) } {
            -1 => return,
            0 => {}
            _ if message.hwnd.is_null() || matches!(message.message, WM_TIMER | WM_SYSTIMER) => {}
            // SAFETY: as above.
            _ => unsafe {
                (user32.dispatch_message)(&message);
            },
        }
    }
}

/// The window's procedure: the session may end, and when it does, as the system's end of a
/// process does, it records [`StopSignal::Terminate`] and runs the program's work, waiting for its
/// cleanup before Windows may end the process. A request to close the window, as `taskkill`
/// without `/F` posts to a process's windows, asks the process to end in the same way, without the
/// wait, and the window stays: destroyed, it would take no end of the session.
unsafe extern "system" fn on_message(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match message {
        WM_QUERYENDSESSION => 1,
        WM_ENDSESSION => {
            // FALSE: another program kept the session from ending, and nothing ends.
            if wparam != 0 {
                super::signals::stop(StopSignal::Terminate, true);
            }
            0
        }
        // Nothing ends the process after it returns, so it waits for no cleanup.
        WM_CLOSE => {
            super::signals::stop(StopSignal::Terminate, false);
            0
        }
        // SAFETY: the system's handling of every other message, with what came; user32.dll is
        // loaded, as it made the window.
        _ => user32().map_or(0, |user32| unsafe {
            (user32.default_procedure)(window, message, wparam, lparam)
        }),
    }
}
