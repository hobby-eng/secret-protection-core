//! A window that screen captures leave out: a window of the program's own, made in a child
//! process, read back by the system's own call, and the refusals of what is no such window.
#![allow(
    unsafe_code,
    reason = "the checks make and read windows with the system's calls"
)]

use secret_protection_core::{CaptureExclusion, exclude_from_capture};

/// In a child process, whose main thread makes the window.
pub(crate) fn a_window_is_left_out_of_captures() {
    let output = super::child("capture").wait_with_output().unwrap();
    crate::support::role_ended("capture", output.status, &output.stderr);
}

/// The `capture` role on Windows: a top-level window of its own is left out of captures, or
/// shown black on a Windows older than 10 version 2004, as its affinity reads back; a child
/// window is refused. A runner without a composed desktop may refuse a live window too, which the
/// role says once the desktop, asked directly, confirms neither affinity: it refuses it, or takes
/// it and does not read it back.
#[cfg(windows)]
pub(crate) fn capture_role() {
    use std::ptr::NonNull;
    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, GetWindowDisplayAffinity, RegisterClassExW,
        SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE, WDA_MONITOR, WNDCLASSEXW, WS_CHILD,
        WS_OVERLAPPEDWINDOW,
    };
    use windows_sys::core::w;
    // SAFETY: the module of this program; the class names a window procedure of the system, and
    // lives for the program.
    let window: HWND = unsafe {
        let instance = GetModuleHandleW(std::ptr::null());
        let class = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: Some(DefWindowProcW),
            hInstance: instance,
            lpszClassName: w!("secret-protection-core capture test"),
            ..Default::default()
        };
        assert_ne!(RegisterClassExW(&class), 0);
        CreateWindowExW(
            0,
            class.lpszClassName,
            w!("capture test"),
            WS_OVERLAPPEDWINDOW,
            0,
            0,
            100,
            100,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            instance,
            std::ptr::null(),
        )
    };
    let window = NonNull::new(window).unwrap();
    // SAFETY: a window of this process, alive until it is destroyed below.
    let answer = unsafe { exclude_from_capture(window.cast()) };
    let read = || {
        let mut affinity = 0;
        // SAFETY: a window of this process, alive until it is destroyed below; the call writes one
        // DWORD.
        let read = unsafe { GetWindowDisplayAffinity(window.as_ptr(), &mut affinity) } != 0;
        read.then_some(affinity)
    };
    match answer {
        CaptureExclusion::Excluded => assert_eq!(read(), Some(WDA_EXCLUDEFROMCAPTURE)),
        CaptureExclusion::Blackened => assert_eq!(read(), Some(WDA_MONITOR)),
        CaptureExclusion::Refused => {
            // The desktop's own answer, apart from the crate, by the crate's rule: an affinity
            // that is taken and reads back here is one it should have confirmed. One that is taken
            // and does not read back is a refusal too.
            for asked in [WDA_EXCLUDEFROMCAPTURE, WDA_MONITOR] {
                // SAFETY: as above.
                let taken = unsafe { SetWindowDisplayAffinity(window.as_ptr(), asked) } != 0;
                assert!(
                    !(taken && read() == Some(asked)),
                    "the desktop confirms affinity {asked}, which the crate read as refused"
                );
            }
            #[allow(clippy::print_stderr, reason = "the role tells its parent")]
            {
                eprintln!(
                    "{}a live window's affinity, which this desktop refused",
                    crate::support::NOT_CHECKED
                );
            }
        }
        other => panic!("{other:?}"),
    }
    // A live child meets the public safety contract. Only top-level windows support affinity.
    // SAFETY: the parent and the module's window class are still live.
    let child = unsafe {
        CreateWindowExW(
            0,
            w!("secret-protection-core capture test"),
            w!("child"),
            WS_CHILD,
            0,
            0,
            10,
            10,
            window.as_ptr(),
            std::ptr::null_mut(),
            GetModuleHandleW(std::ptr::null()),
            std::ptr::null(),
        )
    };
    let child = NonNull::new(child).unwrap();
    // SAFETY: this process owns the child and keeps it live until the call returns.
    let refused = unsafe { exclude_from_capture(child.cast()) };
    assert_eq!(refused, CaptureExclusion::Refused);
    // SAFETY: destroying the parent also destroys its child, once.
    assert_ne!(unsafe { DestroyWindow(window.as_ptr()) }, 0);
}

/// The `capture` role on macOS: a window of AppKit's, made on the main thread, is marked to be left
/// out of captures, as its sharing type reads back, also through its content view; the same call
/// off the main thread, on a view in no window and on an object that is neither, is refused.
#[cfg(target_os = "macos")]
pub(crate) fn capture_role() {
    use std::ffi::c_void;
    use std::ptr::NonNull;
    type Id = *mut c_void;
    // AppKit is loaded here, not linked: a link would load it into every role of this program as
    // it starts, the sandboxed and the shared-memory ones included.
    // SAFETY: the path is NUL-terminated; the framework stays loaded for the rest of the role.
    let appkit = unsafe {
        libc::dlopen(
            c"/System/Library/Frameworks/AppKit.framework/AppKit".as_ptr(),
            libc::RTLD_NOW,
        )
    };
    assert!(!appkit.is_null(), "AppKit did not load");
    #[link(name = "objc", kind = "dylib")]
    unsafe extern "C" {
        fn objc_getClass(name: *const std::ffi::c_char) -> Id;
        fn sel_registerName(name: *const std::ffi::c_char) -> Id;
        fn objc_msgSend();
    }
    /// NSRect of Foundation: an origin and a size, in points.
    #[repr(C)]
    struct Rect([f64; 4]);
    // SAFETY: each message is sent as a function of its own signature, to a class or an object
    // that answers it: sharedApplication, alloc and new take nothing, initWithContentRect:
    // styleMask:backing:defer: a rectangle, a style (0, borderless), a backing store (2,
    // buffered) and a BOOL.
    let (window, object) = unsafe {
        let send: unsafe extern "C" fn(Id, Id) -> Id =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let make: unsafe extern "C" fn(Id, Id, Rect, usize, usize, i8) -> Id =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        send(
            objc_getClass(c"NSApplication".as_ptr()),
            sel_registerName(c"sharedApplication".as_ptr()),
        );
        let allocated = send(
            objc_getClass(c"NSWindow".as_ptr()),
            sel_registerName(c"alloc".as_ptr()),
        );
        let window = make(
            allocated,
            sel_registerName(c"initWithContentRect:styleMask:backing:defer:".as_ptr()),
            Rect([0.0, 0.0, 100.0, 100.0]),
            0,
            2,
            0,
        );
        let object = send(
            objc_getClass(c"NSObject".as_ptr()),
            sel_registerName(c"new".as_ptr()),
        );
        (NonNull::new(window).unwrap(), NonNull::new(object).unwrap())
    };
    // SAFETY: contentView takes nothing and returns the window's view; NSView's new, a view in no
    // window.
    let (view, loose_view) = unsafe {
        let send: unsafe extern "C" fn(Id, Id) -> Id =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let view = send(window.as_ptr(), sel_registerName(c"contentView".as_ptr()));
        let loose = send(
            objc_getClass(c"NSView".as_ptr()),
            sel_registerName(c"new".as_ptr()),
        );
        (NonNull::new(view).unwrap(), NonNull::new(loose).unwrap())
    };
    // SAFETY: the window made above, on the main thread, which this role runs on.
    let marked = unsafe { exclude_from_capture(window) };
    assert_eq!(marked, CaptureExclusion::Marked);
    // SAFETY: sharingType takes nothing and returns an NSUInteger.
    let sharing = unsafe {
        let get: unsafe extern "C" fn(Id, Id) -> usize =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        get(window.as_ptr(), sel_registerName(c"sharingType".as_ptr()))
    };
    assert_eq!(sharing, 0, "NSWindowSharingNone");
    // SAFETY: the window's view, on the main thread.
    let through_view = unsafe { exclude_from_capture(view) };
    assert_eq!(through_view, CaptureExclusion::Marked, "the view's window");
    // SAFETY: an NSView in no window, on the main thread.
    let loose = unsafe { exclude_from_capture(loose_view) };
    assert_eq!(loose, CaptureExclusion::Refused, "a view in no window");
    // SAFETY: an NSObject, which is neither a window nor a view.
    let no_window = unsafe { exclude_from_capture(object) };
    assert_eq!(no_window, CaptureExclusion::Refused);
    let address = window.as_ptr() as usize;
    let off_main = std::thread::spawn(move || {
        let window = NonNull::new(address as *mut c_void).unwrap();
        // SAFETY: off the main thread the call refuses before it touches the window.
        unsafe { exclude_from_capture(window) }
    })
    .join()
    .unwrap();
    assert_eq!(off_main, CaptureExclusion::Refused);
}
