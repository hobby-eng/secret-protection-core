//! The two options that narrow what code a process runs: no dynamic code, and DLLs signed by
//! Microsoft alone. Each is read back and tried, and so in a process that asked for neither.

use std::os::windows::ffi::OsStrExt;
use std::process::{Command, Stdio};
use std::ptr;

use secret_protection_core::{Isolation, Options, Outcome, Protection};
use windows_sys::Win32::Foundation::{FreeLibrary, GetLastError};
use windows_sys::Win32::System::Diagnostics::Debug::{SEM_FAILCRITICALERRORS, SetErrorMode};
use windows_sys::Win32::System::LibraryLoader::LoadLibraryExW;
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READWRITE, VirtualAlloc, VirtualFree,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetProcessMitigationPolicy, PROCESS_MITIGATION_POLICY,
    ProcessDynamicCodePolicy, ProcessSignaturePolicy,
};

/// The role that asks for both options, and the one that asks for neither.
pub(crate) const ROLES: [&str; 2] = ["signed-code-only", "any-code"];

/// Where a role finds a DLL that Microsoft did not sign: a copy of this program.
const UNSIGNED: &str = "SPC_TEST_UNSIGNED_DLL";

/// `ERROR_DYNAMIC_CODE_BLOCKED` and `ERROR_INVALID_IMAGE_HASH` of winerror.h.
const DYNAMIC_CODE_BLOCKED: u32 = 1655;
const INVALID_IMAGE_HASH: u32 = 577;

/// Runs both roles, with the copy beside them.
pub(crate) fn only_signed_code_runs_where_asked() {
    let copy = std::env::temp_dir().join(format!("spc-unsigned-{}.dll", std::process::id()));
    std::fs::copy(std::env::current_exe().unwrap(), &copy).unwrap();
    let ended = ROLES.map(|role| {
        Command::new(std::env::current_exe().unwrap())
            .env(crate::ROLE, role)
            .env(UNSIGNED, &copy)
            .stdin(Stdio::null())
            .output()
    });
    // A virus scanner may still hold it: it lies in the folder for temporary files then.
    let _ = std::fs::remove_file(&copy);
    for (role, output) in ROLES.into_iter().zip(ended) {
        let output = output.unwrap();
        crate::support::role_ended(role, output.status, &output.stderr);
    }
}

/// Plays one of [`ROLES`].
pub(crate) fn policies_role(role: &str) {
    // A DLL refused is an error of the call alone, with no dialog for someone to close.
    // SAFETY: takes the mode of this process, which plays the role alone.
    unsafe { SetErrorMode(SEM_FAILCRITICALERRORS) };
    let narrow = role == ROLES[0];
    let options = if narrow {
        Options::new().refuse_dynamic_code().microsoft_signed_only()
    } else {
        Options::new()
    };
    let isolation = Isolation::enter_with(options);
    let outcomes = [
        Protection::DynamicCodeRefused,
        Protection::MicrosoftSignedOnly,
    ]
    .map(|protection| isolation.outcome(protection));
    let expected = if narrow {
        Outcome::Confirmed
    } else {
        Outcome::NotRequested
    };
    assert_eq!(outcomes, [expected; 2], "{isolation:?}");
    // The bits of winnt.h: `ProhibitDynamicCode` 1, its ways out `AllowThreadOptOut` 2 and
    // `AllowRemoteDowngrade` 4; `MicrosoftSignedOnly` 1.
    assert_eq!(policy(ProcessDynamicCodePolicy) & 7, u32::from(narrow));
    assert_eq!(policy(ProcessSignaturePolicy) & 1, u32::from(narrow));
    let refused = |error| if narrow { Err(error) } else { Ok(()) };
    assert_eq!(executable_page(), refused(DYNAMIC_CODE_BLOCKED));
    assert_eq!(unsigned_dll(), refused(INVALID_IMAGE_HASH));
}

/// The flags of a policy of this process, as Windows answers them.
fn policy(which: PROCESS_MITIGATION_POLICY) -> u32 {
    let mut flags = 0_u32;
    // SAFETY: the call writes the 4 bytes of the policy it is told of into `flags`.
    let read = unsafe {
        GetProcessMitigationPolicy(
            GetCurrentProcess(),
            which,
            (&raw mut flags).cast(),
            size_of::<u32>(),
        )
    };
    assert_ne!(read, 0, "{}", std::io::Error::last_os_error());
    flags
}

/// Asks for a page that is written and run, or gives the error of the refusal.
fn executable_page() -> Result<(), u32> {
    // SAFETY: a new page at a place of the system's choice, given back below, never run.
    unsafe {
        let page = VirtualAlloc(
            ptr::null(),
            4096,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_EXECUTE_READWRITE,
        );
        if page.is_null() {
            return Err(GetLastError());
        }
        assert_ne!(VirtualFree(page, 0, MEM_RELEASE), 0);
    }
    Ok(())
}

/// Loads the copy of this program as a DLL, or gives the error of the refusal. Windows runs none
/// of its code: a program loaded this way is only mapped.
fn unsigned_dll() -> Result<(), u32> {
    let path = std::env::var_os(UNSIGNED).unwrap();
    let path: Vec<u16> = path.encode_wide().chain([0]).collect();
    // SAFETY: the path is NUL-terminated and lives for the call; the module is let go once.
    unsafe {
        let module = LoadLibraryExW(path.as_ptr(), ptr::null_mut(), 0);
        if module.is_null() {
            return Err(GetLastError());
        }
        assert_ne!(FreeLibrary(module), 0);
    }
    Ok(())
}
