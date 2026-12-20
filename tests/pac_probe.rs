//! Temporary probe for Windows: whether the process runs with user pointer authentication
//! (ARM64) or user shadow stacks (x64, CET), and whether it can turn either on for itself. Prints
//! what Windows answers; it asserts nothing and is removed once the answer is known.
#![allow(
    unsafe_code,
    clippy::print_stderr,
    reason = "a probe of a Windows call"
)]

#[cfg(windows)]
#[test]
fn pointer_authentication_and_shadow_stacks_answer() {
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetProcessMitigationPolicy, PROCESS_MITIGATION_POLICY,
        ProcessUserPointerAuthPolicy, ProcessUserShadowStackPolicy, SetProcessMitigationPolicy,
    };
    let read = |policy: PROCESS_MITIGATION_POLICY| {
        let mut flags = 0_u32;
        // SAFETY: the call writes four bytes of flags into `flags`, which lives for the call.
        let done = unsafe {
            GetProcessMitigationPolicy(GetCurrentProcess(), policy, (&raw mut flags).cast(), 4)
        };
        (
            done != 0,
            format!("{flags:#x}"),
            std::io::Error::last_os_error(),
        )
    };
    let set = |policy: PROCESS_MITIGATION_POLICY, flags: u32| {
        // SAFETY: the call reads four bytes of flags from `flags`, which lives for the call.
        let done = unsafe { SetProcessMitigationPolicy(policy, (&raw const flags).cast(), 4) } != 0;
        (done, std::io::Error::last_os_error())
    };
    eprintln!("arch {}", std::env::consts::ARCH);
    eprintln!(
        "pointer auth before: {:?}",
        read(ProcessUserPointerAuthPolicy)
    );
    eprintln!(
        "shadow stack before: {:?}",
        read(ProcessUserShadowStackPolicy)
    );
    eprintln!(
        "pointer auth set: {:?}",
        set(ProcessUserPointerAuthPolicy, 1)
    );
    eprintln!(
        "pointer auth after: {:?}",
        read(ProcessUserPointerAuthPolicy)
    );
    // EnableUserShadowStack, the first bit; then its strict mode, the second.
    eprintln!(
        "shadow stack set: {:?}",
        set(ProcessUserShadowStackPolicy, 1)
    );
    eprintln!(
        "shadow stack strict set: {:?}",
        set(ProcessUserShadowStackPolicy, 3)
    );
    eprintln!(
        "shadow stack after: {:?}",
        read(ProcessUserShadowStackPolicy)
    );
}
