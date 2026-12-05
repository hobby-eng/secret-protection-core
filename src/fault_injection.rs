//! Faults that no input brings about, for a program's own tests of what it does when the system
//! refuses: only with the feature `fault-injection`, which a program names among its
//! dev-dependencies alone, so that no build it ships has it.

/// Refuses the next `count` changes of a buffer's page access on the calling thread, as the
/// system refuses `mprotect` or `VirtualProtect` under a policy or without memory; 0 ends the
/// refusals. A [`crate::ClosedSecret`] whose closing is refused stays open, and
/// [`crate::ClosedSecret::is_closed`] says so; a refused opening that a use or the wipe on drop
/// needs ends the process, as the system's own refusal does. So ask for the refusal inside a use,
/// for the closing that follows it:
///
/// ```
/// use secret_protection_core::{ClosedSecret, fault_injection};
///
/// let mut secret = ClosedSecret::with_capacity(16);
/// secret.push(b"public").unwrap();
/// secret.read(|_| fault_injection::refuse_access_changes(1));
/// // Where the system closes pages at all, this closing was refused.
/// assert!(!secret.is_closed());
/// ```
pub fn refuse_access_changes(count: u32) {
    crate::os::refuse_changes(count);
}
