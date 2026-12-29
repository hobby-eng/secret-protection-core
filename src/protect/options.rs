//! [`Options`], the protections a program turns on itself; [`Protection`] and [`Outcome`], what
//! [`super::Isolation`] says of each; and [`Missing`], the refusal of the strict mode.

use std::fmt;

use super::Isolation;

/// Protections that can break some programs, so they stay off until the program turns them on.
/// Each applies only on its systems and shows up in a field of [`Isolation`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub(crate) file_locks: bool,
    pub(crate) sendmsg: bool,
    pub(crate) dynamic_code: bool,
    pub(crate) microsoft_signed: bool,
    pub(crate) own_signals: bool,
    pub(crate) lock_all: bool,
    pub(crate) all_threads: bool,
    pub(crate) leave_terminal: bool,
    /// The memory limit in MiB; 0 for none.
    pub(crate) memory_mib: u32,
}

impl Options {
    /// No option: what [`Isolation::enter`] applies.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            file_locks: false,
            sendmsg: false,
            dynamic_code: false,
            microsoft_signed: false,
            own_signals: false,
            lock_all: false,
            all_threads: false,
            leave_terminal: false,
            memory_mib: 0,
        }
    }

    /// Linux and Android: refuses file locks (`flock`, the lock commands of `fcntl`, and leases
    /// and delegations), which another program of the user sees and which could carry a secret
    /// out one bit at a time. A database such as SQLite takes a lock to read, and fails without
    /// one.
    #[must_use]
    pub const fn refuse_file_locks(mut self) -> Self {
        self.file_locks = true;
        self
    }

    /// Linux and Android: refuses `sendmsg`, through which a socket opened before could send to an
    /// address the filter cannot read. Wayland, D-Bus and every program that passes descriptors
    /// sends with it, and fails without it.
    #[must_use]
    pub const fn refuse_sendmsg(mut self) -> Self {
        self.sendmsg = true;
        self
    }

    /// Windows: no new executable code (`ProcessDynamicCodePolicy`): memory can neither be made
    /// executable nor changed once it is, so code written at run time, by a just-in-time compiler
    /// or by an attacker, cannot run. A web view, or any runtime with such a compiler, fails.
    #[must_use]
    pub const fn refuse_dynamic_code(mut self) -> Self {
        self.dynamic_code = true;
        self
    }

    /// Windows: from now on only DLLs signed by Microsoft load (`ProcessSignaturePolicy`), so that
    /// no other program's DLL gets in. The program's own DLLs loaded later, graphics drivers and
    /// many input methods fail to load.
    #[must_use]
    pub const fn microsoft_signed_only(mut self) -> Self {
        self.microsoft_signed = true;
        self
    }

    /// Linux and Android: signals go only to this process itself, by a filter rule that names its
    /// process number. It is for a process that forks no more: a child made by `fork` afterwards
    /// inherits the rule with its parent's number, and reports the protection as missing until it
    /// isolates itself with this option again; both rules then hold, and it can signal no process.
    ///
    /// The rule also refuses the `fcntl` owner commands and setting `O_ASYNC`, so signal-driven
    /// I/O fails, even to the process itself, and so does setting other flags with `F_SETFL` on a
    /// descriptor that already has `O_ASYNC`. Job-control signals that the kernel sends to the
    /// whole process group stay outside it: a process that keeps a controlling terminal from a
    /// background group gets SIGTTIN or SIGTTOU for its group when it reads the terminal, changes
    /// its settings, or writes to it under `TOSTOP`. A worker has no controlling terminal.
    #[must_use]
    pub const fn signals_to_self_only(mut self) -> Self {
        self.own_signals = true;
        self
    }

    /// Requests Linux or Android `mlockall` for current and future mappings. Check
    /// [`Isolation::memory_locked`]. The lock quota can prevent success. From then on every new
    /// mapping counts whole against that quota, `RLIMIT_MEMLOCK`: an ordinary allocation past it
    /// fails, which ends most programs. [`crate::available_memory`] tells the room left. Unlocking
    /// memory later can leave the crate's record of an earlier successful lock in place.
    #[must_use]
    pub const fn lock_all_memory(mut self) -> Self {
        self.lock_all = true;
        self
    }

    /// Linux: for a process that already has other threads when it isolates itself, puts the
    /// Landlock layer from ABI 8 (Linux 7.0), and then the filter, on every thread (TSYNC);
    /// below ABI 8 both stay on the calling thread, and without Landlock the filter goes alone.
    /// The layer's TSYNC is tried once per process, and only while no thread holds a filter the
    /// caller's does not descend from; a later call may still put the filter alone on every
    /// thread. The layer replaces any layer one of them had of its own, so the option is for
    /// threads that hold none. A call that falls short leaves the other
    /// threads more restricted, never less. Without it isolation reaches the calling thread and
    /// the threads it starts afterwards. Android ignores it. Check
    /// [`Isolation::whole_process`] and the reach of each protection (docs/API.md).
    #[must_use]
    pub const fn all_threads(mut self) -> Self {
        self.all_threads = true;
        self
    }

    /// Linux and macOS, elsewhere `Unsupported`: gives up the controlling terminal
    /// (`TIOCNOTTY`) first, so that code in the process cannot type commands into it (`TIOCSTI`);
    /// checked by `/dev/tty` no longer opening. The standard streams keep the terminal. A session
    /// leader keeps it, and job control no longer stops the process: for a program that stays in
    /// the foreground, as docs/API.md says. Check [`Isolation::no_controlling_terminal`].
    #[must_use]
    pub const fn leave_terminal(mut self) -> Self {
        self.leave_terminal = true;
        self
    }

    /// Linux and Windows: the process may use at most `mebibytes` MiB of memory for its data
    /// (`RLIMIT_DATA`; on Windows a job's process-memory limit), so that a runaway allocation ends
    /// the program rather than pushing memory that holds secrets out to swap. 0 sets none; the
    /// largest, `u32::MAX` MiB, is 4 PiB less 1 MiB, room for memory-hard work of terabytes. A
    /// size the system's limit cannot hold, as 4 GiB or more on 32-bit Linux with glibc, sets none
    /// and reads as refused.
    /// Too low a limit ends the program; the limit stays for the processes it starts. Check
    /// [`Isolation::memory_limited`].
    #[must_use]
    pub const fn limit_memory(mut self, mebibytes: u32) -> Self {
        self.memory_mib = mebibytes;
        self
    }

    /// The memory limit in bytes, `None` for none: the one conversion from the MiB asked.
    #[cfg_attr(
        not(any(target_os = "linux", windows, test)),
        expect(dead_code, reason = "only Linux and Windows limit the memory")
    )]
    pub(crate) const fn memory_limit(self) -> Option<u64> {
        if self.memory_mib == 0 {
            None
        } else {
            Some((self.memory_mib as u64) << MEBIBYTE_SHIFT)
        }
    }

    /// One bit for each option, and the memory limit in the 32 bits from [`MEMORY_SHIFT`] up, as
    /// a worker gets them from its parent.
    pub(crate) fn to_bits(self) -> u64 {
        let flag = |set: bool, bit: u64| if set { bit } else { 0 };
        flag(self.file_locks, FILE_LOCKS)
            | flag(self.sendmsg, SENDMSG)
            | flag(self.dynamic_code, DYNAMIC_CODE)
            | flag(self.microsoft_signed, MICROSOFT_SIGNED)
            | flag(self.own_signals, OWN_SIGNALS)
            | flag(self.lock_all, LOCK_ALL)
            | flag(self.all_threads, ALL_THREADS)
            | flag(self.leave_terminal, LEAVE_TERMINAL)
            | u64::from(self.memory_mib) << MEMORY_SHIFT
    }

    /// The options that [`Options::to_bits`] made; bits above the memory limit, which no option
    /// sets, read as a limit of none, so that the bits come back other than they went.
    pub(crate) fn from_bits(bits: u64) -> Self {
        Self {
            file_locks: bits & FILE_LOCKS != 0,
            sendmsg: bits & SENDMSG != 0,
            dynamic_code: bits & DYNAMIC_CODE != 0,
            microsoft_signed: bits & MICROSOFT_SIGNED != 0,
            own_signals: bits & OWN_SIGNALS != 0,
            lock_all: bits & LOCK_ALL != 0,
            all_threads: bits & ALL_THREADS != 0,
            leave_terminal: bits & LEAVE_TERMINAL != 0,
            memory_mib: u32::try_from(bits >> MEMORY_SHIFT).unwrap_or_default(),
        }
    }
}

/// The bit of each option in [`Options::to_bits`], the eight lowest.
const FILE_LOCKS: u64 = 1;
const SENDMSG: u64 = 1 << 1;
const DYNAMIC_CODE: u64 = 1 << 2;
const MICROSOFT_SIGNED: u64 = 1 << 3;
const OWN_SIGNALS: u64 = 1 << 4;
const LOCK_ALL: u64 = 1 << 5;
const ALL_THREADS: u64 = 1 << 6;
const LEAVE_TERMINAL: u64 = 1 << 7;
/// Where the memory limit starts in [`Options::to_bits`]: above the eight flags, with room for
/// eight more.
const MEMORY_SHIFT: u32 = 16;
/// A mebibyte, as a shift: the unit of [`Options::limit_memory`].
#[cfg_attr(
    not(any(target_os = "linux", windows, test)),
    expect(dead_code, reason = "only Linux and Windows limit the memory")
)]
const MEBIBYTE_SHIFT: u32 = 20;

/// One protection that [`Isolation`] reports, for a program to require it: each names the field
/// of the same meaning.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Protection {
    /// [`Isolation::no_core_dumps`].
    NoCoreDumps,
    /// [`Isolation::no_memory_reading`].
    NoMemoryReading,
    /// [`Isolation::no_new_sockets`].
    NoNewSockets,
    /// [`Isolation::empty_network`].
    EmptyNetwork,
    /// [`Isolation::no_file_changes`].
    NoFileChanges,
    /// [`Isolation::speculation_limited`].
    SpeculationLimited,
    /// [`Isolation::whole_process`].
    WholeProcess,
    /// [`Isolation::file_locks_refused`].
    FileLocksRefused,
    /// [`Isolation::sendmsg_refused`].
    SendmsgRefused,
    /// [`Isolation::dynamic_code_refused`].
    DynamicCodeRefused,
    /// [`Isolation::microsoft_signed_only`].
    MicrosoftSignedOnly,
    /// [`Isolation::signals_to_self_only`].
    SignalsToSelfOnly,
    /// [`Isolation::signals_within_layer`].
    SignalsWithinLayer,
    /// [`Isolation::memory_locked`].
    MemoryLocked,
    /// [`Isolation::no_new_programs`].
    NoNewPrograms,
    /// [`Isolation::no_planted_libraries`].
    NoPlantedLibraries,
    /// [`Isolation::desktop_restricted`].
    DesktopRestricted,
    /// [`Isolation::low_integrity`].
    LowIntegrity,
    /// [`Isolation::folder_writes`].
    FolderWrites,
    /// [`Isolation::memory_limited`].
    MemoryLimited,
    /// [`Isolation::no_controlling_terminal`].
    NoControllingTerminal,
    /// [`Isolation::primary_low_integrity`].
    PrimaryLowIntegrity,
    /// [`Isolation::no_heap_in_reports`].
    NoHeapInReports,
    /// [`Isolation::not_administrator`].
    NotAdministrator,
    /// [`Isolation::protected_returns`].
    ProtectedReturns,
}

impl Protection {
    /// How many protections there are.
    pub(crate) const COUNT: usize = 25;

    /// Every protection, in the order of the fields of [`Isolation`].
    pub const ALL: [Self; Self::COUNT] = [
        Self::NoCoreDumps,
        Self::NoMemoryReading,
        Self::NoNewSockets,
        Self::EmptyNetwork,
        Self::NoFileChanges,
        Self::SpeculationLimited,
        Self::WholeProcess,
        Self::FileLocksRefused,
        Self::SendmsgRefused,
        Self::DynamicCodeRefused,
        Self::MicrosoftSignedOnly,
        Self::SignalsToSelfOnly,
        Self::SignalsWithinLayer,
        Self::MemoryLocked,
        Self::NoNewPrograms,
        Self::NoPlantedLibraries,
        Self::DesktopRestricted,
        Self::LowIntegrity,
        Self::FolderWrites,
        Self::MemoryLimited,
        Self::NoControllingTerminal,
        Self::PrimaryLowIntegrity,
        Self::NoHeapInReports,
        Self::NotAdministrator,
        Self::ProtectedReturns,
    ];

    /// Its place in [`Protection::ALL`].
    pub(crate) const fn index(self) -> usize {
        self as usize
    }

    fn name(self) -> &'static str {
        match self {
            Self::NoCoreDumps => "no core dumps",
            Self::NoMemoryReading => "no reading of the memory",
            Self::NoNewSockets => "no new sockets",
            Self::EmptyNetwork => "an empty network",
            Self::NoFileChanges => "no file changes",
            Self::SpeculationLimited => "speculation limited",
            Self::WholeProcess => "the whole process",
            Self::FileLocksRefused => "file locks refused",
            Self::SendmsgRefused => "sendmsg refused",
            Self::DynamicCodeRefused => "no new executable code",
            Self::MicrosoftSignedOnly => "only DLLs signed by Microsoft",
            Self::SignalsToSelfOnly => "signals only to the process itself",
            Self::SignalsWithinLayer => "signals only inside the Landlock layer",
            Self::MemoryLocked => "the whole process out of swap",
            Self::NoNewPrograms => "no other program started",
            Self::NoPlantedLibraries => "no planted libraries",
            Self::DesktopRestricted => "no writing to the clipboard or to other windows",
            Self::LowIntegrity => "low integrity",
            Self::FolderWrites => "write access to the granted folders",
            Self::MemoryLimited => "memory limited",
            Self::NoControllingTerminal => "no controlling terminal",
            Self::PrimaryLowIntegrity => "a low primary token",
            Self::NoHeapInReports => "error reports without the heap",
            Self::ProtectedReturns => "return addresses the processor guards",
            Self::NotAdministrator => "not run as root or administrator",
        }
    }
}

impl fmt::Display for Protection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// What became of one protection in a call of [`Isolation::enter`]. Only [`Outcome::Confirmed`]
/// counts as holding.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Outcome {
    /// In effect, and the call observed it.
    Confirmed,
    /// The attempt or its check failed.
    Refused,
    /// The call did not request this option and did not confirm it was already active.
    NotRequested,
    /// Not offered on this system.
    #[default]
    Unsupported,
    /// It may be in effect, but the call could not confirm it.
    Unknown,
}

impl Outcome {
    /// Every outcome, in the order of the numbers a worker sends.
    const ALL: [Self; 5] = [
        Self::Confirmed,
        Self::Refused,
        Self::NotRequested,
        Self::Unsupported,
        Self::Unknown,
    ];

    /// The number a worker sends for it.
    pub(crate) const fn to_bits(self) -> u8 {
        self as u8
    }

    /// The outcome of a number that [`Outcome::to_bits`] made.
    pub(crate) fn from_bits(bits: u8) -> Option<Self> {
        Self::ALL.get(usize::from(bits)).copied()
    }
}

/// A required protection lacked confirmation in the required scope. The caller receives
/// the isolation report and can stop before reading a secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Missing {
    /// The required protections that lacked confirmation, in the order of [`Protection::ALL`].
    pub missing: Vec<Protection>,
    /// What reads back as holding.
    pub isolation: Isolation,
}

impl fmt::Display for Missing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("required protections not confirmed in scope:")?;
        for (index, protection) in self.missing.iter().enumerate() {
            let separator = if index == 0 { " " } else { ", " };
            write!(f, "{separator}{protection}")?;
        }
        Ok(())
    }
}

impl std::error::Error for Missing {}

#[cfg(test)]
mod tests {
    use super::*;

    /// Options cross to a worker as bits: each builder sets a bit of its own, and every set of
    /// options comes back from its bits.
    #[test]
    fn every_option_crosses_to_a_worker_as_its_own_bit() {
        let each = [
            Options::new().refuse_file_locks(),
            Options::new().refuse_sendmsg(),
            Options::new().refuse_dynamic_code(),
            Options::new().microsoft_signed_only(),
            Options::new().signals_to_self_only(),
            Options::new().lock_all_memory(),
            Options::new().all_threads(),
            Options::new().leave_terminal(),
        ];
        let bits: Vec<u64> = each.iter().map(|options| options.to_bits()).collect();
        assert!(bits.iter().all(|bits| bits.count_ones() == 1));
        assert_eq!(bits.iter().fold(0, |all, bits| all | bits), 0b1111_1111);
        for set in 0..256 {
            assert_eq!(Options::from_bits(set).to_bits(), set);
        }
        // The memory limit crosses whole, with the other options, past 64 GiB too.
        for mebibytes in [0, 1, 768, 65_535, 65_536, 4_194_304, u32::MAX] {
            let options = Options::new().limit_memory(mebibytes).lock_all_memory();
            assert_eq!(Options::from_bits(options.to_bits()), options);
            assert_eq!(options.to_bits() >> 16, u64::from(mebibytes));
        }
        // The limit in bytes, from its one conversion.
        assert_eq!(Options::new().memory_limit(), None);
        assert_eq!(Options::new().limit_memory(1).memory_limit(), Some(1 << 20));
        assert_eq!(
            Options::new().limit_memory(u32::MAX).memory_limit(),
            Some(0xF_FFFF_FFF0_0000)
        );
        // Bits between the flags and the limit, and above the limit, are none of the options.
        assert_ne!(Options::from_bits(1 << 8).to_bits(), 1 << 8);
        let past = (1 << 48) | (5 << 16);
        assert_eq!(Options::from_bits(past), Options::new());
        assert_ne!(Options::from_bits(past).to_bits(), past);
    }

    /// A refusal of the strict mode names each protection that does not hold, each by a name of
    /// its own, and no outcome is explained by an empty text or by the text of another.
    #[test]
    fn a_refusal_names_what_is_missing_and_why() {
        let names: Vec<String> = Protection::ALL.iter().map(ToString::to_string).collect();
        let unique: std::collections::BTreeSet<&String> = names.iter().collect();
        assert!(names.iter().all(|name| !name.is_empty()) && unique.len() == names.len());
        let missing = Missing {
            missing: vec![Protection::NoCoreDumps, Protection::LowIntegrity],
            isolation: Isolation::default(),
        };
        let text = missing.to_string();
        assert_eq!(
            text,
            "required protections not confirmed in scope: no core dumps, low integrity"
        );
        // What this system says of a protection that holds and of one refused differs; some, such
        // as a whole process on Windows, it never refuses.
        for protection in Protection::ALL {
            let held = crate::os::evidence(protection, Outcome::Confirmed);
            let refused = crate::os::evidence(protection, Outcome::Refused);
            assert!(held.is_none() || held != refused, "{protection}");
            for outcome in Outcome::ALL {
                let said = crate::os::evidence(protection, outcome);
                assert!(said.is_none_or(|said| !said.is_empty()));
            }
        }
    }

    #[test]
    fn protections_and_outcomes_keep_their_numbers() {
        for (index, protection) in Protection::ALL.into_iter().enumerate() {
            assert_eq!(protection.index(), index);
        }
        for outcome in Outcome::ALL {
            assert_eq!(Outcome::from_bits(outcome.to_bits()), Some(outcome));
        }
        assert_eq!(Outcome::from_bits(5), None);
        let options = Options::new().signals_to_self_only().refuse_sendmsg();
        assert_eq!(Options::from_bits(options.to_bits()), options);
    }
}
