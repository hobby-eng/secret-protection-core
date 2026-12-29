//! The process's place in its session, as Linux itself records it in /proc/self/stat, and that of
//! those above it: for a program whose filter refuses the calls that ask for it.

#![allow(
    unsafe_code,
    reason = "open, read and close are foreign functions, which a signal handler may call"
)]

use super::front::BY_ANOTHER_NAME;

/// What /proc/self/stat tells of the process, its session and that one's terminal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Job {
    process: i64,
    /// Whether it ended, and only its parent has yet to learn how.
    ended: bool,
    /// 0 where it is outside this program's PID namespace.
    parent: i64,
    group: i64,
    session: i64,
    /// The device number of the session's terminal as the kernel packs it; 0 where it has none.
    terminal: i64,
    /// The group in front on that terminal.
    front: i64,
}

impl Job {
    /// The process's own. Safe in a handler.
    pub(super) fn now() -> Option<Self> {
        // More than the name of a program and the numbers read here take.
        let mut text = [0u8; 512];
        // SAFETY: open reads a NUL-terminated name; read writes at most the length given into the
        // array, which lives for the call; the descriptor is this call's own.
        let length = unsafe {
            let name = c"/proc/self/stat".as_ptr();
            let record = libc::open(name, libc::O_RDONLY | libc::O_CLOEXEC);
            if record < 0 {
                return None;
            }
            let length = libc::read(record, text.as_mut_ptr().cast(), text.len());
            libc::close(record);
            length
        };
        Self::read(text.get(..usize::try_from(length).ok()?)?)
    }

    /// That of the process with the number `process`.
    pub(super) fn of(process: i64) -> Option<Self> {
        Self::read(&std::fs::read(format!("/proc/{process}/stat")).ok()?)
    }

    /// Those of every process that the system lists.
    pub(super) fn all() -> impl Iterator<Item = Self> {
        let listed = std::fs::read_dir("/proc").into_iter().flatten().flatten();
        listed.filter_map(|entry| Self::of(entry.file_name().to_str()?.parse().ok()?))
    }

    /// The record in `text`: the process, its program's name in parentheses, which may hold any
    /// character, its state, and the five that come here.
    fn read(text: &[u8]) -> Option<Self> {
        let end = text.iter().rposition(|&byte| byte == b')')?;
        let (before, after) = text.split_at_checked(end + 1)?;
        let number = |word: &str| word.parse().ok();
        let process = before.split(|&byte| byte == b' ').next()?;
        let after = std::str::from_utf8(after).ok()?;
        let mut after = after.split_ascii_whitespace();
        let ended = matches!(after.next()?, "Z" | "X");
        let mut after = after.map(number);
        Some(Self {
            process: number(std::str::from_utf8(process).ok()?)?,
            ended,
            parent: after.next()??,
            group: after.next()??,
            session: after.next()??,
            terminal: after.next()??,
            front: after.next()??,
        })
    }

    pub(super) const fn leads_session(self) -> bool {
        self.session == self.process
    }

    /// Whether the parent of one of its group is of another group of its session, as a shell is:
    /// those above it are asked first, and where they have none the rest of the group. `of` gives
    /// the record of another process, and `all` every one. Yes where one of those above is not told.
    pub(super) fn has_a_shell<All: Iterator<Item = Self>>(
        self,
        of: impl Fn(i64) -> Option<Self>,
        all: impl FnOnce() -> All,
    ) -> bool {
        self.is_below_a_shell(&of)
            || all().any(|other| {
                let one_of_them = (other.group, other.session) == (self.group, self.session);
                one_of_them
                    && !other.ended
                    && of(other.parent).is_some_and(|parent| {
                        parent.group != self.group && parent.session == self.session
                    })
            })
    }

    /// The same of the first process above it that is of another group.
    fn is_below_a_shell(self, of: impl Fn(i64) -> Option<Self>) -> bool {
        let mut above = self;
        while above.group == self.group && above.session == self.session {
            match Some(above.parent)
                .filter(|&parent| parent > 0)
                .and_then(&of)
            {
                Some(parent) => above = parent,
                None => return true,
            }
        }
        above.session == self.session
    }

    /// The group in front on the terminal with the device number `node`, and the process's own;
    /// `None` where that terminal is not its session's, or that has none.
    pub(super) fn in_front(self, node: libc::dev_t) -> Option<(i64, i64)> {
        let packed = u32::try_from(self.terminal).ok().filter(|&one| one != 0)?;
        let own = libc::makedev(packed >> 8 & 0xfff, packed & 0xff | packed >> 12 & 0xf_ff00);
        (node == own || BY_ANOTHER_NAME.contains(&node)).then_some((self.front, self.group))
    }
}

#[cfg(test)]
mod tests {
    use super::Job;

    /// The fields are counted from the last parenthesis, as a program's name may hold any; a
    /// record cut short or of another form gives nothing.
    #[test]
    fn a_record_is_read_past_any_name() {
        let job = Job::read(b"12 (a) R 1 (b c)) S 7 11 10 34818 13 4194304 109\n").unwrap();
        let expected = Job {
            process: 12,
            ended: false,
            parent: 7,
            group: 11,
            session: 10,
            terminal: 34818,
            front: 13,
        };
        assert_eq!(job, expected);
        assert!(!job.leads_session());
        let ended = Job::read(b"12 (a) Z 7 11 10 34818 13 0 0\n").unwrap();
        assert_eq!(ended, Job { ended: true, ..job });
        for text in [
            &b"12 (a) S 7 11 10 34818"[..],
            b"12 a S 7 11 10 1 1",
            b"",
            b") a",
        ] {
            assert_eq!(Job::read(text), None);
        }
        let job = Job::now().unwrap();
        // An inherited /proc can number this process and its parent in the outer PID namespace.
        let link = std::fs::read_link("/proc/self").unwrap();
        assert_eq!(link.to_str().unwrap(), job.process.to_string());
        let bytes = std::fs::read("/proc/self/status").unwrap();
        let status = String::from_utf8_lossy(&bytes);
        let parent: i64 = status
            .lines()
            .find_map(|line| line.strip_prefix("PPid:"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(job.parent, parent);
        // An outer PID can equal the inner PID by chance. Only the kernel's namespace
        // list tells whether the system call and the record use the same numbering.
        let ids = status.lines().find_map(|line| line.strip_prefix("NSpid:"));
        if ids.is_some_and(|ids| ids.split_whitespace().count() == 1) {
            assert_eq!(job.process, i64::from(std::process::id()));
            assert_eq!(job.parent, i64::from(std::os::unix::process::parent_id()));
        }
        assert_eq!(Some(job.leads_session()), super::super::leads_session());
        // The first program of a PID namespace has none in its own /proc.
        if parent != 0 {
            assert_eq!(Job::of(parent).unwrap().process, parent);
        }
        assert_eq!(Job::of(0), None);
    }

    /// A shell is of the session and of another group, however many programs of the program's own
    /// group are between the two. Once the shell is gone, what is above them is of another session.
    #[test]
    fn a_shell_is_found_past_the_programs_of_the_same_group() {
        let of = |process, parent, group, session| Job {
            process,
            ended: false,
            parent,
            group,
            session,
            terminal: 0,
            front: 0,
        };
        let has_a_shell = |above: &[Job]| {
            let named = |number| above.iter().find(|job| job.process == number).copied();
            of(12, 11, 10, 5).has_a_shell(named, || above.iter().copied())
        };
        let (wrapper, shell, other) = (of(11, 10, 10, 5), of(9, 5, 9, 5), of(1, 0, 1, 1));
        let under = |parent| of(10, parent, 10, 5);
        assert!(has_a_shell(&[wrapper, under(9), shell, other]));
        assert!(!has_a_shell(&[wrapper, under(1), shell, other]));
        // Nor is one that is above another group, or above one of this group that ended.
        let left = of(11, 1, 10, 5);
        assert!(!has_a_shell(&[left, of(20, 9, 20, 5), shell, other]));
        let ended = Job {
            ended: true,
            ..under(9)
        };
        assert!(!has_a_shell(&[left, ended, shell, other]));
        // It brings back a program too that left it, where another of the group is its child.
        assert!(has_a_shell(&[left, under(9), shell, other]));
        // What is not told may be a shell: a process outside the PID namespace, and one hidden.
        assert!(has_a_shell(&[wrapper, under(0)]));
        assert!(has_a_shell(&[wrapper]));
        assert!(has_a_shell(&[]));
    }

    /// The session's own terminal, by its number or by a name that leads to it, has the process in
    /// front or not; of any other, and without one, nothing is told.
    #[test]
    fn who_is_in_front_is_told_of_the_sessions_own_terminal_alone() {
        let mut job = Job {
            process: 12,
            ended: false,
            parent: 7,
            group: 11,
            session: 10,
            // 136:2, and a minor number past 255: 136:513.
            terminal: 34818,
            front: 11,
        };
        let own = libc::makedev(136, 2);
        for node in [own, libc::makedev(5, 0), libc::makedev(5, 1)] {
            assert_eq!(job.in_front(node), Some((11, 11)));
        }
        for node in [libc::makedev(136, 3), libc::makedev(4, 2)] {
            assert_eq!(job.in_front(node), None);
        }
        job.front = 13;
        assert_eq!(job.in_front(own), Some((13, 11)));
        job.terminal = 136 << 8 | 0x01 | 0x200 << 12;
        assert_eq!(job.in_front(own), None);
        assert_eq!(job.in_front(libc::makedev(136, 513)), Some((13, 11)));
        job.terminal = 0;
        assert_eq!(job.in_front(libc::makedev(5, 0)), None);
    }
}
