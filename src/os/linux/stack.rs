//! How far down a clearing of the calling thread's stack may write on Linux and Android: for a
//! thread that the C library made, down to the lowest page that can be read of the stack it names;
//! for the first thread the kernel's own rule, read from /proc/self/maps, and no more than a page
//! or a step, the larger, below what that stack has reached, so that a clearing makes it grow by
//! that, a step and the frame that stops at most.

use std::sync::OnceLock;

use crate::os::StackEnd;

/// The pages one mincore call asks about, a byte each in a buffer on the stack.
const PIECE: usize = 512;

/// The first thread's stack, read as isolation begins on that thread ([`note_main_stack`]).
static MAIN: OnceLock<Stack> = OnceLock::new();

/// A stack the system names, and how far down a clearing on it may write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stack {
    /// A thread's stack as its C library mapped it, whole, from `end` up to `top`.
    Made { end: usize, top: usize },
    /// The first thread's, mapped from `bottom` up to `top` when it was read, which the kernel
    /// grows down to `gap`, 256 pages above the mapping then below, and to its top less its limit:
    /// `limited` as it was read.
    First {
        top: usize,
        bottom: usize,
        gap: usize,
        limited: usize,
    },
}

/// What bounds a clearing, as [`choose`] decides it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Bound {
    /// The stack found, kept for the thread.
    Stack(Stack),
    /// Nothing is cleared.
    Nothing,
    /// The lookup failed with no stack known: nothing is cleared, as nothing bounds it.
    Default,
}

/// Where `here` lies: on a stack, or on memory that is no stack the system names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lookup {
    Found(Stack),
    Elsewhere,
}

impl Stack {
    /// Whether `here` lies on this stack: for the first thread's, in its mapping as read, or below
    /// it where every page from `here` up is mapped, as the stack grew since.
    fn holds(self, here: usize) -> bool {
        match self {
            Self::Made { end, top } => (end..top).contains(&here),
            Self::First { top, bottom, .. } => {
                let page = crate::os::unix::page_size();
                here < top
                    && (here >= bottom || mapped(here - here % page, bottom, page) == Some(true))
            }
        }
    }

    /// Where a clearing from `here` in steps of `step` bytes stops. On the first thread's stack:
    /// the end under the limit it has now, and apart from it, whatever the margin, a page or the
    /// step, the larger, below the lowest page the stack has reached, as the pages under that
    /// never held anything; where mincore does not answer, below the stack's start as it was read.
    fn end(self, here: usize, step: usize) -> StackEnd {
        let page = crate::os::unix::page_size();
        match self {
            // A stack the C library made has no limit to read.
            Self::Made { end, .. } => StackEnd::at(open_from(end, here, page)),
            Self::First { .. } => self.end_with(here, step, stack_limit(), page, reached),
        }
    }

    /// [`Stack::end`] with the limit as read and the lowest page reached as found, by the caller.
    fn end_with(
        self,
        here: usize,
        step: usize,
        limit: Option<Option<usize>>,
        page: usize,
        reached: impl FnOnce(usize, usize, usize) -> Option<usize>,
    ) -> StackEnd {
        match self {
            Self::Made { end, .. } => StackEnd::at(end),
            Self::First {
                top,
                bottom,
                gap,
                limited,
            } => {
                let limited = limit.map_or(limited, |limit| limited_by(top, limit, page));
                let end = gap.max(limited);
                let lowest = reached(end, here, page).unwrap_or_else(|| bottom.max(end));
                StackEnd {
                    end,
                    reached: lowest.saturating_sub(page.max(step)),
                }
            }
        }
    }
}

/// How far down a clearing from `here` may write, the stack found kept per thread while the
/// caller lies on it: `here` itself, so nothing, on memory that is no stack the system names or
/// off the thread's known stack, and where the lookup fails.
pub(crate) fn stack_end(here: usize, step: usize) -> Option<StackEnd> {
    let main_known = || MAIN.get().is_some() && main_thread();
    let mut end = None;
    // The caller may read errno after the work it clears up behind, for a call that failed there.
    crate::os::keeping_errno(|| {
        end = match choose(known::get(), here, || lookup(here), main_known) {
            Bound::Stack(stack) => {
                known::keep(stack);
                Some(stack.end(here, step))
            }
            Bound::Nothing => Some(StackEnd::at(here)),
            Bound::Default => crate::os::unread_end(here),
        };
    });
    end
}

/// The stack found for the calling thread.
#[cfg(target_os = "linux")]
mod known {
    use super::Stack;
    use std::cell::Cell;

    thread_local! {
        static KNOWN: Cell<Option<Stack>> = const { Cell::new(None) };
    }

    pub(super) fn get() -> Option<Stack> {
        KNOWN.get()
    }

    pub(super) fn keep(stack: Stack) {
        KNOWN.set(Some(stack));
    }
}

/// The stack found for the calling thread, in two words: a thread-local of Rust's would take heap
/// memory on Android ([`crate::os::ThreadWord`]). What the words have no room for, the first
/// thread's stack, is the process's own ([`super::MAIN`]).
#[cfg(any(target_os = "android", test))]
mod known_in_words {
    use super::{MAIN, Stack};

    /// The word [`TOP`] of a thread whose stack is the first thread's; no stack ends there.
    const FIRST: usize = 1;

    crate::os::thread_word! {
        /// The top of the thread's stack, or [`FIRST`]; 0 before one was found.
        static TOP;
    }
    crate::os::thread_word! {
        /// The end of the thread's stack, where [`TOP`] tells its top.
        static END;
    }

    pub(super) fn get() -> Option<Stack> {
        match TOP.get() {
            0 => None,
            FIRST => MAIN.get().copied(),
            top => Some(Stack::Made {
                end: END.get(),
                top,
            }),
        }
    }

    /// Where the system cannot keep the words, the next clearing looks the stack up again.
    pub(super) fn keep(stack: Stack) {
        let _kept = match stack {
            Stack::Made { end, top } => END.set(end) && TOP.set(top),
            Stack::First { .. } => {
                MAIN.get_or_init(|| stack);
                TOP.set(FIRST)
            }
        };
    }
}
#[cfg(target_os = "android")]
use known_in_words as known;

/// The bound of a clearing from `here`: the thread's known stack decides alone, holding the caller
/// or not, as a thread's stack does not move; else what `lookup` finds, nothing off any stack, and
/// nothing where it fails either.
fn choose(
    known: Option<Stack>,
    here: usize,
    lookup: impl FnOnce() -> Option<Lookup>,
    main_known: impl FnOnce() -> bool,
) -> Bound {
    if let Some(stack) = known {
        return if stack.holds(here) {
            Bound::Stack(stack)
        } else {
            Bound::Nothing
        };
    }
    match lookup() {
        Some(Lookup::Found(stack)) => Bound::Stack(stack),
        Some(Lookup::Elsewhere) => Bound::Nothing,
        None if main_known() => Bound::Nothing,
        None => Bound::Default,
    }
}

/// Notes the first thread's stack when isolation begins on that thread, before any filter or
/// layer, so that a clearing there after isolation opens nothing.
pub(super) fn note_main_stack() {
    if MAIN.get().is_some() || !main_thread() {
        return;
    }
    if let Some(Lookup::Found(stack)) = first(here()) {
        MAIN.get_or_init(|| stack);
    }
}

/// The stack `here` lies on: for the first thread the one noted, else from /proc/self/maps;
/// `None` where neither the maps nor the C library answer.
fn lookup(here: usize) -> Option<Lookup> {
    if !main_thread() {
        return made(here);
    }
    if let Some(&main) = MAIN.get()
        && main.holds(here)
    {
        return Some(Lookup::Found(main));
    }
    match first(here) {
        Some(Lookup::Found(stack)) => Some(Lookup::Found(stack)),
        // A child of `fork` that another thread made runs on that thread's stack, which glibc
        // names; bionic would name the first thread's again, and ends the process where it
        // cannot read /proc for it.
        #[cfg(target_os = "linux")]
        _ => made(here),
        #[cfg(target_os = "android")]
        other => other,
    }
}

/// The first thread's stack, from /proc/self/maps and the stack limit, where `here` lies on it.
fn first(here: usize) -> Option<Lookup> {
    let maps = super::read_told("/proc/self/maps")?;
    stack_in(&maps, here, stack_limit()?, crate::os::unix::page_size())
}

/// The stack of a thread the C library made, as pthread_getattr_np gives it, where `here` lies on
/// it; `None` where it gives nothing.
fn made(here: usize) -> Option<Lookup> {
    let (end, size) = read_stack()?;
    let stack = Stack::Made {
        end,
        top: end.saturating_add(size),
    };
    Some(if stack.holds(here) {
        Lookup::Found(stack)
    } else {
        Lookup::Elsewhere
    })
}

/// An address on the calling thread's stack: that of a local.
fn here() -> usize {
    let here = 0_u8;
    std::hint::black_box(&raw const here).addr()
}

/// Whether the calling thread is the process's first. A system call rather than glibc's `gettid`,
/// which glibc 2.30 brought.
fn main_thread() -> bool {
    // SAFETY: gettid and getpid take nothing and touch no memory.
    unsafe { libc::syscall(libc::SYS_gettid) == libc::c_long::from(libc::getpid()) }
}

/// The stack limit, `None` inside where there is none; the outer `None` where it cannot be read.
fn stack_limit() -> Option<Option<usize>> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes the struct, which lives for the call.
    if unsafe { libc::getrlimit(libc::RLIMIT_STACK, &mut limit) } != 0 {
        return None;
    }
    if limit.rlim_cur == libc::RLIM_INFINITY {
        return Some(None);
    }
    Some(Some(usize::try_from(limit.rlim_cur).unwrap_or(usize::MAX)))
}

/// The lowest address a stack whose top is `top` reaches under `limit`, in whole pages; 0 for none.
fn limited_by(top: usize, limit: Option<usize>, page: usize) -> usize {
    limit.map_or(0, |limit| top.saturating_sub(limit - limit % page))
}

/// The kernel's rule for the stack that holds `here`, by the mappings `maps` lists in their order:
/// it grows down to its top less `limit` in whole pages, and no closer than 256 pages to the
/// mapping below, the gap the kernel keeps by default. A mapping that is not `[stack]` is
/// `Elsewhere`; `None` where `here` lies in no mapping or a line cannot be read.
fn stack_in(maps: &[u8], here: usize, limit: Option<usize>, page: usize) -> Option<Lookup> {
    let mut below: usize = 0;
    for line in maps
        .split(|&byte| byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        // A file's name is the system's bytes, which need not be UTF-8: only the range is read.
        let mut fields = line
            .split(u8::is_ascii_whitespace)
            .filter(|field| !field.is_empty());
        let (from, to) = std::str::from_utf8(fields.next()?).ok()?.split_once('-')?;
        let (from, to) = (
            usize::from_str_radix(from, 16).ok()?,
            usize::from_str_radix(to, 16).ok()?,
        );
        if (from..to).contains(&here) {
            // After the range come the permissions, the offset, the device, the inode and the name.
            if fields.nth(4) != Some(b"[stack]".as_slice()) {
                return Some(Lookup::Elsewhere);
            }
            return Some(Lookup::Found(Stack::First {
                top: to,
                bottom: from,
                gap: below.saturating_add(256 * page),
                limited: limited_by(to, limit, page),
            }));
        }
        below = to;
    }
    None
}

#[cfg(all(fuzzing, target_os = "linux"))]
pub(crate) fn check_stack_map(maps: &[u8]) {
    std::hint::black_box(stack_in(maps, 0x1800, Some(8 << 20), 4096));
}

/// The lowest page at or above `end` from which every page up to `here` is mapped without a break:
/// down a piece at a time while all of it is mapped, then halving the piece that is not.
fn reached(end: usize, here: usize, page: usize) -> Option<usize> {
    let end = end.checked_next_multiple_of(page)?;
    let mut high = here - here % page;
    while high > end {
        let mut low = high.saturating_sub(PIECE * page).max(end);
        if mapped(low, high, page)? {
            high = low;
            continue;
        }
        // The stack's lowest page lies in this piece; `high` stays on the stack.
        while high - low > page {
            let middle = low + (high - low) / page / 2 * page;
            if mapped(middle, high, page)? {
                high = middle;
            } else {
                low = middle;
            }
        }
        return Some(high);
    }
    Some(end)
}

/// Whether every page from `from` up to `to` is mapped, asked of mincore from the top down a piece
/// at a time: it fails with ENOMEM for a span that holds a page no mapping holds, as the gap below
/// the first thread's stack. `None` where it answers otherwise.
fn mapped(from: usize, to: usize, page: usize) -> Option<bool> {
    let mut resident = [0_u8; PIECE];
    let mut high = to;
    while high > from {
        let low = high.saturating_sub(PIECE * page).max(from);
        // SAFETY: mincore looks the pages from `low` to `high` up, a piece at most, and writes a
        // byte for each into `resident`; it reads and writes nothing of the pages themselves.
        let answer = unsafe {
            libc::mincore(
                std::ptr::without_provenance_mut(low),
                high - low,
                resident.as_mut_ptr(),
            )
        };
        if answer != 0 {
            let refused = std::io::Error::last_os_error().raw_os_error();
            return (refused == Some(libc::ENOMEM)).then_some(false);
        }
        high = low;
    }
    Some(true)
}

/// Where the pages of a stack that can be read begin, from `end` up to the caller at `here`. The
/// lowest ones that the C library names may be closed: Android counts a thread's guard as its
/// stack, 16 KiB since Android 15, as glibc did before 2.27, and a Java runtime closes a page above
/// that once it knows the thread, so each clearing looks again.
fn open_from(end: usize, here: usize, page: usize) -> usize {
    let mut from = end;
    while from < here && !readable(from) {
        from = (from - from % page).saturating_add(page);
    }
    from
}

/// Whether what lies at `address` can be read. The kernel tells: it copies a signal mask from there
/// before it refuses the call for its first argument, which names no change of the mask.
fn readable(address: usize) -> bool {
    let mask = std::ptr::without_provenance::<libc::c_void>(address);
    let unknown: libc::c_int = -1;
    // SAFETY: the kernel reads 8 bytes, or answers EFAULT where it cannot, and changes nothing.
    let answer = unsafe {
        libc::syscall(
            libc::SYS_rt_sigprocmask,
            unknown,
            mask,
            std::ptr::null_mut::<libc::c_void>(),
            8_usize,
        )
    };
    answer == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::EFAULT)
}

/// The start and size of the calling thread's stack as pthread_getattr_np gives them, or `None`
/// where it gives nothing.
fn read_stack() -> Option<(usize, usize)> {
    let mut attributes = std::mem::MaybeUninit::<libc::pthread_attr_t>::uninit();
    // SAFETY: fills the attributes of the calling thread when it returns 0; destroyed below.
    if unsafe { libc::pthread_getattr_np(libc::pthread_self(), attributes.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: filled by the call that just succeeded.
    let mut attributes = unsafe { attributes.assume_init() };
    let (mut start, mut size) = (std::ptr::null_mut(), 0);
    // SAFETY: reads the stack's start and size out of the attributes into the two locals.
    let read = unsafe {
        libc::pthread_attr_getstack(&raw const attributes, &raw mut start, &raw mut size)
    } == 0;
    // SAFETY: the attributes pthread_getattr_np made, destroyed once.
    unsafe { libc::pthread_attr_destroy(&raw mut attributes) };
    (read && size > 0).then(|| (start.addr(), size))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The floor of a first thread's stack that `stack_in` found, as the kernel's rule gives it.
    fn floor(found: Option<Lookup>) -> Option<usize> {
        match found? {
            Lookup::Found(Stack::First { gap, limited, .. }) => Some(gap.max(limited)),
            _ => None,
        }
    }

    /// The words in which Android keeps a thread's stack give back what was kept: nothing at first,
    /// a thread's own stack whole, and for the first thread's the one of the process.
    #[test]
    fn a_stack_kept_in_words_comes_back() {
        use super::known_in_words::{get, keep};
        std::thread::spawn(|| {
            assert_eq!(get(), None);
            let own = Stack::Made {
                end: 0x1000,
                top: usize::MAX - 0xfff,
            };
            keep(own);
            assert_eq!(get(), Some(own));
            // The path of a mapped file need not be UTF-8.
            let maps = std::fs::read("/proc/self/maps").unwrap();
            let maps = String::from_utf8_lossy(&maps);
            let line = maps.lines().find(|line| line.ends_with("[stack]"));
            let (range, _) = line.unwrap().split_once(' ').unwrap();
            let (start, _) = range.split_once('-').unwrap();
            let Some(Lookup::Found(main)) = first(usize::from_str_radix(start, 16).unwrap()) else {
                panic!("the first thread's stack was not found");
            };
            keep(main);
            assert!(matches!(get(), Some(Stack::First { .. })));
            assert_eq!(get(), MAIN.get().copied());
            std::thread::spawn(|| assert_eq!(get(), None))
                .join()
                .unwrap();
        })
        .join()
        .unwrap();
    }

    /// The stack grows down to its top less its limit, and never into the 256 pages above the
    /// mapping below it; only `[stack]` counts, a caller on another mapping is elsewhere, and a
    /// name that is no UTF-8 is read past.
    #[test]
    fn the_first_stack_grows_as_far_as_the_kernel_lets_it() {
        let page = 4096;
        // Addresses that fit 32-bit targets too.
        let maps = b"10000-20000 r-xp 00000000 08:01 1 /home/u/T\xe9l\xe9chargements/tool\n\
                     b7000000-b7100000 rw-p 00000000 00:00 0 \n\
                     bf800000-bf821000 rw-p 00000000 00:00 0                          [stack]\n";
        let top = 0xbf82_1000;
        let here = top - 0x1000;
        let below_end = 0xb710_0000 + 256 * page;
        // An 8 MiB limit, far above the mapping below: the limit decides, in whole pages.
        assert_eq!(
            floor(stack_in(maps, here, Some(8 << 20), page)),
            Some(top - (8 << 20))
        );
        let ragged = stack_in(maps, here, Some((8 << 20) + 100), page);
        assert_eq!(floor(ragged), Some(top - (8 << 20)));
        // No limit, or one past the mapping below: the gap above that mapping decides.
        assert_eq!(floor(stack_in(maps, here, None, page)), Some(below_end));
        let past = top - below_end + page;
        assert_eq!(
            floor(stack_in(maps, here, Some(past), page)),
            Some(below_end)
        );
        let short = top - below_end - page;
        assert_eq!(
            floor(stack_in(maps, here, Some(short), page)),
            Some(below_end + page)
        );
        // A caller on another mapping, as a child of fork that a thread made, is elsewhere.
        let elsewhere = stack_in(maps, 0xb700_8000, Some(8 << 20), page);
        assert_eq!(elsewhere, Some(Lookup::Elsewhere));
        assert_eq!(stack_in(maps, 0x5000, Some(8 << 20), page), None);
        assert_eq!(stack_in(b"not a map", here, None, page), None);
    }

    /// The lowest page mapped is found up from the gap below, whatever lies under the gap, and a
    /// stack mapped down to its end gives that end; the stack holds a caller above the gap only.
    /// In a child of fork, whose one thread no other test's mapping can race into the gap.
    #[test]
    fn the_lowest_page_reached_is_found_above_the_gap() {
        let page = crate::os::unix::page_size();
        // SAFETY: the child makes only mmap, munmap and mincore calls, then ends with _exit.
        let child = unsafe { libc::fork() };
        if child == 0 {
            let found = gap_found(page);
            // SAFETY: _exit ends the child at once.
            unsafe { libc::_exit(i32::from(!found)) };
        }
        assert!(child > 0);
        let mut status = 0;
        // SAFETY: waitpid writes the child's status into the int, which lives for the call.
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "{status}"
        );
    }

    /// Over a mapping of 1,100 pages, more than two pieces, with a hole of three pages above an
    /// island of three, as a heap grown into the gap below a stack: whether `reached` and `holds`
    /// see the stack above the hole only.
    fn gap_found(page: usize) -> bool {
        let pages = 1100;
        // SAFETY: a new private mapping, owned here.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                pages * page,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if base == libc::MAP_FAILED {
            return false;
        }
        // SAFETY: unmaps three pages of that mapping, which nothing else uses.
        let unmapped = unsafe { libc::munmap(base.wrapping_byte_add(3 * page), 3 * page) };
        if unmapped != 0 {
            return false;
        }
        let start = base.addr();
        let top = start + pages * page;
        let here = top - page + 100;
        let stack = Stack::First {
            top,
            bottom: start + 8 * page,
            gap: start,
            limited: 0,
        };
        // Without a limit, with one that ends in the hole and with one above it: the end, and, for
        // a step of a page or less, a page under the lowest page reached that the limit allows.
        let ends = [(None, 0, 5), (Some(1096), 4, 5), (Some(600), 500, 499)];
        let ends = ends.into_iter().all(|(limit, end, lowest)| {
            let limit = limit.map(|limit: usize| limit * page);
            stack.end_with(here, 1024, Some(limit), page, reached)
                == StackEnd {
                    end: start + end * page,
                    reached: start + lowest * page,
                }
        });
        reached(start, here, page) == Some(start + 6 * page)
            && reached(start + 3 * page, here, page) == Some(start + 6 * page)
            && reached(start + 8 * page, here, page) == Some(start + 8 * page)
            && stack.holds(start + 7 * page)
            && !stack.holds(start + 4 * page)
            && !stack.holds(start + page)
            && ends
    }

    /// The same mapping with pages of each size Linux has on the crate's targets, under the usual
    /// limit of 8 MiB and without one: counted in pages from the mapping's start, both the end and
    /// the page under the lowest one reached follow the limit.
    #[test]
    fn the_end_and_what_was_reached_follow_the_limit_at_every_page_size() {
        for (page, limit, end, lowest) in [
            (4 << 10, Some(8 << 20), 0, 5),
            (16 << 10, Some(8 << 20), 588, 587),
            (64 << 10, Some(8 << 20), 972, 971),
            (4 << 10, None, 0, 5),
            (16 << 10, None, 0, 5),
            (64 << 10, None, 0, 5),
        ] {
            let start = 0x1000_0000;
            let top = start + 1100 * page;
            let stack = Stack::First {
                top,
                bottom: start + 8 * page,
                gap: start,
                limited: 0,
            };
            let mapped_from = start + 6 * page;
            let found = stack.end_with(top - page + 100, 1024, Some(limit), page, |end, _, _| {
                Some(end.max(mapped_from))
            });
            let expected = StackEnd {
                end: start + end * page,
                reached: start + lowest * page,
            };
            assert_eq!(found, expected, "{page} {limit:?}");
        }
    }

    /// The pages that can be read begin above the closed ones, wherever in a page the stack is said
    /// to end; with none closed they begin at that end, and with all closed at the caller, which
    /// clears nothing.
    #[test]
    fn a_stack_begins_above_the_pages_closed_at_its_end() {
        let page = crate::os::unix::page_size();
        // SAFETY: a new private mapping, owned here.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                8 * page,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(base, libc::MAP_FAILED);
        let end = base.addr();
        let here = end + 7 * page + 100;
        for closed in [0, 1, 3, 7] {
            // SAFETY: the lowest pages of that mapping, which nothing else uses.
            let shut = unsafe { libc::mprotect(base, closed * page, libc::PROT_NONE) };
            assert_eq!(shut, 0);
            let open = end + closed * page;
            assert_eq!(open_from(end, here, page), open);
            assert_eq!(open_from(end + 24, here, page), open.max(end + 24));
        }
        // SAFETY: as above, all of it.
        let shut = unsafe { libc::mprotect(base, 8 * page, libc::PROT_NONE) };
        assert_eq!(shut, 0);
        assert!(open_from(end, here, page) >= here);
        // SAFETY: the mapping made above, given back once.
        assert_eq!(unsafe { libc::munmap(base, 8 * page) }, 0);
    }

    /// Where the lookup fails and no stack is known, a clearing writes nothing.
    #[test]
    fn an_unknown_end_clears_nothing() {
        assert_eq!(choose(None, 0x5000, || None, || false), Bound::Default);
        assert_eq!(crate::os::unread_end(0x5000), Some(StackEnd::at(0x5000)));
    }

    /// Where mincore gives no answer, a clearing on the first thread's stack stops a page below the
    /// stack as it was read, or at the kernel's end where a limit puts that higher; a step larger
    /// than a page stops that step below what was reached, and the end stays the kernel's.
    #[test]
    fn a_refused_mincore_stops_below_the_stack_as_read() {
        let page = 0x1000;
        let first = Stack::First {
            top: 0x100_0000,
            bottom: 0xf0_0000,
            gap: 0x10_0000,
            limited: 0x80_0000,
        };
        let stops = |end, reached| StackEnd { end, reached };
        let refused = |_: usize, _: usize, _: usize| -> Option<usize> { None };
        let limit = Some(Some(0x80_0000));
        let below_read = stops(0x80_0000, 0xf0_0000 - page);
        assert_eq!(
            first.end_with(0xf8_0000, page, limit, page, refused),
            below_read
        );
        assert_eq!(
            first.end_with(0xf8_0000, 1024, None, page, refused),
            below_read
        );
        let tight = Some(Some(0x8_0000));
        assert_eq!(
            first.end_with(0xf9_0000, page, tight, page, refused),
            stops(0xf8_0000, 0xf8_0000 - page)
        );
        let found = |_: usize, _: usize, _: usize| -> Option<usize> { Some(0xe0_0000) };
        assert_eq!(
            first.end_with(0xf8_0000, page, limit, page, found),
            stops(0x80_0000, 0xe0_0000 - page)
        );
        assert_eq!(
            first.end_with(0xf8_0000, 0x4000, limit, page, found),
            stops(0x80_0000, 0xe0_0000 - 0x4000)
        );
    }

    /// The thread's known stack decides alone; without one, the lookup's answer, and a failed
    /// lookup gives nothing where the first thread's stack is known, else no known bound.
    #[test]
    fn the_bound_comes_from_the_known_stack_first() {
        let stack = Stack::Made {
            end: 0x1000,
            top: 0x9000,
        };
        let other = Stack::Made {
            end: 0x1_0000,
            top: 0x2_0000,
        };
        let never = || -> Option<Lookup> { panic!("no lookup while the thread's stack is known") };
        assert_eq!(
            choose(Some(stack), 0x2000, never, || false),
            Bound::Stack(stack)
        );
        assert_eq!(
            choose(Some(stack), 0x1_5000, never, || false),
            Bound::Nothing
        );
        let found = || Some(Lookup::Found(other));
        assert_eq!(choose(None, 0x1_5000, found, || false), Bound::Stack(other));
        let elsewhere = || Some(Lookup::Elsewhere);
        assert_eq!(choose(None, 0x1_5000, elsewhere, || false), Bound::Nothing);
        assert_eq!(choose(None, 0x1_5000, || None, || true), Bound::Nothing);
        assert_eq!(choose(None, 0x1_5000, || None, || false), Bound::Default);
    }

    /// On a thread other than the first the C library names the stack, which holds the caller,
    /// and memory on the heap is no stack: a clearing from there writes nothing.
    #[test]
    fn a_thread_finds_its_own_stack_and_nothing_on_the_heap() {
        let here = here();
        let end = stack_end(here, 4096).unwrap();
        assert!(end.end < here && end.reached < here, "{end:?}");
        if !main_thread() {
            assert!(matches!(first(here), Some(Lookup::Elsewhere)));
        }
        let heap = Box::new(0_u8);
        let heap = std::ptr::from_ref(&*heap).addr();
        assert_eq!(stack_end(heap, 4096), Some(StackEnd::at(heap)));
    }
}
