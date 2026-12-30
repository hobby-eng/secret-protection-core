//! What a figure of `available_memory` may be under a limit whose use a check reads itself.
#![allow(dead_code, reason = "each test program uses a part")]

/// Less than this left of a limit is spent by the next allocation, before or after a look.
pub(crate) const LITTLE: u64 = 1 << 20;

/// Whether the figure `told` found room under a `limit` of which `used` is taken: `None` where it
/// may not be told there. More than the whole of the limit never is, nor more than `most`, nor more
/// than the use leaves but for what may be taken `between` the library's look and the check's own.
/// Zero, for which this is `false`, is told only where that is so of something: the use of the
/// limit is not known or leaves next to nothing, or nothing is left of the `others` that bound the
/// figure.
pub(crate) fn room_told(
    told: u64,
    [most, limit]: [u64; 2],
    used: Option<u64>,
    others: Option<u64>,
    between: u64,
) -> Option<bool> {
    let left = used.map(|used| limit.saturating_sub(used));
    match Some(told).filter(|&told| told <= most.min(limit))? {
        0 => (left.is_none_or(|left| left < LITTLE) || others == Some(0)).then_some(false),
        room => left
            .is_some_and(|left| room <= left + between)
            .then_some(true),
    }
}

/// Whether a figure that [`room_told`] refuses may be right all the same, as a look at the use of
/// the limit failed: the library's, which then tells zero, or the check's own. Both are made again
/// then. More than the limit or `most`, or than a known use leaves, is wrong at once.
pub(crate) fn a_look_failed(told: u64, [most, limit]: [u64; 2], used: Option<u64>) -> bool {
    told == 0 || (used.is_none() && told <= most.min(limit))
}
