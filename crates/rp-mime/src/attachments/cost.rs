//! A count of the work the scan does and of the memory it holds, for tests
//! that bound both by the size of the message (`tests/cost.rs`).
//!
//! Work: every loop over input bytes, every search and every table set up
//! adds what it touched. Memory: every buffer the scan keeps while it
//! goes on (names found, decoded readings, extracted entries, archive
//! listings) is held by a [`Held`] for as long as it lives. Both are kept
//! apart from the [`Budget`](super::Budget), which is what the scan
//! charges itself: work or memory counted here and not charged there is
//! the class of bug these tests look for, so they bound these counts, not
//! the budget's. (The workspace forbids unsafe code, so a counting global
//! allocator is not available; this counts the scan's own buffers, and
//! `tests/cost.rs` checks the count against the resident memory the
//! operating system reports for a scan in a process of its own.)

use std::cell::Cell;

thread_local! {
    static WORK: Cell<u64> = const { Cell::new(0) };
    static HELD: Cell<usize> = const { Cell::new(0) };
    static PEAK: Cell<usize> = const { Cell::new(0) };
}

/// What one allocation costs whatever its size: the allocator's record
/// of it and the rounding of its size. Counted for every short string or
/// list the scan keeps one of per item, where the bytes alone would be
/// a few.
pub(crate) const ALLOCATION: usize = 32;

/// What a set of strings holds for each one besides the string: its
/// slot, with the empty slots a hash table keeps, and its hash.
pub(crate) const SET_ENTRY: usize = 48;

/// Notes `n` units of work: bytes read, compared, written or searched.
pub(crate) fn work(n: usize) {
    WORK.with(|w| w.set(w.get().saturating_add(n as u64)));
}

/// `n` bytes the scan keeps, until this is dropped.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Held(usize);

impl Held {
    pub(crate) fn new(n: usize) -> Self {
        let now = HELD.with(|h| {
            let now = h.get().saturating_add(n);
            h.set(now);
            now
        });
        PEAK.with(|p| p.set(p.get().max(now)));
        Self(n)
    }

    /// Holds `n` more bytes.
    pub(crate) fn add(&mut self, n: usize) {
        let more = Held::new(n);
        self.0 += more.0;
        std::mem::forget(more);
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        HELD.with(|h| h.set(h.get().saturating_sub(self.0)));
    }
}

/// The work counted on this thread since the last call, and starts again.
#[doc(hidden)]
pub fn take_work() -> u64 {
    WORK.with(|w| w.replace(0))
}

/// The most bytes held at once on this thread since the last call, and
/// starts again from what is held now.
#[doc(hidden)]
pub fn take_peak_held() -> usize {
    let now = HELD.with(Cell::get);
    PEAK.with(|p| p.replace(now))
}
