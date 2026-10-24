//! A fixed arena: the allocator of a device build, which has no heap.
//!
//! The crate allocates through `alloc`, as every `no_std` + `alloc` crate does, and a device image
//! must name the allocator behind it. [`Arena`] is that allocator for a build with no heap: a
//! static byte array of a size fixed at build time, handed out by bumping one offset. Nothing is
//! ever requested from anywhere else, nothing fragments, and the worst case is a number known
//! before the device boots — [`arena_bytes`] computes it from the declared limits.
//!
//! Two refinements keep the bump honest about what a reader really holds at once. A block freed
//! while it is the topmost one is returned (a freed temporary does not stay charged), and the
//! topmost block grows in place (a vector being filled does not leave a trail of copies behind
//! it). Anything else freed stays charged until the interaction ends.
//!
//! **An interaction ends with a reset.** A host reads [`Arena::mark`] once its long-lived state is
//! built, and after each command calls [`Arena::reset_to`] to give back everything the command
//! allocated. That is sound only when nothing allocated after the mark is still alive, which is
//! why the reset is `unsafe`: the C ABI ([`crate::ffi`]) holds no allocation across a call, so it
//! resets after each one.
//!
//! When the arena is exhausted it returns null, which `alloc` turns into its allocation-failure
//! handler. A device build sizes the arena with [`arena_bytes`] so that no document within its
//! declared limits reaches that point, and the embedded gate asserts the margin.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicUsize, Ordering};

use fuaran_core::json::JVal;

/// The arena bytes one document byte may cost, end to end: the read, the profile check and the
/// family reader together.
///
/// The densest a document can be is a nest of arrays, two bytes (`[` and `]`) per value that
/// allocates; the reader's vector of values reserves room for four before it holds one, and a
/// family reader that keeps an opaque value clones it once at its exact size. So one byte of input
/// costs at most `(4 + 1) / 2` values' worth, and every other shape costs less: an object member
/// costs five bytes of input at least, a string or a number nothing beyond its own bytes. It is a
/// factor of the value's size, so a 32-bit device's arena is half a 64-bit host's for the same
/// document. `tests/embedded.rs` measures the bound against the densest shapes and the corpus.
pub const ARENA_BYTES_PER_DOCUMENT_BYTE: usize = 5 * size_of::<JVal>() / 2;

/// The fixed part of an interaction's arena use, whatever the document's size.
pub const ARENA_BASE_BYTES: usize = 1024;

/// The arena an interaction over a document of at most `document_bytes` needs.
pub const fn arena_bytes(document_bytes: usize) -> usize {
    ARENA_BASE_BYTES + ARENA_BYTES_PER_DOCUMENT_BYTE * document_bytes
}

/// A position in the arena, read with [`Arena::mark`] and given back with [`Arena::reset_to`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mark(usize);

/// A fixed arena of `N` bytes.
pub struct Arena<const N: usize> {
    memory: UnsafeCell<[u8; N]>,
    /// The offset of the first free byte.
    top: AtomicUsize,
    /// The offset where the topmost live block starts, so it can be freed or grown in place.
    last: AtomicUsize,
    /// The largest `top` reached since the last [`Arena::clear_high_water`].
    high: AtomicUsize,
}

// SAFETY: every mutation of `memory` hands out disjoint ranges decided by the atomic `top`, which
// is only ever moved by a successful compare-exchange.
unsafe impl<const N: usize> Sync for Arena<N> {}

impl<const N: usize> Arena<N> {
    pub const fn new() -> Self {
        Arena {
            memory: UnsafeCell::new([0; N]),
            top: AtomicUsize::new(0),
            last: AtomicUsize::new(0),
            high: AtomicUsize::new(0),
        }
    }

    /// The arena's size in bytes.
    pub const fn capacity(&self) -> usize {
        N
    }

    /// The bytes in use now.
    pub fn used(&self) -> usize {
        self.top.load(Ordering::Acquire)
    }

    /// The most bytes in use at once since the arena was built or [`Arena::clear_high_water`].
    pub fn high_water(&self) -> usize {
        self.high.load(Ordering::Acquire)
    }

    /// Start a new high-water measurement from the bytes in use now.
    pub fn clear_high_water(&self) {
        self.high.store(self.used(), Ordering::Release);
    }

    /// Whether `ptr` lies inside this arena.
    pub fn owns(&self, ptr: *const u8) -> bool {
        let base = self.memory.get() as *const u8 as usize;
        let at = ptr as usize;
        at >= base && at < base + N
    }

    /// The current position, to [`Arena::reset_to`] after an interaction.
    pub fn mark(&self) -> Mark {
        Mark(self.used())
    }

    /// Give back everything allocated since `mark`.
    ///
    /// # Safety
    ///
    /// No block allocated after `mark` may still be alive: each must have been dropped, or leaked
    /// and never touched again.
    pub unsafe fn reset_to(&self, mark: Mark) {
        self.top.store(mark.0, Ordering::Release);
        self.last.store(mark.0, Ordering::Release);
    }

    fn base(&self) -> usize {
        self.memory.get() as *mut u8 as usize
    }

    fn bump(&self, layout: Layout) -> *mut u8 {
        let base = self.base();
        let mut top = self.top.load(Ordering::Acquire);
        loop {
            let start = match (base + top).checked_next_multiple_of(layout.align()) {
                Some(aligned) => aligned - base,
                None => return ptr::null_mut(),
            };
            let end = match start.checked_add(layout.size()) {
                Some(end) if end <= N => end,
                _ => return ptr::null_mut(),
            };
            match self
                .top
                .compare_exchange_weak(top, end, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    self.last.store(start, Ordering::Release);
                    self.high.fetch_max(end, Ordering::AcqRel);
                    return (base + start) as *mut u8;
                }
                Err(moved) => top = moved,
            }
        }
    }
}

impl<const N: usize> Default for Arena<N> {
    fn default() -> Self {
        Self::new()
    }
}

// SAFETY: `bump` returns either null or a block of `layout.size()` bytes at `layout.align()`
// inside `memory`, disjoint from every live block; `dealloc` and `realloc` only move `top` down
// over the topmost block, which the caller is giving back.
unsafe impl<const N: usize> GlobalAlloc for Arena<N> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.bump(layout)
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        let start = block as usize - self.base();
        // The topmost block is returned; any other stays charged until the reset.
        if start == self.last.load(Ordering::Acquire) && start + layout.size() == self.used() {
            let _ = self.top.compare_exchange(
                start + layout.size(),
                start,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
        }
    }

    unsafe fn realloc(&self, block: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let start = block as usize - self.base();
        let end = start + layout.size();
        if start == self.last.load(Ordering::Acquire) && end == self.used() {
            // The topmost block grows (or shrinks) where it is.
            match start.checked_add(new_size) {
                Some(new_end) if new_end <= N => {
                    if self
                        .top
                        .compare_exchange(end, new_end, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        self.high.fetch_max(new_end, Ordering::AcqRel);
                        return block;
                    }
                }
                _ => return ptr::null_mut(),
            }
        }
        // SAFETY: the caller guarantees `new_size` is valid for `layout.align()`.
        let grown =
            self.bump(unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) });
        if !grown.is_null() {
            // SAFETY: both blocks are live, disjoint, and at least `min` bytes long.
            unsafe { ptr::copy_nonoverlapping(block, grown, layout.size().min(new_size)) };
        }
        grown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_topmost_block_is_returned_and_grows_in_place() {
        let arena: Arena<256> = Arena::new();
        let layout = Layout::from_size_align(16, 8).unwrap();
        unsafe {
            let a = arena.alloc(layout);
            let b = arena.alloc(layout);
            assert!(!a.is_null() && !b.is_null());
            let used = arena.used();
            let grown = arena.realloc(b, layout, 48);
            assert_eq!(grown, b, "the topmost block grows where it is");
            assert_eq!(arena.used(), used + 32);
            arena.dealloc(grown, Layout::from_size_align(48, 8).unwrap());
            assert_eq!(arena.used(), used - 16, "the topmost block is returned");
            // `a` is now topmost only by position, not by record: it stays charged.
            arena.dealloc(a, layout);
            assert!(arena.used() > 0);
        }
    }

    #[test]
    fn exhaustion_is_null_and_a_reset_gives_everything_back() {
        let arena: Arena<64> = Arena::new();
        let mark = arena.mark();
        let layout = Layout::from_size_align(40, 4).unwrap();
        unsafe {
            assert!(!arena.alloc(layout).is_null());
            assert!(arena.alloc(layout).is_null(), "past the capacity is null");
            assert_eq!(arena.high_water(), 40);
            arena.reset_to(mark);
            assert_eq!(arena.used(), 0);
            assert!(!arena.alloc(layout).is_null());
        }
    }
}
