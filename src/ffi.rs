//! The C ABI a sketch links (feature `ffi`): the device's recogniser, behind stable, prefixed
//! `extern "C"` symbols. `include/fuaran_program.h` declares them.
//!
//! It follows the precedent of the UI language's Rust host (`fuaran-rs`, its `src/ffi` and
//! `include/fuaran.h`): stable prefixed names, input bytes BORROWED as a `(ptr, len)` pair for the
//! duration of one call and never retained, and a contract stated in the header. It differs in one
//! deliberate place: nothing crosses the boundary in a Rust-owned buffer. A verdict is an integer
//! and its class a static NUL-terminated string, so the caller has nothing to free, and a device
//! never holds an allocation across a call.
//!
//! **The arena.** On a bare-metal target (`target_os = "none"`) this module installs the device's
//! fixed [`Arena`] as the global allocator, sized [`DEVICE_ARENA_BYTES`]. Every call gives back
//! everything it allocated before it returns, so the arena's high-water mark is the worst single
//! call, and [`fuaran_program_arena_high_water`] reports it. A hosted build allocates from the
//! host's heap and reports zero for both arena figures.
//!
//! **Panics.** Every entry point is total over its input. A hosted build (feature `std`) still
//! runs each body inside a panic boundary, because a Rust panic crossing an `extern "C"` frame is
//! undefined behaviour; it reports [`FUARAN_PROGRAM_PANIC`]. A bare-metal image is built with
//! `panic = "abort"` and its own panic handler, which is the image's to choose.

use crate::device::recognise;
use crate::profile::Rendering;

#[cfg(target_os = "none")]
use crate::arena::Arena;
#[cfg(target_os = "none")]
use crate::device::DEVICE_ARENA_BYTES;

/// The ABI's version. A change to a symbol, a code or a constant moves it.
pub const FUARAN_PROGRAM_ABI_VERSION: u32 = 1;

/// The document is accepted: well-formed, within the declared limits, carrying no null, and
/// canonical integer-only bytes.
pub const FUARAN_PROGRAM_ACCEPTED: i32 = 0;
/// `malformed-json`.
pub const FUARAN_PROGRAM_MALFORMED_JSON: i32 = 1;
/// `null-member`.
pub const FUARAN_PROGRAM_NULL_MEMBER: i32 = 2;
/// `limit-exceeded`: a declared limit.
pub const FUARAN_PROGRAM_LIMIT_EXCEEDED: i32 = 3;
/// `non-canonical-bytes`.
pub const FUARAN_PROGRAM_NON_CANONICAL_BYTES: i32 = 4;
/// `non-integer-number`.
pub const FUARAN_PROGRAM_NON_INTEGER_NUMBER: i32 = 5;
/// The call itself is wrong: a null pointer with a non-zero length, an unknown rendering, or
/// bytes that are not UTF-8 (which no JSON text is).
pub const FUARAN_PROGRAM_INVALID_ARGUMENT: i32 = 6;
/// A hosted build caught a panic at the boundary.
pub const FUARAN_PROGRAM_PANIC: i32 = 7;

/// Members in Ordinal order: every document but a client effect.
pub const FUARAN_PROGRAM_RENDERING_SORTED: u32 = 0;
/// Members in declaration order: a client effect (§5.2).
pub const FUARAN_PROGRAM_RENDERING_DECLARED: u32 = 1;

#[cfg(target_os = "none")]
#[global_allocator]
static ARENA: Arena<DEVICE_ARENA_BYTES> = Arena::new();

/// The verdict's class names, NUL-terminated, indexed by code.
const CLASSES: [&[u8]; 8] = [
    b"accepted\0",
    b"malformed-json\0",
    b"null-member\0",
    b"limit-exceeded\0",
    b"non-canonical-bytes\0",
    b"non-integer-number\0",
    b"invalid-argument\0",
    b"panic\0",
];

fn code_of(class: &str) -> i32 {
    match class {
        "malformed-json" => FUARAN_PROGRAM_MALFORMED_JSON,
        "null-member" => FUARAN_PROGRAM_NULL_MEMBER,
        "limit-exceeded" => FUARAN_PROGRAM_LIMIT_EXCEEDED,
        crate::profile::NON_CANONICAL_BYTES => FUARAN_PROGRAM_NON_CANONICAL_BYTES,
        crate::profile::NON_INTEGER_NUMBER => FUARAN_PROGRAM_NON_INTEGER_NUMBER,
        // The recogniser refuses for no other class; a new one is a new code and a new version.
        _ => FUARAN_PROGRAM_INVALID_ARGUMENT,
    }
}

fn verdict(bytes: &[u8], rendering: u32) -> i32 {
    let rendering = match rendering {
        FUARAN_PROGRAM_RENDERING_SORTED => Rendering::Sorted,
        FUARAN_PROGRAM_RENDERING_DECLARED => Rendering::Declared,
        _ => return FUARAN_PROGRAM_INVALID_ARGUMENT,
    };
    let Ok(text) = core::str::from_utf8(bytes) else {
        return FUARAN_PROGRAM_INVALID_ARGUMENT;
    };
    match recognise(text, rendering) {
        Ok(_) => FUARAN_PROGRAM_ACCEPTED,
        Err(refusal) => code_of(refusal.class),
    }
}

#[cfg(feature = "std")]
fn guarded(f: impl FnOnce() -> i32) -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or(FUARAN_PROGRAM_PANIC)
}

#[cfg(not(feature = "std"))]
fn guarded(f: impl FnOnce() -> i32) -> i32 {
    f()
}

/// The ABI's version: [`FUARAN_PROGRAM_ABI_VERSION`].
#[unsafe(no_mangle)]
pub extern "C" fn fuaran_program_abi_version() -> u32 {
    FUARAN_PROGRAM_ABI_VERSION
}

/// Recognise one document as the device does, and return its verdict code.
///
/// # Safety
///
/// `ptr` must point to `len` readable bytes for the duration of the call, or be null with `len`
/// zero. The bytes are borrowed and never retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fuaran_program_recognise(
    ptr: *const u8,
    len: usize,
    rendering: u32,
) -> i32 {
    if ptr.is_null() && len != 0 {
        return FUARAN_PROGRAM_INVALID_ARGUMENT;
    }
    let bytes: &[u8] = if len == 0 {
        &[]
    } else {
        // SAFETY: the caller guarantees `len` readable bytes at a non-null `ptr`.
        unsafe { core::slice::from_raw_parts(ptr, len) }
    };
    #[cfg(target_os = "none")]
    let mark = ARENA.mark();
    let code = guarded(|| verdict(bytes, rendering));
    // SAFETY: the verdict is an integer; every block the call allocated has been dropped.
    #[cfg(target_os = "none")]
    unsafe {
        ARENA.reset_to(mark)
    };
    code
}

/// A verdict code's class, as a static NUL-terminated string; null for a code the ABI does not
/// define. The caller never frees it.
#[unsafe(no_mangle)]
pub extern "C" fn fuaran_program_verdict_class(code: i32) -> *const core::ffi::c_char {
    match usize::try_from(code).ok().and_then(|i| CLASSES.get(i)) {
        Some(class) => class.as_ptr().cast(),
        None => core::ptr::null(),
    }
}

/// The device's declared depth.
#[unsafe(no_mangle)]
pub extern "C" fn fuaran_program_declared_depth() -> usize {
    crate::device::DEVICE_DEPTH
}

/// The device's declared document size, in bytes.
#[unsafe(no_mangle)]
pub extern "C" fn fuaran_program_declared_document_bytes() -> usize {
    crate::device::DEVICE_DOCUMENT_BYTES
}

/// The arena's size in bytes; zero on a hosted build, which has no arena.
#[unsafe(no_mangle)]
pub extern "C" fn fuaran_program_arena_capacity() -> usize {
    #[cfg(target_os = "none")]
    return ARENA.capacity();
    #[cfg(not(target_os = "none"))]
    return 0;
}

/// The most arena bytes any one call has held at once; zero on a hosted build.
#[unsafe(no_mangle)]
pub extern "C" fn fuaran_program_arena_high_water() -> usize {
    #[cfg(target_os = "none")]
    return ARENA.high_water();
    #[cfg(not(target_os = "none"))]
    return 0;
}
