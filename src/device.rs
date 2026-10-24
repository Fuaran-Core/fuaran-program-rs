//! The device build: its declared limits, its claimed profiles, and the recogniser a
//! microcontroller runs over every document before anything else reads it.
//!
//! A constrained host declares limits tighter than the wire's own (§10.8 "Declared limits are
//! deployment policy, never conformance"): the depth its stack can afford and the largest document
//! its arena can hold. Those two numbers size everything else. The reader recurses once per level
//! of nesting and never past [`DEVICE_LIMITS`]'s depth, so the worst-case stack is a property of
//! the depth; and every value the reader builds costs at least one byte of input, so the
//! worst-case arena is a property of the document size ([`crate::arena::arena_bytes`]).
//!
//! Under both profiles the device holds integers only and only canonical bytes, so the hash of the
//! bytes it received is the hash of the document it acts on.

use crate::arena::arena_bytes;
use crate::profile::{Profiles, Rendering, read_under};
use crate::wire::Refusal;
use fuaran_core::json::{JVal, JsonLimits};

/// The deepest nesting the device reads, the root counting as one.
pub const DEVICE_DEPTH: usize = 16;

/// The largest document the device reads, in UTF-8 bytes.
pub const DEVICE_DOCUMENT_BYTES: usize = 256;

/// The device's declared limits: the depth and the document size, and the wire's own values for
/// every other bound (each is already implied by the document size).
pub const DEVICE_LIMITS: JsonLimits = JsonLimits {
    depth: DEVICE_DEPTH,
    string_length: None,
    array_length: None,
    object_members: None,
    document_bytes: Some(DEVICE_DOCUMENT_BYTES),
};

/// The profiles the device claims: both.
pub const DEVICE_PROFILES: Profiles = Profiles::BOTH;

/// The arena one interaction over a document within [`DEVICE_LIMITS`] needs.
pub const DEVICE_ARENA_BYTES: usize = arena_bytes(DEVICE_DOCUMENT_BYTES);

// A declared limit is only ever TIGHTER than the wire's (§2 rule 10).
const _: () = {
    assert!(DEVICE_DEPTH <= crate::wire::SYNTAX_LIMITS.depth);
    assert!(DEVICE_DOCUMENT_BYTES <= 33_554_432);
};

/// Recognise one document as the device does: the syntax layer under [`DEVICE_LIMITS`], the
/// no-null rule, then [`DEVICE_PROFILES`]. The family reader comes after, and is the caller's.
pub fn recognise(text: &str, rendering: Rendering) -> Result<JVal, Refusal> {
    read_under(text, DEVICE_PROFILES, rendering, &DEVICE_LIMITS)
}
