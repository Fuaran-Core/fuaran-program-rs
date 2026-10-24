//! Fuaran Program's generic core in Rust.
//!
//! Programs as data: a bounded, total algebra a domain instantiates by implementing a witness. This
//! crate holds the parts of the algebra that are not any one domain's:
//!
//! | Module | What |
//! |---|---|
//! | [`witness`] | the contract, cut three ways — a required state axis, an optional walk axis, an optional dispatch axis |
//! | [`fold`] | the bounded fold over the eight view shapes, and the seam a placement answers calls through |
//! | [`budget`] | the per-interaction resource budget: the cascade's priced cost and the tree's render cost |
//! | [`resolve`] | re-resolution of the fixed base tree against the store |
//! | [`handler`] | the two-phase handler placement — plan, perform, commit or report — over the state axis, and the device's one-invocation path |
//! | [`policy`] | the argument half of the gate: the closed clause vocabulary and its check |
//! | [`window`] | the limits over time: a count and a quantity per window, a dwell, judged against the host clock |
//! | [`quantity`] | the named quantities a leaf declares, their worst case, and a host's ceilings on them |
//! | [`envelope`] | the signed effect envelope, verified by recomputation through a host-supplied verifier |
//! | [`denial`] | the denial-pattern detector over the gate's denials |
//! | [`journal`] | the bounded ring-buffer journal the clock reading and the limit decisions are recorded in |
//! | [`wire`] | the program wire's envelopes over a subject's vocabulary, and the derived replay classification |
//! | [`profile`] | the conformance profiles: `canonical-bytes` and `integer-only` (§10.8) |
//! | [`device`] | the device build's declared limits and claimed profiles, and its recogniser |
//! | [`arena`] | the fixed arena a device build allocates from in place of a heap |
//! | `ffi` | the C ABI a sketch links (feature `ffi`) |
//!
//! The crate is `no_std` + `alloc`, so the loop that recognises a command in full before anything
//! runs can run on the device that receives the command.

#![no_std]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

#[allow(unused_imports)]
mod prelude {
    pub use alloc::borrow::ToOwned;
    pub use alloc::collections::{BTreeMap, BTreeSet};
    pub use alloc::format;
    pub use alloc::string::{String, ToString};
    pub use alloc::vec;
    pub use alloc::vec::Vec;
}

pub mod arena;
pub mod budget;
pub mod denial;
pub mod device;
pub mod envelope;
#[cfg(feature = "ffi")]
pub mod ffi;
pub mod fold;
pub mod handler;
pub mod journal;
pub mod policy;
pub mod profile;
pub mod quantity;
pub mod resolve;
pub mod window;
pub mod wire;
pub mod witness;
