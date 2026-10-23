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
//! | [`handler`] | the two-phase handler placement — plan, perform, commit or report — over the state axis |
//! | [`wire`] | the program wire's envelopes over a subject's vocabulary, and the derived replay classification |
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

pub mod budget;
pub mod fold;
pub mod handler;
pub mod resolve;
pub mod wire;
pub mod witness;
