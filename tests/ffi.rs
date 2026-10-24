//! The C ABI (feature `ffi`), driven through its `extern "C"` symbols exactly as a sketch calls
//! them: every corpus vector's verdict through the boundary is the device recogniser's, every code
//! has its class, and a malformed call is refused rather than read.

#![cfg(feature = "ffi")]

mod common;

use std::ffi::CStr;

use common::run::selected;
use common::{manifest, read_fixture, str_field};
use fuaran_program::device::{DEVICE_DEPTH, DEVICE_DOCUMENT_BYTES, recognise};
use fuaran_program::ffi::*;
use fuaran_program::profile::Rendering;

fn call(bytes: &[u8], rendering: u32) -> i32 {
    // SAFETY: `bytes` is a live slice for the duration of the call.
    unsafe { fuaran_program_recognise(bytes.as_ptr(), bytes.len(), rendering) }
}

fn class(code: i32) -> String {
    let p = fuaran_program_verdict_class(code);
    assert!(!p.is_null(), "code {code} has a class");
    // SAFETY: the ABI returns a static NUL-terminated string for every code it defines.
    unsafe { CStr::from_ptr(p.cast()) }
        .to_str()
        .unwrap()
        .to_string()
}

#[test]
fn every_vector_crosses_the_boundary_with_the_recognisers_verdict() {
    let manifest = manifest();
    let vectors = selected(&manifest);
    for v in &vectors {
        let document = str_field(v, "document").unwrap();
        let text = read_fixture(str_field(v, "file").unwrap());
        let (rendering, abi) = match Rendering::of(document) {
            Rendering::Sorted => (Rendering::Sorted, FUARAN_PROGRAM_RENDERING_SORTED),
            Rendering::Declared => (Rendering::Declared, FUARAN_PROGRAM_RENDERING_DECLARED),
        };
        let want = match recognise(&text, rendering) {
            Ok(_) => "accepted".to_string(),
            Err(r) => r.class.to_string(),
        };
        assert_eq!(
            class(call(text.as_bytes(), abi)),
            want,
            "{}",
            str_field(v, "id").unwrap()
        );
    }
    assert!(!vectors.is_empty());
}

#[test]
fn every_code_has_its_class_and_the_constants_are_the_devices() {
    for (code, name) in [
        (FUARAN_PROGRAM_ACCEPTED, "accepted"),
        (FUARAN_PROGRAM_MALFORMED_JSON, "malformed-json"),
        (FUARAN_PROGRAM_NULL_MEMBER, "null-member"),
        (FUARAN_PROGRAM_LIMIT_EXCEEDED, "limit-exceeded"),
        (FUARAN_PROGRAM_NON_CANONICAL_BYTES, "non-canonical-bytes"),
        (FUARAN_PROGRAM_NON_INTEGER_NUMBER, "non-integer-number"),
        (FUARAN_PROGRAM_INVALID_ARGUMENT, "invalid-argument"),
        (FUARAN_PROGRAM_PANIC, "panic"),
    ] {
        assert_eq!(class(code), name);
    }
    assert!(fuaran_program_verdict_class(8).is_null());
    assert!(fuaran_program_verdict_class(-1).is_null());
    assert_eq!(fuaran_program_abi_version(), FUARAN_PROGRAM_ABI_VERSION);
    assert_eq!(fuaran_program_declared_depth(), DEVICE_DEPTH);
    assert_eq!(
        fuaran_program_declared_document_bytes(),
        DEVICE_DOCUMENT_BYTES
    );
    // A hosted build has no arena.
    assert_eq!(fuaran_program_arena_capacity(), 0);
    assert_eq!(fuaran_program_arena_high_water(), 0);
}

#[test]
fn each_refusal_class_is_reached_and_a_malformed_call_is_refused() {
    let sorted = FUARAN_PROGRAM_RENDERING_SORTED;
    assert_eq!(call(br#"{"a":1}"#, sorted), FUARAN_PROGRAM_ACCEPTED);
    assert_eq!(call(br#"{"a":1"#, sorted), FUARAN_PROGRAM_MALFORMED_JSON);
    assert_eq!(call(br#"{"a":null}"#, sorted), FUARAN_PROGRAM_NULL_MEMBER);
    let deep = format!(
        "{}{}",
        "[".repeat(DEVICE_DEPTH + 1),
        "]".repeat(DEVICE_DEPTH + 1)
    );
    assert_eq!(call(deep.as_bytes(), sorted), FUARAN_PROGRAM_LIMIT_EXCEEDED);
    let big = format!(
        "[{}]",
        "0,".repeat(DEVICE_DOCUMENT_BYTES).trim_end_matches(',')
    );
    assert_eq!(call(big.as_bytes(), sorted), FUARAN_PROGRAM_LIMIT_EXCEEDED);
    assert_eq!(
        call(br#"{"b":1,"a":2}"#, sorted),
        FUARAN_PROGRAM_NON_CANONICAL_BYTES
    );
    assert_eq!(
        call(br#"{"b":1,"a":2}"#, FUARAN_PROGRAM_RENDERING_DECLARED),
        FUARAN_PROGRAM_ACCEPTED
    );
    assert_eq!(
        call(br#"{"a":1.5}"#, sorted),
        FUARAN_PROGRAM_NON_INTEGER_NUMBER
    );
    // The call itself is wrong.
    assert_eq!(call(b"{}", 7), FUARAN_PROGRAM_INVALID_ARGUMENT);
    assert_eq!(call(&[0xff, 0xfe], sorted), FUARAN_PROGRAM_INVALID_ARGUMENT);
    // SAFETY: a null pointer with a non-zero length is the case under test; it is never read.
    let null = unsafe { fuaran_program_recognise(std::ptr::null(), 4, sorted) };
    assert_eq!(null, FUARAN_PROGRAM_INVALID_ARGUMENT);
    // An empty document is not JSON.
    // SAFETY: a null pointer with length zero is the documented empty input.
    let empty = unsafe { fuaran_program_recognise(std::ptr::null(), 0, sorted) };
    assert_eq!(empty, FUARAN_PROGRAM_MALFORMED_JSON);
}

/// The header is the ABI's declaration, so it may not drift from the symbols: every constant it
/// defines has the Rust value, and every function the module exports is declared there.
#[test]
fn the_header_declares_what_the_library_exports() {
    let header = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("include/fuaran_program.h"),
    )
    .expect("include/fuaran_program.h");
    let defined = |name: &str| -> i64 {
        header
            .lines()
            .find_map(|l| {
                let rest = l.strip_prefix("#define ")?;
                let (n, v) = rest.split_once(' ')?;
                (n == name).then(|| {
                    let v = v.split_whitespace().next().unwrap().trim_end_matches('u');
                    v.parse().unwrap()
                })
            })
            .unwrap_or_else(|| panic!("the header defines no {name}"))
    };
    for (name, value) in [
        (
            "FUARAN_PROGRAM_ABI_VERSION",
            i64::from(FUARAN_PROGRAM_ABI_VERSION),
        ),
        (
            "FUARAN_PROGRAM_ACCEPTED",
            i64::from(FUARAN_PROGRAM_ACCEPTED),
        ),
        (
            "FUARAN_PROGRAM_MALFORMED_JSON",
            i64::from(FUARAN_PROGRAM_MALFORMED_JSON),
        ),
        (
            "FUARAN_PROGRAM_NULL_MEMBER",
            i64::from(FUARAN_PROGRAM_NULL_MEMBER),
        ),
        (
            "FUARAN_PROGRAM_LIMIT_EXCEEDED",
            i64::from(FUARAN_PROGRAM_LIMIT_EXCEEDED),
        ),
        (
            "FUARAN_PROGRAM_NON_CANONICAL_BYTES",
            i64::from(FUARAN_PROGRAM_NON_CANONICAL_BYTES),
        ),
        (
            "FUARAN_PROGRAM_NON_INTEGER_NUMBER",
            i64::from(FUARAN_PROGRAM_NON_INTEGER_NUMBER),
        ),
        (
            "FUARAN_PROGRAM_INVALID_ARGUMENT",
            i64::from(FUARAN_PROGRAM_INVALID_ARGUMENT),
        ),
        ("FUARAN_PROGRAM_PANIC", i64::from(FUARAN_PROGRAM_PANIC)),
        (
            "FUARAN_PROGRAM_RENDERING_SORTED",
            i64::from(FUARAN_PROGRAM_RENDERING_SORTED),
        ),
        (
            "FUARAN_PROGRAM_RENDERING_DECLARED",
            i64::from(FUARAN_PROGRAM_RENDERING_DECLARED),
        ),
    ] {
        assert_eq!(defined(name), value, "{name}");
    }
    let source = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/ffi.rs"),
    )
    .expect("src/ffi.rs");
    let exported: Vec<&str> = source
        .lines()
        .filter_map(|l| l.split("extern \"C\" fn ").nth(1))
        .filter_map(|rest| rest.split('(').next())
        .collect();
    assert!(exported.len() >= 7, "the module exports its entry points");
    for name in exported {
        assert!(
            header.contains(&format!(" {name}(")) || header.contains(&format!("*{name}(")),
            "the header declares {name}"
        );
    }
}
