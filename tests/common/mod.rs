//! What the conformance legs share: the corpus locator and the toy witness.

#![allow(dead_code)]

pub mod run;
pub mod toy;

use std::path::{Path, PathBuf};

use fuaran_core::json::{JVal, parse};

/// The program wire specification checkout: `FUARAN_PROGRAM_SPEC`, or `fuaran-program-spec/` beside
/// this repository. Absent, the legs FAIL rather than skip: a conformance check that goes green
/// without its oracle reports the same green as one that ran.
pub fn spec_dir() -> PathBuf {
    let dir = match std::env::var("FUARAN_PROGRAM_SPEC") {
        Ok(d) if !d.trim().is_empty() => PathBuf::from(d),
        _ => Path::new(env!("CARGO_MANIFEST_DIR")).join("../fuaran-program-spec"),
    };
    let manifest = dir.join("wire-fixtures/manifest.json");
    assert!(
        manifest.is_file(),
        "the program wire specification is not at {} — clone it beside this repository as \
         fuaran-program-spec/, or set FUARAN_PROGRAM_SPEC",
        dir.display()
    );
    dir
}

/// The fixtures directory.
pub fn fixtures() -> PathBuf {
    spec_dir().join("wire-fixtures")
}

/// The manifest, parsed.
pub fn manifest() -> JVal {
    let text = std::fs::read_to_string(fixtures().join("manifest.json")).expect("read manifest");
    parse(&text).expect("the manifest parses")
}

/// A file's bytes as text, exactly as committed.
pub fn read_fixture(rel: &str) -> String {
    std::fs::read_to_string(fixtures().join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

pub fn str_field<'v>(v: &'v JVal, name: &str) -> Option<&'v str> {
    match v.field(name) {
        Some(JVal::Str(s)) => Some(s),
        _ => None,
    }
}

pub fn array<'v>(v: &'v JVal, name: &str) -> &'v [JVal] {
    match v.field(name) {
        Some(JVal::Arr(items)) => items,
        _ => &[],
    }
}

/// The hex SHA-256 of a text's bytes.
pub fn sha256_hex(text: &str) -> String {
    fuaran_core::sha256::sha256_hex(text)
}
