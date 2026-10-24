//! The conformance profiles (program wire §10.8): `canonical-bytes` and `integer-only`.
//!
//! A profile narrows what a host accepts and never widens it. A host under a profile reads in
//! §10.8's order:
//!
//! 1. the syntax layer, the limits and the no-null rule ([`crate::wire::read_document_within`]),
//!    so a malformed document is malformed to every host whatever profile it claims;
//! 2. then the claimed profiles ([`check`]), before any family reader;
//! 3. then everything else, exactly as the base claim reads it.
//!
//! [`read_under`] composes the first two; the caller's family reader is the third.
//!
//! **`canonical-bytes`** refuses a document whose bytes are not the canonical encoding of the value
//! they parse to. The check is one forward pass over the bytes, never a re-encoding: the members
//! must arrive in strictly increasing Ordinal order, and each name, string and number must be
//! exactly its canonical spelling. That is the same verdict as comparing the bytes with
//! [`fuaran_core::json::render_canonical`] (a repeated name cannot reach this layer, so "not
//! increasing" can only mean "out of order"), without building the rendering, which on a device
//! would cost the arena a second copy of the document. A client effect's canonical bytes are the
//! bytes its emitter writes, members in declaration order (§5.2), so [`Rendering::Declared`] checks
//! everything but member order, which that family's own reader enforces.
//!
//! **`integer-only`** reads the TOKENS, not the value: `2.0` and `1E+21` are refused although both
//! are whole, because a number token carrying a fraction or an exponent is the defect.

use crate::wire::{Refusal, read_document_within};
use fuaran_core::json::{JVal, JsonLimits, escape_string, ordinal_cmp};
use fuaran_core::number::format_number;

/// The class a `canonical-bytes` host refuses its defect for.
pub const NON_CANONICAL_BYTES: &str = "non-canonical-bytes";
/// The class an `integer-only` host refuses its defect for.
pub const NON_INTEGER_NUMBER: &str = "non-integer-number";

/// The profiles a host claims. The default claims none, which is the base claim, unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Profiles {
    pub canonical_bytes: bool,
    pub integer_only: bool,
}

impl Profiles {
    /// The base claim.
    pub const NONE: Profiles = Profiles {
        canonical_bytes: false,
        integer_only: false,
    };
    /// Both profiles §10.8 declares.
    pub const BOTH: Profiles = Profiles {
        canonical_bytes: true,
        integer_only: true,
    };

    /// The profile §10.8 names `name`, alone; `None` for a name it does not declare.
    pub fn named(name: &str) -> Option<Profiles> {
        match name {
            "canonical-bytes" => Some(Profiles {
                canonical_bytes: true,
                integer_only: false,
            }),
            "integer-only" => Some(Profiles {
                canonical_bytes: false,
                integer_only: true,
            }),
            _ => None,
        }
    }

    /// This claim and `other`'s together.
    pub const fn with(self, other: Profiles) -> Profiles {
        Profiles {
            canonical_bytes: self.canonical_bytes || other.canonical_bytes,
            integer_only: self.integer_only || other.integer_only,
        }
    }
}

/// Which canonical encoding a document's bytes are held to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rendering {
    /// Members in Ordinal order at every depth: every document §2 introduces.
    Sorted,
    /// Members in the order read, which the family's own reader holds to declaration order: the
    /// client effect (§5.2).
    Declared,
}

impl Rendering {
    /// The rendering a document kind's bytes are held to.
    pub fn of(document: &str) -> Rendering {
        if document == "client-effect" {
            Rendering::Declared
        } else {
            Rendering::Sorted
        }
    }
}

/// The base read under `limits`, then the claimed profiles, in §10.8's order. The value is the
/// parsed document, ready for its family reader.
pub fn read_under(
    text: &str,
    profiles: Profiles,
    rendering: Rendering,
    limits: &JsonLimits,
) -> Result<JVal, Refusal> {
    let value = read_document_within(text, limits)?;
    check(text, &value, profiles, rendering)?;
    Ok(value)
}

/// The claimed profiles' judgement of a WELL-FORMED document: `text` is the bytes received and
/// `value` what the syntax layer read from them.
pub fn check(
    text: &str,
    value: &JVal,
    profiles: Profiles,
    rendering: Rendering,
) -> Result<(), Refusal> {
    if profiles.integer_only && has_non_integer_number(text.as_bytes()) {
        return Err(Refusal::new(
            NON_INTEGER_NUMBER,
            "a number token carries a fraction or an exponent",
        ));
    }
    if profiles.canonical_bytes && !is_canonical(text.as_bytes(), value, rendering) {
        return Err(Refusal::new(
            NON_CANONICAL_BYTES,
            "the bytes are not the canonical encoding of the value they parse to",
        ));
    }
    Ok(())
}

/// Whether a number token in a well-formed text carries a fraction or an exponent. Strings are
/// skipped whole, escapes included, so a digit and a point inside one are text.
pub fn has_non_integer_number(text: &[u8]) -> bool {
    let mut i = 0;
    while i < text.len() {
        match text[i] {
            b'"' => {
                i += 1;
                while i < text.len() && text[i] != b'"' {
                    i += if text[i] == b'\\' { 2 } else { 1 };
                }
                i += 1;
            }
            b'-' | b'0'..=b'9' => {
                while i < text.len()
                    && matches!(text[i], b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')
                {
                    if matches!(text[i], b'.' | b'e' | b'E') {
                        return true;
                    }
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    false
}

/// Whether `text` is exactly the canonical encoding of `value` under `rendering`, checked in one
/// forward pass.
pub fn is_canonical(text: &[u8], value: &JVal, rendering: Rendering) -> bool {
    let mut at = 0;
    matches_value(text, &mut at, value, rendering) && at == text.len()
}

fn expect(text: &[u8], at: &mut usize, piece: &[u8]) -> bool {
    match text.get(*at..*at + piece.len()) {
        Some(found) if found == piece => {
            *at += piece.len();
            true
        }
        _ => false,
    }
}

// Recursion follows the value's nesting, which the syntax layer has already bounded by the
// declared depth: no call here goes deeper than the document does.
fn matches_value(text: &[u8], at: &mut usize, value: &JVal, rendering: Rendering) -> bool {
    match value {
        JVal::Null => expect(text, at, b"null"),
        JVal::Bool(true) => expect(text, at, b"true"),
        JVal::Bool(false) => expect(text, at, b"false"),
        JVal::Num(n) => expect(text, at, format_number(*n).as_bytes()),
        JVal::Str(s) => expect(text, at, escape_string(s).as_bytes()),
        JVal::Arr(items) => {
            if !expect(text, at, b"[") {
                return false;
            }
            for (i, item) in items.iter().enumerate() {
                if i > 0 && !expect(text, at, b",") {
                    return false;
                }
                if !matches_value(text, at, item, rendering) {
                    return false;
                }
            }
            expect(text, at, b"]")
        }
        JVal::Obj(members) => {
            if !expect(text, at, b"{") {
                return false;
            }
            let mut previous: Option<&str> = None;
            for (i, (name, member)) in members.iter().enumerate() {
                if rendering == Rendering::Sorted
                    && previous.is_some_and(|p| ordinal_cmp(p, name) != core::cmp::Ordering::Less)
                {
                    return false;
                }
                previous = Some(name);
                if i > 0 && !expect(text, at, b",") {
                    return false;
                }
                if !expect(text, at, escape_string(name).as_bytes())
                    || !expect(text, at, b":")
                    || !matches_value(text, at, member, rendering)
                {
                    return false;
                }
            }
            expect(text, at, b"}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fuaran_core::json::{parse, render_canonical};

    fn canonical(text: &str, rendering: Rendering) -> bool {
        is_canonical(text.as_bytes(), &parse(text).unwrap(), rendering)
    }

    #[test]
    fn the_forward_pass_agrees_with_the_rendering() {
        for text in [
            r#"{"a":1,"b":[true,false,null,"x"]}"#,
            r#"{"b":1,"a":2}"#,
            r#"{"a":1, "b":2}"#,
            r#"[1.5,1e2,100,-0]"#,
            r#""A""#,
            r#""\n\t""#,
            r#"{"":{"z":{},"a":[]}}"#,
            "[1]\n",
        ] {
            let value = parse(text.trim_end()).unwrap();
            let rendered = render_canonical(&value) == text;
            assert_eq!(
                is_canonical(text.as_bytes(), &value, Rendering::Sorted),
                rendered,
                "{text}"
            );
        }
    }

    #[test]
    fn declared_rendering_keeps_the_order_read() {
        assert!(canonical(
            r#"{"volume":3,"kind":"Sound"}"#,
            Rendering::Declared
        ));
        assert!(!canonical(
            r#"{"volume":3,"kind":"Sound"}"#,
            Rendering::Sorted
        ));
        assert!(!canonical(r#"{"kind": "Sound"}"#, Rendering::Declared));
    }

    #[test]
    fn integer_only_reads_the_token() {
        assert!(has_non_integer_number(b"[2.0]"));
        assert!(has_non_integer_number(b"[1E+21]"));
        assert!(!has_non_integer_number(b"[4294967296,-3]"));
        assert!(!has_non_integer_number(br#"["1.5","a\"2.5"]"#));
    }
}
