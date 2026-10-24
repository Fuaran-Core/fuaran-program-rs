//! The fuzzing harness: what the `cargo-fuzz` targets (`fuzz/fuzz_targets/`) and the differential
//! leg against the reference (`src/bin/differential.rs`) share.
//!
//! - [`verdict`]: the verdict a host reaches on one document of one kind under one claim, in
//!   §10.8's order: the base read, the claimed profiles, the family reader, and under
//!   `canonical-bytes` the family's re-encoding held to the bytes received. Its result is the
//!   comparable value the differential leg sets beside the reference's.
//! - [`decode`] and [`gate`]: the two fuzz targets' bodies, the properties every input must keep.
//! - [`mutate`]: the deterministic mutator the differential leg draws its inputs from.

#[path = "../../../tests/common/toy.rs"]
#[allow(dead_code)]
pub mod toy;

use fuaran_core::json::{JVal, escape_string, parse, render_canonical};
use fuaran_program::device::recognise;
use fuaran_program::handler::{Gate, Handler, HandlerDiagnostic, Host, Stage, run_handler};
use fuaran_program::profile::{self, Profiles, Rendering};
use fuaran_program::wire::{
    Refusal, SYNTAX_LIMITS, decode_handler, decode_invocation, decode_logic_tree_ref,
    decode_outcome, decode_server_effect, encode_handler, encode_invocation, encode_logic_tree_ref,
    encode_outcome, encode_server_effect,
};
use toy::{Expr, Node, Relabel, Store, Toy, decode_effect, encode_effect};

/// The document kinds the toy subject's run reads (§10.7).
pub const KINDS: [&str; 6] = [
    "handler",
    "server-effect",
    "client-effect",
    "outcome",
    "invocation",
    "logic-tree-ref",
];

/// The claims a verdict is reached under: none, each profile alone, and both.
pub const CLAIMS: [(&str, Profiles); 4] = [
    ("none", Profiles::NONE),
    (
        "canonical-bytes",
        Profiles {
            canonical_bytes: true,
            integer_only: false,
        },
    ),
    (
        "integer-only",
        Profiles {
            canonical_bytes: false,
            integer_only: true,
        },
    ),
    ("both", Profiles::BOTH),
];

/// Decode and re-encode one well-formed document of `kind` at the toy subject.
fn round(kind: &str, value: &JVal) -> Result<String, Refusal> {
    Ok(match kind {
        "handler" => render_canonical(&encode_handler(&Toy, &decode_handler(&Toy, value)?)),
        "server-effect" => render_canonical(&encode_server_effect(
            &Toy,
            &decode_server_effect(&Toy, value)?,
        )),
        "client-effect" => encode_effect(&decode_effect(value)?),
        "outcome" => render_canonical(&encode_outcome(&Toy, &decode_outcome(&Toy, value)?)?),
        "invocation" => render_canonical(&encode_invocation(&decode_invocation(value)?)),
        "logic-tree-ref" => {
            render_canonical(&encode_logic_tree_ref(&decode_logic_tree_ref(value)?))
        }
        other => panic!("no family reader for {other}"),
    })
}

/// One document's verdict under a claim: the bytes it re-encodes to, or the class it is refused for.
pub fn verdict(kind: &str, text: &str, profiles: Profiles) -> Result<String, &'static str> {
    let read = profile::read_under(text, profiles, Rendering::of(kind), &SYNTAX_LIMITS)
        .map_err(|r| r.class)?;
    let bytes = round(kind, &read).map_err(|r| r.class)?;
    if profiles.canonical_bytes && bytes != text {
        return Err(profile::NON_CANONICAL_BYTES);
    }
    Ok(bytes)
}

/// The decode target's properties, for one input of any bytes:
///
/// 1. a profile only narrows: a document accepted under a claim is accepted under none, to the same
///    bytes, and one refused under a claim for a base class is refused so under none;
/// 2. under `canonical-bytes` an accepted document is its own re-encoding (the hash of the bytes is
///    the hash of the document);
/// 3. within its declared limits, the device recogniser reaches the profile reader's verdict;
/// 4. a document the base reader accepts re-encodes to bytes that read back to themselves.
pub fn decode(kind: &str, text: &str) {
    let base = verdict(kind, text, Profiles::NONE);
    for (name, claim) in CLAIMS {
        match verdict(kind, text, claim) {
            Ok(bytes) => {
                assert_eq!(
                    Ok(&bytes),
                    base.as_ref(),
                    "{kind} {name}: a profile only narrows"
                );
                if claim.canonical_bytes {
                    assert_eq!(
                        bytes, text,
                        "{kind} {name}: canonical bytes are their encoding"
                    );
                }
            }
            Err(class) => {
                if class != profile::NON_CANONICAL_BYTES && class != profile::NON_INTEGER_NUMBER {
                    assert_eq!(
                        Err(class),
                        base,
                        "{kind} {name}: a base refusal is the base's"
                    );
                }
            }
        }
    }
    // The declared limits only ever add a `limit-exceeded`: within them, the device's verdict is
    // the profile reader's at the wire's own limits.
    let device = recognise(text, Rendering::of(kind))
        .map(drop)
        .map_err(|r| r.class);
    let wide = profile::read_under(text, Profiles::BOTH, Rendering::of(kind), &SYNTAX_LIMITS)
        .map(drop)
        .map_err(|r| r.class);
    if device != Err("limit-exceeded") {
        assert_eq!(
            device, wide,
            "{kind}: the device recogniser within its declared limits"
        );
    }
    if let Ok(bytes) = base {
        if kind != "client-effect" {
            assert_eq!(
                verdict(kind, &bytes, Profiles::NONE).as_deref(),
                Ok(bytes.as_str()),
                "{kind}: an encoding reads back to itself"
            );
        }
    }
}

fn tree() -> Node {
    let leaf = |id: &str| Node {
        id: id.to_string(),
        label: Expr::Const(JVal::Str(id.to_string())),
        handlers: Vec::new(),
        children: Vec::new(),
    };
    Node {
        id: "root".to_string(),
        label: Expr::Const(JVal::Str("toy".to_string())),
        handlers: Vec::new(),
        children: vec![leaf("title"), leaf("footer")],
    }
}

/// The gate target's properties, for one input decoded as a handler: under a host permitting
/// nothing, no handler carrying an effect stage commits; and every report either encodes and reads
/// back as itself, or carries a diagnostic the toy has no form for.
pub fn gate(text: &str) {
    let Ok(value) = profile::read_under(text, Profiles::NONE, Rendering::Sorted, &SYNTAX_LIMITS)
    else {
        return;
    };
    let Ok(handler): Result<Handler<toy::Action, Relabel>, _> = decode_handler(&Toy, &value) else {
        return;
    };
    let effects = handler.stages.iter().any(|s| matches!(s, Stage::Effect(_)));
    let deny: Host<Node, Relabel> = Host::default();
    let permit: Host<Node, Relabel> = Host::default()
        .with_gate(Gate::PermitAll)
        .register("audit", |_| Ok(JVal::Str("ok".to_string())));
    for (name, host) in [("deny", &deny), ("permit", &permit)] {
        let report = run_handler(&Toy, &Toy, host, &handler, "root", &Store::new(), &tree()).0;
        if name == "deny" && effects {
            assert!(
                !report.committed,
                "a host permitting nothing committed an effect"
            );
        }
        if report
            .diagnostics
            .iter()
            .any(|d| matches!(d, HandlerDiagnostic::Bounded(_)))
        {
            continue; // the toy has no form for a Bounded diagnostic (§10.7)
        }
        let encoded = encode_outcome(&Toy, &report).expect("a report encodes");
        assert_eq!(
            decode_outcome(&Toy, &encoded).as_ref(),
            Ok(&report),
            "{name}: the outcome reads back"
        );
    }
}

/// The kind a fuzz input is read as: its first byte chooses, the rest is the document.
pub fn split(data: &[u8]) -> Option<(&'static str, &str)> {
    let (first, rest) = data.split_first()?;
    let text = core::str::from_utf8(rest).ok()?;
    Some((KINDS[*first as usize % KINDS.len()], text))
}

/// A small, deterministic generator (SplitMix64), so a recorded run can be replayed exactly.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n.max(1) as u64) as usize
    }
}

/// The tokens a mutation inserts: the syntax's own, the profiles' defects, and the wire's names.
const TOKENS: [&str; 24] = [
    " ",
    "\n",
    ",",
    ":",
    "{",
    "}",
    "[",
    "]",
    "\"",
    "\\",
    "null",
    "true",
    "1",
    "-0",
    "1.5",
    "2.0",
    "1e2",
    "1E+21",
    "9007199254740993",
    "\\u0041",
    "\"$type\":",
    "\"stages\":[]",
    "\"a\":1",
    "\u{1F600}",
];

const BYTES: &[u8; 24] = b" {}[],:\"0123456789aez.-\\";

/// One mutation of `seed`: a character replaced, a token inserted, a span deleted or duplicated,
/// the outermost object's first two members swapped, another seed spliced in, or whitespace
/// inserted. Always valid UTF-8, so every input is a text.
pub fn mutate(rng: &mut Rng, seed: &str, others: &[String]) -> String {
    let chars: Vec<char> = seed.chars().collect();
    let at = rng.below(chars.len() + 1);
    let mut out: Vec<char> = chars.clone();
    match rng.below(7) {
        0 if !chars.is_empty() => {
            let i = rng.below(chars.len());
            out[i] = char::from(BYTES[rng.below(BYTES.len())]);
        }
        1 => {
            let token = TOKENS[rng.below(TOKENS.len())];
            out.splice(at..at, token.chars());
        }
        2 if !chars.is_empty() => {
            let end = (at + 1 + rng.below(8)).min(chars.len());
            out.drain(at.min(end)..end);
        }
        3 if !chars.is_empty() => {
            let end = (at + 1 + rng.below(16)).min(chars.len());
            let span: Vec<char> = chars[at.min(end)..end].to_vec();
            out.splice(end..end, span);
        }
        4 => {
            if let Some(swapped) = swap_members(seed) {
                return swapped;
            }
        }
        5 if !others.is_empty() => {
            let other: Vec<char> = others[rng.below(others.len())].chars().collect();
            let from = rng.below(other.len() + 1);
            let to = (from + rng.below(32)).min(other.len());
            out.splice(at..at, other[from..to].iter().copied());
        }
        _ => out.insert(at, if rng.below(2) == 0 { ' ' } else { '\n' }),
    }
    out.into_iter().collect()
}

/// The outermost object with its first two members swapped, otherwise canonical.
fn swap_members(text: &str) -> Option<String> {
    let JVal::Obj(mut members) = parse(text.trim_end()).ok()? else {
        return None;
    };
    if members.len() < 2 {
        return None;
    }
    members.swap(0, 1);
    let mut out = String::from("{");
    for (i, (k, v)) in members.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&escape_string(k));
        out.push(':');
        out.push_str(&render_canonical(v));
    }
    out.push('}');
    Some(out)
}
