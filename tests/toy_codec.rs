//! The codec families at the toy subject (program wire §10.7), and the vocabulary-free documents
//! as they stand: every vector carrying `"subject": "toy"`, and every vector carrying no subject
//! whose `document` is on `vocabularyFreeDocuments`.
//!
//! A `round-trip` vector decodes, re-encodes and is byte-identical; a handler vector's
//! `replaySafety` and `replayReasons` are RECOMPUTED from the decoded document under the posture the
//! vector names, never read off the manifest; a `reject` vector is refused for the class the
//! manifest names, and for the limit where it names one. The run count equals the count the manifest
//! enumerates for this subject, and a mutated vector goes red.

mod common;

use common::toy::{Toy, decode_effect, encode_effect};
use common::{array, manifest, read_fixture, sha256_hex, str_field};
use fuaran_core::json::{JVal, render_canonical};
use fuaran_program::wire::{
    QueryPosture, Refusal, decode_handler, decode_invocation, decode_logic_tree_ref,
    decode_outcome, decode_server_effect, encode_handler, encode_invocation, encode_logic_tree_ref,
    encode_outcome, encode_server_effect, read_document, replay,
};

/// Decode and re-encode one document at the toy subject, returning its canonical bytes and, for a
/// handler, its derived replay classification.
fn round(
    document: &str,
    text: &str,
    posture: QueryPosture,
) -> Result<(String, Option<JVal>), Refusal> {
    // The client-effect family is the one envelope exception: it is read under the same syntax
    // layer and limits, and written as emitted.
    let value = read_document(text)?;
    Ok(match document {
        "handler" => {
            let handler = decode_handler(&Toy, &value)?;
            let (safety, reasons) = replay(&Toy, &handler, posture);
            let derived = JVal::Obj(vec![
                (
                    "replaySafety".to_string(),
                    JVal::Str(safety.as_str().to_string()),
                ),
                (
                    "replayReasons".to_string(),
                    JVal::Arr(
                        reasons
                            .iter()
                            .map(|(stage, defect)| {
                                JVal::Obj(vec![
                                    ("defect".to_string(), JVal::Str(defect.to_string())),
                                    ("stage".to_string(), JVal::Num(*stage as f64)),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ]);
            (
                render_canonical(&encode_handler(&Toy, &handler)),
                Some(derived),
            )
        }
        "server-effect" => (
            render_canonical(&encode_server_effect(
                &Toy,
                &decode_server_effect(&Toy, &value)?,
            )),
            None,
        ),
        "client-effect" => (encode_effect(&decode_effect(&value)?), None),
        "outcome" => (
            render_canonical(&encode_outcome(&Toy, &decode_outcome(&Toy, &value)?)?),
            None,
        ),
        "invocation" => (
            render_canonical(&encode_invocation(&decode_invocation(&value)?)),
            None,
        ),
        "logic-tree-ref" => (
            render_canonical(&encode_logic_tree_ref(&decode_logic_tree_ref(&value)?)),
            None,
        ),
        other => panic!("a vector names document '{other}', which this harness does not read"),
    })
}

fn posture(vector: &JVal) -> QueryPosture {
    match str_field(vector, "queryEvaluator") {
        None | Some("pure-read") => QueryPosture::PureRead,
        Some("reaching") => QueryPosture::Reaching,
        Some(other) => panic!("a vector names query posture '{other}', which §7.4 does not"),
    }
}

/// The vectors a host at the toy subject runs (§10.7's run-count table).
fn selected(manifest: &JVal) -> Vec<JVal> {
    let free: Vec<&str> = array(manifest, "vocabularyFreeDocuments")
        .iter()
        .filter_map(|d| {
            if let JVal::Str(s) = d {
                Some(s.as_str())
            } else {
                None
            }
        })
        .collect();
    array(manifest, "vectors")
        .iter()
        .filter(|v| match str_field(v, "subject") {
            Some("toy") => true,
            Some(other) => {
                panic!("a vector names subject '{other}'; the member is closed at 'toy'")
            }
            None => str_field(v, "document").is_some_and(|d| free.contains(&d)),
        })
        .cloned()
        .collect()
}

/// One vector's verdict: `None` on a pass, the failure otherwise.
fn check(vector: &JVal, text: &str) -> Option<String> {
    let id = str_field(vector, "id").unwrap_or("?");
    let document = str_field(vector, "document").unwrap_or("?");
    let result = round(document, text, posture(vector));
    match str_field(vector, "kind") {
        Some("round-trip") => match result {
            Err(r) => Some(format!("{id}: refused as {} ({})", r.class, r.detail)),
            Ok((bytes, _)) if bytes != text => {
                Some(format!("{id}: re-encodes differently\n  {text}\n  {bytes}"))
            }
            Ok((_, Some(derived))) => {
                let want = str_field(vector, "replaySafety").map(str::to_string);
                let got = str_field(&derived, "replaySafety").map(str::to_string);
                let want_reasons = vector.field("replayReasons").map(render_canonical);
                let got_reasons = derived.field("replayReasons").map(render_canonical);
                if want != got || want_reasons != got_reasons {
                    Some(format!(
                        "{id}: derives {got:?} {got_reasons:?}, the manifest records {want:?} {want_reasons:?}"
                    ))
                } else {
                    None
                }
            }
            Ok(_) => None,
        },
        Some("reject") => {
            let class = str_field(vector, "reject").unwrap_or("?");
            match result {
                Ok(_) => Some(format!(
                    "{id}: accepted, and the manifest refuses it as {class}"
                )),
                Err(r) if r.class != class => Some(format!(
                    "{id}: refused as {}, and the manifest names {class} ({})",
                    r.class, r.detail
                )),
                Err(r) => match str_field(vector, "limit") {
                    Some(limit) if r.limit != Some(limit) => Some(format!(
                        "{id}: refused at limit {:?}, and the manifest names {limit}",
                        r.limit
                    )),
                    _ => None,
                },
            }
        }
        other => Some(format!(
            "{id}: kind {other:?} is not one this harness reads"
        )),
    }
}

#[test]
fn the_codec_certifies_at_the_toy_subject() {
    let manifest = manifest();
    let vectors = selected(&manifest);
    let mut failures = Vec::new();
    let mut ran = 0;
    for vector in &vectors {
        let file = str_field(vector, "file").expect("a vector names its file");
        let text = read_fixture(file);
        if Some(sha256_hex(&text).as_str()) != str_field(vector, "sha256") {
            failures.push(format!("{file}: its digest is not the manifest's"));
            continue;
        }
        ran += 1;
        if let Some(f) = check(vector, &text) {
            failures.push(f);
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert_eq!(
        ran,
        vectors.len(),
        "ran every vector the manifest enumerates for the subject"
    );
    for family in [
        "toy-handler",
        "toy-server-effect",
        "toy-client-effect",
        "toy-outcome",
    ] {
        assert!(
            vectors
                .iter()
                .any(|v| str_field(v, "family") == Some(family)),
            "the corpus still carries the {family} family"
        );
    }
}

/// A mutated round-trip vector goes red, and so does a reject vector read as acceptable.
#[test]
fn a_mutated_vector_goes_red() {
    let manifest = manifest();
    let vectors = selected(&manifest);
    let round_trip = vectors
        .iter()
        .find(|v| str_field(v, "id") == Some("toy-handler/read-compute-write"))
        .expect("the vector");
    let text = read_fixture(str_field(round_trip, "file").unwrap());
    assert!(check(round_trip, &text).is_none());
    // The derived values must move with the form: a literal write made bound is `non-literal-write`.
    let bound = text.replacen(
        "\"value\":\"loaded\"",
        "\"from\":{\"$type\":\"Read\",\"key\":\"x\"}",
        1,
    );
    assert_ne!(
        bound, text,
        "the vector still carries the literal write this probe binds"
    );
    assert!(
        check(round_trip, &bound).is_some(),
        "a bound write changes the derived values"
    );
    let unsorted = text.replacen("{\"$type\":\"Handler\",\"name\"", "{\"name\"", 1);
    assert!(
        check(round_trip, &unsorted).is_some(),
        "a vector that lost a member goes red"
    );

    let reject = vectors
        .iter()
        .find(|v| str_field(v, "id") == Some("toy-handler/reject-result-target"))
        .expect("the vector");
    let text = read_fixture(str_field(reject, "file").unwrap());
    let accepted = text.replace("\"targeted\":true", "\"targeted\":false");
    assert!(
        check(reject, &accepted).is_some(),
        "a reject vector that decodes goes red"
    );
}
