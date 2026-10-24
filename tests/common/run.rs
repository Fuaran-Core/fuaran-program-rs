//! The toy subject's run (§10.7): which vectors a host at the toy subject reads, and one document's
//! decode and re-encode through the codec, under whichever syntax reader the leg names.

use super::toy::{Toy, decode_effect, encode_effect};
use super::{array, str_field};
use fuaran_core::json::{JVal, render_canonical};
use fuaran_program::wire::{
    QueryPosture, Refusal, decode_handler, decode_invocation, decode_logic_tree_ref,
    decode_outcome, decode_server_effect, encode_handler, encode_invocation, encode_logic_tree_ref,
    encode_outcome, encode_server_effect, replay,
};

/// Decode and re-encode one document at the toy subject, returning its canonical bytes and, for a
/// handler, its derived replay classification. `read` is the syntax layer: the base reader, or a
/// host's reader under its profiles and declared limits.
pub fn round(
    document: &str,
    text: &str,
    posture: QueryPosture,
    read: impl Fn(&str) -> Result<JVal, Refusal>,
) -> Result<(String, Option<JVal>), Refusal> {
    // The client-effect family is the one envelope exception: it is read under the same syntax
    // layer and limits, and written as emitted.
    let value = read(text)?;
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

/// The query posture a vector names (§7.4).
pub fn posture(vector: &JVal) -> QueryPosture {
    match str_field(vector, "queryEvaluator") {
        None | Some("pure-read") => QueryPosture::PureRead,
        Some("reaching") => QueryPosture::Reaching,
        Some(other) => panic!("a vector names query posture '{other}', which §7.4 does not"),
    }
}

/// The vectors a host at the toy subject runs (§10.7's run-count table).
pub fn selected(manifest: &JVal) -> Vec<JVal> {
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
