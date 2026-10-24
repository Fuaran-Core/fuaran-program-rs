//! The signed effect envelope, verified by recomputation (the reference's `SignedEnvelope`): the
//! preimage byte for byte, the four refusals in their order, the record's codec, and Ed25519 as the
//! reference verifier behind the `ed25519` feature.

mod common;

use common::toy::{Expr, Node, Toy, render_node};
use fuaran_core::json::{JVal, parse};
use fuaran_core::sha256::sha256_hex;
use fuaran_program::envelope::{
    self, Attestation, AttestationSink, ClaimVerifier, EnvelopeDocument, RecordDefect, SignRefusal,
    SignedEnvelope, VerifyRefusal, base64_decode, base64_encode, preimage, tree_hash,
};

/// A test document: the capabilities a program claims, and a free-text note whose newline
/// exercises the preimage's short escapes.
#[derive(Debug, Clone, PartialEq)]
struct Claims {
    capabilities: Vec<String>,
    note: String,
}

impl EnvelopeDocument for Claims {
    fn encode(&self) -> String {
        let caps: Vec<JVal> = self
            .capabilities
            .iter()
            .map(|c| JVal::Str(c.clone()))
            .collect();
        fuaran_core::json::render_canonical(&JVal::Obj(vec![
            ("capabilities".to_string(), JVal::Arr(caps)),
            ("note".to_string(), JVal::Str(self.note.clone())),
        ]))
    }

    fn decode(text: &str) -> Result<Self, String> {
        let value = parse(text).map_err(|_| "not JSON".to_string())?;
        let capabilities = match value.field("capabilities") {
            Some(JVal::Arr(items)) => items
                .iter()
                .map(|i| match i {
                    JVal::Str(s) => Ok(s.clone()),
                    _ => Err("not a capability".to_string()),
                })
                .collect::<Result<Vec<_>, _>>()?,
            _ => return Err("no capabilities".to_string()),
        };
        let note = match value.field("note") {
            Some(JVal::Str(s)) => s.clone(),
            _ => return Err("no note".to_string()),
        };
        Ok(Claims { capabilities, note })
    }

    fn excess(&self, other: &Self) -> Self {
        Claims {
            capabilities: self
                .capabilities
                .iter()
                .filter(|c| !other.capabilities.contains(c))
                .cloned()
                .collect(),
            note: String::new(),
        }
    }

    fn empty() -> Self {
        Claims {
            capabilities: Vec::new(),
            note: String::new(),
        }
    }
}

/// A keyed-digest "signature", for the mechanism without the crypto: SHA-256 of the secret and the
/// head. Not a signature scheme; a stand-in a test can forge on purpose.
struct Keyed;

#[derive(Debug, Clone)]
struct Key {
    id: String,
    secret: String,
}

impl ClaimVerifier for Keyed {
    type Key = Key;
    fn key_id(&self, key: &Key) -> String {
        key.id.clone()
    }
    fn verify(&self, head: &str, signature: &str, key: &Key) -> bool {
        sha256_hex(&format!("{}{head}", key.secret)) == signature
    }
}

impl AttestationSink for Key {
    fn sign(&self, head: &str) -> Option<Attestation> {
        Some(Attestation {
            head: head.to_string(),
            key_id: self.id.clone(),
            signature: sha256_hex(&format!("{}{head}", self.secret)),
        })
    }
}

fn key(id: &str) -> Key {
    Key {
        id: id.to_string(),
        secret: format!("secret-of-{id}"),
    }
}

fn program(label: &str) -> Node {
    Node {
        id: "root".to_string(),
        label: Expr::Const(JVal::Str(label.to_string())),
        handlers: Vec::new(),
        children: Vec::new(),
    }
}

fn claims(capabilities: &[&str]) -> Claims {
    Claims {
        capabilities: capabilities.iter().map(|c| c.to_string()).collect(),
        note: "line one\nline two\t\"quoted\"".to_string(),
    }
}

fn walk(_: &Node) -> Claims {
    claims(&["host:heat"])
}

fn signed() -> SignedEnvelope {
    envelope::sign(&Toy, &key("k1"), walk, &program("p")).expect("signs")
}

#[test]
fn the_preimage_is_the_references_bytes() {
    let hash = format!("sha256:{}", "0".repeat(64));
    assert_eq!(
        preimage(&hash, "{\"a\":\"b\\nc\"}\n\u{1}"),
        format!(
            "{{\"kind\":\"signed-demanded\",\"version\":1,\"treeHash\":\"{hash}\",\"envelope\":\"{{\\\"a\\\":\\\"b\\\\nc\\\"}}\\n\\u0001\"}}"
        )
    );
    assert_eq!(
        tree_hash(&Toy, &program("p")),
        format!("sha256:{}", sha256_hex(&render_node(&program("p"))))
    );
}

#[test]
fn a_signed_pair_verifies_against_its_recomputation() {
    let record = signed();
    let verified = envelope::verify(&Toy, &Keyed, Some(&key("k1")), walk, &program("p"), &record)
        .expect("verifies");
    assert_eq!(verified.projection, walk(&program("p")));
    assert_eq!(verified.tree_hash, tree_hash(&Toy, &program("p")));
    assert_eq!(verified.key_id, "k1");
}

#[test]
fn no_key_is_refused_never_skipped() {
    let refused =
        envelope::verify::<_, Keyed, _>(&Toy, &Keyed, None, walk, &program("p"), &signed());
    assert_eq!(refused, Err(VerifyRefusal::NoKey));
}

#[test]
fn a_foreign_key_is_refused_before_anything_is_recomputed() {
    let mut record = signed();
    record.envelope = "not a document".to_string();
    assert_eq!(
        envelope::verify(&Toy, &Keyed, Some(&key("k2")), walk, &program("p"), &record),
        Err(VerifyRefusal::ForeignKey {
            signed_by: "k1".to_string(),
            offered: "k2".to_string()
        })
    );
}

#[test]
fn a_program_whose_demands_exceed_its_envelope_is_drift_with_the_excess_enumerated() {
    let grown = |_: &Node| claims(&["host:heat", "host:door"]);
    match envelope::verify(
        &Toy,
        &Keyed,
        Some(&key("k1")),
        grown,
        &program("p"),
        &signed(),
    ) {
        Err(VerifyRefusal::EnvelopeDrift(drift)) => {
            assert_eq!(drift.excess.capabilities, vec!["host:door".to_string()]);
            assert!(drift.shortfall.capabilities.is_empty());
            assert_eq!(drift.unreadable, None);
        }
        other => panic!("expected drift, got {other:?}"),
    }
}

#[test]
fn unreadable_signed_bytes_are_drift_with_the_whole_recomputation_in_excess() {
    let mut record = signed();
    record.envelope = "{".to_string();
    match envelope::verify(&Toy, &Keyed, Some(&key("k1")), walk, &program("p"), &record) {
        Err(VerifyRefusal::EnvelopeDrift(drift)) => {
            assert_eq!(drift.excess, walk(&program("p")));
            assert_eq!(drift.shortfall, Claims::empty());
            assert!(drift.unreadable.is_some());
        }
        other => panic!("expected drift, got {other:?}"),
    }
}

#[test]
fn a_moved_program_and_a_forged_signature_are_told_apart() {
    let record = signed();
    // The program moved without moving a demand: the hashes differ.
    match envelope::verify(&Toy, &Keyed, Some(&key("k1")), walk, &program("q"), &record) {
        Err(VerifyRefusal::BadSignature {
            carried_tree_hash,
            recomputed_tree_hash,
        }) => assert_ne!(carried_tree_hash, recomputed_tree_hash),
        other => panic!("expected a bad signature, got {other:?}"),
    }
    // The bytes are forged: the hashes agree.
    let mut forged = record.clone();
    forged.signature = sha256_hex("anything");
    match envelope::verify(&Toy, &Keyed, Some(&key("k1")), walk, &program("p"), &forged) {
        Err(VerifyRefusal::BadSignature {
            carried_tree_hash,
            recomputed_tree_hash,
        }) => assert_eq!(carried_tree_hash, recomputed_tree_hash),
        other => panic!("expected a bad signature, got {other:?}"),
    }
}

struct Declining;
impl AttestationSink for Declining {
    fn sign(&self, _: &str) -> Option<Attestation> {
        None
    }
}

struct Elsewhere;
impl AttestationSink for Elsewhere {
    fn sign(&self, _: &str) -> Option<Attestation> {
        Some(Attestation {
            head: "something else".to_string(),
            key_id: "k".to_string(),
            signature: "s".to_string(),
        })
    }
}

#[test]
fn a_sink_that_declines_or_answers_for_another_head_produces_no_record() {
    assert_eq!(
        envelope::sign(&Toy, &Declining, walk, &program("p")),
        Err(SignRefusal::SinkDeclined)
    );
    assert_eq!(
        envelope::sign(&Toy, &Elsewhere, walk, &program("p")),
        Err(SignRefusal::SinkAnsweredForAnotherHead)
    );
}

#[test]
fn the_record_round_trips_and_its_reader_is_strict() {
    let record = signed();
    let text = envelope::encode(&record);
    let head = preimage(&record.tree_hash, &record.envelope);
    assert!(
        text.starts_with(&head[..head.len() - 1]),
        "the record carries the signed members exactly as the preimage renders them"
    );
    assert_eq!(envelope::decode(&text), Ok(record.clone()));
    let with = |from: &str, to: &str| envelope::decode(&text.replacen(from, to, 1));
    let defect = |r: Result<SignedEnvelope, envelope::RecordFailure>| r.map_err(|f| f.defect);
    assert_eq!(
        defect(with("signed-demanded", "something-else")),
        Err(RecordDefect::UnknownKind)
    );
    assert_eq!(
        defect(with("\"version\":1", "\"version\":2")),
        Err(RecordDefect::UnknownVersion)
    );
    assert_eq!(
        defect(with("{\"kind\"", "{\"extra\":\"x\",\"kind\"")),
        Err(RecordDefect::UndeclaredMember)
    );
    assert_eq!(
        defect(with("\"keyId\":\"k1\"", "\"keyId\":null")),
        Err(RecordDefect::WrongType)
    );
    assert_eq!(
        defect(with("\"treeHash\":\"sha256:", "\"treeHash\":\"md5:")),
        Err(RecordDefect::WrongType)
    );
    assert_eq!(
        defect(with(",\"signature\"", ",\"sig\"")),
        Err(RecordDefect::UndeclaredMember)
    );
    assert_eq!(defect(envelope::decode("[]")), Err(RecordDefect::Malformed));
}

#[test]
fn base64_has_one_spelling() {
    for len in 0..8 {
        let bytes: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
        assert_eq!(base64_decode(&base64_encode(&bytes)), Some(bytes));
    }
    assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    assert_eq!(base64_encode(b"fo"), "Zm8=");
    for bad in [
        "Zg=",
        "Zh==",
        "Zm9=",
        "Zg==Zg==",
        "Zm9v YmFy",
        "Zm9v-mFy",
        "Z===",
    ] {
        assert_eq!(base64_decode(bad), None, "{bad:?}");
    }
}

#[cfg(feature = "ed25519")]
mod ed25519 {
    use super::*;
    use ed25519_dalek::SigningKey;
    use fuaran_program::envelope::ed25519::{Ed25519Signer, Ed25519Verifier};

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
            .collect()
    }

    fn signer() -> Ed25519Signer {
        // RFC 8032 §7.1, TEST 1.
        let secret: [u8; 32] =
            hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .try_into()
                .expect("32 bytes");
        Ed25519Signer {
            id: "device-key".to_string(),
            key: SigningKey::from_bytes(&secret),
        }
    }

    #[test]
    fn the_reference_signer_reproduces_rfc_8032_test_1() {
        let s = signer();
        assert_eq!(
            s.public_key().key.to_bytes().to_vec(),
            hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        );
        let attestation = s.sign("").expect("signs");
        assert_eq!(
            base64_decode(&attestation.signature),
            Some(hex(
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
            ))
        );
        assert!(Ed25519Verifier.verify("", &attestation.signature, &s.public_key()));
        assert!(!Ed25519Verifier.verify("x", &attestation.signature, &s.public_key()));
    }

    #[test]
    fn an_ed25519_signed_envelope_verifies_and_a_tampered_one_does_not() {
        let s = signer();
        let record = envelope::sign(&Toy, &s, walk, &program("p")).expect("signs");
        let public = s.public_key();
        assert!(
            envelope::verify(
                &Toy,
                &Ed25519Verifier,
                Some(&public),
                walk,
                &program("p"),
                &record
            )
            .is_ok()
        );
        let mut tampered = record.clone();
        let mut sig = base64_decode(&tampered.signature).expect("base64");
        sig[0] ^= 1;
        tampered.signature = base64_encode(&sig);
        assert!(matches!(
            envelope::verify(
                &Toy,
                &Ed25519Verifier,
                Some(&public),
                walk,
                &program("p"),
                &tampered
            ),
            Err(VerifyRefusal::BadSignature { .. })
        ));
        tampered.signature = "not base64".to_string();
        assert!(matches!(
            envelope::verify(
                &Toy,
                &Ed25519Verifier,
                Some(&public),
                walk,
                &program("p"),
                &tampered
            ),
            Err(VerifyRefusal::BadSignature { .. })
        ));
        assert!(matches!(
            envelope::verify(
                &Toy,
                &Ed25519Verifier,
                Some(&public),
                walk,
                &program("q"),
                &record
            ),
            Err(VerifyRefusal::BadSignature { .. })
        ));
    }
}
