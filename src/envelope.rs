//! The signed effect envelope: proof-carrying data a device verifies before it loads a program
//! (the reference's `SignedEnvelope`, Phase 1744).
//!
//! A demanded document says what a program can EVER ask for. Nothing about a document vouches for
//! it, so a device handed a program and a document holds a claim, not evidence. The PAIR (the
//! content address of the program, the document's bytes) is signed, and verification is by
//! RECOMPUTATION: the verifier derives the document from the program through the same total walk,
//! compares it with the signed one, and only then checks the signature — over the preimage it just
//! RECOMPUTED, never over the bytes it was handed. What the signature adds is exactly what
//! recomputation cannot give: that a named key vouched for THIS program paired with THIS document.
//!
//! **The refusals, in the order they are checked**, the first being the answer: no key offered
//! ([`VerifyRefusal::NoKey`] — refused, never skipped, because a check that quietly degrades to
//! "the document matches" is the check an operator believes they ran and did not); a key other
//! than the signer's ([`VerifyRefusal::ForeignKey`], before anything is recomputed); a document
//! that does not describe the program ([`VerifyRefusal::EnvelopeDrift`], the excess enumerated — the
//! case verify-before-load exists for); and a signature that does not verify over the recomputed
//! pair ([`VerifyRefusal::BadSignature`]).
//!
//! **The crypto is the host's.** Verification goes through a [`ClaimVerifier`] the host supplies,
//! over a key type of the host's own; the verifier reads nothing from a key but its id. Ed25519 is
//! the reference implementation, behind the `ed25519` feature ([`ed25519`]), so the core paths stay
//! free of any cryptography and `no_std`.
//!
//! **The document is a type parameter.** The reference signs its demanded projection. This crate
//! does not yet carry that document, so the envelope is generic over [`EnvelopeDocument`]: the
//! preimage, the record and the refusals are the reference's byte for byte, and the walk that
//! produces the document is named at the call site, exactly as the reference names it there.

use crate::prelude::*;
use crate::witness::StateWitness;
use fuaran_core::json::{JVal, parse};

/// The signed record's kind, carried in the record.
pub const KIND: &str = "signed-demanded";
/// The signed record's version.
pub const VERSION: i64 = 1;
/// The content-address prefix the program wire pins.
pub const CONTENT_ADDRESS_PREFIX: &str = "sha256:";

/// A document a signed envelope carries: encoded to the exact bytes the signature covers, read
/// back as a value, and compared as values.
pub trait EnvelopeDocument: Sized + Clone + PartialEq {
    /// The document's bytes.
    fn encode(&self) -> String;
    /// The document read back, or why it is not one.
    fn decode(text: &str) -> Result<Self, String>;
    /// Everything `self` demands that `other` does not, in the document's own vocabulary.
    fn excess(&self, other: &Self) -> Self;
    /// The document demanding nothing.
    fn empty() -> Self;
}

/// The signed pair, with the signature beside it. `tree_hash` is carried so a reader can tell
/// which program the record is about without holding it; it is diagnostic, never trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedEnvelope {
    pub tree_hash: String,
    pub envelope: String,
    pub key_id: String,
    pub signature: String,
}

/// What a signing sink answers: the head it signed, under which key, and the signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attestation {
    pub head: String,
    pub key_id: String,
    pub signature: String,
}

/// The host's signer. The key never crosses it; `None` is the named unattested posture.
pub trait AttestationSink {
    fn sign(&self, head: &str) -> Option<Attestation>;
}

/// Why a sign produced no record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignRefusal {
    /// The sink declined.
    SinkDeclined,
    /// The sink answered for a head other than the preimage: a signature over something else is
    /// not a signature over this pair.
    SinkAnsweredForAnotherHead,
}

/// The host's verifier, generic in its key.
pub trait ClaimVerifier {
    type Key;
    /// The key's id — the one thing the envelope reads from a key.
    fn key_id(&self, key: &Self::Key) -> String;
    /// Whether `signature` verifies over `head`'s UTF-8 bytes under `key`.
    fn verify(&self, head: &str, signature: &str, key: &Self::Key) -> bool;
}

/// What the program demands beyond its signed document, and what the document names that the
/// program does not. `unreadable` is `Some` when the signed bytes are not a document at all: the
/// excess is then the whole recomputation and the shortfall is empty.
#[derive(Debug, Clone, PartialEq)]
pub struct EnvelopeDrift<P> {
    pub excess: P,
    pub shortfall: P,
    pub unreadable: Option<String>,
}

/// Why a signed pair did not verify.
#[derive(Debug, Clone, PartialEq)]
pub enum VerifyRefusal<P> {
    NoKey,
    ForeignKey {
        signed_by: String,
        offered: String,
    },
    EnvelopeDrift(EnvelopeDrift<P>),
    /// Both hashes are carried so a reader can tell "the program moved without moving a demand"
    /// (they differ) from "the bytes are forged" (they agree).
    BadSignature {
        carried_tree_hash: String,
        recomputed_tree_hash: String,
    },
}

/// A pair that verified: the RECOMPUTED facts, never the carried ones.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedEnvelope<P> {
    pub tree_hash: String,
    pub projection: P,
    pub key_id: String,
}

/// The string escape of the reference's demanded encoder — short forms for `\n`, `\r` and `\t`,
/// `\u00xx` for every other control character — so a preimage is the reference's byte for byte.
fn esc(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let u = c as u32 as usize;
                out.push_str("\\u00");
                out.push(HEX[u >> 4] as char);
                out.push(HEX[u & 0x0f] as char);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The content address of a program: SHA-256 over the state axis's canonical encoding.
pub fn tree_hash<W: StateWitness>(state: &W, root: &W::Node) -> String {
    format!(
        "{CONTENT_ADDRESS_PREFIX}{}",
        fuaran_core::sha256::sha256_hex(&state.canonical(root))
    )
}

fn signed_members(tree_hash: &str, envelope: &str) -> String {
    format!(
        "\"kind\":{},\"version\":{VERSION},\"treeHash\":{},\"envelope\":{}",
        esc(KIND),
        esc(tree_hash),
        esc(envelope)
    )
}

/// The canonical preimage of a pair: the string a sink signs and a verifier recomputes.
pub fn preimage(tree_hash: &str, envelope: &str) -> String {
    format!("{{{}}}", signed_members(tree_hash, envelope))
}

/// Sign a content address paired with a document.
pub fn sign_addressed<P: EnvelopeDocument>(
    sink: &dyn AttestationSink,
    address: &str,
    projection: &P,
) -> Result<SignedEnvelope, SignRefusal> {
    let envelope = projection.encode();
    let head = preimage(address, &envelope);
    match sink.sign(&head) {
        None => Err(SignRefusal::SinkDeclined),
        Some(attestation) if attestation.head != head => {
            Err(SignRefusal::SinkAnsweredForAnotherHead)
        }
        Some(attestation) => Ok(SignedEnvelope {
            tree_hash: address.to_string(),
            envelope,
            key_id: attestation.key_id,
            signature: attestation.signature,
        }),
    }
}

/// Sign a program paired with the document `project` derives from it.
pub fn sign<W: StateWitness, P: EnvelopeDocument>(
    state: &W,
    sink: &dyn AttestationSink,
    project: impl Fn(&W::Node) -> P,
    root: &W::Node,
) -> Result<SignedEnvelope, SignRefusal> {
    sign_addressed(sink, &tree_hash(state, root), &project(root))
}

fn drift_of<P: EnvelopeDocument>(recomputed: &P, signed: &str) -> Option<EnvelopeDrift<P>> {
    match P::decode(signed) {
        Ok(carried) if carried == *recomputed => None,
        Ok(carried) => Some(EnvelopeDrift {
            excess: recomputed.excess(&carried),
            shortfall: carried.excess(recomputed),
            unreadable: None,
        }),
        Err(failure) => Some(EnvelopeDrift {
            excess: recomputed.clone(),
            shortfall: P::empty(),
            unreadable: Some(failure),
        }),
    }
}

/// Verify a record signed over a content address, against the document the caller RECOMPUTED.
pub fn verify_addressed<V: ClaimVerifier, P: EnvelopeDocument>(
    crypto: &V,
    key: Option<&V::Key>,
    address: &str,
    projection: P,
    signed: &SignedEnvelope,
) -> Result<VerifiedEnvelope<P>, VerifyRefusal<P>> {
    let Some(key) = key else {
        return Err(VerifyRefusal::NoKey);
    };
    let offered = crypto.key_id(key);
    if offered != signed.key_id {
        return Err(VerifyRefusal::ForeignKey {
            signed_by: signed.key_id.clone(),
            offered,
        });
    }
    if let Some(drift) = drift_of(&projection, &signed.envelope) {
        return Err(VerifyRefusal::EnvelopeDrift(drift));
    }
    // Over the RECOMPUTED preimage: the carried hash and bytes have no say in what is checked.
    let head = preimage(address, &projection.encode());
    if crypto.verify(&head, &signed.signature, key) {
        Ok(VerifiedEnvelope {
            tree_hash: address.to_string(),
            projection,
            key_id: offered,
        })
    } else {
        Err(VerifyRefusal::BadSignature {
            carried_tree_hash: signed.tree_hash.clone(),
            recomputed_tree_hash: address.to_string(),
        })
    }
}

/// Verify a signed pair by recomputation: the program's address and its document are derived here,
/// from the program, through `project` — the walk the signer used.
pub fn verify<W: StateWitness, V: ClaimVerifier, P: EnvelopeDocument>(
    state: &W,
    crypto: &V,
    key: Option<&V::Key>,
    project: impl Fn(&W::Node) -> P,
    root: &W::Node,
    signed: &SignedEnvelope,
) -> Result<VerifiedEnvelope<P>, VerifyRefusal<P>> {
    verify_addressed(crypto, key, &tree_hash(state, root), project(root), signed)
}

/// The signed record as a self-describing document: the four signed members exactly as the
/// preimage renders them, then the key id and the signature.
pub fn encode(signed: &SignedEnvelope) -> String {
    format!(
        "{{{},\"keyId\":{},\"signature\":{}}}",
        signed_members(&signed.tree_hash, &signed.envelope),
        esc(&signed.key_id),
        esc(&signed.signature)
    )
}

/// Why a signed record did not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordDefect {
    Malformed,
    UnknownKind,
    UnknownVersion,
    MissingMember,
    WrongType,
    UndeclaredMember,
}

/// A record refusal: the defect, the member it is about, and a sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordFailure {
    pub defect: RecordDefect,
    pub member: String,
    pub detail: String,
}

const DECLARED: [&str; 6] = [
    "kind",
    "version",
    "treeHash",
    "envelope",
    "keyId",
    "signature",
];

fn fail<T>(defect: RecordDefect, member: &str, detail: &str) -> Result<T, RecordFailure> {
    Err(RecordFailure {
        defect,
        member: member.to_string(),
        detail: detail.to_string(),
    })
}

fn string_member<'v>(root: &'v JVal, member: &str) -> Result<&'v str, RecordFailure> {
    match root.field(member) {
        None => fail(
            RecordDefect::MissingMember,
            member,
            "a required member is absent",
        ),
        Some(JVal::Str(s)) => Ok(s),
        Some(_) => fail(
            RecordDefect::WrongType,
            member,
            "the member is not a string",
        ),
    }
}

/// Read a signed record back: one version, every undeclared member refused, `kind` and `version`
/// answered FIRST. The document inside is not read here — [`verify`] reads it, and reports an
/// unreadable one as drift rather than refusing the record.
pub fn decode(json: &str) -> Result<SignedEnvelope, RecordFailure> {
    let root = match parse(json) {
        Ok(root @ JVal::Obj(_)) => root,
        Ok(_) => return fail(RecordDefect::Malformed, "", "the record is not an object"),
        Err(_) => return fail(RecordDefect::Malformed, "", "the record is not JSON"),
    };
    if string_member(&root, "kind")? != KIND {
        return fail(
            RecordDefect::UnknownKind,
            "kind",
            "this reader reads 'signed-demanded' documents",
        );
    }
    match root.field("version") {
        None => {
            return fail(
                RecordDefect::MissingMember,
                "version",
                "a required member is absent",
            );
        }
        Some(JVal::Num(n)) if *n == VERSION as f64 => {}
        Some(JVal::Num(n)) if (*n as i64) as f64 == *n => {
            return fail(
                RecordDefect::UnknownVersion,
                "version",
                "this reader reads version 1",
            );
        }
        Some(_) => {
            return fail(
                RecordDefect::WrongType,
                "version",
                "the member is not an integer",
            );
        }
    }
    let JVal::Obj(members) = &root else {
        return fail(RecordDefect::Malformed, "", "the record is not an object");
    };
    if let Some((key, _)) = members.iter().find(|(_, v)| matches!(v, JVal::Null)) {
        return fail(
            RecordDefect::WrongType,
            key,
            "this document declares no nullable member",
        );
    }
    if let Some((key, _)) = members
        .iter()
        .find(|(k, _)| !DECLARED.contains(&k.as_str()))
    {
        return fail(
            RecordDefect::UndeclaredMember,
            key,
            "the member is not declared",
        );
    }
    let tree_hash = string_member(&root, "treeHash")?;
    if !crate::wire::is_content_address(tree_hash) {
        return fail(
            RecordDefect::WrongType,
            "treeHash",
            "member 'treeHash' is not a 'sha256:' content address",
        );
    }
    Ok(SignedEnvelope {
        tree_hash: tree_hash.to_string(),
        envelope: string_member(&root, "envelope")?.to_string(),
        key_id: string_member(&root, "keyId")?.to_string(),
        signature: string_member(&root, "signature")?.to_string(),
    })
}

/// Standard base64 (RFC 4648 §4, padded) to bytes, or `None` on any other spelling: one spelling
/// per signature, so two strings never verify as the same one.
pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.len() % 4 != 0 {
        return None;
    }
    let value = |c: u8| -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some(u32::from(c - b'A')),
            b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    let chunks = bytes.len() / 4;
    for (i, chunk) in bytes.chunks(4).enumerate() {
        let last = i + 1 == chunks;
        let pad = chunk.iter().rev().take_while(|&&c| c == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return None;
        }
        let mut word = 0u32;
        for &c in &chunk[..4 - pad] {
            word = (word << 6) | value(c)?;
        }
        word <<= 6 * pad as u32;
        // The bits a padded quantum leaves over must be zero, or two spellings decode alike.
        if (pad == 1 && word & 0xff != 0) || (pad == 2 && word & 0xffff != 0) {
            return None;
        }
        let decoded = [(word >> 16) as u8, (word >> 8) as u8, word as u8];
        out.extend_from_slice(&decoded[..3 - pad]);
    }
    Some(out)
}

/// Bytes to standard base64, padded.
pub fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let word = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, &b)| acc | (u32::from(b) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[((word >> (18 - 6 * i)) & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Ed25519 as the reference [`ClaimVerifier`] and [`AttestationSink`]: a signature is the 64-byte
/// Ed25519 signature over the head's UTF-8 bytes, carried as standard padded base64, and verified
/// STRICTLY (no malleable or small-order forms).
#[cfg(feature = "ed25519")]
pub mod ed25519 {
    use super::{Attestation, AttestationSink, ClaimVerifier, base64_decode, base64_encode};
    use crate::prelude::*;
    use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

    /// A public key with the id the signer named it by.
    #[derive(Debug, Clone)]
    pub struct PublicKey {
        pub id: String,
        pub key: VerifyingKey,
    }

    /// The verifier.
    #[derive(Debug, Clone, Copy, Default)]
    pub struct Ed25519Verifier;

    impl ClaimVerifier for Ed25519Verifier {
        type Key = PublicKey;

        fn key_id(&self, key: &PublicKey) -> String {
            key.id.clone()
        }

        fn verify(&self, head: &str, signature: &str, key: &PublicKey) -> bool {
            let Some(bytes) = base64_decode(signature) else {
                return false;
            };
            let Ok(bytes) = <[u8; 64]>::try_from(bytes.as_slice()) else {
                return false;
            };
            key.key
                .verify_strict(head.as_bytes(), &Signature::from_bytes(&bytes))
                .is_ok()
        }
    }

    /// A signer over a key the host holds.
    pub struct Ed25519Signer {
        pub id: String,
        pub key: SigningKey,
    }

    impl Ed25519Signer {
        /// The public half, under the same id.
        pub fn public_key(&self) -> PublicKey {
            PublicKey {
                id: self.id.clone(),
                key: self.key.verifying_key(),
            }
        }
    }

    impl AttestationSink for Ed25519Signer {
        fn sign(&self, head: &str) -> Option<Attestation> {
            Some(Attestation {
                head: head.to_string(),
                key_id: self.id.clone(),
                signature: base64_encode(&self.key.sign(head.as_bytes()).to_bytes()),
            })
        }
    }
}
