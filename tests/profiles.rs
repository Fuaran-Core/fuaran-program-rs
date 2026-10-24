//! The conformance profiles (program wire §10.8), certified in their own leg, and the device
//! build's declared limits.
//!
//! The claim is the adoption entry's: this host claims `canonical-bytes` and `integer-only`, and its
//! device build declares the limits `declaredLimits` records. The leg asserts, every item driven by
//! the manifest's `profiles`, `profileVectors` and adoption entry:
//!
//! 1. the entry claims exactly the profiles and limits the crate's device build declares;
//! 2. every profile vector is ACCEPTED by the base reader, so it discriminates the profile rather
//!    than restating a base refusal, is refused under its profile for the profile's class, under
//!    each claim including it, and is accepted under the other profile alone;
//! 3. every base vector of the toy run reads under both profiles exactly as it reads under none,
//!    except the vectors a profile lists as `outside`, and each list is exactly the set this reader
//!    computes;
//! 4. under the declared limits, every vector of the run within them reads as under both profiles,
//!    and every other is refused `limit-exceeded` naming a declared limit, and is counted and named;
//! 5. the leg goes red: a profile vector restored to canonical bytes, or rid of its fraction, is
//!    accepted, and the certification refuses it.

mod common;

use common::run::{posture, round, selected};
use common::{array, manifest, read_fixture, sha256_hex, str_field};
use fuaran_core::json::{JVal, JsonLimits, parse, render_canonical};
use fuaran_program::device::{DEVICE_DEPTH, DEVICE_DOCUMENT_BYTES, DEVICE_LIMITS, DEVICE_PROFILES};
use fuaran_program::profile::{self, Profiles, Rendering};
use fuaran_program::wire::{Refusal, SYNTAX_LIMITS, read_document};

/// A vector's verdict under a reader: the bytes it re-encodes to, or the class it is refused for.
type Verdict = Result<String, String>;

fn base(document: &str, text: &str, vector: &JVal) -> Verdict {
    round(document, text, posture(vector), read_document)
        .map(|(bytes, _)| bytes)
        .map_err(|r| r.class.to_string())
}

/// The profile reader at `limits`: the base read, then the profiles, then the family reader (§10.8's
/// order). Under `canonical-bytes` the family's re-encoding must also be the bytes received, as it
/// is for every round-trip vector.
fn under(
    profiles: Profiles,
    limits: &JsonLimits,
    document: &str,
    text: &str,
    vector: &JVal,
) -> Result<String, Refusal> {
    let rendering = Rendering::of(document);
    let read = |t: &str| profile::read_under(t, profiles, rendering, limits);
    let (bytes, _) = round(document, text, posture(vector), read)?;
    if profiles.canonical_bytes && bytes != text {
        return Err(Refusal::new(
            profile::NON_CANONICAL_BYTES,
            "the family re-encodes the document to other bytes",
        ));
    }
    Ok(bytes)
}

fn verdict(r: Result<String, Refusal>) -> Verdict {
    r.map_err(|r| r.class.to_string())
}

fn strings(v: &JVal, name: &str) -> Vec<String> {
    array(v, name)
        .iter()
        .map(|s| match s {
            JVal::Str(s) => s.clone(),
            other => panic!("{name} carries a non-string {other:?}"),
        })
        .collect()
}

fn adoption(manifest: &JVal) -> JVal {
    manifest
        .field("adoption")
        .and_then(|a| a.field("fuaran-program-rs"))
        .cloned()
        .expect("the manifest carries this host's adoption entry")
}

/// The profiles the adoption entry claims, as one claim.
fn claimed(manifest: &JVal) -> Profiles {
    strings(&adoption(manifest), "profiles")
        .iter()
        .map(|n| Profiles::named(n).unwrap_or_else(|| panic!("§10.8 declares no profile {n}")))
        .fold(Profiles::NONE, Profiles::with)
}

/// The profile vectors: `(vector, its bytes)`.
fn profile_vectors(manifest: &JVal) -> Vec<(JVal, String)> {
    array(manifest, "profileVectors")
        .iter()
        .map(|v| {
            let text = read_fixture(str_field(v, "file").expect("a profile vector names its file"));
            (v.clone(), text)
        })
        .collect()
}

/// One profile vector's certification: green only when the base reader accepts it and the
/// profile, alone, refuses it for the manifest's class. A pure function, so its ability to go red
/// is shown.
fn certify(vector: &JVal, text: &str) -> Result<(), String> {
    let document = str_field(vector, "document").unwrap_or("?");
    let name = str_field(vector, "profile").unwrap_or("?");
    let class = str_field(vector, "reject").unwrap_or("?");
    let alone = Profiles::named(name).ok_or_else(|| format!("no profile {name}"))?;
    if let Err(c) = base(document, text, vector) {
        return Err(format!(
            "the base reader refuses it ({c}), so it does not discriminate the profile"
        ));
    }
    match under(alone, &SYNTAX_LIMITS, document, text, vector) {
        Ok(_) => Err(format!(
            "accepted under {name}; it must be refused for {class}"
        )),
        Err(r) if r.class != class => Err(format!(
            "refused for {}, and the manifest names {class}",
            r.class
        )),
        Err(_) => Ok(()),
    }
}

#[test]
fn the_claim_is_the_device_builds() {
    let manifest = manifest();
    assert_eq!(
        claimed(&manifest),
        DEVICE_PROFILES,
        "the adoption entry claims the profiles the device build declares"
    );
    let declared = adoption(&manifest)
        .field("declaredLimits")
        .cloned()
        .expect("the entry records its declared limits");
    assert_eq!(
        render_canonical(&declared),
        format!("{{\"depth\":{DEVICE_DEPTH},\"documentBytes\":{DEVICE_DOCUMENT_BYTES}}}"),
        "the recorded limits are src/device.rs's"
    );
    // The two profile classes are the manifest's, distinct, and no base vector is refused for one.
    let profiles = manifest
        .field("profiles")
        .expect("the manifest declares profiles");
    for (name, class) in [
        ("canonical-bytes", profile::NON_CANONICAL_BYTES),
        ("integer-only", profile::NON_INTEGER_NUMBER),
    ] {
        assert_eq!(
            profiles.field(name).and_then(|p| str_field(p, "reject")),
            Some(class),
            "{name} refuses for {class}"
        );
        assert!(
            !array(&manifest, "vectors")
                .iter()
                .any(|v| str_field(v, "reject") == Some(class)),
            "no base vector is refused for {class}"
        );
    }
}

#[test]
fn every_profile_vector_is_certified() {
    let manifest = manifest();
    let claim = claimed(&manifest);
    let vectors = profile_vectors(&manifest);
    let mut ran = 0;
    for (v, text) in &vectors {
        let id = str_field(v, "id").unwrap_or("?");
        let document = str_field(v, "document").unwrap_or("?");
        assert_eq!(
            str_field(v, "subject"),
            Some("toy"),
            "{id} sits at the toy subject"
        );
        assert_eq!(
            Some(sha256_hex(text).as_str()),
            str_field(v, "sha256"),
            "{id} hashes to its manifest digest"
        );
        if let Err(why) = certify(v, text) {
            panic!("{id}: {why}");
        }
        // Under the whole claim it is refused for its own class, and under the other profile alone
        // it is accepted: each vector carries one profile's defect and no other.
        let class = str_field(v, "reject").unwrap();
        match under(claim, &SYNTAX_LIMITS, document, text, v) {
            Ok(_) => panic!("{id} was accepted under both profiles"),
            Err(r) => assert_eq!(r.class, class, "{id} under both profiles"),
        }
        let name = str_field(v, "profile").unwrap();
        for other in ["canonical-bytes", "integer-only"]
            .iter()
            .filter(|o| **o != name)
        {
            let alone = Profiles::named(other).unwrap();
            assert!(
                under(alone, &SYNTAX_LIMITS, document, text, v).is_ok(),
                "{id} is accepted under {other} alone"
            );
        }
        ran += 1;
    }
    assert_eq!(ran, vectors.len(), "every enumerated profile vector ran");
    for (name, count) in [("canonical-bytes", 8), ("integer-only", 4)] {
        assert_eq!(
            vectors
                .iter()
                .filter(|(v, _)| str_field(v, "profile") == Some(name))
                .count(),
            count,
            "the manifest's {name} vector count"
        );
    }
}

#[test]
fn every_base_vector_reads_under_both_profiles_as_under_none() {
    let manifest = manifest();
    let mine = selected(&manifest);
    let profiles = manifest.field("profiles").expect("profiles");
    let mut outside_any = Vec::new();
    for name in ["canonical-bytes", "integer-only"] {
        let alone = Profiles::named(name).unwrap();
        let mut computed: Vec<String> = mine
            .iter()
            .filter(|v| {
                let document = str_field(v, "document").unwrap();
                let text = read_fixture(str_field(v, "file").unwrap());
                verdict(under(alone, &SYNTAX_LIMITS, document, &text, v))
                    != base(document, &text, v)
            })
            .map(|v| str_field(v, "id").unwrap().to_string())
            .collect();
        computed.sort();
        let mut declared = strings(profiles.field(name).unwrap(), "outside");
        declared.sort();
        assert_eq!(
            declared, computed,
            "{name}'s outside list is exactly the base vectors whose verdict it changes"
        );
        outside_any.extend(declared);
    }
    let claim = claimed(&manifest);
    let mut ran = 0;
    for v in mine.iter().filter(|v| {
        !outside_any
            .iter()
            .any(|o| Some(o.as_str()) == str_field(v, "id"))
    }) {
        let document = str_field(v, "document").unwrap();
        let text = read_fixture(str_field(v, "file").unwrap());
        assert_eq!(
            verdict(under(claim, &SYNTAX_LIMITS, document, &text, v)),
            base(document, &text, v),
            "{} reads under both profiles as under none",
            str_field(v, "id").unwrap()
        );
        ran += 1;
    }
    assert_eq!(
        ran + outside_any.len(),
        mine.len(),
        "the base run, every vector accounted for"
    );
}

/// Nested objects and arrays, the root counting as one (the limit's own measure).
fn depth_of(v: &JVal) -> usize {
    match v {
        JVal::Arr(items) => 1 + items.iter().map(depth_of).max().unwrap_or(0),
        JVal::Obj(members) => 1 + members.iter().map(|(_, v)| depth_of(v)).max().unwrap_or(0),
        _ => 0,
    }
}

#[test]
fn under_the_declared_limits_every_vector_within_them_reads_as_under_the_profiles() {
    let manifest = manifest();
    let mine = selected(&manifest);
    let claim = claimed(&manifest);
    let mut past: Vec<(String, &'static str)> = Vec::new();
    for v in &mine {
        let id = str_field(v, "id").unwrap();
        let document = str_field(v, "document").unwrap();
        let text = read_fixture(str_field(v, "file").unwrap());
        let device = under(claim, &DEVICE_LIMITS, document, &text, v);
        let profiled = verdict(under(claim, &SYNTAX_LIMITS, document, &text, v));
        match device {
            // Past a declared limit: refused for a limit the device declares and the vector does not
            // itself pin. A vector of the same limit (the corpus's depth vector) is within, and
            // agrees.
            Err(r)
                if r.class == "limit-exceeded"
                    && r.limit.is_some()
                    && r.limit != str_field(v, "limit") =>
            {
                let limit = r.limit.expect("a breach names its limit");
                assert!(
                    ["depth", "documentBytes"].contains(&limit),
                    "{id} passes {limit}, which the device does not declare"
                );
                // The breach is genuine: the document really is past the declared value.
                let depth = parse(&text).map(|v| depth_of(&v)).unwrap_or(usize::MAX);
                assert!(
                    (limit == "documentBytes" && text.len() > DEVICE_DOCUMENT_BYTES)
                        || (limit == "depth" && depth > DEVICE_DEPTH),
                    "{id} is refused at {limit} and lies within it"
                );
                past.push((id.to_string(), limit));
            }
            other => assert_eq!(verdict(other), profiled, "{id} within the declared limits"),
        }
    }
    // Counted and named, so no vector within the limits is quietly skipped.
    past.sort();
    let named: Vec<String> = past.iter().map(|(id, l)| format!("{id} ({l})")).collect();
    println!(
        "declared limits: {} of {} vectors within them; past them: {}",
        mine.len() - past.len(),
        mine.len(),
        named.join(", ")
    );
}

fn whole(v: JVal) -> JVal {
    match v {
        // A whole number below 2^53 is written as an integer token.
        JVal::Num(n) if n.abs() < 9.0e15 => JVal::Num(n.trunc()),
        JVal::Num(_) => JVal::Num(1.0),
        JVal::Arr(items) => JVal::Arr(items.into_iter().map(whole).collect()),
        JVal::Obj(members) => JVal::Obj(members.into_iter().map(|(k, v)| (k, whole(v))).collect()),
        other => other,
    }
}

#[test]
fn the_leg_goes_red() {
    let manifest = manifest();
    for (v, text) in profile_vectors(&manifest) {
        let id = str_field(&v, "id").unwrap();
        let repaired = match str_field(&v, "profile").unwrap() {
            // Restored to canonical bytes: re-encoded as its rendering writes it.
            "canonical-bytes" => {
                let value = parse(text.trim_end()).unwrap();
                if str_field(&v, "document") == Some("client-effect") {
                    text.split_whitespace().collect::<Vec<_>>().join("")
                } else {
                    render_canonical(&value)
                }
            }
            // Rid of its fraction: every number made whole, then written canonically.
            _ => render_canonical(&whole(parse(text.trim_end()).unwrap())),
        };
        assert_ne!(repaired, text, "{id}: the repair changes the bytes");
        assert!(
            certify(&v, &repaired).is_err(),
            "{id}: a repaired vector no longer certifies, so the leg can go red"
        );
    }
}
