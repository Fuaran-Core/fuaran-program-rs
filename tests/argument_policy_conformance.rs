//! Argument-policy conformance against the program wire specification's shared
//! `wire-fixtures/argument-policy/vectors.json` family (`PROGRAM_WIRE.md` §10.11; Phase 3203, D13).
//!
//! Certifies `fuaran_program::policy::check` (and `Host` / `run_handler` planning halts) against
//! every vector enumerated in `manifest.json` `policyVectors`, verifies file SHA-256 and §2 strict
//! no-null parsing, checks eleven-clause and eight-token coverage, proves the harness goes red on
//! mutated expectations, and pins the in-process values (`f64::NAN`, `±f64::INFINITY`, `JVal::Null`)
//! that strict §2 JSON text cannot carry.

mod common;

use std::collections::BTreeSet;

use common::toy::{Action, Expr, Node, Relabel, Store, Toy};
use common::{array, fixtures, manifest, sha256_hex, str_field};
use fuaran_core::json::JVal;
use fuaran_program::handler::{
    Gate, Handler, HandlerDiagnostic, Host, ServerEffect, Stage, run_handler,
};
use fuaran_program::policy::{self, Clause, ConstraintDefect};
use fuaran_program::window::{Limiter, WindowCounter, WindowDecision, WindowedLimit, decide};
use fuaran_program::wire::read_document;
use fuaran_program::witness::{OpReach, StateWitness};

#[derive(Debug, Clone)]
enum VectorInput {
    HostArgs(JVal),
    TextPairs(Vec<(String, String)>),
}

#[derive(Debug, Clone)]
enum WindowMode {
    Unjudgeable,
    Probe,
    Clock { now: i64, counter: WindowCounter },
}

#[derive(Debug, Clone)]
enum ExpectedOutcome {
    Admitted { expected_quantity: Option<i64> },
    Refused { token: String },
}

#[derive(Debug, Clone)]
struct PolicyVector {
    id: String,
    capability: String,
    clauses: Vec<Clause>,
    input: VectorInput,
    window: WindowMode,
    outcome: ExpectedOutcome,
}

#[derive(Debug, Clone)]
struct ManifestPolicyEntry {
    family: String,
    witnesses: Vec<String>,
    kind: String,
    requires: String,
    file: String,
    sha256: String,
    count: usize,
}

/// Minimal state witness whose ops are `(argument, value)` pairs, allowing `ServerEffect::ApplyOps`
/// to exercise multi-occurrence text pairs (`quantity_of` saturation and multi-pair `AllowPrefix`)
/// through `policy::check` identically to a multi-op effect.
struct PairsWitness;

impl StateWitness for PairsWitness {
    type Node = ();
    type Op = (String, String);

    fn apply(&self, _op: &Self::Op, _state: &Self::Node) -> Result<Self::Node, String> {
        Ok(())
    }

    fn encode_op(&self, (arg, val): &Self::Op) -> JVal {
        JVal::Obj(vec![
            ("argument".to_string(), JVal::Str(arg.clone())),
            ("value".to_string(), JVal::Str(val.clone())),
        ])
    }

    fn reach(&self, op: &Self::Op) -> OpReach {
        OpReach {
            arguments: vec![op.clone()],
        }
    }

    fn absolute_target(&self, _op: &Self::Op) -> Option<String> {
        None
    }

    fn canonical(&self, _state: &Self::Node) -> String {
        "{}".to_string()
    }
}

struct UnjudgeableLimiter;

impl Limiter for UnjudgeableLimiter {
    fn decide(
        &mut self,
        _capability: &str,
        _limit: &WindowedLimit,
        _quantity: i64,
    ) -> Result<(), ConstraintDefect> {
        Err(ConstraintDefect::Unjudgeable("no-clock".to_string()))
    }
}

#[derive(Default)]
struct ProbeLimiter {
    seen: Option<(String, WindowedLimit, i64)>,
}

impl Limiter for ProbeLimiter {
    fn decide(
        &mut self,
        capability: &str,
        limit: &WindowedLimit,
        quantity: i64,
    ) -> Result<(), ConstraintDefect> {
        self.seen = Some((capability.to_string(), limit.clone(), quantity));
        Ok(())
    }
}

struct ClockLimiter {
    now: i64,
    counter: WindowCounter,
}

impl Limiter for ClockLimiter {
    fn decide(
        &mut self,
        _capability: &str,
        limit: &WindowedLimit,
        quantity: i64,
    ) -> Result<(), ConstraintDefect> {
        match decide(limit, self.now, quantity, &self.counter) {
            WindowDecision::Admitted(_) => Ok(()),
            WindowDecision::Refused(defect) => Err(defect),
        }
    }
}

fn obj_members<'a>(what: &str, v: &'a JVal) -> &'a [(String, JVal)] {
    match v {
        JVal::Obj(members) => members,
        other => panic!("{what} must be a JSON object, got {other:?}"),
    }
}

fn require_allowed(what: &str, allowed: &[&str], members: &[(String, JVal)]) {
    for (key, _) in members {
        assert!(
            allowed.contains(&key.as_str()),
            "{what} carries undeclared member {key:?}"
        );
    }
}

fn req_str(what: &str, name: &str, v: &JVal) -> String {
    str_field(v, name)
        .unwrap_or_else(|| panic!("{what} missing string {name:?}"))
        .to_string()
}

fn req_i32(what: &str, name: &str, v: &JVal) -> i32 {
    match v.field(name) {
        Some(JVal::Num(n)) if (*n as i32) as f64 == *n => *n as i32,
        other => panic!("{what} missing 32-bit integer {name:?}, got {other:?}"),
    }
}

fn req_bool(what: &str, name: &str, v: &JVal) -> bool {
    match v.field(name) {
        Some(JVal::Bool(b)) => *b,
        other => panic!("{what} missing boolean {name:?}, got {other:?}"),
    }
}

fn req_strings(what: &str, name: &str, v: &JVal) -> Vec<String> {
    match v.field(name) {
        Some(JVal::Arr(items)) => items
            .iter()
            .map(|item| match item {
                JVal::Str(s) => s.clone(),
                other => panic!("{what}.{name} carries non-string {other:?}"),
            })
            .collect(),
        other => panic!("{what} missing string array {name:?}, got {other:?}"),
    }
}

fn req_i64_text(what: &str, name: &str, v: &JVal) -> i64 {
    let text = req_str(what, name, v);
    let parsed: i64 = text
        .parse()
        .unwrap_or_else(|e| panic!("{what}.{name} ({text:?}) is not i64: {e}"));
    assert_eq!(
        parsed.to_string(),
        text,
        "{what}.{name} ({text:?}) is not canonical decimal i64 text"
    );
    parsed
}

fn decode_clause(where_: &str, v: &JVal) -> Clause {
    let members = obj_members(where_, v);
    match req_str(where_, "clause", v).as_str() {
        "allowList" => {
            require_allowed(where_, &["clause", "argument", "permitted"], members);
            Clause::AllowList {
                argument: req_str(where_, "argument", v),
                permitted: req_strings(where_, "permitted", v),
            }
        }
        "denyList" => {
            require_allowed(where_, &["clause", "argument", "refused"], members);
            Clause::DenyList {
                argument: req_str(where_, "argument", v),
                refused: req_strings(where_, "refused", v),
            }
        }
        "ceiling" => {
            require_allowed(where_, &["clause", "bytes"], members);
            Clause::Ceiling(req_i32(where_, "bytes", v))
        }
        "label" => {
            require_allowed(where_, &["clause", "label"], members);
            Clause::Label(req_str(where_, "label", v))
        }
        "atMost" => {
            require_allowed(where_, &["clause", "argument", "limit"], members);
            Clause::AtMost {
                argument: req_str(where_, "argument", v),
                limit: req_i32(where_, "limit", v),
            }
        }
        "atLeast" => {
            require_allowed(where_, &["clause", "argument", "limit"], members);
            Clause::AtLeast {
                argument: req_str(where_, "argument", v),
                limit: req_i32(where_, "limit", v),
            }
        }
        "required" => {
            require_allowed(where_, &["clause", "argument"], members);
            Clause::Required(req_str(where_, "argument", v))
        }
        "allowPrefix" => {
            require_allowed(where_, &["clause", "argument", "prefixes"], members);
            Clause::AllowPrefix {
                argument: req_str(where_, "argument", v),
                prefixes: req_strings(where_, "prefixes", v),
            }
        }
        "perWindow" => {
            require_allowed(where_, &["clause", "count", "window"], members);
            Clause::PerWindow {
                count: req_i32(where_, "count", v),
                window: req_i32(where_, "window", v),
            }
        }
        "quantityPerWindow" => {
            require_allowed(
                where_,
                &["clause", "argument", "quantity", "window"],
                members,
            );
            Clause::QuantityPerWindow {
                argument: req_str(where_, "argument", v),
                quantity: req_i32(where_, "quantity", v),
                window: req_i32(where_, "window", v),
            }
        }
        "dwell" => {
            require_allowed(where_, &["clause", "window"], members);
            Clause::Dwell(req_i32(where_, "window", v))
        }
        other => panic!("{where_} names unknown clause {other:?}"),
    }
}

fn decode_window(where_: &str, v: Option<&JVal>) -> WindowMode {
    let Some(win) = v else {
        return WindowMode::Unjudgeable;
    };
    let w_where = format!("{where_}.window");
    let members = obj_members(&w_where, win);
    match req_str(&w_where, "mode", win).as_str() {
        "probe" => {
            require_allowed(&w_where, &["mode"], members);
            WindowMode::Probe
        }
        "clock" => {
            require_allowed(&w_where, &["mode", "now", "counter"], members);
            let now = req_i64_text(&w_where, "now", win);
            let c_val = win
                .field("counter")
                .unwrap_or_else(|| panic!("{w_where} missing counter"));
            let c_where = format!("{w_where}.counter");
            require_allowed(
                &c_where,
                &["since", "count", "quantitySince", "quantity", "last"],
                obj_members(&c_where, c_val),
            );
            let last = c_val
                .field("last")
                .map(|_| req_i64_text(&c_where, "last", c_val));
            let counter = WindowCounter {
                since: req_i64_text(&c_where, "since", c_val),
                count: req_i32(&c_where, "count", c_val),
                quantity_since: req_i64_text(&c_where, "quantitySince", c_val),
                quantity: req_i64_text(&c_where, "quantity", c_val),
                last,
            };
            WindowMode::Clock { now, counter }
        }
        other => panic!("{w_where} names unknown mode {other:?}"),
    }
}

fn decode_outcome(where_: &str, v: &JVal) -> ExpectedOutcome {
    let o_where = format!("{where_}.outcome");
    let members = obj_members(&o_where, v);
    if req_bool(&o_where, "admitted", v) {
        require_allowed(&o_where, &["admitted", "expectedQuantity"], members);
        let expected_quantity = v
            .field("expectedQuantity")
            .map(|_| req_i64_text(&o_where, "expectedQuantity", v));
        ExpectedOutcome::Admitted { expected_quantity }
    } else {
        require_allowed(&o_where, &["admitted", "refusal"], members);
        ExpectedOutcome::Refused {
            token: req_str(&o_where, "refusal", v),
        }
    }
}

fn decode_vector(v: &JVal) -> PolicyVector {
    let id = req_str("policy vector", "id", v);
    let where_ = format!("argument-policy/{id}");
    require_allowed(
        &where_,
        &[
            "id",
            "capability",
            "clauses",
            "args",
            "pairs",
            "window",
            "outcome",
        ],
        obj_members(&where_, v),
    );
    let capability = req_str(&where_, "capability", v);
    assert!(!capability.is_empty(), "{where_} has empty capability");
    let clauses = match v.field("clauses") {
        Some(JVal::Arr(items)) => items
            .iter()
            .enumerate()
            .map(|(i, item)| decode_clause(&format!("{where_}.clauses[{i}]"), item))
            .collect(),
        other => panic!("{where_} missing clauses array, got {other:?}"),
    };
    let input = match (v.field("args"), v.field("pairs")) {
        (Some(args @ JVal::Obj(_)), None) => VectorInput::HostArgs(args.clone()),
        (None, Some(JVal::Arr(items))) => VectorInput::TextPairs(
            items
                .iter()
                .enumerate()
                .map(|(i, item)| {
                    let p_where = format!("{where_}.pairs[{i}]");
                    require_allowed(
                        &p_where,
                        &["argument", "value"],
                        obj_members(&p_where, item),
                    );
                    (
                        req_str(&p_where, "argument", item),
                        req_str(&p_where, "value", item),
                    )
                })
                .collect(),
        ),
        (Some(_), Some(_)) => panic!("{where_} declares both args and pairs"),
        _ => panic!("{where_} must declare an args object or a pairs array"),
    };
    let window = decode_window(&where_, v.field("window"));
    let outcome = decode_outcome(
        &where_,
        v.field("outcome")
            .unwrap_or_else(|| panic!("{where_} missing outcome")),
    );
    PolicyVector {
        id,
        capability,
        clauses,
        input,
        window,
        outcome,
    }
}

fn load_corpus() -> (ManifestPolicyEntry, Vec<u8>, Vec<PolicyVector>) {
    let m = manifest();
    let policy_families = req_strings("manifest", "policyFamilies", &m);
    assert!(
        policy_families.iter().any(|f| f == "argument-policy"),
        "manifest.policyFamilies does not declare 'argument-policy'"
    );
    let entry_val = array(&m, "policyVectors")
        .iter()
        .find(|item| str_field(item, "id") == Some("argument-policy/vectors"))
        .expect("manifest.policyVectors has no 'argument-policy/vectors' entry");
    let count_i32 = req_i32("policyVectors entry", "count", entry_val);
    assert!(count_i32 > 0, "policyVectors count must be positive");
    let entry = ManifestPolicyEntry {
        family: req_str("policyVectors entry", "family", entry_val),
        witnesses: req_strings("policyVectors entry", "witnesses", entry_val),
        kind: req_str("policyVectors entry", "kind", entry_val),
        requires: req_str("policyVectors entry", "requires", entry_val),
        file: req_str("policyVectors entry", "file", entry_val),
        sha256: req_str("policyVectors entry", "sha256", entry_val),
        count: count_i32 as usize,
    };

    let path = fixtures().join(&entry.file);
    let raw_bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let text = std::str::from_utf8(&raw_bytes).expect("vectors.json is UTF-8");
    let root = read_document(text).unwrap_or_else(|r| {
        panic!(
            "{} failed §2 strict read ({}: {})",
            entry.file, r.class, r.detail
        )
    });
    require_allowed(
        &entry.file,
        &["specification", "family", "vectors"],
        obj_members(&entry.file, &root),
    );
    assert_eq!(req_str(&entry.file, "specification", &root), "program-wire");
    assert_eq!(req_str(&entry.file, "family", &root), "argument-policy");

    let vectors: Vec<PolicyVector> = array(&root, "vectors").iter().map(decode_vector).collect();
    (entry, raw_bytes, vectors)
}

fn host_function_of(capability: &str) -> &str {
    capability.strip_prefix("host:").unwrap_or(capability)
}

fn certify(vector: &PolicyVector) -> Result<(), String> {
    let mut probe = ProbeLimiter::default();
    let mut unjudgeable = UnjudgeableLimiter;
    let mut clocked;

    let limiter: &mut dyn Limiter = match &vector.window {
        WindowMode::Unjudgeable => &mut unjudgeable,
        WindowMode::Probe => &mut probe,
        WindowMode::Clock { now, counter } => {
            clocked = ClockLimiter {
                now: *now,
                counter: *counter,
            };
            &mut clocked
        }
    };

    let verdict = match &vector.input {
        VectorInput::HostArgs(args) => {
            let effect = ServerEffect::<Relabel>::HostCall {
                function: host_function_of(&vector.capability).to_string(),
                args: args.clone(),
                into: None,
            };
            policy::check(&Toy, &vector.clauses, &effect, limiter).map_err(|d| d.describe())
        }
        VectorInput::TextPairs(pairs) => {
            let effect = ServerEffect::<(String, String)>::ApplyOps(pairs.clone());
            policy::check(&PairsWitness, &vector.clauses, &effect, limiter)
                .map_err(|d| d.describe())
        }
    };

    match (&vector.outcome, verdict) {
        (ExpectedOutcome::Admitted { expected_quantity }, Ok(())) => {
            if let (WindowMode::Probe, Some(want)) = (&vector.window, expected_quantity) {
                match &probe.seen {
                    Some((_, _, got)) if got == want => Ok(()),
                    Some((_, _, got)) => {
                        Err(format!("probe limiter saw quantity {got}, expected {want}"))
                    }
                    None => Err(format!(
                        "expected probe quantity {want}, but limiter was never asked"
                    )),
                }
            } else {
                Ok(())
            }
        }
        (ExpectedOutcome::Admitted { .. }, Err(token)) => {
            Err(format!("expected admission, got refusal {token:?}"))
        }
        (ExpectedOutcome::Refused { token: want }, Err(got)) => {
            if &got != want {
                Err(format!("expected refusal {want:?}, got {got:?}"))
            } else if matches!(vector.window, WindowMode::Probe) && probe.seen.is_some() {
                Err(format!(
                    "refused with {got:?}, yet probe limiter was still asked: {:?}",
                    probe.seen
                ))
            } else {
                Ok(())
            }
        }
        (ExpectedOutcome::Refused { token: want }, Ok(())) => {
            Err(format!("expected refusal {want:?}, got admission"))
        }
    }
}

fn clause_tag(clause: &Clause) -> &'static str {
    match clause {
        Clause::AllowList { .. } => "allowList",
        Clause::Ceiling(_) => "ceiling",
        Clause::Label(_) => "label",
        Clause::DenyList { .. } => "denyList",
        Clause::AtMost { .. } => "atMost",
        Clause::PerWindow { .. } => "perWindow",
        Clause::QuantityPerWindow { .. } => "quantityPerWindow",
        Clause::Dwell(_) => "dwell",
        Clause::AtLeast { .. } => "atLeast",
        Clause::Required(_) => "required",
        Clause::AllowPrefix { .. } => "allowPrefix",
    }
}

#[test]
fn manifest_indexes_argument_policy_vectors_with_exact_digest_and_count() {
    let (entry, raw_bytes, vectors) = load_corpus();
    assert_eq!(entry.family, "argument-policy");
    assert_eq!(entry.kind, "policy-vectors");
    assert_eq!(entry.requires, "argument-policy");
    assert_eq!(entry.witnesses, vec!["toy".to_string(), "ui".to_string()]);
    assert_eq!(entry.file, "argument-policy/vectors.json");
    assert!(!raw_bytes.is_empty(), "vectors.json is non-empty");
    assert_ne!(
        *raw_bytes.last().unwrap(),
        b'\n',
        "a corpus fixture carries no trailing newline"
    );
    assert!(
        !raw_bytes.contains(&b'\r'),
        "a corpus fixture carries no CR byte"
    );
    let text = std::str::from_utf8(&raw_bytes).unwrap();
    assert_eq!(sha256_hex(text), entry.sha256, "SHA-256 matches manifest");
    assert_eq!(vectors.len(), entry.count, "vector count matches manifest");
    let unique: BTreeSet<&str> = vectors.iter().map(|v| v.id.as_str()).collect();
    assert_eq!(unique.len(), vectors.len(), "every vector id is unique");
}

#[test]
fn every_argument_policy_corpus_vector_is_certified() {
    let (entry, _, vectors) = load_corpus();
    let mut ran = 0usize;
    for vector in &vectors {
        if let Err(why) = certify(vector) {
            panic!("{}: {why}", vector.id);
        }
        ran += 1;
    }
    assert_eq!(ran, entry.count, "every enumerated policy vector ran");
}

fn certify_matching(filter: impl Fn(&str) -> bool) {
    let (_, _, vectors) = load_corpus();
    let mut ran = 0usize;
    for vector in vectors.iter().filter(|v| filter(&v.id)) {
        if let Err(why) = certify(vector) {
            panic!("{}: {why}", vector.id);
        }
        ran += 1;
    }
    assert!(ran > 0, "selected slice must be non-empty");
}

#[test]
fn corpus_at_most_and_canonical_integer_vectors() {
    certify_matching(|id| id.starts_with("at-most-"));
}

#[test]
fn corpus_at_least_and_inclusive_range_vectors() {
    certify_matching(|id| id.starts_with("at-least-") || id.starts_with("range-"));
}

#[test]
fn corpus_json_number_shape_vectors() {
    certify_matching(|id| {
        id.starts_with("number-shape-")
            || id.starts_with("allow-list-int-")
            || id.starts_with("allow-list-float-")
    });
}

#[test]
fn corpus_uncheckable_json_shape_vectors() {
    certify_matching(|id| id.starts_with("uncheckable-") || id.starts_with("deny-list-wrapped-"));
}

#[test]
fn corpus_required_and_floor_composition_vectors() {
    certify_matching(|id| id.starts_with("required-"));
}

#[test]
fn corpus_list_lock_ceiling_label_and_order_vectors() {
    certify_matching(|id| {
        id.starts_with("list-lock-")
            || id.starts_with("allow-list-empty-")
            || id.starts_with("deny-list-empty-")
            || id.starts_with("ceiling-")
            || id.starts_with("order-")
            || id.starts_with("label-")
            || id.starts_with("empty-clauses-")
    });
}

#[test]
fn corpus_allow_prefix_and_under_prefix_vectors() {
    certify_matching(|id| id.starts_with("allow-prefix-"));
}

#[test]
fn corpus_windowed_and_saturating_quantity_vectors() {
    certify_matching(|id| id.starts_with("window-") || id.starts_with("quantity-"));
}

#[test]
fn host_handler_planning_agrees_with_every_unclocked_host_call_vector() {
    let (_, _, vectors) = load_corpus();
    let tree = Node {
        id: "root".to_string(),
        label: Expr::Const(JVal::Str("toy".to_string())),
        handlers: Vec::new(),
        children: Vec::new(),
    };
    let mut ran = 0usize;
    for vector in &vectors {
        let (VectorInput::HostArgs(args), WindowMode::Unjudgeable) =
            (&vector.input, &vector.window)
        else {
            continue;
        };
        let fn_name = host_function_of(&vector.capability);
        let host_cap = format!("host:{fn_name}");
        let host: Host<Node, Relabel> = Host::default()
            .with_gate(Gate::PermitAll)
            .register(fn_name, |_| Ok(JVal::Str("ok".to_string())))
            .constrain(&host_cap, vector.clauses.clone());
        let h: Handler<Action, Relabel> = Handler {
            name: "h".to_string(),
            stages: vec![Stage::Effect(ServerEffect::HostCall {
                function: fn_name.to_string(),
                args: args.clone(),
                into: None,
            })],
        };
        let report = run_handler(&Toy, &Toy, &host, &h, "root", &Store::new(), &tree).0;
        match &vector.outcome {
            ExpectedOutcome::Admitted { .. } => {
                assert!(
                    report.committed && report.diagnostics.is_empty(),
                    "{}: expected commit, got {:?}",
                    vector.id,
                    report.diagnostics
                );
            }
            ExpectedOutcome::Refused { token } => {
                assert!(
                    !report.committed,
                    "{}: refused handler must not commit",
                    vector.id
                );
                assert_eq!(
                    report.diagnostics,
                    vec![HandlerDiagnostic::Failed {
                        capability: host_cap,
                        reason: token.clone(),
                    }],
                    "{}",
                    vector.id
                );
            }
        }
        ran += 1;
    }
    assert!(ran > 100, "exercised unclocked host-call vectors ({ran})");
}

#[test]
fn corpus_covers_all_eleven_clauses_and_eight_refusal_tokens() {
    let (_, _, vectors) = load_corpus();
    let seen_clauses: BTreeSet<&str> = vectors
        .iter()
        .flat_map(|v| v.clauses.iter().map(clause_tag))
        .collect();
    let expected_clauses: BTreeSet<&str> = [
        "allowList",
        "denyList",
        "ceiling",
        "label",
        "atMost",
        "atLeast",
        "required",
        "allowPrefix",
        "perWindow",
        "quantityPerWindow",
        "dwell",
    ]
    .into_iter()
    .collect();
    assert_eq!(seen_clauses, expected_clauses);

    let refusals: Vec<&str> = vectors
        .iter()
        .filter_map(|v| match &v.outcome {
            ExpectedOutcome::Refused { token } => Some(token.as_str()),
            ExpectedOutcome::Admitted { .. } => None,
        })
        .collect();
    for prefix in [
        "argument-not-allowed:",
        "argument-required:",
        "argument-type-unexpected:",
        "payload-over-ceiling:",
        "limit-unjudgeable:window-not-positive",
        "limit-unjudgeable:no-clock",
        "admissions-over-window:",
        "quantity-over-window:",
        "within-dwell:",
    ] {
        assert!(
            refusals.iter().any(|r| r.starts_with(prefix)),
            "corpus covers refusal token {prefix:?}"
        );
    }
}

#[test]
fn go_red_probe_rejects_mutated_admission_refusal_or_quantity() {
    let (_, _, vectors) = load_corpus();
    let mut admitted = vectors
        .iter()
        .find(|v| {
            matches!(
                v.outcome,
                ExpectedOutcome::Admitted {
                    expected_quantity: None
                }
            )
        })
        .unwrap()
        .clone();
    admitted.outcome = ExpectedOutcome::Refused {
        token: "argument-not-allowed:mutated".to_string(),
    };
    assert!(certify(&admitted).is_err(), "flipped admission must fail");

    let mut refused_vec = vectors
        .iter()
        .find(|v| matches!(v.outcome, ExpectedOutcome::Refused { .. }))
        .unwrap()
        .clone();
    refused_vec.outcome = ExpectedOutcome::Admitted {
        expected_quantity: None,
    };
    assert!(certify(&refused_vec).is_err(), "flipped refusal must fail");

    let mut wrong_token = vectors
        .iter()
        .find(|v| matches!(v.outcome, ExpectedOutcome::Refused { .. }))
        .unwrap()
        .clone();
    wrong_token.outcome = ExpectedOutcome::Refused {
        token: "argument-not-allowed:__wrong__".to_string(),
    };
    assert!(
        certify(&wrong_token).is_err(),
        "wrong refusal token must fail"
    );

    let mut wrong_qty = vectors
        .iter()
        .find(|v| {
            matches!(
                v.outcome,
                ExpectedOutcome::Admitted {
                    expected_quantity: Some(_)
                }
            )
        })
        .unwrap()
        .clone();
    wrong_qty.outcome = ExpectedOutcome::Admitted {
        expected_quantity: Some(-1),
    };
    assert!(
        certify(&wrong_qty).is_err(),
        "wrong expectedQuantity must fail"
    );
}

#[test]
fn in_process_non_json_floats_and_null_fail_closed_across_all_clauses() {
    let non_wire = [
        JVal::Num(f64::NAN),
        JVal::Num(f64::INFINITY),
        JVal::Num(f64::NEG_INFINITY),
        JVal::Null,
    ];
    let n = || "n".to_string();
    let clauses_list = [
        vec![Clause::AtMost {
            argument: n(),
            limit: 100,
        }],
        vec![Clause::AtLeast {
            argument: n(),
            limit: 0,
        }],
        vec![Clause::AllowList {
            argument: n(),
            permitted: vec!["NaN".to_string(), "null".to_string()],
        }],
        vec![Clause::DenyList {
            argument: n(),
            refused: vec!["admin".to_string()],
        }],
        vec![Clause::AllowPrefix {
            argument: n(),
            prefixes: vec!["safe/".to_string()],
        }],
        vec![Clause::Required(n())],
        vec![Clause::QuantityPerWindow {
            argument: n(),
            quantity: 100,
            window: 3600,
        }],
    ];
    for clauses in &clauses_list {
        for value in &non_wire {
            let mut probe = ProbeLimiter::default();
            let effect = ServerEffect::<Relabel>::HostCall {
                function: "heat".to_string(),
                args: JVal::Obj(vec![("n".to_string(), value.clone())]),
                into: None,
            };
            let verdict =
                policy::check(&Toy, clauses, &effect, &mut probe).map_err(|d| d.describe());
            assert_eq!(
                verdict,
                Err("argument-type-unexpected:n".to_string()),
                "{clauses:?} over {value:?}"
            );
            assert!(probe.seen.is_none(), "limiter never asked on uncheckable");
        }
    }
}
