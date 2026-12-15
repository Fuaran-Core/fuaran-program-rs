//! The program wire's own envelopes — handler, server effect, outcome, invocation and the
//! cross-layer reference — over a SUBJECT's vocabulary, with the derived replay classification.
//!
//! The envelopes are this specification's; the positions §3 calls referenced (a compute stage's
//! action, an op-bearing effect's ops, an outcome's patches, a `Bounded` diagnostic) carry the
//! subject's vocabulary, which a domain supplies by implementing [`Vocabulary`]. So the codec is
//! written once, and a host certifies it at whichever subject its domain is.
//!
//! Every document is read under the Core JSON-syntax layer with the wire's syntactic limits
//! (§2 rule 10), then refused for any `null` at any depth (rule 5), then decoded member by member
//! with an undeclared member refused (rule 9). A refusal names its class from Appendix A and never
//! echoes a string the document chose.

use crate::budget::{MAX_LOWERED_ACTIONS, lowered_size};
use crate::fold::Diagnostic;
use crate::handler::{Denial, Handler, HandlerDiagnostic, HandlerReport, ServerEffect, Stage};
use crate::prelude::*;
use crate::witness::{ActionView, Bound, DispatchFold, StateWitness};
use fuaran_core::json::{JVal, JsonLimits, JsonRefusal, read, render_canonical};

/// A refusal: its Appendix A class, a log-safe detail, and — for `limit-exceeded` — the limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub class: &'static str,
    pub detail: String,
    pub limit: Option<&'static str>,
}

impl Refusal {
    pub fn new(class: &'static str, detail: impl Into<String>) -> Self {
        Refusal {
            class,
            detail: detail.into(),
            limit: None,
        }
    }

    fn limit(limit: &'static str, detail: impl Into<String>) -> Self {
        Refusal {
            class: "limit-exceeded",
            detail: detail.into(),
            limit: Some(limit),
        }
    }
}

/// The wire's syntactic limits (§2 rule 10) — the tree wire specification's own values.
pub const SYNTAX_LIMITS: JsonLimits = JsonLimits {
    depth: 256,
    string_length: Some(1_048_576),
    array_length: Some(100_000),
    object_members: Some(100_000),
    document_bytes: Some(33_554_432),
};

/// The program-shape limits (§2 rule 11).
pub const ACTION_DEPTH: usize = 32;
pub const ACTIONS_PER_PROGRAM: usize = 1_024;
pub const REPEAT_BOUND: i64 = 1_024;
pub const EACH_COLLECTION: usize = 1_024;

/// Read one document: the syntax layer under the limits, then the no-null rule at every depth.
pub fn read_document(text: &str) -> Result<JVal, Refusal> {
    read_document_within(text, &SYNTAX_LIMITS)
}

/// [`read_document`] under a host's declared limits (§10.8) in place of [`SYNTAX_LIMITS`]. A
/// declared limit is deployment policy: a document past it is refused `limit-exceeded`, naming the
/// limit and the declared value, exactly as a breach of the wire's own limits is.
pub fn read_document_within(text: &str, limits: &JsonLimits) -> Result<JVal, Refusal> {
    let value = read(text, limits).map_err(|r| match r {
        JsonRefusal::Malformed(e) => Refusal::new(
            "malformed-json",
            format!("the document is not JSON ({})", e.kind.as_str()),
        ),
        JsonRefusal::LimitExceeded(b) => Refusal::limit(
            b.limit.as_str(),
            format!(
                "the document passes the {} limit of {}",
                b.limit.as_str(),
                b.value
            ),
        ),
    })?;
    if holds_null(&value) {
        return Err(Refusal::new(
            "null-member",
            "a member's value is null, which this wire does not carry",
        ));
    }
    Ok(value)
}

fn holds_null(value: &JVal) -> bool {
    let mut pending = vec![value];
    while let Some(v) = pending.pop() {
        match v {
            JVal::Null => return true,
            JVal::Arr(items) => pending.extend(items.iter()),
            JVal::Obj(members) => pending.extend(members.iter().map(|(_, v)| v)),
            JVal::Bool(_) | JVal::Num(_) | JVal::Str(_) => {}
        }
    }
    false
}

// ─── Reading an object ───────────────────────────────────────────────────────

/// A declared object being read: its members, checked against the declaration on construction.
pub struct Obj<'v> {
    members: &'v [(String, JVal)],
}

impl<'v> Obj<'v> {
    /// The object `value`, refused as `missing_class` when it is not one, and as
    /// `undeclared-member` when it carries a member outside `declared`.
    pub fn declared(
        value: &'v JVal,
        declared: &[&str],
        what: &str,
        missing_class: &'static str,
    ) -> Result<Self, Refusal> {
        let JVal::Obj(members) = value else {
            return Err(Refusal::new(
                missing_class,
                format!("{what} is not an object"),
            ));
        };
        // The detail names no member: an undeclared one is a string the document chose.
        if members.iter().any(|(k, _)| !declared.contains(&k.as_str())) {
            return Err(Refusal::new(
                "undeclared-member",
                format!("{what} carries a member it does not declare"),
            ));
        }
        Ok(Obj { members })
    }

    pub fn get(&self, name: &str) -> Option<&'v JVal> {
        self.members.iter().find(|(k, _)| k == name).map(|(_, v)| v)
    }

    pub fn required(&self, name: &str) -> Result<&'v JVal, Refusal> {
        self.get(name)
            .ok_or_else(|| Refusal::new("missing-member", format!("member '{name}' is absent")))
    }

    pub fn string(&self, name: &str) -> Result<&'v str, Refusal> {
        match self.required(name)? {
            JVal::Str(s) => Ok(s),
            _ => Err(Refusal::new(
                "missing-member",
                format!("member '{name}' is not a string"),
            )),
        }
    }

    /// A string that must not be empty: an empty one is refused as `missing-member`.
    pub fn non_empty(&self, name: &str) -> Result<&'v str, Refusal> {
        let s = self.string(name)?;
        if s.is_empty() {
            return Err(Refusal::new(
                "missing-member",
                format!("member '{name}' is empty"),
            ));
        }
        Ok(s)
    }

    pub fn optional_string(&self, name: &str) -> Result<Option<&'v str>, Refusal> {
        match self.get(name) {
            None => Ok(None),
            Some(JVal::Str(s)) => Ok(Some(s)),
            Some(_) => Err(Refusal::new(
                "missing-member",
                format!("member '{name}' is not a string"),
            )),
        }
    }

    pub fn boolean(&self, name: &str) -> Result<bool, Refusal> {
        match self.required(name)? {
            JVal::Bool(b) => Ok(*b),
            _ => Err(Refusal::new(
                "missing-member",
                format!("member '{name}' is not a boolean"),
            )),
        }
    }

    pub fn array(&self, name: &str) -> Result<&'v [JVal], Refusal> {
        match self.required(name)? {
            JVal::Arr(items) => Ok(items),
            _ => Err(Refusal::new(
                "missing-member",
                format!("member '{name}' is not an array"),
            )),
        }
    }
}

/// The `$type` of a discriminated object, or `None` when it carries none.
pub fn discriminator(value: &JVal) -> Option<&str> {
    match value.field("$type") {
        Some(JVal::Str(s)) => Some(s),
        _ => None,
    }
}

/// A discriminated object's canonical value: `$type` plus the members given.
pub fn typed(case: &str, members: Vec<(&str, JVal)>) -> JVal {
    let mut all = vec![("$type".to_string(), JVal::Str(case.to_string()))];
    all.extend(members.into_iter().map(|(k, v)| (k.to_string(), v)));
    JVal::Obj(all)
}

fn str_val(s: &str) -> JVal {
    JVal::Str(s.to_string())
}

// ─── The subject's vocabulary ────────────────────────────────────────────────

/// How the codec reads one action BENEATH another: hand it the sub-document and the arm's name in
/// the composition (a sequence member's index, or the composition's own arm name). The codec
/// counts and depth-checks it BEFORE it is read — the program-shape limits are top-down (§2 rule
/// 11).
pub type ChildReader<'r, A> = dyn FnMut(&JVal, &str) -> Result<A, Refusal> + 'r;

/// What a subject puts in the referenced positions (§3, §10.7): its action and op codecs. The
/// fold's view of an action and the state axis's reading of an op are the witness's own, so the
/// codec derives a handler's replay classification and its program-shape bounds from them.
pub trait Vocabulary: DispatchFold + StateWitness {
    /// Decode one action, reading every action beneath it through `child`. A value that is not a
    /// case of the vocabulary is `malformed-referenced-value`; a case carrying a member it does not
    /// declare is `undeclared-member`.
    fn decode_action(
        &self,
        value: &JVal,
        child: &mut ChildReader<'_, Self::Action>,
    ) -> Result<Self::Action, Refusal>;

    /// The action's canonical value.
    fn encode_action(&self, action: &Self::Action) -> JVal;

    /// Decode one op, on the same terms as an action.
    fn decode_op(&self, value: &JVal) -> Result<<Self as StateWitness>::Op, Refusal>;

    /// Decode a `Bounded` diagnostic's referenced value. A subject with no diagnostic vocabulary
    /// keeps the default: the position holds nothing it can decode.
    fn decode_bounded(&self, _value: &JVal) -> Result<Diagnostic, Refusal> {
        Err(Refusal::new(
            "malformed-referenced-value",
            "this subject has no diagnostic vocabulary for a Bounded diagnostic",
        ))
    }

    /// Encode a `Bounded` diagnostic, or `None` where the subject has no vocabulary for one.
    fn encode_bounded(&self, _diagnostic: &Diagnostic) -> Option<JVal> {
        None
    }
}

type Op<V> = <V as StateWitness>::Op;

// ─── The handler document ────────────────────────────────────────────────────

/// The running tally of the program-shape limits across one handler's compute stages.
struct Shape {
    actions: usize,
}

fn decode_stage_action<V: Vocabulary>(
    vocab: &V,
    value: &JVal,
    shape: &mut Shape,
    depth: usize,
    path: &str,
) -> Result<V::Action, Refusal> {
    if depth > ACTION_DEPTH {
        return Err(Refusal::limit(
            "actionDepth",
            format!("{path}: the action nests past the actionDepth limit of {ACTION_DEPTH}"),
        ));
    }
    shape.actions += 1;
    if shape.actions > ACTIONS_PER_PROGRAM {
        return Err(Refusal::limit(
            "actionsPerProgram",
            format!(
                "{path}: the handler declares past the actionsPerProgram limit of {ACTIONS_PER_PROGRAM}"
            ),
        ));
    }
    let action = {
        let mut child = |sub: &JVal, arm: &str| {
            decode_stage_action(vocab, sub, shape, depth + 1, &format!("{path}/{arm}"))
        };
        vocab.decode_action(value, &mut child)?
    };
    match vocab.view(&action) {
        ActionView::Repeat { bound, .. } => {
            let declared = match bound {
                Bound::Literal(n) => n,
                Bound::Parameter { hi, .. } => hi,
            };
            if declared > REPEAT_BOUND {
                return Err(Refusal::limit(
                    "repeatBound",
                    format!(
                        "{path}: a repeat's bound passes the repeatBound limit of {REPEAT_BOUND}"
                    ),
                ));
            }
        }
        ActionView::Each { collection, .. } if collection.len() > EACH_COLLECTION => {
            return Err(Refusal::limit(
                "eachCollection",
                format!(
                    "{path}: an iteration's collection passes the eachCollection limit of {EACH_COLLECTION}"
                ),
            ));
        }
        _ => {}
    }
    Ok(action)
}

/// Refuse a stage action whose LOWERED form passes [`MAX_LOWERED_ACTIONS`] (fuaran#3032, reference
/// D104): a host-declared limit, measured from the declared form once it is within §2.11, before
/// any walk lowers an `Each`. Within the shape limits a 2 KB document still lowers to 10^9 bodies.
fn refuse_lowered_size<V: Vocabulary>(
    vocab: &V,
    action: &V::Action,
    path: &str,
) -> Result<(), Refusal> {
    if lowered_size(vocab, action) > MAX_LOWERED_ACTIONS {
        return Err(Refusal::limit(
            "loweredActions",
            format!(
                "{path}: the action lowers past the loweredActions limit of {MAX_LOWERED_ACTIONS}"
            ),
        ));
    }
    Ok(())
}

/// Refuse a call declaring a result target at any depth the composition shapes reach (§9.5).
fn refuse_declared_target<V: Vocabulary>(vocab: &V, action: &V::Action) -> Result<(), Refusal> {
    let mut pending = vec![action.clone()];
    while let Some(a) = pending.pop() {
        match vocab.view(&a) {
            ActionView::Call {
                declares_target: true,
                ..
            } => {
                return Err(Refusal::new(
                    "tree-declared-result-target",
                    "a call declares a result target; a handler declares where its own results land",
                ));
            }
            ActionView::Sequence(members) => pending.extend(members),
            ActionView::Choose {
                when_true,
                when_false,
                ..
            } => {
                pending.push(when_true);
                pending.push(when_false);
            }
            ActionView::Repeat { body, .. } | ActionView::Each { body, .. } => pending.push(body),
            ActionView::Assign { .. }
            | ActionView::Call { .. }
            | ActionView::Require(_)
            | ActionView::Leaf => {}
        }
    }
    Ok(())
}

fn decode_ops<V: Vocabulary>(vocab: &V, obj: &Obj<'_>) -> Result<Vec<Op<V>>, Refusal> {
    obj.array("ops")?
        .iter()
        .map(|op| vocab.decode_op(op))
        .collect()
}

/// Decode one server effect (§5.1).
pub fn decode_server_effect<V: Vocabulary>(
    vocab: &V,
    value: &JVal,
) -> Result<ServerEffect<Op<V>>, Refusal> {
    let what = "the effect";
    match discriminator(value) {
        Some("RunQuery") => {
            let o = Obj::declared(
                value,
                &["$type", "name", "pipeline", "source"],
                what,
                "missing-member",
            )?;
            Ok(ServerEffect::RunQuery {
                name: o.non_empty("name")?.to_string(),
                source: o.required("source")?.clone(),
                pipeline: o.array("pipeline")?.to_vec(),
            })
        }
        Some("ApplyOps") => {
            let o = Obj::declared(value, &["$type", "ops"], what, "missing-member")?;
            Ok(ServerEffect::ApplyOps(decode_ops(vocab, &o)?))
        }
        Some("EmitPatch") => {
            let o = Obj::declared(value, &["$type", "ops"], what, "missing-member")?;
            Ok(ServerEffect::EmitPatch(decode_ops(vocab, &o)?))
        }
        Some("HostCall") => {
            let o = Obj::declared(
                value,
                &["$type", "args", "fn", "into"],
                what,
                "missing-member",
            )?;
            Ok(ServerEffect::HostCall {
                function: o.non_empty("fn")?.to_string(),
                args: o.required("args")?.clone(),
                // Optional, and non-empty when present (§2): an empty slot names nothing to bind.
                into: match o.get("into") {
                    None => None,
                    Some(_) => Some(o.non_empty("into")?.to_string()),
                },
            })
        }
        Some("Notify") => {
            let o = Obj::declared(
                value,
                &["$type", "channel", "payload"],
                what,
                "missing-member",
            )?;
            Ok(ServerEffect::Notify {
                channel: o.non_empty("channel")?.to_string(),
                payload: o.required("payload")?.clone(),
            })
        }
        Some("Report") => {
            let o = Obj::declared(
                value,
                &["$type", "code", "message", "severity"],
                what,
                "missing-member",
            )?;
            Ok(ServerEffect::Report {
                code: o.non_empty("code")?.to_string(),
                severity: o.non_empty("severity")?.to_string(),
                message: o.string("message")?.to_string(),
            })
        }
        Some(_) => Err(Refusal::new(
            "unknown-effect-arm",
            "the effect names an arm outside the closed server-effect vocabulary",
        )),
        None => Err(Refusal::new(
            "missing-member",
            "the effect carries no '$type'",
        )),
    }
}

/// Encode one server effect canonically.
pub fn encode_server_effect<V: Vocabulary>(vocab: &V, effect: &ServerEffect<Op<V>>) -> JVal {
    let ops = |ops: &[Op<V>]| JVal::Arr(ops.iter().map(|op| vocab.encode_op(op)).collect());
    match effect {
        ServerEffect::RunQuery {
            name,
            source,
            pipeline,
        } => typed(
            "RunQuery",
            vec![
                ("name", str_val(name)),
                ("pipeline", JVal::Arr(pipeline.clone())),
                ("source", source.clone()),
            ],
        ),
        ServerEffect::ApplyOps(o) => typed("ApplyOps", vec![("ops", ops(o))]),
        ServerEffect::EmitPatch(o) => typed("EmitPatch", vec![("ops", ops(o))]),
        ServerEffect::HostCall {
            function,
            args,
            into,
        } => {
            let mut members = vec![("args", args.clone()), ("fn", str_val(function))];
            if let Some(slot) = into {
                members.push(("into", str_val(slot)));
            }
            typed("HostCall", members)
        }
        ServerEffect::Notify { channel, payload } => typed(
            "Notify",
            vec![("channel", str_val(channel)), ("payload", payload.clone())],
        ),
        ServerEffect::Report {
            code,
            severity,
            message,
        } => typed(
            "Report",
            vec![
                ("code", str_val(code)),
                ("message", str_val(message)),
                ("severity", str_val(severity)),
            ],
        ),
    }
}

/// Decode a handler document (§4), with every program-shape limit, the landing-slot rule over
/// the subject's reserved namespace, and the declared-result-target rule.
pub fn decode_handler<V: Vocabulary>(
    vocab: &V,
    value: &JVal,
) -> Result<Handler<V::Action, Op<V>>, Refusal> {
    if discriminator(value) != Some("Handler") {
        return Err(Refusal::new(
            "missing-member",
            "the document is not a handler document",
        ));
    }
    let o = Obj::declared(
        value,
        &["$type", "name", "stages"],
        "the handler",
        "missing-member",
    )?;
    let name = o.string("name")?;
    if name.is_empty() {
        return Err(Refusal::new("empty-name", "the handler's name is empty"));
    }
    if name.chars().count() > 256 {
        return Err(Refusal::new(
            "name-too-long",
            "the handler's name is over 256 characters",
        ));
    }
    let mut shape = Shape { actions: 0 };
    let mut stages = Vec::new();
    for (index, stage) in o.array("stages")?.iter().enumerate() {
        match discriminator(stage) {
            Some("Compute") => {
                let s = Obj::declared(stage, &["$type", "action"], "a stage", "missing-member")?;
                let action = decode_stage_action(
                    vocab,
                    s.required("action")?,
                    &mut shape,
                    1,
                    &format!("stages[{index}].action"),
                )?;
                refuse_lowered_size(vocab, &action, &format!("stages[{index}].action"))?;
                refuse_declared_target(vocab, &action)?;
                stages.push(Stage::Compute(action));
            }
            Some("Effect") => {
                let s = Obj::declared(stage, &["$type", "effect"], "a stage", "missing-member")?;
                let effect = decode_server_effect(vocab, s.required("effect")?)?;
                if let ServerEffect::HostCall {
                    into: Some(slot), ..
                } = &effect
                {
                    if vocab.is_reserved(slot) {
                        return Err(Refusal::new(
                            "host-reserved-landing-slot",
                            format!(
                                "stages[{index}]: the landing slot is under the host-reserved '{}' namespace",
                                vocab.reserved_prefix()
                            ),
                        ));
                    }
                }
                stages.push(Stage::Effect(effect));
            }
            _ => {
                return Err(Refusal::new(
                    "unknown-stage-kind",
                    format!("stages[{index}] is not a stage kind; there are exactly two"),
                ));
            }
        }
    }
    Ok(Handler {
        name: name.to_string(),
        stages,
    })
}

/// Encode a handler document canonically.
pub fn encode_handler<V: Vocabulary>(vocab: &V, handler: &Handler<V::Action, Op<V>>) -> JVal {
    let stages = handler
        .stages
        .iter()
        .map(|stage| match stage {
            Stage::Compute(action) => {
                typed("Compute", vec![("action", vocab.encode_action(action))])
            }
            Stage::Effect(effect) => typed(
                "Effect",
                vec![("effect", encode_server_effect(vocab, effect))],
            ),
        })
        .collect();
    typed(
        "Handler",
        vec![
            ("name", str_val(&handler.name)),
            ("stages", JVal::Arr(stages)),
        ],
    )
}

// ─── Replay safety (§7.4, §7.5, at the toy subject §10.7) ────────────────────

/// The three-valued classification. `Unknown` is not rounded to either neighbour.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReplaySafety {
    Safe,
    Unknown,
    Unsafe,
}

impl ReplaySafety {
    pub fn as_str(self) -> &'static str {
        match self {
            ReplaySafety::Safe => "safe",
            ReplaySafety::Unknown => "unknown",
            ReplaySafety::Unsafe => "unsafe",
        }
    }
}

/// The host's query posture: the one input to the derivation that is the host's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryPosture {
    PureRead,
    Reaching,
}

/// The grade a defect token forces.
pub fn grade(token: &str) -> ReplaySafety {
    match token {
        "opaque-host-call" | "outbound-notification" | "staged-query" => ReplaySafety::Unsafe,
        _ => ReplaySafety::Unknown,
    }
}

fn push_token(tokens: &mut Vec<&'static str>, token: &'static str) {
    if !tokens.contains(&token) {
        tokens.push(token);
    }
}

/// An action's reasons, from the fold's view of it: a call is inert in a stage; a sequence is the
/// union of its members'; a literal write contributes nothing and a bound one `non-literal-write`;
/// a guard, a branch and a parameter-bound repeat are `undecidable-action` (a branch and a repeat
/// then add their arms' and body's); an iteration its body's where the collection has an element;
/// and a leaf is `undecidable-action`.
fn action_reasons<D: DispatchFold>(fold: &D, action: &D::Action, tokens: &mut Vec<&'static str>) {
    match fold.view(action) {
        ActionView::Call { .. } => {}
        ActionView::Sequence(members) => {
            for m in &members {
                action_reasons(fold, m, tokens);
            }
        }
        ActionView::Assign { from, .. } => {
            if from.is_some() {
                push_token(tokens, "non-literal-write");
            }
        }
        ActionView::Require(_) | ActionView::Leaf => push_token(tokens, "undecidable-action"),
        ActionView::Choose {
            when_true,
            when_false,
            ..
        } => {
            push_token(tokens, "undecidable-action");
            action_reasons(fold, &when_true, tokens);
            action_reasons(fold, &when_false, tokens);
        }
        ActionView::Repeat { bound, body } => {
            if let Bound::Parameter { .. } = bound {
                push_token(tokens, "undecidable-action");
            }
            action_reasons(fold, &body, tokens);
        }
        ActionView::Each {
            collection, body, ..
        } => {
            if !collection.is_empty() {
                action_reasons(fold, &body, tokens);
            }
        }
    }
}

/// A handler's replay classification and its reasons — `(stage, token)`, distinct within a stage,
/// never merged across stages — with the verdict DERIVED from the reasons.
pub fn replay<V: Vocabulary>(
    vocab: &V,
    handler: &Handler<V::Action, Op<V>>,
    posture: QueryPosture,
) -> (ReplaySafety, Vec<(usize, &'static str)>) {
    let mut reasons = Vec::new();
    for (index, stage) in handler.stages.iter().enumerate() {
        let mut tokens = Vec::new();
        match stage {
            Stage::Compute(action) => action_reasons(vocab, action, &mut tokens),
            Stage::Effect(effect) => match effect {
                ServerEffect::HostCall { .. } => push_token(&mut tokens, "opaque-host-call"),
                ServerEffect::Notify { .. } => push_token(&mut tokens, "outbound-notification"),
                ServerEffect::RunQuery { .. } => {
                    if posture == QueryPosture::Reaching {
                        push_token(&mut tokens, "staged-query");
                    }
                }
                ServerEffect::Report { .. } => {}
                ServerEffect::ApplyOps(ops) | ServerEffect::EmitPatch(ops) => {
                    if ops.iter().any(|op| vocab.absolute_target(op).is_none()) {
                        push_token(&mut tokens, "relative-addressing");
                    }
                }
            },
        }
        reasons.extend(tokens.into_iter().map(|t| (index, t)));
    }
    let verdict = reasons
        .iter()
        .map(|(_, t)| grade(t))
        .max()
        .unwrap_or(ReplaySafety::Safe);
    (verdict, reasons)
}

// ─── The outcome document (§6.3) ─────────────────────────────────────────────

fn decode_denial(value: &JVal) -> Result<Denial, Refusal> {
    match discriminator(value) {
        Some("Unregistered") => {
            let o = Obj::declared(
                value,
                &["$type", "capability"],
                "the denial",
                "missing-member",
            )?;
            Ok(Denial::Unregistered {
                capability: o.non_empty("capability")?.to_string(),
            })
        }
        Some("GateRefused") => {
            let o = Obj::declared(
                value,
                &["$type", "capability", "origin"],
                "the denial",
                "missing-member",
            )?;
            Ok(Denial::GateRefused {
                capability: o.non_empty("capability")?.to_string(),
                origin: o.optional_string("origin")?.map(str::to_string),
            })
        }
        Some(_) => Err(Refusal::new(
            "unknown-effect-arm",
            "the denial names an arm outside §5.3",
        )),
        None => Err(Refusal::new(
            "missing-member",
            "the denial carries no '$type'",
        )),
    }
}

/// A denial's canonical value.
pub fn encode_denial(denial: &Denial) -> JVal {
    match denial {
        Denial::Unregistered { capability } => {
            typed("Unregistered", vec![("capability", str_val(capability))])
        }
        Denial::GateRefused { capability, origin } => {
            let mut members = vec![("capability", str_val(capability))];
            if let Some(o) = origin {
                members.push(("origin", str_val(o)));
            }
            typed("GateRefused", members)
        }
    }
}

fn decode_diagnostic<V: Vocabulary>(vocab: &V, value: &JVal) -> Result<HandlerDiagnostic, Refusal> {
    let what = "the diagnostic";
    let failure = |value: &JVal| -> Result<(String, String), Refusal> {
        let o = Obj::declared(
            value,
            &["$type", "capability", "reason"],
            what,
            "missing-member",
        )?;
        Ok((
            o.non_empty("capability")?.to_string(),
            o.string("reason")?.to_string(),
        ))
    };
    match discriminator(value) {
        Some("Bounded") => {
            let o = Obj::declared(value, &["$type", "diagnostic"], what, "missing-member")?;
            Ok(HandlerDiagnostic::Bounded(
                vocab.decode_bounded(o.required("diagnostic")?)?,
            ))
        }
        Some("Denied") => {
            let o = Obj::declared(value, &["$type", "denial"], what, "missing-member")?;
            Ok(HandlerDiagnostic::Denied(decode_denial(
                o.required("denial")?,
            )?))
        }
        Some("Failed") => {
            let (capability, reason) = failure(value)?;
            Ok(HandlerDiagnostic::Failed { capability, reason })
        }
        Some("PerformFailed") => {
            let (capability, reason) = failure(value)?;
            Ok(HandlerDiagnostic::PerformFailed { capability, reason })
        }
        Some("HandlerUnregistered") => match value {
            JVal::Obj(members) if members.len() == 1 => Ok(HandlerDiagnostic::HandlerUnregistered),
            _ => Err(Refusal::new(
                "endpoint-echoed",
                "an unregistered-handler diagnostic carries a member",
            )),
        },
        Some(_) => Err(Refusal::new(
            "unknown-effect-arm",
            "the diagnostic names an arm outside §6.5",
        )),
        None => Err(Refusal::new(
            "missing-member",
            "the diagnostic carries no '$type'",
        )),
    }
}

/// Decode an outcome document (§6.3), refusing the one impossible shape (§6.4).
pub fn decode_outcome<V: Vocabulary>(
    vocab: &V,
    value: &JVal,
) -> Result<HandlerReport<Op<V>>, Refusal> {
    if discriminator(value) != Some("HandlerReport") {
        return Err(Refusal::new(
            "missing-member",
            "the document is not an outcome document",
        ));
    }
    let o = Obj::declared(
        value,
        &[
            "$type",
            "committed",
            "diagnostics",
            "notifications",
            "patches",
            "performed",
        ],
        "the outcome",
        "missing-member",
    )?;
    let committed = o.boolean("committed")?;
    let diagnostics = o
        .array("diagnostics")?
        .iter()
        .map(|d| decode_diagnostic(vocab, d))
        .collect::<Result<Vec<_>, _>>()?;
    let notifications = o
        .array("notifications")?
        .iter()
        .map(|n| {
            let n = Obj::declared(
                n,
                &["channel", "payload"],
                "a notification",
                "missing-member",
            )?;
            Ok((
                n.non_empty("channel")?.to_string(),
                n.required("payload")?.clone(),
            ))
        })
        .collect::<Result<Vec<_>, Refusal>>()?;
    let patches = o
        .array("patches")?
        .iter()
        .map(|p| vocab.decode_op(p))
        .collect::<Result<Vec<_>, _>>()?;
    let performed = o
        .array("performed")?
        .iter()
        .map(|p| match p {
            JVal::Str(s) if !s.is_empty() => Ok(s.clone()),
            JVal::Str(_) => Err(Refusal::new(
                "missing-member",
                "a performed entry is an empty capability string",
            )),
            _ => Err(Refusal::new(
                "missing-member",
                "a performed entry is not a capability string",
            )),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let perform_failed = diagnostics
        .iter()
        .any(|d| matches!(d, HandlerDiagnostic::PerformFailed { .. }));
    if !committed && !performed.is_empty() && !perform_failed {
        return Err(Refusal::new(
            "impossible-outcome",
            "an uncommitted outcome reports work performed without a PerformFailed",
        ));
    }
    Ok(HandlerReport {
        committed,
        diagnostics,
        notifications,
        patches,
        performed,
    })
}

/// Encode an outcome document canonically, or refuse where a `Bounded` diagnostic has no form at
/// the subject.
pub fn encode_outcome<V: Vocabulary>(
    vocab: &V,
    report: &HandlerReport<Op<V>>,
) -> Result<JVal, Refusal> {
    let diagnostics = report
        .diagnostics
        .iter()
        .map(|d| {
            Ok(match d {
                HandlerDiagnostic::Bounded(b) => typed(
                    "Bounded",
                    vec![(
                        "diagnostic",
                        vocab.encode_bounded(b).ok_or_else(|| {
                            Refusal::new(
                                "malformed-referenced-value",
                                "this subject has no form for a Bounded diagnostic",
                            )
                        })?,
                    )],
                ),
                HandlerDiagnostic::Denied(denial) => {
                    typed("Denied", vec![("denial", encode_denial(denial))])
                }
                HandlerDiagnostic::Failed { capability, reason } => typed(
                    "Failed",
                    vec![
                        ("capability", str_val(capability)),
                        ("reason", str_val(reason)),
                    ],
                ),
                HandlerDiagnostic::PerformFailed { capability, reason } => typed(
                    "PerformFailed",
                    vec![
                        ("capability", str_val(capability)),
                        ("reason", str_val(reason)),
                    ],
                ),
                HandlerDiagnostic::HandlerUnregistered => typed("HandlerUnregistered", Vec::new()),
            })
        })
        .collect::<Result<Vec<_>, Refusal>>()?;
    Ok(typed(
        "HandlerReport",
        vec![
            ("committed", JVal::Bool(report.committed)),
            ("diagnostics", JVal::Arr(diagnostics)),
            (
                "notifications",
                JVal::Arr(
                    report
                        .notifications
                        .iter()
                        .map(|(channel, payload)| {
                            JVal::Obj(vec![
                                ("channel".to_string(), str_val(channel)),
                                ("payload".to_string(), payload.clone()),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "patches",
                JVal::Arr(report.patches.iter().map(|p| vocab.encode_op(p)).collect()),
            ),
            (
                "performed",
                JVal::Arr(report.performed.iter().map(|p| str_val(p)).collect()),
            ),
        ],
    ))
}

// ─── The vocabulary-free documents ───────────────────────────────────────────

/// An invocation (§8.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invocation {
    pub endpoint: String,
    pub node_id: String,
    pub idempotency_key: Option<String>,
}

pub fn decode_invocation(value: &JVal) -> Result<Invocation, Refusal> {
    if discriminator(value) != Some("Invocation") {
        return Err(Refusal::new(
            "missing-member",
            "the document is not an invocation document",
        ));
    }
    let o = Obj::declared(
        value,
        &["$type", "endpoint", "idempotencyKey", "nodeId"],
        "the invocation",
        "missing-member",
    )?;
    let endpoint = o.non_empty("endpoint")?.to_string();
    let node_id = o.non_empty("nodeId")?.to_string();
    let idempotency_key = match o.optional_string("idempotencyKey")? {
        None => None,
        Some("") => {
            return Err(Refusal::new(
                "empty-idempotency-key",
                "the idempotency key is present and empty",
            ));
        }
        Some(k) if k.chars().count() > 128 => {
            return Err(Refusal::new(
                "idempotency-key-too-long",
                "the idempotency key exceeds 128 characters",
            ));
        }
        Some(k) => Some(k.to_string()),
    };
    Ok(Invocation {
        endpoint,
        node_id,
        idempotency_key,
    })
}

pub fn encode_invocation(invocation: &Invocation) -> JVal {
    let mut members = vec![
        ("endpoint", str_val(&invocation.endpoint)),
        ("nodeId", str_val(&invocation.node_id)),
    ];
    if let Some(k) = &invocation.idempotency_key {
        members.push(("idempotencyKey", str_val(k)));
    }
    typed("Invocation", members)
}

/// The one registered reference slot (§9.2).
pub const LOGIC_TREE_SLOT: &str = "fuaran.program/logic-tree";

/// A composition surface's reference to a program (§9.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogicTreeRef {
    pub reference: String,
    pub hash: Option<String>,
}

pub(crate) fn is_content_address(s: &str) -> bool {
    match s.strip_prefix("sha256:") {
        Some(hex) => {
            hex.len() == 64
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }
        None => false,
    }
}

pub fn decode_logic_tree_ref(value: &JVal) -> Result<LogicTreeRef, Refusal> {
    if discriminator(value) != Some("LogicTreeRef") {
        return Err(Refusal::new(
            "missing-member",
            "the document is not a logic-tree reference",
        ));
    }
    let o = Obj::declared(
        value,
        &["$type", "hash", "ref", "slot"],
        "the reference",
        "missing-member",
    )?;
    let reference = o.string("ref")?;
    if reference.is_empty() || reference.chars().count() > 256 {
        return Err(Refusal::new(
            "missing-member",
            "the reference identifier is not 1-256 characters",
        ));
    }
    if o.string("slot")? != LOGIC_TREE_SLOT {
        return Err(Refusal::new(
            "unknown-slot",
            "the slot is not a registered reference slot",
        ));
    }
    let hash = match o.get("hash") {
        None => None,
        Some(JVal::Str(h)) if is_content_address(h) => Some(h.clone()),
        Some(_) => {
            return Err(Refusal::new(
                "malformed-content-address",
                "the hash is not 'sha256:' and 64 lower-case hex digits",
            ));
        }
    };
    Ok(LogicTreeRef {
        reference: reference.to_string(),
        hash,
    })
}

pub fn encode_logic_tree_ref(reference: &LogicTreeRef) -> JVal {
    let mut members = vec![
        ("ref", str_val(&reference.reference)),
        ("slot", str_val(LOGIC_TREE_SLOT)),
    ];
    if let Some(h) = &reference.hash {
        members.push(("hash", str_val(h)));
    }
    typed("LogicTreeRef", members)
}

/// A value's canonical bytes.
pub fn canonical(value: &JVal) -> String {
    render_canonical(value)
}
