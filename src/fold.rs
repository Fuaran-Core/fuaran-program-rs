//! The bounded fold — the one place anything here interprets an action.
//!
//! The fold is DOMAIN-GENERIC: it reads an action only through a witness's
//! [`view`](crate::witness::DispatchFold::view) of it, asks the witness what a leaf does, and
//! threads the store. Written against the reference's model of the fold (its `fold` over the eight
//! view shapes), arm for arm; the model is the specification and this file is hand-written to meet
//! it — nothing here is extracted from it.
//!
//! # The safety property
//!
//! A program that arrived over the wire is data, not code. The fold holds no closure and never
//! invokes one an action carries: it reads an action only through `view`, `lower` and `describe`,
//! and only a witness could reach a closure, so the witness carries the matching obligation. The
//! only store mutation is the `Assign` shape's one write; the only outward reach is the at-most-one
//! effect each leaf lowers to.
//!
//! # Where a placement attaches
//!
//! Recognising a call is the FOLD's job, at every depth, because only the fold knows where in a
//! sequence the call sits. What a call MEANS is the placement's, through [`HandlerArm`]: a
//! placement that answers is folded in place — the store its answer leaves is the store the rest of
//! the sequence sees — and one that declines gets the documented no-op.

use crate::prelude::*;
use crate::witness::{ActionView, Bound, DispatchFold, ExprResolution, LeafOutcome};
use fuaran_core::json::JVal;

/// A readable "this did nothing, on purpose" signal. Both arms name the action by its log-safe
/// description only: every string inside an action came off an untrusted wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Diagnostic {
    /// The action is inert on the bounded path — it has no form at this placement.
    UnsupportedOnBoundedPath { node_id: String, action: String },
    /// The action was REFUSED, not merely inert: a refused leaf, a reserved write, a halt.
    Refused {
        node_id: String,
        action: String,
        reason: String,
    },
}

impl Diagnostic {
    /// A log-safe description.
    pub fn describe(&self) -> String {
        match self {
            Diagnostic::UnsupportedOnBoundedPath { node_id, action } => format!(
                "action '{action}' on node '{node_id}' is inert on the bounded path (it has no form for this loop)"
            ),
            Diagnostic::Refused {
                node_id,
                action,
                reason,
            } => format!("action '{action}' on node '{node_id}' was refused: {reason}"),
        }
    }
}

/// The outcome of folding one action: the store as the fold left it, the effects reached in order,
/// the diagnostics, and whether a guard HALTED the fold. `store` is the store AS OF THE HALT — the
/// fold never rolls back; a placement that does is the handler, whose atomicity unit it is.
#[derive(Debug, Clone, PartialEq)]
pub struct Outcome<S, F> {
    pub store: S,
    pub effects: Vec<F>,
    pub diagnostics: Vec<Diagnostic>,
    pub halted: bool,
}

impl<S, F> Outcome<S, F> {
    fn store_only(store: S) -> Self {
        Outcome {
            store,
            effects: Vec::new(),
            diagnostics: Vec::new(),
            halted: false,
        }
    }

    fn diagnosed(store: S, diagnostic: Diagnostic, halted: bool) -> Self {
        Outcome {
            store,
            effects: Vec::new(),
            diagnostics: vec![diagnostic],
            halted,
        }
    }

    /// Compose `next` after `self` as a sequence composes its members: `next`'s store and halt,
    /// the lists concatenated in order.
    fn then(mut self, next: Outcome<S, F>) -> Self {
        self.store = next.store;
        self.effects.extend(next.effects);
        self.diagnostics.extend(next.diagnostics);
        self.halted = next.halted;
        self
    }
}

/// A placement's answer to a call the fold recognised: the store as the answer left it, the
/// effects it produced and the diagnostics it wants folded in. It carries no halt, by its type: a
/// handler is its own atomicity unit, so one that failed rolled itself back and the fold carries on.
#[derive(Debug, Clone, PartialEq)]
pub struct Answer<S, F> {
    pub store: S,
    pub effects: Vec<F>,
    pub diagnostics: Vec<Diagnostic>,
}

/// What a call means at a placement. `None` DECLINES — the documented no-op a call is wherever
/// nothing is registered. A placement threads its own accumulation (a committed tree, an audit
/// trail) through `&mut self`, which the fold knows nothing about.
pub trait HandlerArm<D: DispatchFold> {
    fn answer(
        &mut self,
        fold: &D,
        node_id: &str,
        endpoint: &str,
        store: &D::Store,
    ) -> Option<Answer<D::Store, D::Effect>>;
}

/// The arm that declines every call: the only arm a placement with no handler registry can
/// honestly offer. Named rather than implied, so "this placement runs no handlers" is a statement.
#[derive(Debug, Clone, Copy, Default)]
pub struct Inert;

impl<D: DispatchFold> HandlerArm<D> for Inert {
    fn answer(
        &mut self,
        _fold: &D,
        _node_id: &str,
        _endpoint: &str,
        _store: &D::Store,
    ) -> Option<Answer<D::Store, D::Effect>> {
        None
    }
}

/// A scope defect, decided from the tree alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeDefect {
    /// A placeholder read where no enclosing `Each` binds it.
    UnboundPlaceholder(String),
    /// An `Each` rebinding a name an enclosing one already binds.
    ShadowedPlaceholder(String),
}

impl ScopeDefect {
    pub fn describe(&self) -> String {
        match self {
            ScopeDefect::UnboundPlaceholder(p) => {
                format!("the placeholder '{p}' is read where no enclosing Each binds it")
            }
            ScopeDefect::ShadowedPlaceholder(p) => {
                format!("the placeholder '{p}' is bound again inside an Each that already binds it")
            }
        }
    }
}

/// The scope defects of an action, distinct, in walk order. The body of an `Each` is walked once,
/// unsubstituted: scope is a property of the form, not of any element.
pub fn scope_defects<D: DispatchFold>(fold: &D, action: &D::Action) -> Vec<ScopeDefect> {
    fn go<D: DispatchFold>(
        fold: &D,
        bound: &mut Vec<String>,
        action: &D::Action,
        out: &mut Vec<ScopeDefect>,
    ) {
        for p in fold.placeholders(action) {
            if !bound.contains(&p) {
                push_distinct(out, ScopeDefect::UnboundPlaceholder(p));
            }
        }
        match fold.view(action) {
            ActionView::Sequence(members) => {
                for m in &members {
                    go(fold, bound, m, out);
                }
            }
            ActionView::Choose {
                when_true,
                when_false,
                ..
            } => {
                go(fold, bound, &when_true, out);
                go(fold, bound, &when_false, out);
            }
            ActionView::Repeat { body, .. } => go(fold, bound, &body, out),
            ActionView::Each {
                placeholder, body, ..
            } => {
                if bound.contains(&placeholder) {
                    push_distinct(out, ScopeDefect::ShadowedPlaceholder(placeholder.clone()));
                }
                bound.push(placeholder);
                go(fold, bound, &body, out);
                bound.pop();
            }
            ActionView::Assign { .. }
            | ActionView::Call { .. }
            | ActionView::Require(_)
            | ActionView::Leaf => {}
        }
    }
    let mut out = Vec::new();
    go(fold, &mut Vec::new(), action, &mut out);
    out
}

fn push_distinct(out: &mut Vec<ScopeDefect>, defect: ScopeDefect) {
    if !out.contains(&defect) {
        out.push(defect);
    }
}

/// The lowered form of an `Each`: its body once per element, in order, each substituted.
pub fn lowered<D: DispatchFold>(
    fold: &D,
    collection: &[JVal],
    placeholder: &str,
    body: &D::Action,
) -> Vec<D::Action> {
    collection
        .iter()
        .map(|element| fold.substitute(placeholder, element, body))
        .collect()
}

/// Fold one action against the store, with a placement's arm for the call shape.
///
/// An ill-scoped program is refused at entry, before its first step: a halt naming the first
/// defect, with nothing run, written or emitted.
pub fn run<D: DispatchFold, H: HandlerArm<D>>(
    fold: &D,
    arm: &mut H,
    node_id: &str,
    action: &D::Action,
    store: D::Store,
) -> Outcome<D::Store, D::Effect> {
    if let Some(defect) = scope_defects(fold, action).into_iter().next() {
        return Outcome::diagnosed(
            store,
            refusal(fold, node_id, action, defect.describe()),
            true,
        );
    }
    step(fold, arm, node_id, action, store)
}

/// [`run`] at a placement that runs no handlers: the same fold, answering every call with
/// [`Inert`]. A placement without handlers differs from one with them in what it ANSWERS, never in
/// how it interprets.
pub fn run_inert<D: DispatchFold>(
    fold: &D,
    node_id: &str,
    action: &D::Action,
    store: D::Store,
) -> Outcome<D::Store, D::Effect> {
    run(fold, &mut Inert, node_id, action, store)
}

fn refusal<D: DispatchFold>(
    fold: &D,
    node_id: &str,
    action: &D::Action,
    reason: impl Into<String>,
) -> Diagnostic {
    Diagnostic::Refused {
        node_id: node_id.to_string(),
        action: fold.describe(action),
        reason: reason.into(),
    }
}

/// Members in order, threading the store, stopping at the first that halts.
fn many<D: DispatchFold, H: HandlerArm<D>>(
    fold: &D,
    arm: &mut H,
    node_id: &str,
    members: &[D::Action],
    store: D::Store,
) -> Outcome<D::Store, D::Effect> {
    let mut acc = Outcome::store_only(store);
    for member in members {
        if acc.halted {
            break;
        }
        let store = acc.store.clone();
        let next = step(fold, arm, node_id, member, store);
        acc = acc.then(next);
    }
    acc
}

fn step<D: DispatchFold, H: HandlerArm<D>>(
    fold: &D,
    arm: &mut H,
    node_id: &str,
    action: &D::Action,
    store: D::Store,
) -> Outcome<D::Store, D::Effect> {
    let halt = |store: D::Store, reason: String| {
        Outcome::diagnosed(store, refusal(fold, node_id, action, reason), true)
    };
    match fold.view(action) {
        // The one store mutation. The reserved namespace is closed to it at every placement; a
        // refused write is a legitimate document doing nothing, not a halt. `from` resolves AT
        // DISPATCH against the store itself, and one that does not resolve writes nothing.
        ActionView::Assign { key, value, from } => {
            if fold.is_reserved(&key) {
                let reason = format!(
                    "the state key is under the host-reserved '{}' namespace",
                    fold.reserved_prefix()
                );
                return Outcome::diagnosed(store, refusal(fold, node_id, action, reason), false);
            }
            let payload = match (&from, value) {
                (Some(expr), _) => match fold.resolve(&store, expr) {
                    ExprResolution::Resolved(v) => Ok(v),
                    ExprResolution::NotResolved => Err(
                        "the bound source did not resolve to a value — no write performed"
                            .to_string(),
                    ),
                    ExprResolution::Errored(m) => Err(format!("{m} — no write performed")),
                },
                (None, Some(v)) => Ok(v),
                (None, None) => Err(
                    "the write declares neither a literal nor a bound source — no write performed"
                        .to_string(),
                ),
            };
            match payload {
                Ok(v) => Outcome::store_only(fold.assign(&key, v, store)),
                Err(reason) => {
                    Outcome::diagnosed(store, refusal(fold, node_id, action, reason), false)
                }
            }
        }

        // A call declaring its own result target is refused: result-target ownership sits with
        // the handler. The reason names neither the endpoint nor the target, both of which came
        // off the wire. Otherwise the placement's arm decides what the call means here.
        ActionView::Call {
            endpoint,
            declares_target,
        } => {
            if declares_target {
                return Outcome::diagnosed(
                    store,
                    refusal(
                        fold,
                        node_id,
                        action,
                        "the call declares a result target; a handler declares where its own results land",
                    ),
                    false,
                );
            }
            match arm.answer(fold, node_id, &endpoint, &store) {
                None => Outcome::diagnosed(
                    store,
                    Diagnostic::UnsupportedOnBoundedPath {
                        node_id: node_id.to_string(),
                        action: fold.describe(action),
                    },
                    false,
                ),
                Some(answer) => Outcome {
                    store: answer.store,
                    effects: answer.effects,
                    diagnostics: answer.diagnostics,
                    halted: false,
                },
            }
        }

        // The halting guard: the boolean true holds and changes nothing; anything else halts,
        // an errored condition carrying the domain's own text as the reason.
        ActionView::Require(condition) => match fold.resolve(&store, &condition) {
            ExprResolution::Resolved(JVal::Bool(true)) => Outcome::store_only(store),
            ExprResolution::Resolved(_) => halt(store, "the guard did not hold".to_string()),
            ExprResolution::NotResolved => {
                halt(store, "the guard did not resolve to a value".to_string())
            }
            ExprResolution::Errored(m) => halt(store, m),
        },

        // Selection. The entry resolves as a guard's does and picks the arm; unresolved or errored
        // halts before either arm. The arm runs as a sequence member would. Then the exit
        // assertion, when carried, must hold after the true arm and fail after the false arm;
        // violated, unresolved or errored it halts AFTER the arm, keeping what the arm did.
        ActionView::Choose {
            entry,
            when_true,
            when_false,
            exit,
        } => match fold.resolve(&store, &entry) {
            ExprResolution::Resolved(v) => {
                let took_true = v == JVal::Bool(true);
                let arm_action = if took_true { &when_true } else { &when_false };
                let outcome = step(fold, arm, node_id, arm_action, store);
                if outcome.halted {
                    return outcome;
                }
                let Some(assertion) = exit else {
                    return outcome;
                };
                let failure = match fold.resolve(&outcome.store, &assertion) {
                    ExprResolution::Resolved(v) if (v == JVal::Bool(true)) == took_true => None,
                    ExprResolution::Resolved(_) => Some(if took_true {
                        "the exit assertion did not hold after the true arm".to_string()
                    } else {
                        "the exit assertion held after the false arm".to_string()
                    }),
                    ExprResolution::NotResolved => {
                        Some("the exit assertion did not resolve to a value".to_string())
                    }
                    ExprResolution::Errored(m) => Some(format!("the exit assertion errored: {m}")),
                };
                match failure {
                    None => outcome,
                    Some(reason) => {
                        let mut outcome = outcome;
                        outcome
                            .diagnostics
                            .push(refusal(fold, node_id, action, reason));
                        outcome.halted = true;
                        outcome
                    }
                }
            }
            ExprResolution::NotResolved => halt(
                store,
                "the branch condition did not resolve to a value".to_string(),
            ),
            ExprResolution::Errored(m) => halt(store, m),
        },

        // Bounded iteration. A literal bound runs the body that many times; a parameter is
        // resolved ONCE at entry, read as a count and range-checked — outside the range the repeat
        // halts before its first iteration, which is what lets the budget price it at `hi`. A
        // negative count is refused: the one guard the model, whose count is a natural, cannot
        // express, so it is the code's.
        ActionView::Repeat { bound, body } => {
            let count = match bound {
                Bound::Literal(count) if count < 0 => {
                    return halt(store, "the repeat's bound is negative".to_string());
                }
                Bound::Literal(count) => count,
                Bound::Parameter { count, lo, hi } => match fold.resolve(&store, &count) {
                    ExprResolution::Resolved(JVal::Num(n))
                        if n >= 0.0 && n <= i64::MAX as f64 && (n as i64) as f64 == n =>
                    {
                        let n = n as i64;
                        if lo <= n && n <= hi {
                            n
                        } else {
                            return halt(
                                store,
                                "the repeat's bound is outside its declared range".to_string(),
                            );
                        }
                    }
                    ExprResolution::Resolved(_) => {
                        return halt(
                            store,
                            "the repeat's bound did not resolve to a count".to_string(),
                        );
                    }
                    ExprResolution::NotResolved => {
                        return halt(
                            store,
                            "the repeat's bound did not resolve to a value".to_string(),
                        );
                    }
                    ExprResolution::Errored(m) => return halt(store, m),
                },
            };
            let mut acc = Outcome::store_only(store);
            for _ in 0..count {
                let store = acc.store.clone();
                let next = step(fold, arm, node_id, &body, store);
                acc = acc.then(next);
                if acc.halted {
                    break;
                }
            }
            acc
        }

        // A leaf is the domain's, and a leaf's refusal does NOT halt: the sequence carries on past
        // it. The fold never recurses into one.
        ActionView::Leaf => match fold.lower(node_id, action, &store) {
            LeafOutcome::Emit(effect) => Outcome {
                store,
                effects: vec![effect],
                diagnostics: Vec::new(),
                halted: false,
            },
            LeafOutcome::Refuse(reason) => {
                Outcome::diagnosed(store, refusal(fold, node_id, action, reason), false)
            }
            LeafOutcome::Decline => Outcome::diagnosed(
                store,
                Diagnostic::UnsupportedOnBoundedPath {
                    node_id: node_id.to_string(),
                    action: fold.describe(action),
                },
                false,
            ),
        },

        ActionView::Sequence(members) => many(fold, arm, node_id, &members, store),

        // Per-element iteration lowers to the core by SUBSTITUTION: what runs is the sequence of
        // the substituted bodies. An empty collection runs nothing.
        ActionView::Each {
            collection,
            placeholder,
            body,
        } => {
            let members = lowered(fold, &collection, &placeholder, &body);
            many(fold, arm, node_id, &members, store)
        }
    }
}
