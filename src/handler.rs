//! The handler placement: a named stage list run in two phases, the handler the unit of atomicity
//! (program wire §4–§6).
//!
//! **PLAN.** Every stage runs in declared order. A compute stage folds (through the one fold, with
//! every call inside it inert — §4.2). An op stage edits the planned state through the state
//! witness, a guard op answering without moving it. A patch, a notification and a report are
//! values. A host call is gated, resolved to a performer and its landing slot checked — and then
//! STAGED, not invoked.
//!
//! **PERFORM.** Reached only if the plan completed. The staged acts run in declaration order; the
//! first that fails stops the rest, nothing the handler planned commits, and the acts that already
//! ran are reported — never absorbed (§6.4).
//!
//! For every effect, registration is consulted first, then the gate, then the argument policy —
//! before an op reaches the apply engine or a performer is looked up as a callable — so nothing can
//! precede the policy decision (§5.4, §6.1).

use crate::fold::{self, Answer, Diagnostic, HandlerArm, Inert};
use crate::prelude::*;
use crate::witness::{DispatchFold, OpView, StateWitness};
use alloc::boxed::Box;
use fuaran_core::json::JVal;

/// One arm of the server-effect vocabulary (§5.1), over a subject's op vocabulary. The query arm's
/// `source` and `pipeline` are the substrate's vocabulary at every subject, carried as values.
#[derive(Debug, Clone, PartialEq)]
pub enum ServerEffect<Op> {
    RunQuery {
        name: String,
        source: JVal,
        pipeline: Vec<JVal>,
    },
    ApplyOps(Vec<Op>),
    HostCall {
        function: String,
        args: JVal,
        into: Option<String>,
    },
    EmitPatch(Vec<Op>),
    Notify {
        channel: String,
        payload: JVal,
    },
    Report {
        code: String,
        severity: String,
        message: String,
    },
}

impl<Op> ServerEffect<Op> {
    /// The capability the gate is asked about — DERIVED, never carried: the arm's own
    /// discriminator, or `host:` + the function for a host call, so a host function named after a
    /// built-in arm can never be permitted by a rule about that arm.
    pub fn capability(&self) -> String {
        match self {
            ServerEffect::RunQuery { .. } => "RunQuery".to_string(),
            ServerEffect::ApplyOps(_) => "ApplyOps".to_string(),
            ServerEffect::HostCall { function, .. } => format!("host:{function}"),
            ServerEffect::EmitPatch(_) => "EmitPatch".to_string(),
            ServerEffect::Notify { .. } => "Notify".to_string(),
            ServerEffect::Report { .. } => "Report".to_string(),
        }
    }
}

/// A stage: the shared algebra, or one gated server effect.
#[derive(Debug, Clone, PartialEq)]
pub enum Stage<A, Op> {
    Compute(A),
    Effect(ServerEffect<Op>),
}

/// A named, ordered list of stages and nothing else.
#[derive(Debug, Clone, PartialEq)]
pub struct Handler<A, Op> {
    pub name: String,
    pub stages: Vec<Stage<A, Op>>,
}

/// An effect that did not run (§5.3). Carries the capability, never the payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Denial {
    /// This host does not have that capability.
    Unregistered { capability: String },
    /// This host has it and refused this use of it; `origin` names the destination when the ground
    /// was one.
    GateRefused {
        capability: String,
        origin: Option<String>,
    },
}

/// Why what happened, happened (§6.5). Log-safe by construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandlerDiagnostic {
    /// The shared evaluator's own diagnostic, passed through unchanged.
    Bounded(Diagnostic),
    Denied(Denial),
    /// A failure while PLANNING: nothing external ran.
    Failed {
        capability: String,
        reason: String,
    },
    /// A failure while PERFORMING: every staged act before it did run.
    PerformFailed {
        capability: String,
        reason: String,
    },
    /// A call reached no registered handler. It does not say which endpoint: that string is
    /// wire-carried.
    HandlerUnregistered,
}

/// The outcome of one handler run (§6.3).
#[derive(Debug, Clone, PartialEq)]
pub struct HandlerReport<Op> {
    pub committed: bool,
    pub diagnostics: Vec<HandlerDiagnostic>,
    pub notifications: Vec<(String, JVal)>,
    pub patches: Vec<Op>,
    /// EXECUTION order: the plan's arms as they ran, then the staged acts as they performed.
    pub performed: Vec<String>,
}

/// A host function: a registered performer, resolved by exact name, answering a value its call's
/// landing slot receives, or declining with its own text.
pub type HostFunction = Box<dyn Fn(&JVal) -> Result<JVal, String>>;

/// An op performer (the state axis's tail): handed the PLANNED state with the op applied, so a
/// performer persisting what the plan produced never folds the ops again outside the core.
pub type OpPerformer<N, Op> = Box<dyn Fn(&N, &Op) -> Result<(), String>>;

/// An argument bound on a capability: the argument `argument`, where an op or effect reaches it,
/// must be one of `admitted`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowList {
    pub argument: String,
    pub admitted: Vec<String>,
}

/// The gate: which capabilities a host permits. Default-deny.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Gate {
    #[default]
    DenyAll,
    PermitAll,
    Permit(Vec<String>),
}

impl Gate {
    fn permits(&self, capability: &str) -> bool {
        match self {
            Gate::DenyAll => false,
            Gate::PermitAll => true,
            Gate::Permit(names) => names.iter().any(|n| n == capability),
        }
    }
}

/// What a host constructs to run handlers: its registry, its gate and its argument policy — two
/// independent facts and a bound, each default-deny. Built by a host, never from a document.
pub struct Host<N, Op> {
    functions: BTreeMap<String, HostFunction>,
    gate: Gate,
    constraints: BTreeMap<String, Vec<AllowList>>,
    op_performer: Option<OpPerformer<N, Op>>,
}

impl<N, Op> Default for Host<N, Op> {
    fn default() -> Self {
        Host {
            functions: BTreeMap::new(),
            gate: Gate::DenyAll,
            constraints: BTreeMap::new(),
            op_performer: None,
        }
    }
}

impl<N, Op> Host<N, Op> {
    /// Register a host function under its exact name.
    pub fn register(
        mut self,
        name: &str,
        function: impl Fn(&JVal) -> Result<JVal, String> + 'static,
    ) -> Self {
        self.functions.insert(name.to_string(), Box::new(function));
        self
    }

    /// Set the gate.
    pub fn with_gate(mut self, gate: Gate) -> Self {
        self.gate = gate;
        self
    }

    /// Bound a capability's arguments.
    pub fn constrain(mut self, capability: &str, clauses: Vec<AllowList>) -> Self {
        self.constraints.insert(capability.to_string(), clauses);
        self
    }

    /// Register an op performer: every edit is then staged with its planned state and performed
    /// after the plan completes. Without one, ops are applied in memory and committed with the plan.
    pub fn with_op_performer(
        mut self,
        performer: impl Fn(&N, &Op) -> Result<(), String> + 'static,
    ) -> Self {
        self.op_performer = Some(Box::new(performer));
        self
    }

    fn admits(&self, capability: &str, arguments: &[(String, String)]) -> bool {
        let Some(clauses) = self.constraints.get(capability) else {
            return true;
        };
        clauses.iter().all(|clause| {
            arguments
                .iter()
                .filter(|(name, _)| *name == clause.argument)
                .all(|(_, value)| clause.admitted.iter().any(|a| a == value))
        })
    }
}

enum Staged<N, Op> {
    Call {
        capability: String,
        function: String,
        args: JVal,
        into: Option<String>,
    },
    Op {
        state: N,
        op: Op,
    },
}

/// What a committed handler leaves: the store, the state and the client effects its plan produced.
#[derive(Debug, Clone, PartialEq)]
pub struct Committed<S, N, F> {
    pub store: S,
    pub state: N,
    pub effects: Vec<F>,
    pub diagnostics: Vec<Diagnostic>,
}

/// A handler run: its outcome document, and — when it committed — what it committed.
pub type HandlerRun<S, N, Op, F> = (HandlerReport<Op>, Option<Committed<S, N, F>>);

/// Run one handler against the store and the state, in two phases. Returns the outcome document
/// and, when the handler committed, what it committed; an uncommitted handler leaves the store and
/// the state exactly as they were, which the caller holds.
pub fn run_handler<W, D>(
    state: &W,
    fold: &D,
    host: &Host<W::Node, W::Op>,
    handler: &Handler<D::Action, W::Op>,
    node_id: &str,
    store: &D::Store,
    tree: &W::Node,
) -> HandlerRun<D::Store, W::Node, W::Op, D::Effect>
where
    W: StateWitness,
    W::Node: Clone,
    W::Op: Clone,
    D: DispatchFold,
{
    let mut report = HandlerReport {
        committed: false,
        diagnostics: Vec::new(),
        notifications: Vec::new(),
        patches: Vec::new(),
        performed: Vec::new(),
    };
    let halt = |mut report: HandlerReport<W::Op>, diagnostic: HandlerDiagnostic| {
        report.diagnostics.push(diagnostic);
        report.committed = false;
        report.notifications.clear();
        report.patches.clear();
        report.performed.clear();
        (report, None)
    };

    let mut plan_store = store.clone();
    let mut plan_state = tree.clone();
    let mut effects = Vec::new();
    let mut bounded = Vec::new();
    let mut staged: Vec<Staged<W::Node, W::Op>> = Vec::new();

    // ── PLAN ──
    for stage in &handler.stages {
        match stage {
            Stage::Compute(action) => {
                // A call inside a stage is inert (§4.2): it must not reach the handler registry.
                let outcome = fold::run(fold, &mut Inert, node_id, action, plan_store);
                plan_store = outcome.store;
                effects.extend(outcome.effects);
                for d in &outcome.diagnostics {
                    report
                        .diagnostics
                        .push(HandlerDiagnostic::Bounded(d.clone()));
                }
                bounded.extend(outcome.diagnostics);
                if outcome.halted {
                    report.committed = false;
                    report.notifications.clear();
                    report.patches.clear();
                    report.performed.clear();
                    return (report, None);
                }
            }
            Stage::Effect(effect) => {
                let capability = effect.capability();
                // Registration first: an unregistered capability is unreachable however
                // permissive the gate.
                let registered = match effect {
                    ServerEffect::HostCall { function, .. } => {
                        host.functions.contains_key(function)
                    }
                    // This core evaluates no query pipeline: the substrate's query engine is a host
                    // seam it does not carry, so the read is a capability this host does not have.
                    ServerEffect::RunQuery { .. } => false,
                    _ => true,
                };
                if !registered {
                    return halt(
                        report,
                        HandlerDiagnostic::Denied(Denial::Unregistered { capability }),
                    );
                }
                if !host.gate.permits(&capability) {
                    return halt(
                        report,
                        HandlerDiagnostic::Denied(Denial::GateRefused {
                            capability,
                            origin: None,
                        }),
                    );
                }
                let arguments: Vec<(String, String)> = match effect {
                    ServerEffect::ApplyOps(ops) | ServerEffect::EmitPatch(ops) => ops
                        .iter()
                        .flat_map(|op| state.reach(op).arguments)
                        .collect(),
                    ServerEffect::Report { code, severity, .. } => vec![
                        ("code".to_string(), code.clone()),
                        ("severity".to_string(), severity.clone()),
                    ],
                    ServerEffect::Notify { channel, .. } => {
                        vec![("channel".to_string(), channel.clone())]
                    }
                    ServerEffect::RunQuery { .. } | ServerEffect::HostCall { .. } => Vec::new(),
                };
                if !host.admits(&capability, &arguments) {
                    return halt(
                        report,
                        HandlerDiagnostic::Denied(Denial::GateRefused {
                            capability,
                            origin: None,
                        }),
                    );
                }
                match effect {
                    ServerEffect::ApplyOps(ops) => {
                        for op in ops {
                            match state.op_view(op) {
                                OpView::Edit => match state.apply(op, &plan_state) {
                                    Ok(next) => {
                                        if host.op_performer.is_some() {
                                            staged.push(Staged::Op {
                                                state: next.clone(),
                                                op: op.clone(),
                                            });
                                        }
                                        plan_state = next;
                                    }
                                    Err(reason) => {
                                        return halt(
                                            report,
                                            HandlerDiagnostic::Failed { capability, reason },
                                        );
                                    }
                                },
                                // The guard answers against the state as of its position, and the
                                // answer is discarded: a guard cannot write.
                                OpView::Require => {
                                    if let Err(reason) = state.apply(op, &plan_state) {
                                        return halt(
                                            report,
                                            HandlerDiagnostic::Failed { capability, reason },
                                        );
                                    }
                                }
                            }
                        }
                        if host.op_performer.is_none() {
                            report.performed.push(capability);
                        }
                    }
                    ServerEffect::EmitPatch(ops) => {
                        report.patches.extend(ops.iter().cloned());
                        report.performed.push(capability);
                    }
                    ServerEffect::Notify { channel, payload } => {
                        report
                            .notifications
                            .push((channel.clone(), payload.clone()));
                        report.performed.push(capability);
                    }
                    ServerEffect::Report { .. } => report.performed.push(capability),
                    ServerEffect::HostCall {
                        function,
                        args,
                        into,
                    } => {
                        if let Some(slot) = into {
                            if fold.is_reserved(slot) {
                                return halt(
                                    report,
                                    HandlerDiagnostic::Failed {
                                        capability,
                                        reason: format!(
                                            "the landing slot is under the host-reserved '{}' namespace",
                                            fold.reserved_prefix()
                                        ),
                                    },
                                );
                            }
                        }
                        staged.push(Staged::Call {
                            capability,
                            function: function.clone(),
                            args: args.clone(),
                            into: into.clone(),
                        });
                    }
                    // Refused at registration above.
                    ServerEffect::RunQuery { .. } => {}
                }
            }
        }
    }

    // ── PERFORM ── in declaration order; the first failure stops the rest and rolls back, and the
    // acts that already ran are what `performed` names.
    let mut ran: Vec<String> = Vec::new();
    for act in &staged {
        let (capability, result) = match act {
            Staged::Call {
                capability,
                function,
                args,
                into,
            } => {
                // Registered: checked while planning.
                let result = match host.functions.get(function) {
                    Some(f) => f(args),
                    None => Err("the host function is not registered".to_string()),
                };
                // The result lands in its declared slot; omitted, it is discarded.
                let result = result.map(|value| {
                    if let Some(slot) = into {
                        plan_store = fold.assign(slot, value, plan_store.clone());
                    }
                });
                (capability.clone(), result)
            }
            Staged::Op { state: planned, op } => {
                let result = match &host.op_performer {
                    Some(perform) => perform(planned, op),
                    None => Ok(()),
                };
                ("ApplyOps".to_string(), result)
            }
        };
        match result {
            Ok(()) => ran.push(capability),
            Err(reason) => {
                report.committed = false;
                report.notifications.clear();
                report.patches.clear();
                report.performed = ran;
                report
                    .diagnostics
                    .push(HandlerDiagnostic::PerformFailed { capability, reason });
                return (report, None);
            }
        }
    }
    report.performed.extend(ran);
    report.committed = true;
    (
        report,
        Some(Committed {
            store: plan_store,
            state: plan_state,
            effects,
            diagnostics: bounded,
        }),
    )
}

/// A placement that ANSWERS calls with registered handlers, threading the committed state — the
/// base tree a later re-resolution reads — through the fold. A call is answered in place: the
/// handler sees the store as of the call, and the store it commits is the store the rest of the
/// sequence sees. A handler that does not commit answers with the store unchanged and no effect.
pub struct HandlerPlacement<'h, W: StateWitness, A> {
    state: &'h W,
    host: &'h Host<W::Node, W::Op>,
    handlers: &'h BTreeMap<String, Handler<A, W::Op>>,
    /// The state as the last committed handler left it.
    pub tree: W::Node,
    /// Every handler run's outcome, in order.
    pub reports: Vec<HandlerReport<W::Op>>,
}

impl<'h, W: StateWitness, A> HandlerPlacement<'h, W, A> {
    pub fn new(
        state: &'h W,
        host: &'h Host<W::Node, W::Op>,
        handlers: &'h BTreeMap<String, Handler<A, W::Op>>,
        tree: W::Node,
    ) -> Self {
        HandlerPlacement {
            state,
            host,
            handlers,
            tree,
            reports: Vec::new(),
        }
    }
}

impl<'h, W, D> HandlerArm<D> for HandlerPlacement<'h, W, D::Action>
where
    W: StateWitness,
    W::Node: Clone,
    W::Op: Clone,
    D: DispatchFold,
{
    fn answer(
        &mut self,
        fold: &D,
        node_id: &str,
        endpoint: &str,
        store: &D::Store,
    ) -> Option<Answer<D::Store, D::Effect>> {
        let Some(handler) = self.handlers.get(endpoint) else {
            self.reports.push(HandlerReport {
                committed: false,
                diagnostics: vec![HandlerDiagnostic::HandlerUnregistered],
                notifications: Vec::new(),
                patches: Vec::new(),
                performed: Vec::new(),
            });
            return None;
        };
        let (report, committed) = run_handler(
            self.state, fold, self.host, handler, node_id, store, &self.tree,
        );
        self.reports.push(report);
        Some(match committed {
            Some(c) => {
                self.tree = c.state;
                Answer {
                    store: c.store,
                    effects: c.effects,
                    diagnostics: c.diagnostics,
                }
            }
            None => Answer {
                store: store.clone(),
                effects: Vec::new(),
                diagnostics: vec![Diagnostic::Refused {
                    node_id: node_id.to_string(),
                    action: "handler".to_string(),
                    reason: "the handler did not commit; nothing it planned stands".to_string(),
                }],
            },
        })
    }
}
