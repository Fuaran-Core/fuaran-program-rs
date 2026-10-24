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
//! precede the policy decision (§5.4, §6.1). A registration or gate refusal is a DENIAL, reported to
//! the host's denial sinks; an argument-policy refusal is a HALT naming the clause, because the
//! capability exists and the gate admitted it, so neither denial arm is true (§5.3,
//! [`crate::policy`]).
//!
//! A DEVICE runs one handler per invocation through [`run_invocation`]: the host's quantity
//! ceilings are checked first, before the first stage; the windowed limits are judged against the
//! host clock, read once and journaled; and the counters the admissions moved are written back onto
//! the store the invocation leaves, committed or not.

use crate::denial::DenialDetector;
use crate::fold::{self, Answer, Diagnostic, HandlerArm, Inert};
use crate::journal::Journal;
use crate::policy::{self, Clause};
use crate::prelude::*;
use crate::quantity::{self, QuantityCeiling, QuantityDemand, QuantityFinding};
use crate::window::{ClockedLimiter, Limiter, NoClock};
use crate::witness::{DispatchFold, OpView, StateWitness};
use alloc::boxed::Box;
use core::cell::RefCell;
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

impl Denial {
    /// The capability the denial names — the only thing either arm carries besides an origin.
    pub fn capability(&self) -> &str {
        match self {
            Denial::Unregistered { capability } | Denial::GateRefused { capability, .. } => {
                capability
            }
        }
    }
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

/// A denial sink: told of every registration and gate refusal, payload-free.
pub type DenialSink = Box<dyn Fn(&Denial)>;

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
/// independent facts and a bound, each default-deny — with the ceilings on what a program may
/// spend, the clock its windowed limits are judged by, and the sinks its denials are reported to.
/// Built by a host, never from a document.
pub struct Host<N, Op> {
    functions: BTreeMap<String, HostFunction>,
    gate: Gate,
    constraints: BTreeMap<String, Vec<Clause>>,
    op_performer: Option<OpPerformer<N, Op>>,
    ceilings: Vec<QuantityCeiling>,
    clock: Option<Box<dyn Fn() -> i64>>,
    denial_sinks: Vec<DenialSink>,
}

impl<N, Op> Default for Host<N, Op> {
    fn default() -> Self {
        Host {
            functions: BTreeMap::new(),
            gate: Gate::DenyAll,
            // Empty is UNCONSTRAINED: the gate already refuses every capability, so there is
            // nothing for a bound to narrow.
            constraints: BTreeMap::new(),
            op_performer: None,
            ceilings: Vec::new(),
            // No clock: every windowed clause is refused, never admitted.
            clock: None,
            denial_sinks: Vec::new(),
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

    /// Declare a capability's argument policy, REPLACING any declared before: the policy for a
    /// capability is one statement. Declaring does not permit — the gate is still asked first.
    pub fn constrain(mut self, capability: &str, clauses: Vec<Clause>) -> Self {
        self.constraints.insert(capability.to_string(), clauses);
        self
    }

    /// What this host declared about a capability's arguments; empty for one nobody constrained.
    pub fn constraints_for(&self, capability: &str) -> &[Clause] {
        self.constraints.get(capability).map_or(&[], Vec::as_slice)
    }

    /// The host's ceilings on the named quantities a program may spend in one run (D54).
    pub fn with_quantity_ceilings(mut self, ceilings: Vec<QuantityCeiling>) -> Self {
        self.ceilings = ceilings;
        self
    }

    /// The host's ceilings.
    pub fn quantity_ceilings(&self) -> &[QuantityCeiling] {
        &self.ceilings
    }

    /// The clock the windowed limits are judged by, read once per invocation. Its unit is the
    /// host's, and the windows a host declares are in it.
    pub fn with_clock(mut self, clock: impl Fn() -> i64 + 'static) -> Self {
        self.clock = Some(Box::new(clock));
        self
    }

    /// Add a denial sink. Sinks COMPOSE in the order added: adding one never costs a host a sink
    /// it already had.
    pub fn on_denied(mut self, sink: impl Fn(&Denial) + 'static) -> Self {
        self.denial_sinks.push(Box::new(sink));
        self
    }

    /// Watch this host's denials with a detector, after every sink already added.
    pub fn watching(self, detector: DenialDetector) -> Self {
        let detector = RefCell::new(detector);
        self.on_denied(move |denial| detector.borrow_mut().observe(denial))
    }

    fn deny(&self, denial: Denial) -> HandlerDiagnostic {
        for sink in &self.denial_sinks {
            sink(&denial);
        }
        HandlerDiagnostic::Denied(denial)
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
/// the state exactly as they were, which the caller holds. With no clock every windowed clause is
/// refused: [`run_invocation`] is the path that judges them.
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
    run_handler_with(
        state,
        fold,
        host,
        &mut NoClock,
        handler,
        node_id,
        store,
        tree,
    )
}

/// [`run_handler`], with the windowed limits decided by `limiter`.
#[allow(clippy::too_many_arguments)]
pub fn run_handler_with<W, D>(
    state: &W,
    fold: &D,
    host: &Host<W::Node, W::Op>,
    limiter: &mut dyn Limiter,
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
                    let denied = host.deny(Denial::Unregistered { capability });
                    return halt(report, denied);
                }
                if !host.gate.permits(&capability) {
                    let denied = host.deny(Denial::GateRefused {
                        capability,
                        origin: None,
                    });
                    return halt(report, denied);
                }
                // The argument policy: the stateless clauses, then the windowed ones together. A
                // refusal is a HALT naming the clause, never a denial (§5.3).
                if let Err(defect) =
                    policy::check(state, host.constraints_for(&capability), effect, limiter)
                {
                    return halt(
                        report,
                        HandlerDiagnostic::Failed {
                            capability,
                            reason: defect.describe(),
                        },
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

/// What one handler can spend of each named quantity (D54): its compute stages run together, so
/// the worst cases sum. A server effect stage spends nothing here (fuaran#2438).
pub fn handler_quantities<D: DispatchFold, Op>(
    fold: &D,
    handler: &Handler<D::Action, Op>,
) -> Vec<QuantityDemand> {
    quantity::together(
        fold,
        handler.stages.iter().filter_map(|stage| match stage {
            Stage::Compute(action) => Some(action),
            Stage::Effect(_) => None,
        }),
    )
}

/// Whether a host admits a handler, decided on the handler alone before anything runs: its worst
/// case of every quantity against the host's ceilings. Empty is admitted.
pub fn admit<D: DispatchFold, N, Op>(
    fold: &D,
    host: &Host<N, Op>,
    handler: &Handler<D::Action, Op>,
) -> Vec<QuantityFinding> {
    quantity::check(&handler_quantities(fold, handler), &host.ceilings)
}

/// One invocation's run: the outcome, what it committed, and the store the invocation LEAVES —
/// the committed store, or the entry store when nothing committed, either way with the windowed
/// counters its admissions moved written under the reserved prefix.
pub struct InvocationRun<S, N, Op, F> {
    pub report: HandlerReport<Op>,
    pub committed: Option<Committed<S, N, F>>,
    pub store: S,
}

/// An invocation's run, or the quantity findings that refused it before its first stage.
pub type InvocationResult<S, N, Op, F> = Result<InvocationRun<S, N, Op, F>, Vec<QuantityFinding>>;

/// Run one handler as one INVOCATION, the device's path: [`admit`] first, refusing the invocation
/// before its first stage when a quantity ceiling does not admit it; then the handler, its windowed
/// limits judged by the host clock — read once, at the first windowed decision — with every read
/// and decision journaled under `invocation`; then the moved counters written back, committed or
/// not, because an admission the gate let through is spent whatever the handler did with it.
#[allow(clippy::too_many_arguments)]
pub fn run_invocation<W, D>(
    state: &W,
    fold: &D,
    host: &Host<W::Node, W::Op>,
    journal: &mut Journal,
    invocation: &str,
    handler: &Handler<D::Action, W::Op>,
    node_id: &str,
    store: &D::Store,
    tree: &W::Node,
) -> InvocationResult<D::Store, W::Node, W::Op, D::Effect>
where
    W: StateWitness,
    W::Node: Clone,
    W::Op: Clone,
    D: DispatchFold,
{
    let findings = admit(fold, host, handler);
    if !findings.is_empty() {
        return Err(findings);
    }
    let mut limiter = ClockedLimiter::new(fold, store, host.clock.as_deref(), journal, invocation);
    let (report, committed) = run_handler_with(
        state,
        fold,
        host,
        &mut limiter,
        handler,
        node_id,
        store,
        tree,
    );
    let left = committed
        .as_ref()
        .map_or_else(|| store.clone(), |c| c.store.clone());
    let store = limiter.write_back(left);
    let committed = committed.map(|mut c| {
        c.store = store.clone();
        c
    });
    Ok(InvocationRun {
        report,
        committed,
        store,
    })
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
    /// The placement, built only if the host admits every handler it registers ([`admit`]) — the
    /// strict construction: an over-ceiling program is refused before any event dispatches.
    pub fn strict<D>(
        fold: &D,
        state: &'h W,
        host: &'h Host<W::Node, W::Op>,
        handlers: &'h BTreeMap<String, Handler<A, W::Op>>,
        tree: W::Node,
    ) -> Result<Self, Vec<QuantityFinding>>
    where
        D: DispatchFold<Action = A>,
    {
        // One event reaches one handler: the placement's worst case is its dearest handler's.
        let demands = quantity::dearest(handlers.values().map(|h| handler_quantities(fold, h)));
        let findings = quantity::check(&demands, &host.ceilings);
        if findings.is_empty() {
            Ok(Self::new(state, host, handlers, tree))
        } else {
            Err(findings)
        }
    }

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
