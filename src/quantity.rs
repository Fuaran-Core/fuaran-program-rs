//! Declared quantities (reference D54): a leaf declares the named quantities it spends, typed by
//! the Core unit algebra; the worst case of each is priced from the tree with the budget's rules
//! and no step; and a host's ceiling in the same unit refuses an over-ceiling program BEFORE its
//! first stage. The gate converts nothing.
//!
//! A step is the one quantity every domain spends ([`crate::budget`]). A device spends
//! heater-minutes, a server money or egress bytes, and the statement wanted about those is the
//! same: the worst case, priced before anything runs, against an envelope the host holds.
//!
//! What this does NOT price, as the reference does not: a server effect's quantity. A handler's
//! effect stages carry arguments computed at plan time, not declared by a witness, so a stage
//! spends nothing here; the windowed limits ([`crate::window`]) bound what effects carry over time.
//! A server effect declaring quantities is fuaran#2438's.

use crate::budget::{MAX_LOWERED_ACTIONS, lowered_size};
use crate::prelude::*;
use crate::witness::{ActionView, Bound, DispatchFold};
use fuaran_core::unit::{self, UnitOfMeasure};

/// The largest figure a worst case reaches: the document's 32-bit integer. A price past it reads
/// as it, and never wraps.
pub const SATURATION: i64 = i32::MAX as i64;

/// Saturating and NON-NEGATIVE (fuaran#3032): a worst case is a count, so a negative operand is
/// read as nothing, as the reference's `satAdd` / `satMul` read it.
fn sat_add(a: i64, b: i64) -> i64 {
    a.max(0).saturating_add(b.max(0)).min(SATURATION)
}

fn sat_mul(a: i64, b: i64) -> i64 {
    a.max(0).saturating_mul(b.max(0)).min(SATURATION)
}

/// How a priced frame combines the frames beneath it.
enum Spend {
    /// A sequence, and an `Each`'s lowered elements: the sum.
    Sum(usize),
    /// A selection: its DEARER arm. The condition spends nothing.
    Dearer,
    /// A repeat: its body times the top of its bound. The bound spends nothing.
    Times(i64),
}

enum Frame<A> {
    Visit(A),
    Spend(Spend),
}

/// The worst case of ONE named quantity, in one unit, over an action. The cascade's walk without
/// the step: a sequence sums, a selection is its dearer arm, a repeat is its body times the top of
/// its bound (a parameter at its range's `hi`), an `Each` is its LOWERED elements summed — each
/// element substituted, so a leaf reading the element declares what that element makes it spend —
/// and a leaf is what it declares under the pair, a negative amount priced as nothing. The
/// assignment, the call and the guard spend nothing. Saturating at [`SATURATION`], and iterative,
/// as the cascade cost is. An action lowering past [`MAX_LOWERED_ACTIONS`] is priced at
/// [`SATURATION`], which every ceiling refuses, without one body built (fuaran#3032); the decoder
/// refuses such a stage action first.
pub fn cost<D: DispatchFold>(
    fold: &D,
    name: &str,
    unit: &UnitOfMeasure,
    action: &D::Action,
) -> i64 {
    if lowered_size(fold, action) > MAX_LOWERED_ACTIONS {
        return SATURATION;
    }
    let mut work: Vec<Frame<D::Action>> = vec![Frame::Visit(action.clone())];
    let mut values: Vec<i64> = Vec::new();
    while let Some(frame) = work.pop() {
        match frame {
            Frame::Visit(a) => match fold.view(&a) {
                ActionView::Sequence(members) => {
                    work.push(Frame::Spend(Spend::Sum(members.len())));
                    work.extend(members.into_iter().map(Frame::Visit));
                }
                ActionView::Choose {
                    when_true,
                    when_false,
                    ..
                } => {
                    work.push(Frame::Spend(Spend::Dearer));
                    work.push(Frame::Visit(when_true));
                    work.push(Frame::Visit(when_false));
                }
                ActionView::Repeat { bound, body } => {
                    let times = match bound {
                        Bound::Literal(n) => n,
                        Bound::Parameter { hi, .. } => hi,
                    };
                    work.push(Frame::Spend(Spend::Times(times.max(0))));
                    work.push(Frame::Visit(body));
                }
                ActionView::Each {
                    collection,
                    placeholder,
                    body,
                } => {
                    work.push(Frame::Spend(Spend::Sum(collection.len())));
                    work.extend(collection.iter().map(|element| {
                        Frame::Visit(fold.substitute(&placeholder, element, &body))
                    }));
                }
                ActionView::Leaf => values.push(
                    fold.quantities(&a)
                        .iter()
                        .filter(|q| q.name == name && q.unit == *unit)
                        .fold(0, |acc, q| sat_add(acc, q.amount.max(0))),
                ),
                ActionView::Assign { .. } | ActionView::Call { .. } | ActionView::Require(_) => {
                    values.push(0)
                }
            },
            Frame::Spend(spend) => {
                let value = match spend {
                    Spend::Sum(n) => {
                        let at = values.len() - n;
                        values.drain(at..).fold(0, sat_add)
                    }
                    Spend::Dearer => {
                        let a = values.pop().unwrap_or(0);
                        let b = values.pop().unwrap_or(0);
                        a.max(b)
                    }
                    Spend::Times(times) => {
                        let body = values.pop().unwrap_or(0);
                        sat_mul(times, body)
                    }
                };
                values.push(value);
            }
        }
    }
    values.pop().unwrap_or(0)
}

/// Every (name, unit) pair some leaf of the action declares, distinct, in the order the walk first
/// meets them — through the lowered form of an `Each`, exactly as the price reads it. An action
/// lowering past [`MAX_LOWERED_ACTIONS`] is read off its DECLARED form instead, no `Each` lowered
/// (fuaran#3032), and [`cost`] prices each pair at the bound.
pub fn declared<D: DispatchFold>(fold: &D, action: &D::Action) -> Vec<(String, UnitOfMeasure)> {
    let lower = lowered_size(fold, action) <= MAX_LOWERED_ACTIONS;
    let mut out: Vec<(String, UnitOfMeasure)> = Vec::new();
    let mut work: Vec<D::Action> = vec![action.clone()];
    while let Some(a) = work.pop() {
        match fold.view(&a) {
            ActionView::Sequence(members) => work.extend(members.into_iter().rev()),
            ActionView::Choose {
                when_true,
                when_false,
                ..
            } => {
                work.push(when_false);
                work.push(when_true);
            }
            ActionView::Repeat { body, .. } => work.push(body),
            ActionView::Each {
                collection,
                placeholder,
                body,
            } => {
                if lower {
                    work.extend(
                        collection
                            .iter()
                            .rev()
                            .map(|element| fold.substitute(&placeholder, element, &body)),
                    )
                } else {
                    work.push(body)
                }
            }
            ActionView::Leaf => {
                for q in fold.quantities(&a) {
                    if !out.iter().any(|(n, u)| *n == q.name && *u == q.unit) {
                        out.push((q.name, q.unit));
                    }
                }
            }
            ActionView::Assign { .. } | ActionView::Call { .. } | ActionView::Require(_) => {}
        }
    }
    out
}

/// One quantity's worst case, as the demanded document carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuantityDemand {
    pub name: String,
    pub unit: UnitOfMeasure,
    pub worst_case: i64,
}

/// What actions that RUN TOGETHER can spend — a handler's compute stages, in order — per (name,
/// unit): the sum of each action's worst case, the pairs in the order first met.
pub fn together<'a, D: DispatchFold + 'a>(
    fold: &D,
    actions: impl IntoIterator<Item = &'a D::Action>,
) -> Vec<QuantityDemand> {
    let mut out: Vec<QuantityDemand> = Vec::new();
    for action in actions {
        for (name, unit) in declared(fold, action) {
            let spent = cost(fold, &name, &unit, action);
            match out.iter_mut().find(|d| d.name == name && d.unit == unit) {
                Some(d) => d.worst_case = sat_add(d.worst_case, spent),
                None => out.push(QuantityDemand {
                    name,
                    unit,
                    worst_case: spent,
                }),
            }
        }
    }
    out
}

/// The dearest of several ALTERNATIVES — one event reaches one handler — per (name, unit): the
/// maximum, the pairs in the order first met.
pub fn dearest(alternatives: impl IntoIterator<Item = Vec<QuantityDemand>>) -> Vec<QuantityDemand> {
    let mut out: Vec<QuantityDemand> = Vec::new();
    for demands in alternatives {
        for q in demands {
            match out
                .iter_mut()
                .find(|d| d.name == q.name && d.unit == q.unit)
            {
                Some(d) => d.worst_case = d.worst_case.max(q.worst_case),
                None => out.push(q),
            }
        }
    }
    out
}

/// A host's ceiling on one named quantity: the most of it, in the given unit, a program may spend
/// in one run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuantityCeiling {
    pub name: String,
    pub unit: UnitOfMeasure,
    pub ceiling: i64,
}

/// Why a worst case is not admitted under a host's ceilings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuantityFinding {
    /// The worst case exceeds the ceiling of the same name AND unit.
    OverCeiling {
        name: String,
        unit: String,
        worst_case: i64,
        ceiling: i64,
    },
    /// The host's ceiling on the name is in another unit. Reported, never scaled: a ceiling that
    /// silently bound something else is the misreading the check exists to prevent.
    UnitMismatch {
        name: String,
        demanded: String,
        declared: String,
    },
}

impl QuantityFinding {
    /// The finding as one log-safe line, in the reference's words.
    pub fn describe(&self) -> String {
        match self {
            QuantityFinding::OverCeiling {
                name,
                unit,
                worst_case,
                ceiling,
            } => format!(
                "the program can spend {worst_case} {unit} of '{name}' in one run, over this host's ceiling of {ceiling} {unit} — refused before the first stage"
            ),
            QuantityFinding::UnitMismatch {
                name,
                demanded,
                declared,
            } => format!(
                "the program declares '{name}' in {demanded} and this host's ceiling on it is in {declared}; the gate converts nothing, so the ceiling cannot be applied"
            ),
        }
    }
}

/// Check worst cases against a host's ceilings, decided on the figures alone. Per ceiling, in
/// declaration order; a ceiling nothing spends against is silent, and a quantity under no ceiling
/// is unconstrained — a bound nobody declared is not an empty one.
pub fn check(demands: &[QuantityDemand], ceilings: &[QuantityCeiling]) -> Vec<QuantityFinding> {
    let mut findings = Vec::new();
    for ceiling in ceilings {
        for d in demands.iter().filter(|d| d.name == ceiling.name) {
            if d.unit != ceiling.unit {
                findings.push(QuantityFinding::UnitMismatch {
                    name: d.name.clone(),
                    demanded: unit::render(&d.unit),
                    declared: unit::render(&ceiling.unit),
                });
            } else if d.worst_case > ceiling.ceiling {
                findings.push(QuantityFinding::OverCeiling {
                    name: d.name.clone(),
                    unit: unit::render(&d.unit),
                    worst_case: d.worst_case,
                    ceiling: ceiling.ceiling,
                });
            }
        }
    }
    findings
}
