//! Resource bounds — the other half of "safe to run untrusted".
//!
//! The no-closure invariant prevents arbitrary CODE; it does not prevent arbitrary COST. The
//! budget is step- and size-based, never wall-clock, so the same tree and event bound identically
//! at every placement and on every target, a microcontroller included. Both walks below read the
//! witnesses' views and nothing else: they perform, mutate and resolve nothing, which is why they
//! are not second evaluators.

use crate::prelude::*;
use crate::witness::{ActionView, Bound, DispatchFold, WalkWitness};

/// Per-interaction resource caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InteractionBudget {
    /// Max priced steps of one action cascade.
    pub max_actions: u64,
    /// Max render cost of the driven tree: the node count, each node weighted by its own data.
    pub max_nodes: u64,
}

impl InteractionBudget {
    /// No caps — the trusted-author case.
    pub const fn unlimited() -> Self {
        InteractionBudget {
            max_actions: u64::MAX,
            max_nodes: u64::MAX,
        }
    }
}

impl Default for InteractionBudget {
    /// Conservative caps for the case the loop exists to serve: a program the host did not write.
    fn default() -> Self {
        InteractionBudget {
            max_actions: 64,
            max_nodes: 10_000,
        }
    }
}

/// How a priced frame combines the costs of the frames beneath it.
enum Combine {
    /// A sequence (and an `Each`, which lowers to one): the sum of its members.
    Sum(usize),
    /// A branch: one step for its condition plus the MORE expensive arm.
    Branch,
    /// A repeat: one step for its bound plus `times` copies of its body.
    Times(u64),
    /// An `Each` over `len` elements: its lowered form, `len` substituted bodies. Substitution
    /// preserves shape (the witness's obligation), so every element prices as the body does.
    Elements(u64),
}

enum Frame<A> {
    Visit(A),
    Combine(Combine),
}

/// The priced cost of one action cascade. A sequence is the sum of its members; a branch is one
/// step plus its dearer arm; a repeat is one step plus its bound (a parameter priced at its range's
/// top, so the store is never read) times its body; an `Each` is its lowered form; every other
/// shape is one step. Saturating, and ITERATIVE with an explicit stack: a function whose job is to
/// bound an untrusted tree must not itself be bounded by the caller's stack.
pub fn action_cascade_cost<D: DispatchFold>(fold: &D, action: &D::Action) -> u64 {
    let mut work: Vec<Frame<D::Action>> = vec![Frame::Visit(action.clone())];
    let mut values: Vec<u64> = Vec::new();
    while let Some(frame) = work.pop() {
        match frame {
            Frame::Visit(a) => match fold.view(&a) {
                ActionView::Sequence(members) => {
                    work.push(Frame::Combine(Combine::Sum(members.len())));
                    work.extend(members.into_iter().map(Frame::Visit));
                }
                ActionView::Choose {
                    when_true,
                    when_false,
                    ..
                } => {
                    work.push(Frame::Combine(Combine::Branch));
                    work.push(Frame::Visit(when_true));
                    work.push(Frame::Visit(when_false));
                }
                ActionView::Repeat { bound, body } => {
                    let times = match bound {
                        Bound::Literal(n) => n,
                        Bound::Parameter { hi, .. } => hi,
                    };
                    work.push(Frame::Combine(Combine::Times(times.max(0) as u64)));
                    work.push(Frame::Visit(body));
                }
                ActionView::Each {
                    collection, body, ..
                } => {
                    work.push(Frame::Combine(Combine::Elements(collection.len() as u64)));
                    work.push(Frame::Visit(body));
                }
                ActionView::Assign { .. }
                | ActionView::Call { .. }
                | ActionView::Require(_)
                | ActionView::Leaf => values.push(1),
            },
            Frame::Combine(combine) => {
                let value = match combine {
                    Combine::Sum(n) => {
                        let at = values.len() - n;
                        values
                            .drain(at..)
                            .fold(0u64, |acc, v| acc.saturating_add(v))
                    }
                    Combine::Branch => {
                        let a = values.pop().unwrap_or(0);
                        let b = values.pop().unwrap_or(0);
                        1u64.saturating_add(a.max(b))
                    }
                    Combine::Times(times) => {
                        let body = values.pop().unwrap_or(0);
                        1u64.saturating_add(times.saturating_mul(body))
                    }
                    Combine::Elements(len) => {
                        let body = values.pop().unwrap_or(0);
                        len.saturating_mul(body)
                    }
                };
                values.push(value);
            }
        }
    }
    values.pop().unwrap_or(0)
}

/// The tree's total render cost: one per node plus the node's own data cost, over the structural
/// children. Iterative, and it STOPS as soon as the total passes `ceiling` — so the value is exact
/// at or below the ceiling and "greater than it" otherwise, which is all a budget comparison needs,
/// and the walk never does the work it exists to refuse.
pub fn tree_cost<W: WalkWitness>(walk: &W, ceiling: u64, node: &W::Node) -> u64 {
    let mut pending: Vec<&W::Node> = vec![node];
    let mut total: u64 = 0;
    while let Some(current) = pending.pop() {
        if total > ceiling {
            break;
        }
        total = total.saturating_add(1u64.saturating_add(walk.cost(current)));
        pending.extend(walk.children(current));
    }
    total
}
