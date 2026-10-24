//! The witness contract: what the algebra asks of a domain, cut three ways.
//!
//! A domain fills a **state** axis always, and a **walk** axis and a **dispatch** axis only when it
//! has what they describe. Each axis is a trait, and a core path names the axes it reads in its
//! bounds — so a path that reads an axis a domain does not fill is a COMPILE error, never a runtime
//! default standing in for a member nobody wrote. "Unfilled" is simply a trait the domain does not
//! implement.
//!
//! | Axis | Trait | What it is |
//! |---|---|---|
//! | state (required) | [`StateWitness`] | the state the ops apply to, what an op reaches, its canonical form, and which ops are guards |
//! | walk (optional) | [`WalkWitness`] | the read-only structural walk over a tree: ids, children, per-node cost |
//! | dispatch (optional) | [`DispatchFold`] + [`DispatchWitness`] | the action view the fold reads, the expressions it resolves, the store it writes; the handlers a node carries and how one node re-resolves |
//! | client effects | [`EffectWitness`] | the capability an effect is gated by, and its shipped bytes |
//!
//! Every member reads a value of the domain's and none can reach a closure the value holds: the
//! core reads an action only through [`DispatchFold::view`], [`DispatchFold::lower`] and
//! [`DispatchFold::describe`]. A domain whose model holds a closure (a call's answer slot, say) is
//! obliged not to invoke it from any of them — the matching half of the fold's no-closure
//! invariant.

use crate::prelude::*;
use fuaran_core::json::JVal;
use fuaran_core::unit::UnitOfMeasure;

/// The answer an expression gives against a store. A domain whose own resolution has more cases
/// folds them into [`ExprResolution::Errored`], carrying the message it would have reported.
#[derive(Debug, Clone, PartialEq)]
pub enum ExprResolution {
    Resolved(JVal),
    NotResolved,
    Errored(String),
}

/// The bound of a repeat: a literal count, known from the tree alone, or a parameter resolved once
/// at entry and checked against `[lo, hi]`.
#[derive(Debug, Clone, PartialEq)]
pub enum Bound<E> {
    Literal(i64),
    Parameter { count: E, lo: i64, hi: i64 },
}

/// One level of an action, as the core sees it. Eight shapes, and the fold names all eight:
/// control structure is sequence, assign, call, require, choose, repeat and each, and every other
/// domain act is a leaf.
///
/// One level only: a sequence's members, a branch's arms and a loop's body are actions the core
/// views again as it reaches them. Applied repeatedly, [`DispatchFold::view`] must unfold a FINITE
/// tree — the obligation the reference's model states on the view.
#[derive(Debug, Clone, PartialEq)]
pub enum ActionView<A, E> {
    /// The composition arm: members in order, each seeing the store the last left.
    Sequence(Vec<A>),
    /// The one store write: a literal `value`, or `from` resolved at dispatch.
    Assign {
        key: String,
        value: Option<JVal>,
        from: Option<E>,
    },
    /// A call to a named endpoint. One that declares its own result target is refused.
    Call {
        endpoint: String,
        declares_target: bool,
    },
    /// The HALTING guard over the store: the boolean `true` holds; any other value, an unresolved
    /// condition and an errored one halt the enclosing sequence.
    Require(E),
    /// Selection: `entry` resolving to `true` takes `when_true`, any other value `when_false`;
    /// unresolved or errored halts before either arm. `exit`, when carried, must hold after the
    /// true arm and fail after the false arm, or the branch halts after its arm.
    Choose {
        entry: E,
        when_true: A,
        when_false: A,
        exit: Option<E>,
    },
    /// Bounded iteration: the body `bound` times in sequence, seeing no index.
    Repeat { bound: Bound<E>, body: A },
    /// Per-element iteration over a LITERAL collection: the body once per element, with the element
    /// substituted for `placeholder` through [`DispatchFold::substitute`]. What runs is the
    /// sequence of the substituted bodies, so nothing downstream learns a new shape.
    Each {
        collection: Vec<JVal>,
        placeholder: String,
        body: A,
    },
    /// Every other domain act: what it does at dispatch is [`DispatchFold::lower`]'s.
    Leaf,
}

/// What a leaf does at dispatch: at most one effect, a refusal with a reason, or a documented
/// decline — and no case that returns a store, because a leaf writes none.
#[derive(Debug, Clone, PartialEq)]
pub enum LeafOutcome<F> {
    Emit(F),
    Refuse(String),
    Decline,
}

/// A named quantity one leaf spends (D54): a name, a unit of the Core unit algebra, and the leaf's
/// WORST CASE of it. The amount is the witness's to read off the leaf's arguments — a literal is
/// the amount, a parameter the top of its range — and the core takes it as declared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuantityDeclaration {
    pub name: String,
    pub unit: UnitOfMeasure,
    pub amount: i64,
}

/// The part of the dispatch axis the FOLD reads: the action view, the expressions it resolves and
/// the store it writes. What a compute stage needs, and nothing that reads a node.
pub trait DispatchFold {
    type Action: Clone;
    type Expr: Clone;
    type Store: Clone;
    type Effect;

    /// One level of the action.
    fn view(&self, action: &Self::Action) -> ActionView<Self::Action, Self::Expr>;

    /// What a LEAF does at dispatch, given the event's node and the store. Never handed a non-leaf.
    fn lower(
        &self,
        node_id: &str,
        action: &Self::Action,
        store: &Self::Store,
    ) -> LeafOutcome<Self::Effect>;

    /// The action's log-safe description; diagnostics carry it verbatim. A name, never a payload.
    fn describe(&self, action: &Self::Action) -> String;

    /// The action with `element` standing wherever its expressions — its own and those beneath
    /// it — read `placeholder`, and nothing else moved; a nested `Each` keeps its own placeholder.
    /// The substituted action VIEWS as the original does, shape for shape. A domain with no
    /// placeholders keeps the default, the identity.
    fn substitute(
        &self,
        _placeholder: &str,
        _element: &JVal,
        action: &Self::Action,
    ) -> Self::Action {
        action.clone()
    }

    /// The placeholders an action's OWN operands read — not those of the actions beneath it, which
    /// the core reaches through the view. Read by the scope check before anything runs.
    fn placeholders(&self, _action: &Self::Action) -> Vec<String> {
        Vec::new()
    }

    /// Resolve an expression against the store, at dispatch time.
    fn resolve(&self, store: &Self::Store, expr: &Self::Expr) -> ExprResolution;

    /// Write one key of the store. Converting the value to the store's own representation is the
    /// store's business.
    fn assign(&self, key: &str, value: JVal, store: Self::Store) -> Self::Store;

    /// Read one key of the store, `None` where it holds nothing. The windowed limits read their
    /// counters through it, under the reserved prefix (`window`). REQUIRED, with no default: a
    /// default answering `None` would read every spent window as unspent.
    fn read(&self, key: &str, store: &Self::Store) -> Option<JVal>;

    /// The named quantities a LEAF spends (D54), each at its worst case, already read off the
    /// leaf's own arguments. Never handed a non-leaf. A leaf declaring nothing spends nothing, so
    /// the default is the honest empty declaration; a negative amount is priced as nothing.
    fn quantities(&self, _leaf: &Self::Action) -> Vec<QuantityDeclaration> {
        Vec::new()
    }

    /// Whether a key is under the namespace the host reserves for itself, which the fold refuses to
    /// write into.
    fn is_reserved(&self, key: &str) -> bool;

    /// The reserved namespace's prefix, for the refusal's text.
    fn reserved_prefix(&self) -> &str;
}

/// The node-reading half of the dispatch axis: what an event-driven fold over a TREE needs beyond
/// the fold itself. A domain that implements it is saying its nodes carry handlers events dispatch.
pub trait DispatchWitness: DispatchFold {
    type Node;

    /// The action this node runs for `event`, if it carries one that survived the wire.
    fn handler(&self, node: &Self::Node, event: &str) -> Option<Self::Action>;

    /// Re-resolve ONE node's own bound fields against the store, leaving its children as they are:
    /// the core walks the children itself ([`crate::resolve::resolve_tree`]).
    fn resolve_node(&self, store: &Self::Store, node: &Self::Node) -> Self::Node;
}

/// The client effects a fold's leaves emit.
pub trait EffectWitness {
    type Effect;

    /// The capability the effect gate decides on.
    fn capability(&self, effect: &Self::Effect) -> String;

    /// The effect's SHIPPED encoding, as bytes. A string and not a value: the client-effect family
    /// is the specification's one envelope exception (a `kind` discriminator, declaration-ordered
    /// members), so re-rendering it canonically would change the bytes.
    fn encode(&self, effect: &Self::Effect) -> String;
}

/// The read-only structural walk over a tree.
pub trait WalkWitness {
    type Node;

    /// The node's id, in its faithful string form.
    fn id<'n>(&self, node: &'n Self::Node) -> &'n str;

    /// The node's STRUCTURAL children, in order — the surface the budget prices and re-resolution
    /// rebuilds.
    fn children<'n>(&self, node: &'n Self::Node) -> Vec<&'n Self::Node>;

    /// The node with its structural children replaced, and nothing else moved. The inverse of
    /// [`WalkWitness::children`]: `replace_children(n, children(n))` is `n`.
    fn replace_children(&self, node: &Self::Node, children: Vec<Self::Node>) -> Self::Node;

    /// The node's own data cost, beyond the one every node costs. The core adds the node itself
    /// and saturates.
    fn cost(&self, _node: &Self::Node) -> u64 {
        0
    }
}

/// What an op reaches, for the argument policy: names the op reaches, as `(argument, value)` pairs
/// — never what it writes, which would put its payload into every log the gate's record reaches.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OpReach {
    pub arguments: Vec<(String, String)>,
}

/// What one op IS to a handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpView {
    /// An op that moves the state. Applied while planning, so a later op and a later stage read the
    /// state it produced.
    Edit,
    /// The op-channel GUARD: applied for its ANSWER against the state as of its position in the
    /// plan. `Ok` holds and the state does not move (the answer is discarded, so a guard cannot
    /// write); `Err(reason)` halts the handler with `reason` verbatim. Never staged, never
    /// performed.
    Require,
}

/// The STATE axis: the state the ops apply to, and everything the core reads of an op. Required —
/// every domain with ops fills it.
pub trait StateWitness {
    type Node;
    type Op;

    /// Apply one op. Total and pure; a refusal is the string a handler's halt carries.
    fn apply(&self, op: &Self::Op, state: &Self::Node) -> Result<Self::Node, String>;

    /// The op vocabulary's canonical encoding.
    fn encode_op(&self, op: &Self::Op) -> JVal;

    /// What the op reaches — read by the argument policy.
    fn reach(&self, op: &Self::Op) -> OpReach;

    /// The node an op addresses absolutely, if it names one; such an op re-runs on replay.
    fn absolute_target(&self, op: &Self::Op) -> Option<String>;

    /// The state's canonical encoding.
    fn canonical(&self, state: &Self::Node) -> String;

    /// Which ops are guards. Every op is an edit unless the domain says otherwise.
    fn op_view(&self, _op: &Self::Op) -> OpView {
        OpView::Edit
    }
}
