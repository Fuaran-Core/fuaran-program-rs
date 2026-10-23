//! Re-resolution — the pass that makes a store write VISIBLE in the tree.
//!
//! Applied to the FIXED tree the program started from, never to a previous step's output: folding
//! one step's substitutions into the next step's input would make an earlier step's resolution
//! unrecoverable, and the store would stop being the only thing carrying state (program wire
//! §10.5). The core walks the structure; which of a node's own fields re-resolve — the domain's
//! re-resolution floor — is the witness's.

use crate::prelude::*;
use crate::witness::{DispatchWitness, WalkWitness};

/// Re-resolve a whole tree against the store: each node's own fields through
/// [`DispatchWitness::resolve_node`], its structural children recursively. Structure is preserved —
/// no node added, removed or re-identified.
pub fn resolve_tree<W, D>(walk: &W, dispatch: &D, store: &D::Store, node: &W::Node) -> W::Node
where
    W: WalkWitness,
    D: DispatchWitness<Node = W::Node>,
{
    let own = dispatch.resolve_node(store, node);
    let children: Vec<W::Node> = walk
        .children(node)
        .into_iter()
        .map(|child| resolve_tree(walk, dispatch, store, child))
        .collect();
    walk.replace_children(&own, children)
}
