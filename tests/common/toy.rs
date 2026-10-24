//! The toy witness (program wire §10.6), written from the specification: a tree of labelled nodes,
//! actions over a keyed store, and an op stream that relabels a node. It fills every axis the
//! algebra reads, so the scenario family certifies the core's fold, budget, re-resolution and
//! handler placement over a vocabulary that shares nothing with any product domain.

use std::collections::BTreeMap;

use fuaran_core::json::{JVal, render_canonical};
use fuaran_program::fold::Diagnostic;
use fuaran_program::wire::{ChildReader, Obj, Refusal, Vocabulary, discriminator, typed};
use fuaran_program::witness::{
    ActionView, Bound, DispatchFold, DispatchWitness, EffectWitness, ExprResolution, LeafOutcome,
    OpReach, QuantityDeclaration, StateWitness, WalkWitness,
};

/// The toy store's host-reserved namespace (§10.6, §10.7).
pub const RESERVED_PREFIX: &str = "sys.";

/// The toy's one declared quantity: what a `Beep` spends.
pub const BEEP_MINUTES: &str = "beep-minutes";

/// The toy quantity's unit, parsed from the algebra's own text.
pub fn minute() -> fuaran_core::unit::UnitOfMeasure {
    fuaran_core::unit::parse("min").expect("the toy's unit parses")
}

#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Const(JVal),
    Read(String),
    Fail(String),
    Missing,
    Hole(String),
}

/// A toy action. A `Ring`'s answer is a closure in any host's model and has no wire form; this
/// model carries none, so there is nothing for any reader to invoke.
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    Seq(Vec<Action>),
    Put {
        key: String,
        value: Option<JVal>,
        from: Option<Expr>,
    },
    Ring {
        endpoint: String,
        targeted: bool,
    },
    Need(Expr),
    Pick {
        entry: Expr,
        when_true: Box<Action>,
        when_false: Box<Action>,
        exit: Option<Expr>,
    },
    Times {
        bound: Bound<Expr>,
        body: Box<Action>,
    },
    ForEach {
        collection: Vec<JVal>,
        placeholder: String,
        body: Box<Action>,
    },
    Beep(i64),
    Hush,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Node {
    pub id: String,
    pub label: Expr,
    pub handlers: Vec<(String, Action)>,
    pub children: Vec<Node>,
}

pub type Store = BTreeMap<String, JVal>;

#[derive(Debug, Clone, PartialEq)]
pub struct Relabel {
    pub target: String,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Sound {
    pub node_id: String,
    pub volume: i64,
}

/// The toy witness: one value filling every axis.
#[derive(Debug, Clone, Copy, Default)]
pub struct Toy;

fn malformed(detail: &str) -> Refusal {
    Refusal::new("malformed-referenced-value", detail)
}

fn is_identifier(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

fn integer(v: &JVal) -> Option<i64> {
    match v {
        JVal::Num(n) if *n >= 0.0 && n.fract() == 0.0 && *n <= 9_007_199_254_740_992.0 => {
            Some(*n as i64)
        }
        _ => None,
    }
}

fn num(n: i64) -> JVal {
    JVal::Num(n as f64)
}

fn s(v: &str) -> JVal {
    JVal::Str(v.to_string())
}

// ─── Expressions ─────────────────────────────────────────────────────────────

pub fn decode_expr(v: &JVal) -> Result<Expr, Refusal> {
    let what = "a toy expression";
    match discriminator(v) {
        Some("Const") => {
            let o = Obj::declared(v, &["$type", "value"], what, "malformed-referenced-value")?;
            Ok(Expr::Const(o.required("value")?.clone()))
        }
        Some("Read") => {
            let o = Obj::declared(v, &["$type", "key"], what, "malformed-referenced-value")?;
            Ok(Expr::Read(o.non_empty("key")?.to_string()))
        }
        Some("Fail") => {
            let o = Obj::declared(v, &["$type", "message"], what, "malformed-referenced-value")?;
            Ok(Expr::Fail(o.string("message")?.to_string()))
        }
        Some("Missing") => {
            Obj::declared(v, &["$type"], what, "malformed-referenced-value")?;
            Ok(Expr::Missing)
        }
        Some("Hole") => {
            let o = Obj::declared(
                v,
                &["$type", "placeholder"],
                what,
                "malformed-referenced-value",
            )?;
            Ok(Expr::Hole(o.non_empty("placeholder")?.to_string()))
        }
        _ => Err(malformed("not a case of the toy's expression vocabulary")),
    }
}

pub fn encode_expr(e: &Expr) -> JVal {
    match e {
        Expr::Const(v) => typed("Const", vec![("value", v.clone())]),
        Expr::Read(k) => typed("Read", vec![("key", s(k))]),
        Expr::Fail(m) => typed("Fail", vec![("message", s(m))]),
        Expr::Missing => typed("Missing", vec![]),
        Expr::Hole(p) => typed("Hole", vec![("placeholder", s(p))]),
    }
}

fn resolve_with(store: &Store, e: &Expr) -> ExprResolution {
    match e {
        Expr::Const(v) => ExprResolution::Resolved(v.clone()),
        Expr::Read(k) => match store.get(k) {
            Some(v) => ExprResolution::Resolved(v.clone()),
            None => ExprResolution::NotResolved,
        },
        Expr::Fail(m) => ExprResolution::Errored(m.clone()),
        Expr::Missing => ExprResolution::NotResolved,
        Expr::Hole(p) => ExprResolution::Errored(format!("placeholder '{p}' was not substituted")),
    }
}

fn holes(e: &Expr) -> Vec<String> {
    match e {
        Expr::Hole(p) => vec![p.clone()],
        _ => Vec::new(),
    }
}

fn substitute_expr(placeholder: &str, element: &JVal, e: &Expr) -> Expr {
    match e {
        Expr::Hole(p) if p == placeholder => Expr::Const(element.clone()),
        other => other.clone(),
    }
}

// ─── Actions ─────────────────────────────────────────────────────────────────

/// Decode one toy action, every action beneath it read through `child`.
pub fn decode_action(v: &JVal, child: &mut ChildReader<'_, Action>) -> Result<Action, Refusal> {
    let what = "a toy action";
    let m = "malformed-referenced-value";
    match discriminator(v) {
        Some("Seq") => {
            let o = Obj::declared(v, &["$type", "actions"], what, m)?;
            let mut members = Vec::new();
            for (i, a) in o.array("actions")?.iter().enumerate() {
                members.push(child(a, &i.to_string())?);
            }
            Ok(Action::Seq(members))
        }
        Some("Put") => {
            let o = Obj::declared(v, &["$type", "from", "key", "value"], what, m)?;
            Ok(Action::Put {
                key: o.non_empty("key")?.to_string(),
                value: o.get("value").cloned(),
                from: o.get("from").map(decode_expr).transpose()?,
            })
        }
        Some("Ring") => {
            let o = Obj::declared(v, &["$type", "endpoint", "targeted"], what, m)?;
            Ok(Action::Ring {
                endpoint: o.non_empty("endpoint")?.to_string(),
                targeted: o.boolean("targeted")?,
            })
        }
        Some("Need") => {
            let o = Obj::declared(v, &["$type", "condition"], what, m)?;
            Ok(Action::Need(decode_expr(o.required("condition")?)?))
        }
        Some("Pick") => {
            let o = Obj::declared(
                v,
                &["$type", "entry", "exit", "whenFalse", "whenTrue"],
                what,
                m,
            )?;
            let entry = decode_expr(o.required("entry")?)?;
            let exit = o.get("exit").map(decode_expr).transpose()?;
            let when_true = child(o.required("whenTrue")?, "whenTrue")?;
            let when_false = child(o.required("whenFalse")?, "whenFalse")?;
            Ok(Action::Pick {
                entry,
                when_true: Box::new(when_true),
                when_false: Box::new(when_false),
                exit,
            })
        }
        Some("Times") => {
            let o = Obj::declared(v, &["$type", "body", "bound"], what, m)?;
            let bound = match o.required("bound")? {
                JVal::Obj(_) if discriminator(o.required("bound")?) == Some("Parameter") => {
                    let b = Obj::declared(
                        o.required("bound")?,
                        &["$type", "count", "hi", "lo"],
                        "a toy bound",
                        m,
                    )?;
                    Bound::Parameter {
                        count: decode_expr(b.required("count")?)?,
                        lo: integer(b.required("lo")?).ok_or_else(|| malformed("lo"))?,
                        hi: integer(b.required("hi")?).ok_or_else(|| malformed("hi"))?,
                    }
                }
                other => Bound::Literal(integer(other).ok_or_else(|| malformed("bound"))?),
            };
            let body = child(o.required("body")?, "body")?;
            Ok(Action::Times {
                bound,
                body: Box::new(body),
            })
        }
        Some("ForEach") => {
            let o = Obj::declared(v, &["$type", "body", "collection", "placeholder"], what, m)?;
            let collection = o.array("collection")?.to_vec();
            let placeholder = o.non_empty("placeholder")?.to_string();
            let body = child(o.required("body")?, "body")?;
            Ok(Action::ForEach {
                collection,
                placeholder,
                body: Box::new(body),
            })
        }
        Some("Beep") => {
            let o = Obj::declared(v, &["$type", "volume"], what, m)?;
            Ok(Action::Beep(
                integer(o.required("volume")?).ok_or_else(|| malformed("volume"))?,
            ))
        }
        Some("Hush") => {
            Obj::declared(v, &["$type"], what, m)?;
            Ok(Action::Hush)
        }
        _ => Err(malformed("not a case of the toy's action vocabulary")),
    }
}

/// Decode a toy action with no program-shape limits — a scenario tree's.
pub fn decode_action_plain(v: &JVal) -> Result<Action, Refusal> {
    decode_action(v, &mut |sub, _| decode_action_plain(sub))
}

pub fn encode_action(a: &Action) -> JVal {
    match a {
        Action::Seq(members) => typed(
            "Seq",
            vec![(
                "actions",
                JVal::Arr(members.iter().map(encode_action).collect()),
            )],
        ),
        Action::Put { key, value, from } => {
            let mut m = vec![("key", s(key))];
            if let Some(f) = from {
                m.push(("from", encode_expr(f)));
            }
            if let Some(v) = value {
                m.push(("value", v.clone()));
            }
            typed("Put", m)
        }
        Action::Ring { endpoint, targeted } => typed(
            "Ring",
            vec![
                ("endpoint", s(endpoint)),
                ("targeted", JVal::Bool(*targeted)),
            ],
        ),
        Action::Need(c) => typed("Need", vec![("condition", encode_expr(c))]),
        Action::Pick {
            entry,
            when_true,
            when_false,
            exit,
        } => {
            let mut m = vec![
                ("entry", encode_expr(entry)),
                ("whenFalse", encode_action(when_false)),
                ("whenTrue", encode_action(when_true)),
            ];
            if let Some(x) = exit {
                m.push(("exit", encode_expr(x)));
            }
            typed("Pick", m)
        }
        Action::Times { bound, body } => {
            let bound = match bound {
                Bound::Literal(n) => num(*n),
                Bound::Parameter { count, lo, hi } => typed(
                    "Parameter",
                    vec![
                        ("count", encode_expr(count)),
                        ("hi", num(*hi)),
                        ("lo", num(*lo)),
                    ],
                ),
            };
            typed(
                "Times",
                vec![("body", encode_action(body)), ("bound", bound)],
            )
        }
        Action::ForEach {
            collection,
            placeholder,
            body,
        } => typed(
            "ForEach",
            vec![
                ("body", encode_action(body)),
                ("collection", JVal::Arr(collection.clone())),
                ("placeholder", s(placeholder)),
            ],
        ),
        Action::Beep(v) => typed("Beep", vec![("volume", num(*v))]),
        Action::Hush => typed("Hush", vec![]),
    }
}

fn substitute(placeholder: &str, element: &JVal, a: &Action) -> Action {
    let e = |x: &Expr| substitute_expr(placeholder, element, x);
    let sub = |x: &Action| Box::new(substitute(placeholder, element, x));
    match a {
        Action::Seq(members) => Action::Seq(
            members
                .iter()
                .map(|m| substitute(placeholder, element, m))
                .collect(),
        ),
        Action::Put { key, value, from } => Action::Put {
            key: key.clone(),
            value: value.clone(),
            from: from.as_ref().map(e),
        },
        Action::Need(c) => Action::Need(e(c)),
        Action::Pick {
            entry,
            when_true,
            when_false,
            exit,
        } => Action::Pick {
            entry: e(entry),
            when_true: sub(when_true),
            when_false: sub(when_false),
            exit: exit.as_ref().map(e),
        },
        Action::Times { bound, body } => Action::Times {
            bound: match bound {
                Bound::Literal(n) => Bound::Literal(*n),
                Bound::Parameter { count, lo, hi } => Bound::Parameter {
                    count: e(count),
                    lo: *lo,
                    hi: *hi,
                },
            },
            body: sub(body),
        },
        // A nested iteration keeps its own placeholder: substituting into its body would reach a
        // name it binds itself.
        Action::ForEach {
            collection,
            placeholder: own,
            body,
        } if own == placeholder => Action::ForEach {
            collection: collection.clone(),
            placeholder: own.clone(),
            body: body.clone(),
        },
        Action::ForEach {
            collection,
            placeholder: own,
            body,
        } => Action::ForEach {
            collection: collection.clone(),
            placeholder: own.clone(),
            body: sub(body),
        },
        Action::Ring { .. } | Action::Beep(_) | Action::Hush => a.clone(),
    }
}

// ─── Nodes, ops and the effect ───────────────────────────────────────────────

pub fn decode_node(v: &JVal) -> Result<Node, Refusal> {
    let m = "malformed-referenced-value";
    let o = Obj::declared(v, &["children", "handlers", "id", "label"], "a toy node", m)?;
    let id = o.string("id")?;
    if !is_identifier(id) {
        return Err(malformed("a node id is not an identifier"));
    }
    let label = decode_expr(o.required("label")?)?;
    let mut handlers = Vec::new();
    for h in o.array("handlers")? {
        let h = Obj::declared(h, &["action", "event"], "a toy handler", m)?;
        handlers.push((
            h.non_empty("event")?.to_string(),
            decode_action_plain(h.required("action")?)?,
        ));
    }
    let children = o
        .array("children")?
        .iter()
        .map(decode_node)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Node {
        id: id.to_string(),
        label,
        handlers,
        children,
    })
}

pub fn encode_node(n: &Node) -> JVal {
    JVal::Obj(vec![
        (
            "children".to_string(),
            JVal::Arr(n.children.iter().map(encode_node).collect()),
        ),
        (
            "handlers".to_string(),
            JVal::Arr(
                n.handlers
                    .iter()
                    .map(|(event, action)| {
                        JVal::Obj(vec![
                            ("action".to_string(), encode_action(action)),
                            ("event".to_string(), s(event)),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("id".to_string(), s(&n.id)),
        ("label".to_string(), encode_expr(&n.label)),
    ])
}

/// A node's canonical bytes.
pub fn render_node(n: &Node) -> String {
    render_canonical(&encode_node(n))
}

pub fn decode_op(v: &JVal) -> Result<Relabel, Refusal> {
    match discriminator(v) {
        Some("Relabel") => {
            let o = Obj::declared(
                v,
                &["$type", "label", "target"],
                "a toy op",
                "malformed-referenced-value",
            )?;
            let target = o.string("target")?;
            if !is_identifier(target) {
                return Err(malformed("a Relabel's target is not an identifier"));
            }
            Ok(Relabel {
                target: target.to_string(),
                label: o.string("label")?.to_string(),
            })
        }
        _ => Err(malformed("not a case of the toy's op vocabulary")),
    }
}

/// The toy's one effect in §5.2's envelope: `kind`, `nodeId`, `volume`, in that order.
pub fn encode_effect(e: &Sound) -> String {
    format!(
        "{{\"kind\":\"Sound\",\"nodeId\":\"{}\",\"volume\":{}}}",
        e.node_id, e.volume
    )
}

/// §5.2's envelope is read in declaration order, not by name (rules 3 and 6 do not apply to it):
/// exactly `kind`, `nodeId`, `volume`, in that order, as the reference's toy reader reads it.
pub fn decode_effect(v: &JVal) -> Result<Sound, Refusal> {
    let JVal::Obj(members) = v else {
        return Err(Refusal::new(
            "missing-member",
            "the effect is not an object",
        ));
    };
    match members.as_slice() {
        [(k, JVal::Str(kind)), (n, JVal::Str(node_id)), (m, volume)]
            if k == "kind" && kind == "Sound" && n == "nodeId" && m == "volume" =>
        {
            let volume = integer(volume)
                .filter(|v| *v <= i64::from(i32::MAX))
                .ok_or_else(|| {
                    Refusal::new("missing-member", "the effect's volume is not a count")
                })?;
            if !is_identifier(node_id) {
                return Err(Refusal::new(
                    "missing-member",
                    "the effect's nodeId is not an identifier",
                ));
            }
            Ok(Sound {
                node_id: node_id.to_string(),
                volume,
            })
        }
        [(k, JVal::Str(kind)), ..] if k == "kind" && kind != "Sound" => Err(Refusal::new(
            "unknown-effect-arm",
            "the effect names an arm outside the toy's closed vocabulary",
        )),
        _ => Err(Refusal::new(
            "missing-member",
            "a Sound effect spells exactly kind, nodeId, volume, in that order",
        )),
    }
}

fn relabel(op: &Relabel, n: &Node) -> Node {
    if n.id == op.target {
        Node {
            label: Expr::Const(s(&op.label)),
            ..n.clone()
        }
    } else {
        Node {
            children: n.children.iter().map(|c| relabel(op, c)).collect(),
            ..n.clone()
        }
    }
}

// ─── The axes ────────────────────────────────────────────────────────────────

impl DispatchFold for Toy {
    type Action = Action;
    type Expr = Expr;
    type Store = Store;
    type Effect = Sound;

    fn view(&self, a: &Action) -> ActionView<Action, Expr> {
        match a {
            Action::Seq(members) => ActionView::Sequence(members.clone()),
            Action::Put { key, value, from } => ActionView::Assign {
                key: key.clone(),
                value: value.clone(),
                from: from.clone(),
            },
            Action::Ring { endpoint, targeted } => ActionView::Call {
                endpoint: endpoint.clone(),
                declares_target: *targeted,
            },
            Action::Need(c) => ActionView::Require(c.clone()),
            Action::Pick {
                entry,
                when_true,
                when_false,
                exit,
            } => ActionView::Choose {
                entry: entry.clone(),
                when_true: (**when_true).clone(),
                when_false: (**when_false).clone(),
                exit: exit.clone(),
            },
            Action::Times { bound, body } => ActionView::Repeat {
                bound: bound.clone(),
                body: (**body).clone(),
            },
            Action::ForEach {
                collection,
                placeholder,
                body,
            } => ActionView::Each {
                collection: collection.clone(),
                placeholder: placeholder.clone(),
                body: (**body).clone(),
            },
            Action::Beep(_) | Action::Hush => ActionView::Leaf,
        }
    }

    fn lower(&self, node_id: &str, a: &Action, store: &Store) -> LeafOutcome<Sound> {
        match a {
            Action::Beep(volume) if *volume > 10 => {
                LeafOutcome::Refuse(format!("volume {volume} is above the ceiling"))
            }
            // A leaf may READ the store, never write it: a muted store turns a beep into a decline.
            Action::Beep(volume) => match store.get("muted") {
                Some(JVal::Bool(true)) => LeafOutcome::Decline,
                _ => LeafOutcome::Emit(Sound {
                    node_id: node_id.to_string(),
                    volume: *volume,
                }),
            },
            _ => LeafOutcome::Decline,
        }
    }

    fn describe(&self, a: &Action) -> String {
        match a {
            Action::Seq(_) => "Seq".to_string(),
            Action::Put { .. } => "Put".to_string(),
            Action::Ring { .. } => "Ring".to_string(),
            Action::Need(_) => "Need".to_string(),
            Action::Pick { .. } => "Pick".to_string(),
            Action::Times { .. } => "Times".to_string(),
            Action::ForEach { .. } => "ForEach".to_string(),
            Action::Beep(_) => "Beep".to_string(),
            Action::Hush => "Hush".to_string(),
        }
    }

    fn substitute(&self, placeholder: &str, element: &JVal, a: &Action) -> Action {
        substitute(placeholder, element, a)
    }

    fn placeholders(&self, a: &Action) -> Vec<String> {
        match a {
            Action::Put { from: Some(f), .. } => holes(f),
            Action::Need(c) => holes(c),
            Action::Pick { entry, exit, .. } => {
                let mut out = holes(entry);
                if let Some(x) = exit {
                    out.extend(holes(x));
                }
                out
            }
            Action::Times {
                bound: Bound::Parameter { count, .. },
                ..
            } => holes(count),
            _ => Vec::new(),
        }
    }

    fn resolve(&self, store: &Store, e: &Expr) -> ExprResolution {
        resolve_with(store, e)
    }

    fn assign(&self, key: &str, value: JVal, mut store: Store) -> Store {
        store.insert(key.to_string(), value);
        store
    }

    fn read(&self, key: &str, store: &Store) -> Option<JVal> {
        store.get(key).cloned()
    }

    /// A beep SPENDS its volume: the toy's one declared quantity, `beep-minutes` in minutes, read
    /// off the leaf's own argument (as the reference's toy declares it, Phase 2261).
    fn quantities(&self, a: &Action) -> Vec<QuantityDeclaration> {
        match a {
            Action::Beep(volume) => vec![QuantityDeclaration {
                name: BEEP_MINUTES.to_string(),
                unit: minute(),
                amount: *volume,
            }],
            _ => Vec::new(),
        }
    }

    fn is_reserved(&self, key: &str) -> bool {
        key.starts_with(RESERVED_PREFIX)
    }

    fn reserved_prefix(&self) -> &str {
        RESERVED_PREFIX
    }
}

impl DispatchWitness for Toy {
    type Node = Node;

    fn handler(&self, node: &Node, event: &str) -> Option<Action> {
        node.handlers
            .iter()
            .find(|(e, _)| e == event)
            .map(|(_, a)| a.clone())
    }

    /// The toy's floor is total: every node re-resolves its label, a label that resolves becoming
    /// a `Const` of its value and every other staying as written.
    fn resolve_node(&self, store: &Store, n: &Node) -> Node {
        match resolve_with(store, &n.label) {
            ExprResolution::Resolved(v) => Node {
                label: Expr::Const(v),
                ..n.clone()
            },
            _ => n.clone(),
        }
    }
}

impl EffectWitness for Toy {
    type Effect = Sound;

    fn capability(&self, _e: &Sound) -> String {
        "Sound".to_string()
    }

    fn encode(&self, e: &Sound) -> String {
        encode_effect(e)
    }
}

impl WalkWitness for Toy {
    type Node = Node;

    fn id<'n>(&self, n: &'n Node) -> &'n str {
        &n.id
    }

    fn children<'n>(&self, n: &'n Node) -> Vec<&'n Node> {
        n.children.iter().collect()
    }

    fn replace_children(&self, n: &Node, children: Vec<Node>) -> Node {
        Node {
            children,
            ..n.clone()
        }
    }

    /// A node's own cost is its handler count.
    fn cost(&self, n: &Node) -> u64 {
        n.handlers.len() as u64
    }
}

impl StateWitness for Toy {
    type Node = Node;
    type Op = Relabel;

    /// Relabelling a node absent from the tree changes nothing.
    fn apply(&self, op: &Relabel, tree: &Node) -> Result<Node, String> {
        Ok(relabel(op, tree))
    }

    fn encode_op(&self, op: &Relabel) -> JVal {
        typed(
            "Relabel",
            vec![("label", s(&op.label)), ("target", s(&op.target))],
        )
    }

    fn reach(&self, op: &Relabel) -> OpReach {
        OpReach {
            arguments: vec![("target".to_string(), op.target.clone())],
        }
    }

    fn absolute_target(&self, op: &Relabel) -> Option<String> {
        Some(op.target.clone())
    }

    fn canonical(&self, n: &Node) -> String {
        render_node(n)
    }
}

impl Vocabulary for Toy {
    fn decode_action(
        &self,
        v: &JVal,
        child: &mut ChildReader<'_, Action>,
    ) -> Result<Action, Refusal> {
        decode_action(v, child)
    }

    fn encode_action(&self, a: &Action) -> JVal {
        encode_action(a)
    }

    fn decode_op(&self, v: &JVal) -> Result<Relabel, Refusal> {
        decode_op(v)
    }

    fn decode_bounded(&self, _v: &JVal) -> Result<Diagnostic, Refusal> {
        Err(malformed(
            "the toy specifies no diagnostic vocabulary, so no toy outcome carries a Bounded diagnostic",
        ))
    }
}
