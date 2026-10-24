//! The `driver-semantics-toy` scenario family (program wire §10.6): the core's fold, budget,
//! re-resolution and handler placement, driven over the toy witness and compared with the recorded
//! trace step by step — the tree as a document this specification owns (decoded, re-encoded
//! canonically), the effects byte-for-byte as emitted, the refusal exactly — reporting the FIRST
//! divergence with its step and the member that differed.
//!
//! **This crate implements the bounded path, and it reproduces the `driver-semantics-toy` family
//! of the program wire specification's conformance corpus** — both obligations it carries: the
//! `bounded-loop` scenarios at a placement that answers no call, and the `handler-loop` scenarios
//! at a placement that answers a call with the handlers `toy-relabel` names.

mod common;

use std::collections::BTreeMap;

use common::toy::{
    Action, Node, Store, Toy, decode_effect, decode_node, encode_effect, render_node,
};
use common::{array, manifest, read_fixture, sha256_hex, str_field};
use fuaran_core::json::{JVal, parse};
use fuaran_program::budget::{InteractionBudget, action_cascade_cost, tree_cost};
use fuaran_program::fold::{self, HandlerArm, Inert};
use fuaran_program::handler::{Gate, Handler, HandlerPlacement, Host, ServerEffect, Stage};
use fuaran_program::policy::Clause;
use fuaran_program::resolve::resolve_tree;
use fuaran_program::witness::{DispatchWitness, WalkWitness};

const FAMILY: &str = "driver-semantics-toy";

#[derive(Debug, Clone, PartialEq)]
struct Step {
    tree: String,
    effects: Vec<String>,
    refused: bool,
}

struct Scenario {
    name: String,
    requires: String,
    host_handlers: Option<String>,
    tree: Node,
    events: Vec<(String, String)>,
    expected: Vec<Step>,
}

fn load(entry: &JVal) -> Result<Scenario, String> {
    let name = str_field(entry, "name")
        .ok_or("a scenario carries no name")?
        .to_string();
    let at = |e: &str| format!("{name}: {e}");
    if entry.field("hostPolicy").is_some() {
        return Err(at(
            "names a hostPolicy, which the toy family does not register",
        ));
    }
    let requires = str_field(entry, "requires")
        .ok_or_else(|| at("no requires"))?
        .to_string();
    let host_handlers = str_field(entry, "hostHandlers").map(str::to_string);
    match (requires.as_str(), host_handlers.as_deref()) {
        ("bounded-loop", None) | ("handler-loop", Some("toy-relabel")) => {}
        ("handler-loop", Some(other)) => {
            return Err(at(&format!(
                "hostHandlers '{other}' is not a name §10.6 registers"
            )));
        }
        (r, h) => {
            return Err(at(&format!(
                "requires '{r}' with hostHandlers {h:?} is not an obligation §10.6 names"
            )));
        }
    }
    let files = entry.field("files").ok_or_else(|| at("no files"))?;
    let digests = entry.field("sha256").ok_or_else(|| at("no sha256"))?;
    let mut text = BTreeMap::new();
    for member in ["tree", "events", "expectation"] {
        let rel = str_field(files, member).ok_or_else(|| at(&format!("no files.{member}")))?;
        let bytes = read_fixture(rel);
        if Some(sha256_hex(&bytes).as_str()) != str_field(digests, member) {
            return Err(at(&format!(
                "the {member} file's digest is not the manifest's"
            )));
        }
        text.insert(member, bytes);
    }
    let tree = decode_node(&parse(&text["tree"]).map_err(|_| at("the tree does not parse"))?)
        .map_err(|r| at(&format!("the tree does not decode: {}", r.class)))?;
    if render_node(&tree) != text["tree"] {
        return Err(at("the tree file is not its canonical bytes"));
    }
    let events = match parse(&text["events"]).map_err(|_| at("the events do not parse"))? {
        JVal::Arr(items) => items
            .iter()
            .map(|e| {
                Ok((
                    str_field(e, "nodeId")
                        .ok_or("an event names no node")?
                        .to_string(),
                    str_field(e, "event")
                        .ok_or("an event names no event")?
                        .to_string(),
                ))
            })
            .collect::<Result<Vec<_>, &str>>()
            .map_err(at)?,
        _ => return Err(at("the event script is not an array")),
    };
    let JVal::Arr(steps) =
        parse(&text["expectation"]).map_err(|_| at("the trace does not parse"))?
    else {
        return Err(at("the trace is not an array"));
    };
    let mut expected = Vec::new();
    for (i, step) in steps.iter().enumerate() {
        let at = |e: &str| format!("{name}: step {i}: {e}");
        if step.field("denials").is_some() {
            return Err(at(
                "records denials, and the toy family registers no host policy",
            ));
        }
        let tree = decode_node(step.field("tree").ok_or_else(|| at("no tree"))?)
            .map_err(|r| at(&format!("the tree does not decode: {}", r.class)))?;
        let mut effects = Vec::new();
        for e in array(step, "effects") {
            let JVal::Str(bytes) = e else {
                return Err(at("an effect is not recorded as a string"));
            };
            let decoded = decode_effect(&parse(bytes).map_err(|_| at("an effect does not parse"))?)
                .map_err(|r| at(&format!("an effect does not decode: {}", r.class)))?;
            if &encode_effect(&decoded) != bytes {
                return Err(at("an effect's bytes are not the emitter's"));
            }
            effects.push(bytes.clone());
        }
        let Some(JVal::Bool(refused)) = step.field("refused") else {
            return Err(at("no boolean refused"));
        };
        expected.push(Step {
            tree: render_node(&tree),
            effects,
            refused: *refused,
        });
    }
    if Some(&JVal::Num(expected.len() as f64)) != entry.field("steps") {
        return Err(at("the manifest's step count is not the trace's"));
    }
    if expected.len() != events.len() + 1 {
        return Err(at(
            "a trace carries one entry per event plus the state before any",
        ));
    }
    Ok(Scenario {
        name,
        requires,
        host_handlers,
        tree,
        events,
        expected,
    })
}

/// What `toy-relabel` names (§10.6): a gate admitting every capability; an argument policy on
/// `ApplyOps` admitting the target `title` and nothing else; `audit`, which answers, and `decline`,
/// which declines; ops applied in memory and committed with the plan; and three handlers.
fn toy_relabel() -> (
    Host<Node, common::toy::Relabel>,
    BTreeMap<String, Handler<Action, common::toy::Relabel>>,
) {
    use common::toy::{Action::*, Relabel};
    let host = Host::default()
        .with_gate(Gate::PermitAll)
        .register("audit", |_| Ok(JVal::Str("recorded".to_string())))
        .register("decline", |_| Err("declined by the host".to_string()))
        .constrain(
            "ApplyOps",
            vec![Clause::AllowList {
                argument: "target".to_string(),
                permitted: vec!["title".to_string()],
            }],
        );
    let put = |key: &str, value: &str| Put {
        key: key.to_string(),
        value: Some(JVal::Str(value.to_string())),
        from: None,
    };
    let relabel = |target: &str, label: &str| {
        Stage::Effect(ServerEffect::ApplyOps(vec![Relabel {
            target: target.to_string(),
            label: label.to_string(),
        }]))
    };
    let host_call = |function: &str, args: JVal| {
        Stage::Effect(ServerEffect::HostCall {
            function: function.to_string(),
            args,
            into: None,
        })
    };
    let mut handlers = BTreeMap::new();
    handlers.insert(
        "/handlers/relabel".to_string(),
        Handler {
            name: "relabel".to_string(),
            stages: vec![
                Stage::Compute(Seq(vec![put("status", "relabelled"), Beep(2)])),
                relabel("title", "Relabelled"),
                host_call(
                    "audit",
                    JVal::Obj(vec![("note".to_string(), JVal::Str("relabel".to_string()))]),
                ),
            ],
        },
    );
    handlers.insert(
        "/handlers/off-list".to_string(),
        Handler {
            name: "off-list".to_string(),
            stages: vec![
                Stage::Compute(put("status", "attempted")),
                relabel("footer", "Moved"),
            ],
        },
    );
    handlers.insert(
        "/handlers/declined".to_string(),
        Handler {
            name: "declined".to_string(),
            stages: vec![
                Stage::Compute(put("status", "staged")),
                relabel("title", "Never"),
                host_call("decline", JVal::Obj(vec![])),
            ],
        },
    );
    (host, handlers)
}

fn find<'n>(node: &'n Node, id: &str) -> Option<&'n Node> {
    if Toy.id(node) == id {
        return Some(node);
    }
    Toy.children(node).into_iter().find_map(|c| find(c, id))
}

/// Run a scenario's events through the loop: the toy's transport (an event naming no node is
/// refused at the event; a node with no handler for it is admitted and inert), the algebra's
/// budget, the fold, and re-resolution of the base tree — at a placement that answers calls with
/// `arm`, whose committed tree is the base a later step re-resolves.
fn drive<H: HandlerArm<Toy>>(
    scenario: &Scenario,
    arm: &mut H,
    base_of: impl Fn(&H) -> Node,
) -> Vec<Step> {
    let budget = InteractionBudget::default();
    let resolve = |base: &Node, store: &Store| {
        if tree_cost(&Toy, budget.max_nodes, base) > budget.max_nodes {
            base.clone()
        } else {
            resolve_tree(&Toy, &Toy, store, base)
        }
    };
    let mut store = Store::new();
    let mut previous = Step {
        tree: render_node(&resolve(&base_of(arm), &store)),
        effects: Vec::new(),
        refused: false,
    };
    let mut steps = vec![previous.clone()];
    for (node_id, event) in &scenario.events {
        let base = base_of(arm);
        let unchanged = |refused: bool| Step {
            effects: Vec::new(),
            refused,
            ..previous.clone()
        };
        let step = match find(&base, node_id) {
            None => unchanged(true),
            Some(node) => match Toy.handler(node, event) {
                None => unchanged(false),
                Some(action) => {
                    if action_cascade_cost(&Toy, &action) > budget.max_actions
                        || tree_cost(&Toy, budget.max_nodes, &base) > budget.max_nodes
                    {
                        unchanged(true)
                    } else {
                        let outcome = fold::run(&Toy, arm, node_id, &action, store.clone());
                        store = outcome.store;
                        Step {
                            tree: render_node(&resolve(&base_of(arm), &store)),
                            effects: outcome.effects.iter().map(encode_effect).collect(),
                            refused: false,
                        }
                    }
                }
            },
        };
        previous = step.clone();
        steps.push(step);
    }
    steps
}

fn run(scenario: &Scenario) -> Vec<Step> {
    // The placement is what the scenario's `hostHandlers` names; `load` refused any other name.
    match scenario.host_handlers.as_deref() {
        None => drive(scenario, &mut Inert, |_| scenario.tree.clone()),
        Some(_) => {
            let (host, handlers) = toy_relabel();
            let mut placement =
                HandlerPlacement::new(&Toy, &host, &handlers, scenario.tree.clone());
            drive(scenario, &mut placement, |p| p.tree.clone())
        }
    }
}

fn first_divergence(name: &str, expected: &[Step], observed: &[Step]) -> Option<String> {
    if expected.len() != observed.len() {
        return Some(format!(
            "{name}: the trace has {} step(s) and the loop {}",
            expected.len(),
            observed.len()
        ));
    }
    expected
        .iter()
        .zip(observed)
        .enumerate()
        .find_map(|(i, (e, o))| {
            let differ = |member: &str, a: String, b: String| {
                Some(format!(
                    "{name}: step {i} diverges on {member}\n  recorded: {a}\n  observed: {b}"
                ))
            };
            if e.tree != o.tree {
                differ("the resolved tree", e.tree.clone(), o.tree.clone())
            } else if e.effects != o.effects {
                differ("the effects", e.effects.join(","), o.effects.join(","))
            } else if e.refused != o.refused {
                differ("the refusal", e.refused.to_string(), o.refused.to_string())
            } else {
                None
            }
        })
}

fn scenarios() -> Vec<Scenario> {
    let manifest = manifest();
    let families: Vec<&str> = array(&manifest, "scenarioFamilies")
        .iter()
        .filter_map(|f| {
            if let JVal::Str(s) = f {
                Some(s.as_str())
            } else {
                None
            }
        })
        .collect();
    assert!(
        families.contains(&FAMILY),
        "the manifest declares no {FAMILY} family"
    );
    let entries: Vec<&JVal> = array(&manifest, "scenarios")
        .iter()
        .filter(|s| str_field(s, "family") == Some(FAMILY))
        .collect();
    assert!(
        !entries.is_empty(),
        "the manifest enumerates no {FAMILY} scenario"
    );
    entries
        .into_iter()
        .map(|e| load(e).unwrap_or_else(|m| panic!("{m}")))
        .collect()
}

#[test]
fn the_core_reproduces_every_toy_scenario() {
    let scenarios = scenarios();
    let mut failures = Vec::new();
    for s in &scenarios {
        if let Some(d) = first_divergence(&s.name, &s.expected, &run(s)) {
            failures.push(d);
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    let expected = array(&manifest(), "scenarios")
        .iter()
        .filter(|s| str_field(s, "family") == Some(FAMILY))
        .count();
    assert_eq!(
        scenarios.len(),
        expected,
        "ran every scenario the manifest enumerates"
    );
    for obligation in ["bounded-loop", "handler-loop"] {
        assert!(
            scenarios.iter().any(|s| s.requires == obligation),
            "the family still carries a {obligation} scenario, or this leg certifies less than it says"
        );
    }
}

/// The harness goes red on a mutated trace, at the step and member mutated — a comparison that
/// cannot fail certifies nothing.
#[test]
fn a_mutated_trace_is_reported_at_its_first_divergence() {
    let scenarios = scenarios();
    let s = scenarios
        .iter()
        .find(|s| s.expected.len() > 1 && s.expected[1].effects.iter().any(|_| true))
        .expect("a scenario whose first event emits");
    let mut mutated = s.expected.clone();
    let extra = mutated[1].effects[0].clone();
    mutated[1].effects.push(extra);
    let report = first_divergence(&s.name, &mutated, &run(s)).expect("the mutation is seen");
    assert!(
        report.contains("step 1 diverges on the effects"),
        "{report}"
    );

    let mut mutated = s.expected.clone();
    mutated[0].refused = true;
    let report = first_divergence(&s.name, &mutated, &run(s)).expect("the mutation is seen");
    assert!(
        report.contains("step 0 diverges on the refusal"),
        "{report}"
    );
}

/// A `handler-loop` scenario run at a placement that answers no call diverges: the two
/// obligations are not the same claim, and the leg would be vacuous if they agreed.
#[test]
fn a_handler_loop_scenario_needs_a_placement_that_answers() {
    let scenarios = scenarios();
    let s = scenarios
        .iter()
        .find(|s| s.requires == "handler-loop")
        .expect("a handler-loop scenario");
    let inert = drive(s, &mut Inert, |_| s.tree.clone());
    assert!(first_divergence(&s.name, &s.expected, &inert).is_some());
}
