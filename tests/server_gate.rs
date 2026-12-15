//! The server placement's gate, at the toy subject: the closed server-effect vocabulary meeting
//! registration, the gate and the argument policy in that order; the policy's clauses (the floor
//! and `Required` among them); the windowed limits over a host clock read once per invocation and
//! journaled; the declared-quantity ceilings refused before the first stage; the denial detector;
//! and the ring journal. Each case is the reference's own (its `AtMostTests`, `ArgumentFloorTests`,
//! `WindowedLimitTests`, `QuantityBudgetTests` and denial-detector suite), restated over the toy.
//!
//! The corpus leg at the end drives every toy server-effect and handler vector the specification
//! carries through the gate, and reads every outcome the gate produces back through the outcome
//! codec.

mod common;

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;

use common::toy::{Action, BEEP_MINUTES, Expr, Node, Relabel, Store, Toy, minute};
use common::{array, manifest, read_fixture, str_field};
use fuaran_core::json::JVal;
use fuaran_core::unit;
use fuaran_program::denial::{DenialClass, DenialDetector, DenialPattern};
use fuaran_program::handler::{
    Denial, Gate, Handler, HandlerDiagnostic, HandlerPlacement, HandlerReport, Host, ServerEffect,
    Stage, admit, handler_quantities, run_handler, run_invocation,
};
use fuaran_program::journal::{Journal, JournalEntry, JournalPhase};
use fuaran_program::policy::{
    Clause, ConstraintDefect, arguments, integer_of, payload_bytes, uncheckable, under_prefix,
};
use fuaran_program::quantity::{self, QuantityCeiling, QuantityDemand, QuantityFinding};
use fuaran_program::window::{
    CLOCK_CAPABILITY, LIMIT_CAPABILITY, WindowCounter, WindowDecision, WindowedLimit, decide,
};
use fuaran_program::wire::{
    decode_handler, decode_outcome, decode_server_effect, encode_outcome, read_document,
};
use fuaran_program::witness::Bound;

type ToyHost = Host<Node, Relabel>;
type ToyHandler = Handler<Action, Relabel>;

fn s(v: &str) -> JVal {
    JVal::Str(v.to_string())
}

fn n(v: i64) -> JVal {
    JVal::Num(v as f64)
}

fn obj(members: &[(&str, JVal)]) -> JVal {
    JVal::Obj(
        members
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect(),
    )
}

fn tree() -> Node {
    let leaf = |id: &str| Node {
        id: id.to_string(),
        label: Expr::Const(s(id)),
        handlers: Vec::new(),
        children: Vec::new(),
    };
    Node {
        id: "root".to_string(),
        label: Expr::Const(s("toy")),
        handlers: Vec::new(),
        children: vec![leaf("title"), leaf("footer")],
    }
}

fn put(key: &str, value: &str) -> Action {
    Action::Put {
        key: key.to_string(),
        value: Some(s(value)),
        from: None,
    }
}

fn call(function: &str, args: JVal) -> Stage<Action, Relabel> {
    Stage::Effect(ServerEffect::HostCall {
        function: function.to_string(),
        args,
        into: None,
    })
}

fn relabel(target: &str) -> Stage<Action, Relabel> {
    Stage::Effect(ServerEffect::ApplyOps(vec![Relabel {
        target: target.to_string(),
        label: "x".to_string(),
    }]))
}

fn handler(stages: Vec<Stage<Action, Relabel>>) -> ToyHandler {
    Handler {
        name: "h".to_string(),
        stages,
    }
}

fn run(host: &ToyHost, h: &ToyHandler) -> HandlerReport<Relabel> {
    run_handler(&Toy, &Toy, host, h, "root", &Store::new(), &tree()).0
}

/// The one diagnostic a refused run carries.
fn refusal(host: &ToyHost, h: &ToyHandler) -> HandlerDiagnostic {
    let report = run(host, h);
    assert!(!report.committed, "a refused handler commits nothing");
    assert_eq!(report.diagnostics.len(), 1, "{:?}", report.diagnostics);
    report.diagnostics[0].clone()
}

fn failed(capability: &str, reason: &str) -> HandlerDiagnostic {
    HandlerDiagnostic::Failed {
        capability: capability.to_string(),
        reason: reason.to_string(),
    }
}

/// A host permitting everything, with one host function `heat` that counts its calls.
fn heater(calls: Rc<Cell<u32>>) -> ToyHost {
    Host::default()
        .with_gate(Gate::PermitAll)
        .register("heat", move |_| {
            calls.set(calls.get() + 1);
            Ok(s("on"))
        })
}

fn heat(minutes: JVal) -> ToyHandler {
    handler(vec![call("heat", obj(&[("minutes", minutes)]))])
}

// ─── the gate's position ────────────────────────────────────────────────────────────────────────

#[test]
fn registration_precedes_the_gate_and_the_gate_precedes_the_policy() {
    let denied = Rc::new(RefCell::new(Vec::new()));
    let seen = denied.clone();
    let host: ToyHost = Host::default()
        .with_gate(Gate::Permit(vec!["host:heat".to_string()]))
        .register("heat", |_| Ok(s("on")))
        .register("fan", |_| Ok(s("on")))
        .constrain(
            "host:heat",
            vec![Clause::AtMost {
                argument: "minutes".to_string(),
                limit: 10,
            }],
        )
        .on_denied(move |d| seen.borrow_mut().push(d.clone()));
    // Unregistered, however the gate reads.
    assert_eq!(
        refusal(&host, &handler(vec![call("cool", obj(&[]))])),
        HandlerDiagnostic::Denied(Denial::Unregistered {
            capability: "host:cool".to_string()
        })
    );
    // Registered, and the gate refuses it.
    assert_eq!(
        refusal(&host, &handler(vec![call("fan", obj(&[]))])),
        HandlerDiagnostic::Denied(Denial::GateRefused {
            capability: "host:fan".to_string(),
            origin: None
        })
    );
    // Admitted by the gate, refused by the policy: a HALT naming the clause, never a denial.
    assert_eq!(
        refusal(&host, &heat(n(11))),
        failed("host:heat", "argument-not-allowed:minutes")
    );
    assert_eq!(
        denied.borrow().len(),
        2,
        "the sink hears both denials, and not the policy halt"
    );
    assert!(run(&host, &heat(n(10))).committed);
}

#[test]
fn nothing_the_plan_staged_runs_when_a_later_stage_is_refused() {
    let calls = Rc::new(Cell::new(0));
    let host = heater(calls.clone()).constrain(
        "ApplyOps",
        vec![Clause::AllowList {
            argument: "target".to_string(),
            permitted: vec!["title".to_string()],
        }],
    );
    let h = handler(vec![
        Stage::Compute(put("status", "planned")),
        call("heat", obj(&[])),
        relabel("footer"),
    ]);
    assert_eq!(
        refusal(&host, &h),
        failed("ApplyOps", "argument-not-allowed:target")
    );
    assert_eq!(calls.get(), 0, "the staged host call never ran");
}

// ─── the clauses ────────────────────────────────────────────────────────────────────────────────

#[test]
fn integers_read_only_in_their_canonical_spelling() {
    for (text, want) in [
        ("0", Some(0)),
        ("90", Some(90)),
        ("-7", Some(-7)),
        ("999999999999999999", Some(999_999_999_999_999_999)),
        ("05", None),
        ("-0", None),
        ("+5", None),
        (" 5", None),
        ("5.0", None),
        ("", None),
        ("-", None),
        ("1000000000000000000", None),
    ] {
        assert_eq!(integer_of(text), want, "{text:?}");
    }
}

#[test]
fn a_host_call_names_its_strings_and_whole_numbers_and_the_rest_are_uncheckable() {
    let effect = ServerEffect::<Relabel>::HostCall {
        function: "heat".to_string(),
        args: obj(&[
            ("zone", s("oven")),
            ("minutes", n(30)),
            ("ratio", JVal::Num(0.5)),
            ("huge", JVal::Num(3_000_000_000.0)),
            ("on", JVal::Bool(true)),
            ("nested", obj(&[("minutes", n(9999))])),
        ]),
        into: None,
    };
    assert_eq!(
        arguments(&Toy, &effect),
        vec![
            ("zone".to_string(), "oven".to_string()),
            ("minutes".to_string(), "30".to_string()),
            ("huge".to_string(), "3000000000".to_string())
        ]
    );
    // Phase 3031: what no clause can read is named, never dropped.
    assert_eq!(
        uncheckable(&effect),
        vec!["ratio".to_string(), "on".to_string(), "nested".to_string()]
    );
}

#[test]
fn at_most_bounds_a_number_and_refuses_what_it_cannot_read() {
    let host = heater(Rc::new(Cell::new(0))).constrain(
        "host:heat",
        vec![Clause::AtMost {
            argument: "minutes".to_string(),
            limit: 90,
        }],
    );
    assert!(run(&host, &heat(n(90))).committed);
    assert!(run(&host, &heat(n(-5))).committed);
    assert!(run(&host, &heat(s("90"))).committed, "canonical text reads");
    for over in [n(91), s("05"), s("ninety"), JVal::Num(3_000_000_000.0)] {
        assert_eq!(
            refusal(&host, &heat(over)),
            failed("host:heat", "argument-not-allowed:minutes")
        );
    }
    // A fraction no clause can read is refused, never passed over (Phase 3031).
    assert_eq!(
        refusal(&host, &heat(JVal::Num(1.5))),
        failed("host:heat", "argument-type-unexpected:minutes")
    );
    // Vacuous where the effect names nothing under the argument.
    assert!(
        run(
            &host,
            &handler(vec![call("heat", obj(&[("zone", s("a"))]))])
        )
        .committed
    );
}

#[test]
fn at_least_is_the_floor_on_at_mosts_reading() {
    let host = heater(Rc::new(Cell::new(0))).constrain(
        "host:heat",
        vec![
            Clause::AtLeast {
                argument: "minutes".to_string(),
                limit: 1,
            },
            Clause::AtMost {
                argument: "minutes".to_string(),
                limit: 60,
            },
        ],
    );
    assert!(run(&host, &heat(n(1))).committed);
    assert!(run(&host, &heat(n(60))).committed);
    for bad in [n(0), n(-1), n(61), s("01")] {
        assert_eq!(
            refusal(&host, &heat(bad)),
            failed("host:heat", "argument-not-allowed:minutes")
        );
    }
    assert!(
        run(&host, &handler(vec![call("heat", obj(&[]))])).committed,
        "a floor is vacuous over an absent argument"
    );
}

#[test]
fn required_decides_presence_and_composes_with_the_floor() {
    let host = heater(Rc::new(Cell::new(0))).constrain(
        "host:heat",
        vec![
            Clause::Required("minutes".to_string()),
            Clause::AtLeast {
                argument: "minutes".to_string(),
                limit: 1,
            },
        ],
    );
    assert_eq!(
        refusal(&host, &handler(vec![call("heat", obj(&[]))])),
        failed("host:heat", "argument-required:minutes")
    );
    assert_eq!(
        refusal(
            &host,
            &handler(vec![call("heat", obj(&[("minutes", obj(&[]))]))])
        ),
        failed("host:heat", "argument-type-unexpected:minutes"),
        "a nested value is refused under its own token, not read as given (Phase 3031)"
    );
    assert_eq!(
        refusal(&host, &heat(n(0))),
        failed("host:heat", "argument-not-allowed:minutes")
    );
    assert!(run(&host, &heat(n(5))).committed);
}

#[test]
fn a_deny_list_beside_an_allow_list_is_a_lock_and_the_lock_wins() {
    let host = heater(Rc::new(Cell::new(0))).constrain(
        "ApplyOps",
        vec![
            Clause::AllowList {
                argument: "target".to_string(),
                permitted: vec!["title".to_string(), "footer".to_string()],
            },
            Clause::DenyList {
                argument: "target".to_string(),
                refused: vec!["footer".to_string()],
            },
            Clause::Label("display".to_string()),
        ],
    );
    assert!(run(&host, &handler(vec![relabel("title")])).committed);
    assert_eq!(
        refusal(&host, &handler(vec![relabel("footer")])),
        failed("ApplyOps", "argument-not-allowed:target")
    );
}

#[test]
fn a_ceiling_bounds_the_canonical_bytes_the_effect_carries() {
    let args = obj(&[("note", s("abc"))]);
    let effect = ServerEffect::<Relabel>::HostCall {
        function: "heat".to_string(),
        args: args.clone(),
        into: None,
    };
    let size = payload_bytes(&Toy, &effect);
    assert_eq!(size, r#"{"note":"abc"}"#.len());
    let at = |limit: i32| {
        heater(Rc::new(Cell::new(0))).constrain("host:heat", vec![Clause::Ceiling(limit)])
    };
    let h = handler(vec![call("heat", args)]);
    assert!(run(&at(size as i32), &h).committed);
    assert_eq!(
        refusal(&at(size as i32 - 1), &h),
        failed(
            "host:heat",
            &format!("payload-over-ceiling:{}", size as i32 - 1)
        )
    );
}

#[test]
fn every_refusal_token_names_the_declaration() {
    for (defect, token) in [
        (
            ConstraintDefect::OffList("a".to_string()),
            "argument-not-allowed:a",
        ),
        (ConstraintDefect::OverCeiling(64), "payload-over-ceiling:64"),
        (
            ConstraintDefect::OverWindow {
                count: 3,
                window: 60,
            },
            "admissions-over-window:3/60",
        ),
        (
            ConstraintDefect::OverQuantity {
                argument: "minutes".to_string(),
                quantity: 90,
                window: 3600,
            },
            "quantity-over-window:minutes:90/3600",
        ),
        (ConstraintDefect::WithinDwell(30), "within-dwell:30"),
        (
            ConstraintDefect::Unjudgeable("no-clock".to_string()),
            "limit-unjudgeable:no-clock",
        ),
        (
            ConstraintDefect::Missing("minutes".to_string()),
            "argument-required:minutes",
        ),
        (
            ConstraintDefect::UnexpectedArgType("minutes".to_string()),
            "argument-type-unexpected:minutes",
        ),
    ] {
        assert_eq!(defect.describe(), token);
    }
}

// ─── every JSON shape is read or refused, never dropped (Phase 3031) ───────────────────────────
//
// The same rows the reference asserts (its `BoundedArgumentPolicyTests` and `AtMostTests`), as
// refusal tokens: a whole number in any JSON shape is evaluated exactly, and a value no clause can
// read refuses every clause that names its argument.

/// A limiter that admits, and keeps the quantity it was asked about.
#[derive(Default)]
struct Seen(Option<i64>);

impl fuaran_program::window::Limiter for Seen {
    fn decide(
        &mut self,
        _capability: &str,
        _limit: &WindowedLimit,
        quantity: i64,
    ) -> Result<(), ConstraintDefect> {
        self.0 = Some(quantity);
        Ok(())
    }
}

/// The policy's verdict over one host call's members, as its refusal token, and the quantity the
/// limiter was asked about.
fn policy_token(clauses: &[Clause], members: &[(&str, JVal)]) -> (Result<(), String>, Option<i64>) {
    let effect = ServerEffect::<Relabel>::HostCall {
        function: "heat".to_string(),
        args: obj(members),
        into: None,
    };
    let mut seen = Seen::default();
    let verdict = fuaran_program::policy::check(&Toy, clauses, &effect, &mut seen)
        .map_err(|defect| defect.describe());
    (verdict, seen.0)
}

fn token(clauses: &[Clause], members: &[(&str, JVal)]) -> Result<(), String> {
    policy_token(clauses, members).0
}

fn refused(token: &str) -> Result<(), String> {
    Err(token.to_string())
}

#[test]
fn a_number_in_any_json_shape_is_evaluated_exactly_against_at_most_100() {
    let hundred = [Clause::AtMost {
        argument: "n".to_string(),
        limit: 100,
    }];
    for (value, want) in [
        (100_000.0, refused("argument-not-allowed:n")),
        (3_000_000_000.0, refused("argument-not-allowed:n")),
        (-3_000_000_000.0, Ok(())),
        (100.0, Ok(())),
        (101.0, refused("argument-not-allowed:n")),
        (1e18, refused("argument-not-allowed:n")),
    ] {
        assert_eq!(token(&hundred, &[("n", JVal::Num(value))]), want, "{value}");
    }
}

#[test]
fn a_value_no_clause_can_read_refuses_every_clause_that_names_its_argument() {
    let uncheckable = [
        obj(&[]),
        obj(&[("n", n(1))]),
        JVal::Bool(true),
        JVal::Bool(false),
        JVal::Arr(Vec::new()),
        JVal::Arr(vec![n(1000)]),
        JVal::Num(1.5),
        JVal::Num(-0.5),
        JVal::Num(f64::NAN),
        JVal::Num(f64::INFINITY),
        JVal::Num(f64::NEG_INFINITY),
        JVal::Num(1e300),
        JVal::Null,
    ];
    let n_ = || "n".to_string();
    let clauses = [
        vec![Clause::AtMost {
            argument: n_(),
            limit: 100,
        }],
        vec![Clause::AtLeast {
            argument: n_(),
            limit: 0,
        }],
        vec![Clause::AllowList {
            argument: n_(),
            permitted: vec!["1".to_string(), "true".to_string(), "{}".to_string()],
        }],
        vec![Clause::DenyList {
            argument: n_(),
            refused: vec!["admin".to_string()],
        }],
        vec![Clause::Required(n_())],
    ];
    for declared in &clauses {
        for value in &uncheckable {
            assert_eq!(
                token(declared, &[("n", value.clone())]),
                refused("argument-type-unexpected:n"),
                "{declared:?} over {value:?}"
            );
        }
    }
}

#[test]
fn a_deny_list_is_not_dodged_by_wrapping_the_refused_value() {
    let deny = [Clause::DenyList {
        argument: "role".to_string(),
        refused: vec!["admin".to_string()],
    }];
    assert_eq!(
        token(&deny, &[("role", JVal::Arr(vec![s("admin")]))]),
        refused("argument-type-unexpected:role")
    );
    assert_eq!(
        token(&deny, &[("role", obj(&[("role", s("admin"))]))]),
        refused("argument-type-unexpected:role")
    );
}

#[test]
fn a_quantity_no_clause_can_read_is_refused_before_the_limiter_and_a_whole_float_is_counted() {
    let clauses = [Clause::QuantityPerWindow {
        argument: "kwh".to_string(),
        quantity: 100,
        window: 3600,
    }];
    assert_eq!(
        policy_token(&clauses, &[("kwh", JVal::Bool(true))]),
        (refused("argument-type-unexpected:kwh"), None),
        "never counted"
    );
    assert_eq!(
        policy_token(&clauses, &[("kwh", JVal::Num(3e9))]),
        (Ok(()), Some(3_000_000_000)),
        "the number itself"
    );
}

#[test]
fn a_shape_on_an_argument_no_clause_names_refuses_nothing() {
    let clauses = [
        Clause::AtMost {
            argument: "n".to_string(),
            limit: 5,
        },
        Clause::Ceiling(1000),
    ];
    assert_eq!(
        token(
            &clauses,
            &[
                ("n", n(3)),
                ("flag", JVal::Bool(true)),
                ("meta", obj(&[("k", s("v"))])),
                ("ratio", JVal::Num(0.5)),
            ]
        ),
        Ok(())
    );
    assert_eq!(
        token(
            &[Clause::Required("flag".to_string())],
            &[("flag", JVal::Num(2.0))]
        ),
        Ok(()),
        "a whole float is given"
    );
}

#[test]
fn a_summed_quantity_saturates_and_never_wraps_to_a_negative() {
    let clauses = [Clause::QuantityPerWindow {
        argument: "kwh".to_string(),
        quantity: 100,
        window: 3600,
    }];
    let members: Vec<(&str, JVal)> = (0..10).map(|_| ("kwh", s("999999999999999999"))).collect();
    assert_eq!(
        policy_token(&clauses, &members),
        (Ok(()), Some(i64::MAX)),
        "the limiter sees the saturated sum, over every cap"
    );
}

// ─── a path bounded by its prefix (the reference's D80, ported by Phase 3031) ──────────────────

#[test]
fn under_prefix_is_the_references_rule_row_for_row() {
    for (prefix, value, want) in [
        // The reference's D80 rows (its `AllowPrefixTests`).
        ("archive/", "archive/x", true),
        ("archive/", "archive/2026/x.md", true),
        ("archive/", "archive/", true),
        ("archive", "archive/x", true),
        ("archive", "archive", true),
        ("archive/", "archive", false),
        ("archive/", "archive-old/x", false),
        ("archive", "archive-old/x", false),
        ("archive", "archivex", false),
        ("archive/", "archive/../secrets/x", false),
        ("archive/", "archive/x/../../secrets", false),
        ("archive/", "archive/..", false),
        ("archive/", "archive/x\\..\\..\\secrets", false),
        ("archive/", "archive/..x/y", true),
        ("archive/", "Archive/x", false),
        ("archive/", "/archive/x", false),
        ("", "archive/x", false),
        ("", "", false),
        // Phase 3031: a NUL and an empty segment.
        ("/safe/", "/safe//../secret", false),
        ("/safe/", "/safe//secret", false),
        ("/safe/", "//safe/x", false),
        ("/safe/", "/safe/x//y", false),
        ("/safe/", "/safe/x\\\\y", false),
        ("/safe/", "/safe/x/\\y", false),
        ("/safe", "/safe//x", false),
        ("/safe/", "/safe/x\u{0}", false),
        ("/safe/", "/safe/x\u{0}/../../secret", false),
        ("/safe/", "/safe/\u{0}", false),
        ("/safe/", "/safe/x/", true),
        ("/safe/", "/safe/x/y", true),
        ("/", "/x", true),
        ("/", "/", true),
    ] {
        assert_eq!(
            under_prefix(prefix, value),
            want,
            "{prefix:?} over {value:?}"
        );
    }
}

#[test]
fn allow_prefix_refuses_under_the_allow_lists_token_and_is_vacuous_over_an_absent_argument() {
    let safe = [Clause::AllowPrefix {
        argument: "path".to_string(),
        prefixes: vec!["/safe/".to_string()],
    }];
    assert_eq!(token(&safe, &[("path", s("/safe/x.md"))]), Ok(()));
    for value in [
        "/safe//../secret",
        "/safe//x",
        "/safe/x\u{0}.txt",
        "/safe/../x",
        "/other/x",
    ] {
        assert_eq!(
            token(&safe, &[("path", s(value))]),
            refused("argument-not-allowed:path"),
            "{value:?}"
        );
    }
    assert_eq!(token(&safe, &[]), Ok(()), "nothing named");
    assert_eq!(
        token(&safe, &[("other", s("/secrets/x"))]),
        Ok(()),
        "another argument"
    );
    assert_eq!(
        token(&safe, &[("path", s("/safe/a")), ("path", s("/other/b"))]),
        refused("argument-not-allowed:path"),
        "every value must be under some prefix"
    );
    let none = [Clause::AllowPrefix {
        argument: "path".to_string(),
        prefixes: Vec::new(),
    }];
    assert_eq!(
        token(&none, &[("path", s("/safe/x"))]),
        refused("argument-not-allowed:path"),
        "an empty declaration admits no value"
    );
    assert_eq!(
        token(&safe, &[("path", JVal::Arr(vec![s("/safe/x")]))]),
        refused("argument-type-unexpected:path"),
        "a shape no clause can read"
    );
}

// ─── the windowed limits ────────────────────────────────────────────────────────────────────────

fn limit(
    count: Option<(i32, i32)>,
    quantity: Option<(&str, i32, i32)>,
    dwell: Option<i32>,
) -> WindowedLimit {
    WindowedLimit {
        count,
        quantity: quantity.map(|(a, q, w)| (a.to_string(), q, w)),
        dwell,
    }
}

/// Decide along a trace of instants and quantities, threading the counter; the verdicts.
fn trace(limit: &WindowedLimit, steps: &[(i64, i64)]) -> Vec<Result<(), ConstraintDefect>> {
    let mut counter = WindowCounter::FRESH;
    steps
        .iter()
        .map(
            |&(now, quantity)| match decide(limit, now, quantity, &counter) {
                WindowDecision::Admitted(next) => {
                    counter = next;
                    Ok(())
                }
                WindowDecision::Refused(defect) => Err(defect),
            },
        )
        .collect()
}

#[test]
fn a_count_window_is_fixed_and_anchored_at_the_first_admission() {
    let l = limit(Some((2, 10)), None, None);
    let over = Err(ConstraintDefect::OverWindow {
        count: 2,
        window: 10,
    });
    assert_eq!(
        trace(
            &l,
            &[(100, 0), (105, 0), (109, 0), (110, 0), (111, 0), (112, 0)]
        ),
        vec![Ok(()), Ok(()), over.clone(), Ok(()), Ok(()), over]
    );
    assert_eq!(
        trace(&limit(Some((0, 10)), None, None), &[(0, 0)]),
        vec![Err(ConstraintDefect::OverWindow {
            count: 0,
            window: 10
        })],
        "a count of zero admits nothing"
    );
}

#[test]
fn a_quantity_window_caps_the_summed_argument() {
    let l = limit(None, Some(("minutes", 90, 3600)), None);
    let over = Err(ConstraintDefect::OverQuantity {
        argument: "minutes".to_string(),
        quantity: 90,
        window: 3600,
    });
    assert_eq!(
        trace(&l, &[(0, 60), (10, 30), (20, 1), (3600, 90), (3601, 1)]),
        vec![Ok(()), Ok(()), over.clone(), Ok(()), over]
    );
}

#[test]
fn a_dwell_refuses_inside_and_admits_at_its_length() {
    let l = limit(None, None, Some(30));
    let inside = Err(ConstraintDefect::WithinDwell(30));
    assert_eq!(
        trace(&l, &[(0, 0), (29, 0), (30, 0), (59, 0), (60, 0)]),
        vec![Ok(()), inside.clone(), Ok(()), inside, Ok(())]
    );
}

#[test]
fn a_clock_that_runs_backwards_reads_as_still_inside() {
    let l = limit(Some((1, 10)), None, Some(5));
    assert_eq!(
        trace(&l, &[(100, 0), (50, 0)]),
        vec![Ok(()), Err(ConstraintDefect::WithinDwell(5))]
    );
    assert_eq!(
        trace(&limit(Some((1, 10)), None, None), &[(100, 0), (50, 0)]),
        vec![
            Ok(()),
            Err(ConstraintDefect::OverWindow {
                count: 1,
                window: 10
            })
        ]
    );
}

#[test]
fn the_order_is_dwell_count_quantity_and_a_refusal_moves_nothing() {
    let l = limit(Some((1, 100)), Some(("m", 5, 100)), Some(50));
    let counter = WindowCounter {
        since: 0,
        count: 1,
        quantity_since: 0,
        quantity: 5,
        last: Some(0),
    };
    assert_eq!(
        decide(&l, 10, 1, &counter),
        WindowDecision::Refused(ConstraintDefect::WithinDwell(50))
    );
    assert_eq!(
        decide(&l, 60, 1, &counter),
        WindowDecision::Refused(ConstraintDefect::OverWindow {
            count: 1,
            window: 100
        })
    );
    let room = WindowCounter {
        count: 0,
        ..counter
    };
    assert_eq!(
        decide(&l, 60, 1, &room),
        WindowDecision::Refused(ConstraintDefect::OverQuantity {
            argument: "m".to_string(),
            quantity: 5,
            window: 100
        })
    );
}

#[test]
fn a_counter_round_trips_and_a_malformed_one_is_refused() {
    for counter in [
        WindowCounter::FRESH,
        WindowCounter {
            since: 1_700_000_000_000,
            count: 3,
            quantity_since: -5,
            quantity: 42,
            last: Some(1_700_000_000_123),
        },
    ] {
        assert_eq!(WindowCounter::decode(&counter.encode()), Ok(counter));
    }
    for bad in [
        s("x"),
        obj(&[]),
        obj(&[
            ("since", n(0)),
            ("count", n(0)),
            ("quantitySince", s("0")),
            ("quantity", s("0")),
            ("last", obj(&[])),
        ]),
        obj(&[
            ("since", s("01")),
            ("count", n(0)),
            ("quantitySince", s("0")),
            ("quantity", s("0")),
            ("last", obj(&[])),
        ]),
    ] {
        assert_eq!(
            WindowCounter::decode(&bad),
            Err("window-counter-malformed".to_string())
        );
    }
    assert_eq!(
        WindowCounter::key("sys.", "host:heat"),
        "sys.limit/host:heat"
    );
}

#[test]
fn a_window_that_is_not_positive_is_unjudgeable() {
    for clause in [
        Clause::PerWindow {
            count: 1,
            window: 0,
        },
        Clause::QuantityPerWindow {
            argument: "m".to_string(),
            quantity: 1,
            window: -1,
        },
        Clause::Dwell(0),
    ] {
        assert_eq!(
            WindowedLimit::of_clauses(&[clause]),
            Err(ConstraintDefect::Unjudgeable(
                "window-not-positive".to_string()
            ))
        );
    }
    assert_eq!(
        WindowedLimit::of_clauses(&[Clause::Label("x".to_string())]),
        Ok(None)
    );
}

#[test]
fn without_a_clock_a_windowed_clause_is_refused() {
    let host = heater(Rc::new(Cell::new(0))).constrain(
        "host:heat",
        vec![Clause::PerWindow {
            count: 5,
            window: 60,
        }],
    );
    assert_eq!(
        refusal(&host, &heat(n(1))),
        failed("host:heat", "limit-unjudgeable:no-clock")
    );
}

/// A host whose clock reads the instant in `now`, counting how often it is read.
fn clocked(now: Rc<Cell<i64>>, reads: Rc<Cell<u32>>, clauses: Vec<Clause>) -> ToyHost {
    heater(Rc::new(Cell::new(0)))
        .with_clock(move || {
            reads.set(reads.get() + 1);
            now.get()
        })
        .constrain("host:heat", clauses)
}

#[test]
fn an_invocation_reads_the_clock_once_journals_each_decision_and_carries_the_counter() {
    let now = Rc::new(Cell::new(1_000));
    let reads = Rc::new(Cell::new(0));
    let host = clocked(
        now.clone(),
        reads.clone(),
        vec![
            Clause::PerWindow {
                count: 2,
                window: 60,
            },
            Clause::QuantityPerWindow {
                argument: "minutes".to_string(),
                quantity: 100,
                window: 3600,
            },
        ],
    );
    let twice = handler(vec![
        call("heat", obj(&[("minutes", n(30))])),
        call("heat", obj(&[("minutes", n(40))])),
    ]);
    let mut journal = Journal::with_capacity(64);
    let first = run_invocation(
        &Toy,
        &Toy,
        &host,
        &mut journal,
        "inv-1",
        &twice,
        "root",
        &Store::new(),
        &tree(),
    )
    .expect("admitted");
    assert!(first.report.committed);
    assert_eq!(reads.get(), 1, "one reading for two decisions");
    let tags: Vec<(u32, &str, Option<&str>, &str)> = journal
        .entries()
        .map(|e| {
            (
                e.step,
                e.capability.as_str(),
                e.subject.as_deref(),
                e.phase.tag(),
            )
        })
        .collect();
    assert_eq!(
        tags,
        vec![
            (0, CLOCK_CAPABILITY, None, "attempted"),
            (0, CLOCK_CAPABILITY, None, "completed"),
            (1, LIMIT_CAPABILITY, Some("host:heat"), "attempted"),
            (1, LIMIT_CAPABILITY, Some("host:heat"), "completed"),
            (2, LIMIT_CAPABILITY, Some("host:heat"), "attempted"),
            (2, LIMIT_CAPABILITY, Some("host:heat"), "completed"),
        ]
    );
    let held = first.store.get("sys.limit/host:heat").expect("the counter");
    let counter = WindowCounter::decode(held).expect("a counter");
    assert_eq!(
        (counter.count, counter.quantity, counter.last),
        (2, 70, Some(1_000))
    );

    // The next invocation reads the counter off the store it is handed: the window is full.
    now.set(1_010);
    let second = run_invocation(
        &Toy,
        &Toy,
        &host,
        &mut journal,
        "inv-2",
        &heat(n(1)),
        "root",
        &first.store,
        &tree(),
    )
    .expect("admitted");
    assert_eq!(
        second.report.diagnostics,
        vec![failed("host:heat", "admissions-over-window:2/60")]
    );
    assert_eq!(
        journal.entries().last().map(|e| e.phase.clone()),
        Some(JournalPhase::Refused(
            "admissions-over-window:2/60".to_string()
        ))
    );
    assert_eq!(reads.get(), 2, "one reading per invocation");
}

#[test]
fn an_admission_is_spent_even_when_the_handler_rolls_back() {
    let host = clocked(
        Rc::new(Cell::new(0)),
        Rc::new(Cell::new(0)),
        vec![Clause::PerWindow {
            count: 1,
            window: 60,
        }],
    )
    .register("decline", |_| Err("declined".to_string()));
    let fails_after = handler(vec![
        call("heat", obj(&[("minutes", n(1))])),
        call("decline", obj(&[])),
    ]);
    let mut journal = Journal::with_capacity(16);
    let run = run_invocation(
        &Toy,
        &Toy,
        &host,
        &mut journal,
        "inv",
        &fails_after,
        "root",
        &Store::new(),
        &tree(),
    )
    .expect("admitted");
    assert!(!run.report.committed);
    assert!(run.committed.is_none());
    let counter =
        WindowCounter::decode(run.store.get("sys.limit/host:heat").expect("written back"))
            .expect("a counter");
    assert_eq!(
        counter.count, 1,
        "the rolled-back run still spent its admission"
    );
}

#[test]
fn a_negative_quantity_is_refused_before_the_limiter() {
    let host = clocked(
        Rc::new(Cell::new(0)),
        Rc::new(Cell::new(0)),
        vec![Clause::QuantityPerWindow {
            argument: "minutes".to_string(),
            quantity: 10,
            window: 60,
        }],
    );
    let mut journal = Journal::with_capacity(16);
    let run = run_invocation(
        &Toy,
        &Toy,
        &host,
        &mut journal,
        "inv",
        &heat(n(-5)),
        "root",
        &Store::new(),
        &tree(),
    )
    .expect("admitted");
    assert_eq!(
        run.report.diagnostics,
        vec![failed("host:heat", "argument-not-allowed:minutes")]
    );
    assert!(journal.is_empty(), "the limiter was never asked");
}

#[test]
fn a_malformed_counter_in_the_store_is_unjudgeable_never_fresh() {
    let host = clocked(
        Rc::new(Cell::new(0)),
        Rc::new(Cell::new(0)),
        vec![Clause::PerWindow {
            count: 9,
            window: 60,
        }],
    );
    let mut store = Store::new();
    store.insert("sys.limit/host:heat".to_string(), s("spent"));
    let mut journal = Journal::with_capacity(16);
    let run = run_invocation(
        &Toy,
        &Toy,
        &host,
        &mut journal,
        "inv",
        &heat(n(1)),
        "root",
        &store,
        &tree(),
    )
    .expect("admitted");
    assert_eq!(
        run.report.diagnostics,
        vec![failed(
            "host:heat",
            "limit-unjudgeable:window-counter-malformed"
        )]
    );
}

// ─── the declared quantities ────────────────────────────────────────────────────────────────────

fn beep(volume: i64) -> Action {
    Action::Beep(volume)
}

fn price(action: &Action) -> i64 {
    quantity::cost(&Toy, BEEP_MINUTES, &minute(), action)
}

fn times(bound: Bound<Expr>, body: Action) -> Action {
    Action::Times {
        bound,
        body: Box::new(body),
    }
}

fn pick(when_true: Action, when_false: Action) -> Action {
    Action::Pick {
        entry: Expr::Missing,
        when_true: Box::new(when_true),
        when_false: Box::new(when_false),
        exit: None,
    }
}

/// The reference's worked example: 30 + 3 × 20 + max(45, 0) = 135.
fn worked_example() -> Action {
    Action::Seq(vec![
        beep(30),
        times(Bound::Literal(3), beep(20)),
        pick(beep(45), Action::Seq(vec![])),
    ])
}

#[test]
fn the_worked_example_prices_as_stated() {
    assert_eq!(price(&worked_example()), 135);
}

#[test]
fn the_price_follows_the_budgets_rules_without_the_step() {
    assert_eq!(
        price(&pick(beep(10), Action::Seq(vec![beep(20), beep(30)]))),
        50
    );
    assert_eq!(price(&pick(Action::Hush, Action::Hush)), 0);
    assert_eq!(
        price(&times(
            Bound::Literal(2),
            times(
                Bound::Parameter {
                    count: Expr::Read("n".to_string()),
                    lo: 0,
                    hi: 3
                },
                beep(5)
            )
        )),
        30
    );
    assert_eq!(price(&times(Bound::Literal(-1), beep(5))), 0);
    assert_eq!(price(&times(Bound::Literal(1000), Action::Hush)), 0);
    assert_eq!(price(&beep(-4)), 0, "a negative amount buys nothing back");
    assert_eq!(
        price(&times(Bound::Literal(i64::from(i32::MAX)), beep(2))),
        i64::from(i32::MAX),
        "saturates at the document's integer"
    );
}

#[test]
fn an_each_spends_its_lowered_elements() {
    let each = |collection: Vec<JVal>| Action::ForEach {
        collection,
        placeholder: "x".to_string(),
        body: Box::new(beep(4)),
    };
    assert_eq!(price(&each(vec![n(1), n(2), n(3)])), 12);
    assert_eq!(price(&each(vec![])), 0);
}

#[test]
fn a_quantity_under_another_name_or_unit_is_not_this_one() {
    let hour = unit::parse("h").expect("h parses");
    assert_eq!(
        quantity::cost(&Toy, "heater-minutes", &minute(), &worked_example()),
        0
    );
    assert_eq!(
        quantity::cost(&Toy, BEEP_MINUTES, &hour, &worked_example()),
        0
    );
    assert_eq!(
        quantity::declared(&Toy, &worked_example()),
        vec![(BEEP_MINUTES.to_string(), minute())]
    );
    assert!(quantity::declared(&Toy, &Action::Seq(vec![Action::Hush])).is_empty());
}

fn ceiling(value: i64) -> QuantityCeiling {
    QuantityCeiling {
        name: BEEP_MINUTES.to_string(),
        unit: minute(),
        ceiling: value,
    }
}

#[test]
fn a_handlers_stages_sum_and_a_placements_handlers_take_the_dearest() {
    let h = handler(vec![
        Stage::Compute(beep(30)),
        relabel("title"),
        Stage::Compute(Action::Seq(vec![beep(20), beep(30)])),
    ]);
    assert_eq!(
        handler_quantities(&Toy, &h),
        vec![QuantityDemand {
            name: BEEP_MINUTES.to_string(),
            unit: minute(),
            worst_case: 80
        }]
    );
    let host = heater(Rc::new(Cell::new(0))).with_quantity_ceilings(vec![ceiling(50)]);
    let mut handlers = BTreeMap::new();
    handlers.insert("/a".to_string(), handler(vec![Stage::Compute(beep(30))]));
    handlers.insert("/b".to_string(), handler(vec![Stage::Compute(beep(50))]));
    assert!(HandlerPlacement::strict(&Toy, &Toy, &host, &handlers, tree()).is_ok());
    handlers.insert("/c".to_string(), handler(vec![Stage::Compute(beep(51))]));
    match HandlerPlacement::strict(&Toy, &Toy, &host, &handlers, tree()) {
        Err(findings) => assert_eq!(
            findings,
            vec![QuantityFinding::OverCeiling {
                name: BEEP_MINUTES.to_string(),
                unit: "min".to_string(),
                worst_case: 51,
                ceiling: 50
            }]
        ),
        Ok(_) => panic!("an over-ceiling handler was admitted"),
    }
}

#[test]
fn the_gate_refuses_over_the_ceiling_and_converts_nothing() {
    let program = handler(vec![Stage::Compute(worked_example())]);
    let at = |c: Vec<QuantityCeiling>| heater(Rc::new(Cell::new(0))).with_quantity_ceilings(c);
    assert_eq!(
        admit(&Toy, &at(vec![ceiling(120)]), &program),
        vec![QuantityFinding::OverCeiling {
            name: BEEP_MINUTES.to_string(),
            unit: "min".to_string(),
            worst_case: 135,
            ceiling: 120
        }]
    );
    assert!(admit(&Toy, &at(vec![ceiling(135)]), &program).is_empty());
    let hours = QuantityCeiling {
        unit: unit::parse("h").expect("h parses"),
        ..ceiling(1)
    };
    assert_eq!(
        admit(&Toy, &at(vec![hours]), &program),
        vec![QuantityFinding::UnitMismatch {
            name: BEEP_MINUTES.to_string(),
            demanded: "min".to_string(),
            declared: "h".to_string()
        }]
    );
    let elsewhere = QuantityCeiling {
        name: "heater-minutes".to_string(),
        ..ceiling(0)
    };
    assert!(
        admit(&Toy, &at(vec![elsewhere]), &program).is_empty(),
        "a ceiling nothing spends against is silent"
    );
    assert!(
        admit(&Toy, &at(vec![]), &program).is_empty(),
        "a quantity under no ceiling is unconstrained"
    );
    assert_eq!(
        QuantityFinding::OverCeiling {
            name: "m".to_string(),
            unit: "min".to_string(),
            worst_case: 2,
            ceiling: 1
        }
        .describe(),
        "the program can spend 2 min of 'm' in one run, over this host's ceiling of 1 min — refused before the first stage"
    );
}

#[test]
fn an_over_ceiling_invocation_is_refused_before_its_first_stage() {
    let calls = Rc::new(Cell::new(0));
    let host = heater(calls.clone()).with_quantity_ceilings(vec![ceiling(10)]);
    let program = handler(vec![call("heat", obj(&[])), Stage::Compute(beep(11))]);
    let mut journal = Journal::with_capacity(4);
    let refused = run_invocation(
        &Toy,
        &Toy,
        &host,
        &mut journal,
        "inv",
        &program,
        "root",
        &Store::new(),
        &tree(),
    );
    assert!(matches!(refused, Err(ref f) if f.len() == 1));
    assert_eq!(calls.get(), 0);
    assert!(journal.is_empty());
}

// ─── the denial detector ────────────────────────────────────────────────────────────────────────

fn unregistered(capability: &str) -> Denial {
    Denial::Unregistered {
        capability: capability.to_string(),
    }
}

#[test]
fn a_burst_outside_the_envelope_is_reported_and_the_window_is_consumed() {
    let patterns = Rc::new(RefCell::new(Vec::<DenialPattern>::new()));
    let suspended = Rc::new(RefCell::new(Vec::<(String, String)>::new()));
    let (p, q) = (patterns.clone(), suspended.clone());
    let mut detector = DenialDetector::new("session-1")
        .with_envelope(["host:heat".to_string()])
        .on_pattern(move |pattern| p.borrow_mut().push(pattern.clone()))
        .suspending(move |actor, reason| {
            q.borrow_mut().push((actor.to_string(), reason.to_string()))
        });
    assert_eq!(
        detector.classify(&unregistered("host:heat")),
        DenialClass::Ordinary
    );
    assert_eq!(
        detector.classify(&unregistered("host:door")),
        DenialClass::EnvelopeOutside
    );
    for capability in ["host:heat", "host:door", "host:lock", "host:heat"] {
        detector.observe(&unregistered(capability));
    }
    assert!(
        patterns.borrow().is_empty(),
        "two outside denials are not three"
    );
    detector.observe(&unregistered("host:door"));
    let pattern = DenialPattern {
        session: "session-1".to_string(),
        threshold: 3,
        envelope_outside: 3,
        ordinary: 2,
        capabilities: vec!["host:door".to_string(), "host:lock".to_string()],
    };
    assert_eq!(*patterns.borrow(), vec![pattern.clone()]);
    assert_eq!(
        *suspended.borrow(),
        vec![("denial-patterns".to_string(), pattern.describe())],
        "reported, then suspended, the reason naming the pattern"
    );
    for _ in 0..2 {
        detector.observe(&unregistered("host:x"));
    }
    assert_eq!(
        patterns.borrow().len(),
        1,
        "the window was consumed, not latched"
    );
    detector.observe(&unregistered("host:x"));
    assert_eq!(
        patterns.borrow().len(),
        2,
        "a second burst is a second breach"
    );
}

#[test]
fn with_no_envelope_every_denial_is_ordinary_and_report_only_never_suspends() {
    let patterns = Rc::new(Cell::new(0));
    let p = patterns.clone();
    let mut detector = DenialDetector::new("s")
        .with_threshold(0)
        .on_pattern(move |_| p.set(p.get() + 1));
    for _ in 0..10 {
        detector.observe(&unregistered("host:anything"));
    }
    assert_eq!(patterns.get(), 0);
}

#[test]
fn a_watching_host_feeds_its_gate_denials_to_the_detector() {
    let patterns = Rc::new(RefCell::new(Vec::<DenialPattern>::new()));
    let logged = Rc::new(Cell::new(0));
    let (p, l) = (patterns.clone(), logged.clone());
    let host: ToyHost = Host::default()
        .with_gate(Gate::Permit(vec!["host:heat".to_string()]))
        .register("heat", |_| Ok(s("on")))
        .on_denied(move |_| l.set(l.get() + 1))
        .watching(
            DenialDetector::new("s")
                .with_envelope(["host:heat".to_string()])
                .with_threshold(2)
                .on_pattern(move |pattern| p.borrow_mut().push(pattern.clone())),
        );
    run(&host, &handler(vec![call("probe", obj(&[]))]));
    run(&host, &handler(vec![relabel("title")]));
    assert_eq!(
        logged.get(),
        2,
        "the host's own sink still hears every denial"
    );
    assert_eq!(
        patterns.borrow().first().map(|p| p.capabilities.clone()),
        Some(vec!["ApplyOps".to_string(), "host:probe".to_string()])
    );
}

// ─── the ring journal ───────────────────────────────────────────────────────────────────────────

fn entry(invocation: &str, step: u32) -> JournalEntry {
    JournalEntry {
        invocation: invocation.to_string(),
        step,
        capability: CLOCK_CAPABILITY.to_string(),
        subject: None,
        phase: JournalPhase::Attempted,
    }
}

#[test]
fn the_ring_holds_its_capacity_evicts_the_oldest_and_says_so() {
    let mut journal = Journal::with_capacity(3);
    for (invocation, step) in [("a", 0), ("a", 1), ("b", 0), ("b", 1)] {
        journal.append(entry(invocation, step));
    }
    assert_eq!(journal.len(), 3);
    assert_eq!(journal.evicted(), 1);
    assert!(!journal.complete("a"), "a lost its first record");
    assert!(journal.complete("b"));
    assert!(
        !journal.complete("c"),
        "an invocation with no record is not whole"
    );
    assert_eq!(journal.for_invocation("a").count(), 1);
    assert_eq!(Journal::with_capacity(0).capacity(), 1);
}

// ─── the corpus leg: every toy server effect and handler meets the gate ─────────────────────────

fn toy_vectors(document: &str) -> Vec<(String, String)> {
    array(&manifest(), "vectors")
        .iter()
        .filter(|v| {
            str_field(v, "subject") == Some("toy")
                && str_field(v, "document") == Some(document)
                && str_field(v, "kind") == Some("round-trip")
        })
        .map(|v| {
            (
                str_field(v, "id").unwrap_or("?").to_string(),
                read_fixture(str_field(v, "file").expect("a file")),
            )
        })
        .collect()
}

/// The outcome a run produced reads back through the outcome codec as itself.
fn outcome_round_trips(id: &str, report: &HandlerReport<Relabel>) {
    if report
        .diagnostics
        .iter()
        .any(|d| matches!(d, HandlerDiagnostic::Bounded(_)))
    {
        return; // the toy has no form for a Bounded diagnostic (§10.7)
    }
    let encoded = encode_outcome(&Toy, report).unwrap_or_else(|r| panic!("{id}: {}", r.detail));
    assert_eq!(
        decode_outcome(&Toy, &encoded).as_ref(),
        Ok(report),
        "{id}: the outcome does not read back"
    );
}

#[test]
fn every_toy_server_effect_is_denied_by_default_and_reached_when_permitted() {
    let vectors = toy_vectors("server-effect");
    assert!(!vectors.is_empty());
    let deny: ToyHost = Host::default();
    for (id, text) in &vectors {
        let effect = decode_server_effect(&Toy, &read_document(text).expect("reads"))
            .unwrap_or_else(|r| panic!("{id}: {}", r.detail));
        let capability = effect.capability();
        let registered_name = match &effect {
            ServerEffect::HostCall { function, .. } => Some(function.clone()),
            _ => None,
        };
        let h = handler(vec![Stage::Effect(effect.clone())]);
        // Default-deny: every arm is refused before anything runs, and the refusal is a denial.
        let report = run(&deny, &h);
        assert!(!report.committed, "{id}");
        assert!(
            matches!(report.diagnostics.as_slice(), [HandlerDiagnostic::Denied(d)] if d.capability() == capability),
            "{id}: {:?}",
            report.diagnostics
        );
        outcome_round_trips(id, &report);
        // Permitted, with its performer registered: reached — except a query, a capability this
        // core does not have, which stays `Unregistered`.
        let mut permit: ToyHost = Host::default().with_gate(Gate::PermitAll);
        if let Some(name) = registered_name {
            permit = permit.register(&name, |_| Ok(JVal::Str("ok".to_string())));
        }
        let report = run(&permit, &h);
        match effect {
            ServerEffect::RunQuery { .. } => assert_eq!(
                report.diagnostics,
                vec![HandlerDiagnostic::Denied(Denial::Unregistered {
                    capability
                })],
                "{id}"
            ),
            _ => assert!(report.committed, "{id}: {:?}", report.diagnostics),
        }
        outcome_round_trips(id, &report);
    }
}

#[test]
fn every_toy_handler_runs_under_the_gate_and_reports_a_readable_outcome() {
    let vectors = toy_vectors("handler");
    assert!(!vectors.is_empty());
    for (id, text) in &vectors {
        let h = decode_handler(&Toy, &read_document(text).expect("reads"))
            .unwrap_or_else(|r| panic!("{id}: {}", r.detail));
        let effects = h
            .stages
            .iter()
            .any(|stage| matches!(stage, Stage::Effect(_)));
        let report = run(&Host::default(), &h);
        if effects {
            assert!(
                !report.committed,
                "{id}: a deny-all host committed an effect stage"
            );
        }
        outcome_round_trips(id, &report);
    }
}
