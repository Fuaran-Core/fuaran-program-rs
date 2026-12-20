//! fuaran#3032 (D11): the step price charges every node, an `Each` is priced without being
//! expanded, and a stage action whose LOWERED form passes a ceiling is refused at the decoder
//! before anything lowers it. The rows mirror the reference's `ExpansionCapTests`, as tokens and
//! figures, so the two hosts are held to one rule:
//!
//!  (a) `Repeat(1024, Each(1024, Seq []))` charges every pass: 1 + 1024 x 1024.
//!  (b) a 2 KB document of four nested `Each`es is priced saturated, measured past the ceiling,
//!      priced at the bound by the quantity walk and refused by the handler decoder as
//!      `limit-exceeded` / `loweredActions`, each without one lowered body built.
//!  (c) a negative amount never prices below nothing (this crate's walk cost is unsigned, so the
//!      reference's negative `Walk.Cost` row has no counterpart here; the amount row does).

mod common;

use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use common::toy::{Action, BEEP_MINUTES, Toy, encode_action, minute};
use fuaran_core::json::{JVal, render_canonical};
use fuaran_program::budget::{
    InteractionBudget, MAX_LOWERED_ACTIONS, action_cascade_cost, lowered_size,
};
use fuaran_program::quantity::{self, SATURATION};
use fuaran_program::wire::{decode_handler, read_document};
use fuaran_program::witness::Bound;

/// Run `work` on its own thread under a wall-clock bound. A run past the bound FAILS the test
/// rather than hanging it: the defect pinned here is unbounded work.
fn bounded<T: Send + 'static>(
    seconds: u64,
    what: &str,
    work: impl FnOnce() -> T + Send + 'static,
) -> T {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(work());
    });
    match rx.recv_timeout(Duration::from_secs(seconds)) {
        Ok(v) => v,
        Err(_) => panic!(
            "{what} did not finish within {seconds} s: the work is not bounded by the document's size"
        ),
    }
}

fn one() -> JVal {
    JVal::Num(1.0)
}

/// Four `Each`es, each over `width` literal elements, around a one-minute beep.
fn nested(width: usize) -> Action {
    let mut action = Action::Beep(1);
    for depth in 1..=4 {
        action = Action::ForEach {
            collection: vec![one(); width],
            placeholder: format!("p{depth}"),
            body: Box::new(action),
        };
    }
    action
}

const BOMB_WIDTH: usize = 220;

fn bomb_json() -> String {
    render_canonical(&encode_action(&nested(BOMB_WIDTH)))
}

fn handler_with(action: &str) -> String {
    format!(
        r#"{{"$type":"Handler","name":"bomb","stages":[{{"$type":"Compute","action":{action}}}]}}"#
    )
}

fn cascade(action: &Action) -> u64 {
    action_cascade_cost(&Toy, action)
}

// ─── (a) every node costs at least one step ─────────────────────────────────

#[test]
fn an_empty_sequence_is_priced_one_step() {
    assert_eq!(cascade(&Action::Seq(vec![])), 1);
}

#[test]
fn an_iteration_over_nothing_is_priced_as_the_empty_sequence() {
    let each = Action::ForEach {
        collection: vec![],
        placeholder: "x".into(),
        body: Box::new(Action::Beep(1)),
    };
    assert_eq!(cascade(&each), 1);
}

#[test]
fn a_sequence_of_empty_sequences_charges_each_member() {
    assert_eq!(
        cascade(&Action::Seq(vec![Action::Seq(vec![]), Action::Seq(vec![])])),
        2
    );
}

#[test]
fn a_repeat_of_an_iteration_over_an_empty_body_charges_every_pass() {
    let action = Action::Times {
        bound: Bound::Literal(1024),
        body: Box::new(Action::ForEach {
            collection: vec![one(); 1024],
            placeholder: "x".into(),
            body: Box::new(Action::Seq(vec![])),
        }),
    };
    let price = bounded(10, "pricing the empty-body loop", move || cascade(&action));
    assert_eq!(price, 1 + 1024 * 1024);
    assert!(price > InteractionBudget::default().max_actions);
}

// ─── (b) the bomb ───────────────────────────────────────────────────────────

#[test]
fn the_bomb_is_a_2_kb_document() {
    assert!(bomb_json().len() <= 2048, "{}", bomb_json().len());
}

#[test]
fn the_step_price_of_the_bomb_saturates_without_lowering() {
    let price = bounded(5, "pricing the 2 KB bomb", || cascade(&nested(BOMB_WIDTH)));
    // Saturates at 2^31 - 1 (i32::MAX), matching the .NET reference and the F* model (D12).
    assert_eq!(price, i32::MAX as u64);
}

#[test]
fn step_price_saturates_at_i32_max_matching_reference() {
    let inner = Action::ForEach {
        collection: vec![one(); 1024],
        placeholder: "x".into(),
        body: Box::new(Action::Seq(vec![Action::Beep(1); 32])),
    };
    let below = Action::Times {
        bound: Bound::Literal(65_535),
        body: Box::new(inner.clone()),
    };
    let above = Action::Times {
        bound: Bound::Literal(65_536),
        body: Box::new(inner),
    };
    assert_eq!(cascade(&below), 2_147_450_881);
    assert_eq!(cascade(&above), i32::MAX as u64);
}

#[test]
fn the_lowered_size_is_measured_without_lowering_and_is_past_the_ceiling() {
    let size = bounded(5, "measuring the bomb", || {
        lowered_size(&Toy, &nested(BOMB_WIDTH))
    });
    assert!(size > MAX_LOWERED_ACTIONS);
    let small = Action::ForEach {
        collection: vec![one(), one(), one()],
        placeholder: "x".into(),
        body: Box::new(Action::Seq(vec![Action::Beep(1), Action::Hush])),
    };
    assert_eq!(
        lowered_size(&Toy, &small),
        10,
        "1 + 3 x 3, as the reference"
    );
}

#[test]
fn the_quantity_walks_answer_the_bomb_at_the_bound_without_lowering() {
    let (worst, declared) = bounded(5, "pricing the bomb's quantities", || {
        let action = nested(BOMB_WIDTH);
        (
            quantity::cost(&Toy, BEEP_MINUTES, &minute(), &action),
            quantity::declared(&Toy, &action),
        )
    });
    assert_eq!(worst, SATURATION);
    assert_eq!(declared, vec![(BEEP_MINUTES.to_string(), minute())]);
}

#[test]
fn siblings_each_under_the_ceiling_are_measured_together() {
    let half = Action::ForEach {
        collection: vec![one(); 1024],
        placeholder: "x".into(),
        body: Box::new(Action::Seq(vec![Action::Beep(1); 39])),
    };
    let pair = Action::Seq(vec![half.clone(), half.clone()]);
    assert!(lowered_size(&Toy, &half) < MAX_LOWERED_ACTIONS);
    assert!(lowered_size(&Toy, &pair) > MAX_LOWERED_ACTIONS);
    let worst = bounded(5, "pricing the pair", move || {
        quantity::cost(&Toy, BEEP_MINUTES, &minute(), &pair)
    });
    assert_eq!(worst, SATURATION);
    assert_eq!(
        quantity::cost(&Toy, BEEP_MINUTES, &minute(), &half),
        1024 * 39
    );
}

#[test]
fn the_handler_decoder_refuses_the_bomb_as_lowered_actions() {
    let refusal = bounded(5, "decoding the bomb handler", || {
        decode_handler(
            &Toy,
            &read_document(&handler_with(&bomb_json())).expect("reads"),
        )
        .map(drop)
        .expect_err("the decoder admitted a document lowering to 220^4 bodies")
    });
    assert_eq!(refusal.class, "limit-exceeded");
    assert_eq!(refusal.limit, Some("loweredActions"));
    assert_eq!(
        refusal.detail,
        format!(
            "stages[0].action: the action lowers past the loweredActions limit of {MAX_LOWERED_ACTIONS}"
        )
    );
}

#[test]
fn an_iteration_under_the_ceiling_still_decodes() {
    let fine = render_canonical(&encode_action(&Action::ForEach {
        collection: vec![one(), one()],
        placeholder: "x".into(),
        body: Box::new(Action::Beep(1)),
    }));
    assert!(decode_handler(&Toy, &read_document(&handler_with(&fine)).expect("reads")).is_ok());
}

// ─── (c) negative amounts ───────────────────────────────────────────────────

#[test]
fn a_negative_amount_is_priced_as_nothing() {
    assert_eq!(
        quantity::cost(&Toy, BEEP_MINUTES, &minute(), &Action::Beep(-5)),
        0
    );
    let seq = Action::Seq(vec![Action::Beep(-5), Action::Beep(3)]);
    assert_eq!(quantity::cost(&Toy, BEEP_MINUTES, &minute(), &seq), 3);
}
