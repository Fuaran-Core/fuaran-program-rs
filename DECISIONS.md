# Decisions

Each entry records a decision about this crate, why it was taken, and what it rules out.

## D1 — 2026-10-23 — the repository, its organisation and its licence

`fuaran-program-rs` lives at `Fuaran-Core/fuaran-program-rs`, beside the reference implementation it
twins (`Fuaran-Core/fuaran-program-dotnet`) and the Rust Core spine it builds on, and is Apache-2.0 and
public from its first commit — the posture of the reference, for the reference's reason: the algebra
and its interpreters are only worth having if every host can hold them. (Operator ruling, recorded by
Phase 2267.)

## D2 — 2026-10-24 — the crate's identity, and how a host depends on it

- The package is `fuaran-program` and its library `fuaran_program`; `publish = false` holds until a
  release is a deliberate act.
- It depends on the Core spine as `fuaran-core = { path = "../fuaran-core-rs", default-features =
  false }`, and a host depends on it the same way: `fuaran-program = { version = "<crate version>",
  path = "../fuaran-program-rs" }`, the repositories checked out side by side in CI as locally.
- `no_std` + `alloc` is the build. `std` is a feature that forwards to the spine's and adds nothing.

## D3 — 2026-10-24 — the contract is three traits, and "unfilled" is a trait not implemented

The reference cuts its contract into a required state axis and optional walk and dispatch axes, and
composes them in a record whose type says which are filled, an unfilled position holding a value
with no inhabitants. Rust says the same thing more directly: each axis is a trait (`StateWitness`,
`WalkWitness`, `DispatchFold` + `DispatchWitness`, with `EffectWitness` for the client effects), a
domain implements the axes it fills, and a core function names the axes it reads in its bounds. A
path reading an axis a domain does not fill does not compile, which is the property the reference's
composition exists to give, with no runtime position to hold.

Two shapes differ from the reference's, and the reason is the language's: the state axis's op view is
`op_view`, because a domain filling both axes has two views and a call naming one must not be
ambiguous; and a placement threads its own accumulation through `&mut self` on `HandlerArm` rather
than as a threaded value.

## D4 — 2026-10-24 — hand-written against the model; nothing extracted

The fold and the budget are written against the reference's model of them (its bounded-fold kernel,
stated over the eight view shapes), arm for arm — the order of authorship the reference fixed for its
own generic tier: the model is the specification, the evaluator is hand-written to meet it, and no
extracted code ships. Where the model cannot express a guard the code needs (a negative repeat count,
which the model's natural-number count cannot hold), the code refuses it and says so beside the arm.

## D5 — 2026-10-24 — what was ported, and what deliberately was not

Ported: the three axes as the fold, the budget, re-resolution and the handler placement read them;
the eight view shapes with their halting rules and the exit assertion; the cascade and tree costs;
the two-phase handler with registration, gate and argument policy before anything runs, the op-channel
guard, an optional op performer handed the planned state, and the `PerformFailed` report naming
exactly the acts that ran; the program wire's envelopes and their refusal classes; the derived replay
classification.

Not ported, each because nothing in this crate's certification reads it, and a port with no reader is
code nobody can tell is right: the reversible fragment (the traced run, the inverse, undo); an `Each`
over a collection the store holds; the op axis's branch, repeat, iteration and value channel; the
demanded-effect projection; the durable journal; the signed envelope; and query evaluation — a
`RunQuery` stage reaches a capability this core does not have, and is refused as `Unregistered`,
which is the honest answer for a host with no query engine. Each is later work with its own
certification, not a gap in this one.

## D6 — 2026-10-24 — certified at the toy subject

The program wire specification carries a scenario family and four codec families over a toy witness
it owns, so a host can certify the algebra without implementing any referenced vocabulary. This crate
certifies there: every `driver-semantics-toy` scenario (both obligations) and every toy-subject and
vocabulary-free vector, the counts asserted against the manifest. The toy witness lives in the test
tree, written from the specification's text; it is a specification subject, not something this crate
ships.

The program-shape limits are checked top-down for the two the composition carries — an action's
depth and the actions a handler declares are counted before the action beneath is read — and the two
a single action carries (a repeat's bound, an iteration's collection) when that action has been read,
before the handler is admitted.
