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

## D7 — 2026-10-24 — the server placement's gate (Phase 2268)

Ported from the reference as it stands after its D50–D56: the argument policy's closed clause
vocabulary with the floor and `Required` (D55, on its canonical-integer reading rather than a lenient
decode shape); the windowed limits (D52), with the host clock read once per invocation and every
decision journaled; the declared-quantity worst case and a host's ceilings on it (D54), refused before
the first stage; the signed envelope's verification by recomputation through a host-supplied
verifier; the denial detector; and a bounded journal. D5's "not ported: … the signed envelope" no
longer holds; the rest of D5's list stands.

Five choices, each with its reason:

- **An argument-policy refusal is a HALT, not a denial.** D5's port reported it as `GateRefused`.
  The reference reports `Failed { capability, reason }` with the clause's token, because the
  capability exists and the gate admitted it, so neither denial arm of §5.3 is true. The port now
  does the same. Registration still precedes the gate (§5.3's order), and both denials reach the
  host's denial sinks.
- **The envelope is generic over its document.** The reference signs its demanded projection, which
  this crate does not carry. The preimage, the record, the escape the preimage uses (the demanded
  encoder's, with short forms for `\n`, `\r` and `\t`, not the canonical one) and the refusals are the
  reference's byte for byte; the document is a type parameter, so a port of the demanded document
  plugs in without moving the envelope.
- **The journal is a ring.** A device has a fixed arena, so the journal holds a declared number of
  entries, evicts the oldest and counts what it evicted. It is the record, not the replay: the
  reference's durable interpreter serves recorded steps to a resumed run, and that interpreter is
  still not ported (D5).
- **The device's path is one invocation.** `run_invocation` checks the ceilings, judges the windows
  against the host clock and writes the counters back onto the store it leaves, committed or not. A
  placement answering calls in the loop keeps the no-clock limiter, under which a windowed clause is
  refused rather than admitted.
- **Ed25519 is a feature.** `ed25519-dalek` without its default features, so the core paths and the
  embedded build carry no cryptography; a signature is standard padded base64 with one spelling.

Not ported, because the reference has not yet done it: a server effect declaring quantities
(fuaran#2438), the policy check's move to the bounded tier (fuaran#2440) and halting refusals
(fuaran#2441).
