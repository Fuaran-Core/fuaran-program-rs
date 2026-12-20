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

## D8 — 2026-10-24 — the device build (Phase 2269)

The recogniser has to fit the device it protects: the UNO R4 WiFi's RA4M1, a Cortex-M4F with 256 KB
of flash and 32 KB of SRAM. Seven choices, each with its reason:

- **Two declared limits size everything.** The device declares a depth of 16 and a largest document
  of 256 bytes (`src/device.rs`), as §10.8 allows: deployment policy, never a conformance claim, and a
  document past either is refused `limit-exceeded` naming it. Every other bound is implied by the
  document size. 68 of the toy run's 77 vectors lie within them; the profile leg names the other nine
  and the limit each passes.
- **Both profiles are claimed, and the reader is a forward pass.** `canonical-bytes` is checked by
  walking the parsed value against the bytes received (members strictly increasing in Ordinal order,
  each scalar its canonical spelling), which is the verdict of comparing with the canonical rendering
  without building one; a client effect is held to declaration order (§5.2). `integer-only` reads the
  tokens. Both run after the syntax layer and before any family reader, in §10.8's order. The leg
  (`tests/profiles.rs`) certifies every profile vector, recomputes both `outside` lists, and goes red
  on a repaired vector.
- **The allocator is a fixed arena, not a heap.** `src/arena.rs` bumps one offset through a static
  array, returns a freed topmost block and grows the topmost block in place, and is reset after every
  call through the C ABI, which holds nothing across a call. Its size is computed from the declared
  document size: `5/2 × size_of::<JVal>()` bytes per document byte plus 1 KB. The factor is the
  densest shape's cost (a nest of arrays, two bytes per value that allocates, the reader's vector
  reserving four values before it holds one, and an opaque value cloned once by its family reader),
  and `tests/embedded.rs` measures it against that shape and the others on a 64-bit host, where every
  value is at least as large as on the device. It is a measured bound, not a proof. On the device the
  arena is 11 264 bytes.
- **Recursion is bounded by the declared depth.** The reader, the profile check and a value's drop
  each recurse once per level of nesting, and the syntax layer refuses nesting past 16 before it reads
  it. Nothing else recurses on input.
- **"Integers only" is what the device admits, not yet what it links.** Under `integer-only` no
  document carrying a fraction or an exponent is accepted, so the device acts on integers only. But
  Core's value model holds every number as an `f64` and its reader parses and formats doubles, so the
  image links the soft-float double routines and the float parser and formatter (each with a frame of
  1.5 to 2 KB). Removing them needs an integer number model in Core's reader, which is a change to
  Core's behaviour and is left to Core.
- **The size and stack gate reads the image's own code.** `tools/embedded-gate.ps1` builds the probe
  image (`embedded/`: the static library a sketch links, and a minimal firmware linking it the same
  way) and emits its link-time-optimised assembly in the same compilation. It reads each function's
  frame and calls, builds the call graph from `Reset`, charges each recursive component once per
  level of the declared depth, charges an indirect call (only core's formatting makes any) as a call
  to every function whose address the image takes, and charges each call into the compiler's runtime
  256 bytes. A stack adjustment it cannot read fails the gate. At this commit: flash 55 100 bytes
  (budget 64 KB), static RAM 11 548, worst-case stack 6 640 (budget 8 KB), RAM and stack together 18 188
  (budget 20 KB of the 32 KB). The ESP32-S3 builds the same static library; its target needs the
  Espressif toolchain, so CI builds it in a job of its own and no image for it is measured.
- **The C ABI returns codes, not buffers.** `src/ffi.rs` and `include/fuaran_program.h` follow the UI
  language's Rust host (`fuaran-rs`): stable prefixed `extern "C"` names, input borrowed as a
  `(ptr, len)` pair for one call, a panic boundary on a hosted build. It differs in one place: a
  verdict is an integer and its class a static string, so nothing crosses in a library-owned buffer
  and a device frees nothing.

**Fuzzing.** The cargo-fuzz targets (`fuzz/fuzz_targets/`: the decoder under every claim, and the gate
over every decodable handler) run on nightly in CI. Their properties live in `fuzz/harness`, which
builds on stable, so CI also replays them over the corpus and 20 000 deterministic mutations of it.
The differential leg (`fuzz/differential/differential.ps1`) sets this crate's verdict under each claim
beside the .NET reference's on the same inputs. Its first run found the toy subject's client-effect
reader here reading members by name, where §5.2 holds them to declaration order; the reader now reads
them as the reference does. The disagreements it still finds fall in two classes, neither of them
this crate's device build: the reference accepts an outcome, an invocation or a logic-tree reference
whose `$type` names another document, and this crate holds a `RunQuery`'s `source` and `pipeline` as
opaque values where the reference decodes them under the transform vocabulary they cite. Until both
are settled the leg is run by hand and is not part of the gate.

## D9 — 2026-11-15 — the spine's requirement follows its head, this crate's version holds, and why `main` was red (Phase 2745)

**The raise.** The spine moved from `0.0.1-alpha.1` to `0.0.3-alpha.1` (its D11 and D12, Phases 645 and 664), and a
requirement on a `0.0.x` pre-release admits no other patch, so this crate stopped resolving beside the spine's head:
`failed to select a version for the requirement fuaran-core = "^0.0.1-alpha.1"; candidate versions found which didn't
match: 0.0.3-alpha.1`. The requirement now names `0.0.3-alpha.1`. Both of the spine's changes are to its capability
registry, which this crate does not use, and the spine modules it does use (`json`, `number`, `unit`, `sha256`) are
unchanged in every signature this crate calls or exposes (`JVal`, `JsonLimits`, `JsonRefusal`, `UnitOfMeasure`,
`format_number`, `escape_string`, `ordinal_cmp`): no call site changed.

**This crate's version holds at `0.0.1-alpha.1`.** D2 has a host require this crate by version and path, so the version
is what tells a host it must change. Nothing a host calls changed: the spine types in this crate's public signatures
are the same types with the same shape, and the spine is one path checkout, so a host still holding the old spine
requirement fails to resolve loudly rather than mixing two spines. A host raises its own `fuaran-core` requirement
to `0.0.3-alpha.1` and keeps `fuaran-program = { version = "0.0.1-alpha.1", path = "../fuaran-program-rs" }`. The
version moves when a public signature of this crate moves, as the spine's D11.8 moves its own.

**Why `main` was red before the spine moved.** CI run 40096105362 (Phase 2269's last commit, `988d0e7`) failed in
`--test profiles`: the adoption entry claimed no profile, and `profile/canonical-bytes/handler-member-order` was accepted
under the empty claim. The run checked out the specification at `084b14d`, the commit before the one recording this
crate's profile claim and declared limits in its adoption entry
(`6f2ded8`, committed at 12:58:15Z; the run checked the specification out at 12:57:57Z).
Run against `084b14d` here, the same two tests fail with the same messages; against the specification's head they
pass. The cause was a landing-order race between the two repositories, and the test was right to go red: it reads
the claim from the specification, so a claim the specification has not recorded is not certified. No change here.

**A third defect, found by the gate at the specification's head.** Phase 2620 of the specification added reject
vectors for members §2 requires to be non-empty. Two of them were accepted here: a `HostCall` whose `into` is present
and empty, and an outcome whose `performed` holds an empty capability string. Both are now refused as
`missing-member`; the other twelve were already refused.

## D10 — 2026-12-15 — the argument policy reads every JSON shape or refuses it, and `AllowPrefix` is ported (Phase 3031)

**The defect.** `arguments` read a host call's top-level strings and the numbers that are integers inside the
wire's 32-bit range, and dropped every other member. A dropped member is one no clause sees, so every clause on
its argument passed vacuously: `AtMost { n, 100 }` admitted `3000000000`, `100000.0`, `true`, `{}` and `[...]`,
and a deny-list was dodged by wrapping the refused name in an array. `AllowPrefix`, the reference's path bound
(its D80), was not ported at all.

**The rule, the reference's (its D103), token for token.**

1. **A number is read in every JSON shape, exactly**: a `Num` that is whole and inside `[-2^63, 2^63)` is read as
   the decimal text of its `i64`, then judged by `integer_of`'s canonical reading. Fractions stay outside: every
   numeric clause is an integer bound.
2. **What no clause can read is named, never dropped.** [`policy::uncheckable`] names a host call's members whose
   value is `null`, a boolean, an array, an object, a fraction, a non-finite number or a magnitude past `i64`.
   Every clause naming such an argument — the value clauses, `Required` and `QuantityPerWindow` — refuses it as
   `ConstraintDefect::UnexpectedArgType` (`argument-type-unexpected:<argument>`), before any value is judged and
   before the limiter is asked. A member no clause names refuses nothing. [`policy::arguments`] — what a
   handler's reach shows — still names only readable values.
3. **A summed quantity saturates**, as `quantity_of` already did here; the reference now does the same.
4. **`Clause::AllowPrefix { argument, prefixes }`**, on [`policy::under_prefix`]'s reading: ordinal on the value as
   carried, the prefix ending at a separator, an empty prefix admitting nothing, and a value with a `..`
   segment, an empty segment (two adjacent `/` or `\`) or a NUL refused, never cleaned. Refused under the
   allow-list's token, vacuous over an absent argument, an empty list admitting no value.

**Parity.** The program wire specification carries no argument-policy vectors, so the two hosts are held to one
rule by mirrored rows: `tests/server_gate.rs` asserts, as refusal tokens, the rows the reference's argument-policy
suites assert. The rows were seen red here before the change (the four shape tests failed; the `AllowPrefix`
tests did not compile), except the saturation row, which this crate already met.

**The version moves to `0.0.2-alpha.1`**, on D9's rule: `Clause` and `ConstraintDefect` gain a variant each, so an
exhaustive match in a host stops compiling. `embedded/` and `fuzz/` depend by path and move with it; a host's
requirement names the new version. The device image stays inside its budgets (the embedded gate, green).

## D11 — 2026-12-15 — every node costs a step, and nothing lowers past a ceiling (Phase 3032)

**The defects, as measured here before the change** (`tests/expansion_cap.rs`, seven of its twelve rows red).
`action_cascade_cost` summed a sequence from 0 and priced an `Each` as its elements times its body, so an empty
sequence and an iteration over nothing cost nothing and `Repeat(1024, Each(1024, Seq []))` priced at 1 while its run
walks a million empty passes. The step price did NOT lower an `Each` here (it already priced elements times body), so
the 2 KB bomb of four nested iterations of 220 was priced at once; but `quantity::cost` and `quantity::declared`
substituted every element of every level (the quantity row ran past its bound), and the handler decoder, which
measures the declared form, admitted the document, so a handler's admission (`handler::admit`) lowered it. A negative
amount was already priced as nothing (`max(0)` at the leaf) and the walk cost is unsigned, so the reference's
negative-operand defect has no counterpart here; the arithmetic now floors at 0 anyway, as the reference's does.

**The rule, the reference's (its D104), token for token.**

1. **Every node costs at least one step**: a sequence is `max(1, sum)`, an `Each` `max(1, elements x body)`.
   Quantities do not move.
2. **[`budget::lowered_size`] measures the lowered form from the declared one**, iterative and saturating: a node
   is one, a sequence one plus its members, a selection one plus both arms, a repeat one plus its body, an `Each`
   one plus elements times body. **[`budget::MAX_LOWERED_ACTIONS`] = 65 536.**
3. **The decoder refuses a stage action past it** as `limit-exceeded`, limit `loweredActions`, once the declared form
   is within §2.11 — a host-declared limit in the specification's sense, so no vector moves.
4. **`quantity::cost` prices an action past it at [`quantity::SATURATION`]**, and `quantity::declared` reads its
   pairs off the declared form, neither lowering anything.

**Parity.** The rows mirror the reference's `ExpansionCapTests` as figures and tokens: the class and the limit name
are byte-identical; the detail is each host's own sentence, as for every other §2.11 limit. Two figures differ by
type and not by rule: this crate's step price is `u64`, so the bomb prices at its exact 220^4 where the reference's
32-bit figure saturates — both past every budget. *(Amended by D12: `action_cascade_cost` now saturates at `i32::MAX`
so both hosts report one step price.)*

**The version holds at `0.0.2-alpha.1`** (D10's open slot): `lowered_size` and `MAX_LOWERED_ACTIONS` are additive, no
public type gains a variant, and the price only rises.

## D12 — 2026-12-20 — `action_cascade_cost` saturates at `i32::MAX`, so both hosts report one step price (Phase 3199)

**Amends D11.** D11 left `action_cascade_cost` returning the unclipped `u64` sum (`220^4 = 2 342 560 000` on the 2 KB
nested-`Each` bomb), while `quantity::cost` already saturated at `quantity::SATURATION` (`i32::MAX as i64`,
`2 147 483 647`) and the .NET reference and its F* budget model saturate the step price at `2^31 - 1`. A refused program
priced past `2^31 - 1` therefore reported two different prices across the two hosts.

**The rule.** [`budget::action_cascade_cost`] keeps its `u64` signature and intermediate `u64` saturating arithmetic and
clamps at `i32::MAX as u64` (`2 147 483 647`), matching [`quantity::SATURATION`] and the reference's
`Budget.actionCascadeCost`. Over non-negative operands, clamping each combine frame and the final total in `u64` at
`i32::MAX` agrees identically with the reference's step-by-step saturating arithmetic and `cascade_saturates_exact`.
`tests/expansion_cap.rs` pins the bomb at `i32::MAX as u64` and mirrors the reference's boundary pair just below
(`2 147 450 881`) and just past (`2 147 483 649 -> 2 147 483 647`) `2^31 - 1`, seen red before the change.

**The version holds at `0.0.2-alpha.1`** (D10's open slot): no public type or signature moves.

## D13 — 2026-12-20 — argument-policy parity is certified against `wire-fixtures/argument-policy/vectors.json`, and `PROGRAM_WIRE.md` names `loweredActions` (Phase 3203)

**Supersedes D10's and D11's "no specification vectors" notes.** D10 (Phase 3031) held `policy.rs` to the reference's `ArgumentPolicy` by mirrored tables in `tests/server_gate.rs`, and D11 (Phase 3032) added `MAX_LOWERED_ACTIONS` (`65 536`, refused as `limit-exceeded` / `loweredActions`) as an unnamed host-declared limit.

1. **`PROGRAM_WIRE.md` specifies the eleven-clause argument-policy evaluator (§10.11) and names `loweredActions` (`65 536`) beside §2.11.** `wire-fixtures/argument-policy/vectors.json`, deterministically emitted by `wire-fixtures/emit.mjs` and indexed in `manifest.json` (`policyFamilies` / `policyVectors`), carries the shared cross-host vectors covering canonical decimal integers (`integer_of`), JSON integer and whole-float shapes (`3000000000`, `100000.0`, `100.0`, `1e18`), every JSON-representable uncheckable shape refused as `argument-type-unexpected:<argument>` across all seven argument-naming clauses, unconstrained uncheckable pass-through, `AllowList`/`DenyList` lock composition, `Ceiling` and declaration order, `Label`, `Required` + `AtLeast`, all `AllowPrefix` / `under_prefix` rows (`..`, `//`, `\\`, `/\`, `\/` and `U+0000`), non-positive and unclocked windowed refusals, saturating `quantity_of` at `i64::MAX`, and clocked fixed-window precedence (`dwell` -> `count` -> `quantity`).
2. **`tests/argument_policy_conformance.rs` certifies `policy::check` and `Host` / `run_handler` planning against every corpus vector, and retires mirrored rows from `tests/server_gate.rs`.** It verifies the manifest entry, file SHA-256, §2 strict no-null parse, run count, eleven-clause and eight-token coverage, go-red mutation probes, and the in-process values (`f64::NAN`, `±f64::INFINITY`, `JVal::Null`) that strict §2 JSON text cannot carry, while `tests/server_gate.rs` keeps its `Host`, `run_invocation`, `WindowCounter`, quantity-ceiling, denial-detector and corpus-outcome integration tests.

**The version holds at `0.0.2-alpha.1`** (D10's open slot): no public type, signature or wire byte moves.
