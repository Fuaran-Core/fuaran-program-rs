# fuaran-program-rs

Fuaran Program's generic core in Rust: the witness contract a domain implements, the bounded fold
it runs, the per-interaction budget, re-resolution, the two-phase handler placement, and the
program wire's own envelopes over a domain's vocabulary. It is the second host of the algebra
itself — the reference is [fuaran-program-dotnet](https://github.com/Fuaran-Core/fuaran-program-dotnet)
— and it is certified at the program wire specification's **toy subject**, a witness the
specification owns outright, so the claim is about the algebra and not about any one domain.

The crate is `no_std` + `alloc`, so a device can recognise a command in full — decode it, bound it,
check it against what it may do — before anything runs, on the device itself.

## What it holds

| Module | What |
|---|---|
| `witness` | the contract, cut three ways: a required **state** axis (ops, their reach, the op-channel guard), an optional **walk** axis (the structural walk and per-node cost), an optional **dispatch** axis (the action view, expressions, the store, a node's handlers and re-resolution). Each axis is a trait, so a core path that reads an axis a domain does not fill is a compile error |
| `fold` | the bounded fold over the eight view shapes — sequence, assign, call, require, choose, repeat, each, leaf — and the seam a placement answers calls through |
| `budget` | the cascade's priced cost and the tree's render cost, iterative and saturating |
| `resolve` | re-resolution of the fixed base tree against the store |
| `handler` | a handler run in two phases — plan, then perform the staged acts — with the registry, the gate and the argument policy consulted before anything runs, and the handler the unit of atomicity; and the device's one-invocation path, which refuses an over-ceiling program before its first stage |
| `policy` | the argument half of the gate: the closed clause vocabulary (allow- and deny-lists, a path prefix, a payload ceiling, `AtMost`, `AtLeast`, `Required`, a label, and the three windowed clauses) and its check, every refusal naming the declaration and never the value; a number read exactly in any JSON shape, and a value no clause can read refused rather than dropped |
| `window` | limits over time: a count and a quantity per fixed window and a minimum dwell, judged against a host clock read once per invocation, the counters kept under the host-reserved prefix |
| `quantity` | the named quantities a leaf declares, typed by the Core unit algebra; their worst case, priced from the tree; and a host's ceilings on them, which convert nothing |
| `envelope` | the signed effect envelope, verified by recomputation through a host-supplied verifier; Ed25519 as the reference verifier and signer behind the `ed25519` feature |
| `denial` | the denial-pattern detector: a burst of denials outside the program's envelope, reported and, if the host opts in, answered with a suspension |
| `journal` | a bounded ring-buffer journal the clock reading and every limit decision are recorded in, which evicts the oldest entry and says so |
| `wire` | the handler, server-effect, outcome, invocation and logic-tree-reference documents over a subject's vocabulary, every refusal class of Appendix A, the syntactic and program-shape limits, and the derived replay classification |
| `profile` | the conformance profiles `canonical-bytes` and `integer-only` (§10.8), read in one forward pass after the syntax layer and before any family reader |
| `device` | the device build's declared limits (depth 16, documents of 256 bytes) and claimed profiles, and its recogniser |
| `arena` | the fixed arena a device build allocates from in place of a heap, sized from the declared document size |
| `ffi` | the C ABI a sketch links (feature `ffi`), declared by `include/fuaran_program.h` |

## The bounded-path declaration

> **fuaran-program-rs implements the bounded path, and it reproduces the `driver-semantics-toy`
> family of the program wire specification's conformance corpus** — the `bounded-loop` scenarios at
> a placement that answers no call, and the `handler-loop` scenarios at a placement that answers with
> the handlers `toy-relabel` names. It certifies the codec families at the toy subject, and the
> vocabulary-free documents as they stand.

The server placement's gate runs every toy server-effect and handler vector of the corpus: each
effect is denied by a host that permits nothing and reached by one that permits it (a query stays
`Unregistered`, since this core has no query engine), and every outcome the gate produces reads
back through the outcome codec. The gate's own decisions — the clauses, the windows, the ceilings,
the envelope's refusals, the detector — are a host's policy, which the corpus does not carry; they
are tested in `tests/server_gate.rs` and `tests/signed_envelope.rs` case for case against the
reference's own suites.

## Conformance

A fresh clone needs TWO sibling checkouts beside it before `cargo test` can run:

| Sibling | Repository | Path | Why |
|---|---|---|---|
| the Core spine | [Fuaran-Core/fuaran-core-rs](https://github.com/Fuaran-Core/fuaran-core-rs) | `../fuaran-core-rs/` | the path dependency in `Cargo.toml`: nothing builds without it |
| the specification | [Fuaran-Core/fuaran-program-specification](https://github.com/Fuaran-Core/fuaran-program-specification) | `../fuaran-program-spec/`, or the directory `FUARAN_PROGRAM_SPEC` names | the corpus the conformance legs read |

```powershell
git clone https://github.com/Fuaran-Core/fuaran-program-rs
git clone https://github.com/Fuaran-Core/fuaran-core-rs
git clone https://github.com/Fuaran-Core/fuaran-program-specification fuaran-program-spec
cd fuaran-program-rs; pwsh ./run.ps1
```

`tests/driver_semantics_toy.rs`, `tests/toy_codec.rs` and the corpus leg of `tests/server_gate.rs`
read the corpus from the specification checkout. The legs fail when no checkout is found, assert
that the number of scenarios and vectors they ran is the number the manifest enumerates, and carry a
probe that a mutated fixture goes red. CI checks out both siblings at these paths.

The crate claims both conformance profiles (§10.8), `canonical-bytes` and `integer-only`, certified in
`tests/profiles.rs`, and its device build declares a depth of 16 and a largest document of 256 bytes.

## Build

```powershell
pwsh ./run.ps1             # fmt --check, clippy, build, test (all features, Ed25519 included)
pwsh ./run.ps1 -Embedded   # and the no_std build for thumbv7em-none-eabihf
```

The `ed25519` feature adds the reference signed-envelope verifier; the core paths, and the
embedded build, carry no cryptography without it.

## The device build

A microcontroller links the recogniser through a C ABI (feature `ffi`, declared by
`include/fuaran_program.h`): one call recognises one document under the declared limits and both
profiles, and returns a verdict code. `embedded/` builds it as a static library for
`thumbv7em-none-eabihf` (the UNO R4 WiFi's RA4M1), with a fixed arena in place of a heap.

```powershell
pwsh ./tools/embedded-gate.ps1   # flash, static RAM and worst-case stack against their budgets
```

The fuzz targets are in `fuzz/` (`cargo +nightly fuzz run decode`); their properties also replay on
stable (`cd fuzz; cargo run --release -p fuaran-program-fuzz-harness --bin differential -- replay
../../fuaran-program-spec/wire-fixtures 2269 20000`). `fuzz/differential/differential.ps1` compares
this crate's verdicts with the .NET reference's on the same inputs. DECISIONS.md D8 records the
choices and the measured figures.

The crate depends on the Core spine, [fuaran-core-rs](https://github.com/Fuaran-Core/fuaran-core-rs),
checked out beside it.

## Licence

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
