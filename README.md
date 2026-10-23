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
| `handler` | a handler run in two phases — plan, then perform the staged acts — with the registry, the gate and the argument policy consulted before anything runs, and the handler the unit of atomicity |
| `wire` | the handler, server-effect, outcome, invocation and logic-tree-reference documents over a subject's vocabulary, every refusal class of Appendix A, the syntactic and program-shape limits, and the derived replay classification |

## The bounded-path declaration

> **fuaran-program-rs implements the bounded path, and it reproduces the `driver-semantics-toy`
> family of the program wire specification's conformance corpus** — the `bounded-loop` scenarios at
> a placement that answers no call, and the `handler-loop` scenarios at a placement that answers with
> the handlers `toy-relabel` names. It certifies the codec families at the toy subject, and the
> vocabulary-free documents as they stand.

## Conformance

`tests/driver_semantics_toy.rs` and `tests/toy_codec.rs` read the corpus from a checkout of
[the specification](https://github.com/Fuaran-Core/fuaran-program-specification): clone it beside
this repository as `fuaran-program-spec/`, or set `FUARAN_PROGRAM_SPEC`. The legs fail when no
checkout is found, assert that the number of scenarios and vectors they ran is the number the
manifest enumerates, and carry a probe that a mutated fixture goes red.

## Build

```powershell
pwsh ./run.ps1             # fmt --check, clippy, build, test
pwsh ./run.ps1 -Embedded   # and the no_std build for thumbv7em-none-eabihf
```

The crate depends on the Core spine, [fuaran-core-rs](https://github.com/Fuaran-Core/fuaran-core-rs),
checked out beside it.

## Licence

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
