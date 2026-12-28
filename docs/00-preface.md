# Preface

Configuration libraries usually treat configuration as a parsing problem: turn strings from `argv`, `environ`, or a file into typed fields of a struct.

Parsing is the easy part. Production configuration breaks one layer higher, where multiple authorities compete over the same process: a security baseline, a cluster preset, a TOML file, two legacy environment prefixes, an embedded JSON FFI payload, and a command-line flag. When every layer applies its own `if` statements in startup order, three failures show up reliably:

1. **Competing defaults.** The struct initializer, the CLI `--help`, the preset table, and the embedded JSON wrapper each carry their own default and drift apart.
2. **Invisible precedence bugs.** A low-priority preset overwrites an explicit `--max-peers=0` because `0` looks identical to "unset," or a certificate path sits inert behind `tls = false` without warning.
3. **Unchecked cross-field laws.** Mutual exclusions (`ephemeral` vs `data-dir`), conditional dependencies (`tls-cert` requires `tls-key`), and range invariants (`min-workers <= max-workers`) rot in procedural `if` branches that only run when a user hits that exact combination.

`nim-knobs` addresses those three problems in two layers:

- **Layer 1 (`import knobs/core`):** A pure hierarchical authority, law, and constraint resolver (`KnobSession[T]`), compile-time graph prover (`compilePanel`), CTFE-checked `OverlayBuilder` (`emit`), and the `knobs` and `panel` DSL macros, alongside opt-in pure Layer 1 `knobs/scalars` and `knobs/testing`. It imports zero `std/os`, zero `std/net`, zero wire codecs, and zero surface types.
- **Layer 2 (`import knobs`):** The top-level `surface Name(PanelOrKnobs):` macro plus flat TOML/JSON helpers (`loadToml`, `parseToml`, `toToml`, `toJson`, and opt-in OS-free `knobs/json`) that project CLI flags, OS environment variables, flat TOML 1.0, and flat streaming JSON into named `KnobOverlay`s fed into the same Layer 1 resolver.

## How to read this book

Every code listing is a complete Nim source file under `docs/code/`. Run `nimble bookcheck` from the repository root to compile and execute every listing and verify that every output and compiler error matches the page verbatim.

- **If you want a single-binary CLI fast:** read Chapters 1 and 2.
- **If you need pure in-memory policy resolution with zero wire formats:** read Chapters 3, 4, 5, and 7.
- **If you maintain one core binary with both a CLI and an embedded JSON FFI surface:** read Chapters 3 through 6, then Chapter 8.
- **If you want the internal compiler and module layout:** read [`ARCHITECTURE.md`](../ARCHITECTURE.md).

---

[Contents](README.md) · Next: [1. The Problem: Defaults, Precedence, and Flag Soup](01-the-problem.md)
