# Knobs

**Compile-time-proved hierarchical authority, law, and constraint panels for Nim — with optional CLI, environment, flat TOML, and flat JSON surfaces.**

*Documentation for [nim-knobs](../README.md). Every listing in this book lives in `docs/code/`. `nimble bookcheck` compiles and runs each one and compares its output with the page. A listing whose name ends in `_fails.nim` must stop with the compiler error that the page shows.*

## Contents

[Preface](00-preface.md)

**Part I. Foundations** — *Why configuration breaks, knobs structs, and your first compiled panel.*

1. [The Problem: Defaults, Precedence, and Flag Soup](01-the-problem.md)
2. [Knobs Structs, Types, and Standalone CLIs](02-knobs-and-standalone.md)
3. [Your First Panel: Ranks, Overlays, and Provenance](03-first-panel.md)

**Part II. Laws & Compile-Time Proofs** — *Implication, requirement, gates, conflicts, lists, and `check` invariants.*

4. [Graph Laws and Compile-Time Proofs](04-laws-and-proofs.md)
5. [Gates, Deferred Replay, Prepend, and Mandatory Locks](05-gates-prepend-locks.md)

**Part III. Multi-Surface Architecture & Wire Codecs** — *Projecting one panel across CLI, Env, TOML, and JSON without shadow structs.*

6. [Surfaces, Defaults Sync, and Wire Overlays](06-surfaces-and-wire-overlays.md)
7. [Pure Layer 1 (knobs/core), Custom Scalars, and Domain Structs](07-pure-core-and-extensions.md)

**Part IV. Operations & Boundaries** — *Secret redaction, wire safety, diagnostics, and where not to use `nim-knobs`.*

8. [Secrets, Provenance, and Honest Limits](08-secrets-provenance-and-limits.md)

**Appendices**

- [A. Syntax & API Reference](appendix-a-reference.md)
- [B. Compiler & Runtime Diagnostics Guide](appendix-b-diagnostics.md)

---

Start: [Preface](00-preface.md)
