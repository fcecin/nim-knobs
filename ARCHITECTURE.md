# Architecture

This page is for a person who changes the code of `nim-knobs`. It shows where each part lives, how Layer 1, Layer 2, and optional Layer 3 separate, how the `knobs` and `panel` macros generate code, and which invariants the prover, resolver, wire codecs, and `Secret[T]` type must obey. The [book](docs/README.md) explains how to use the library.

## Terms

| Term | Meaning |
| --- | --- |
| Knob | One typed configuration field with canonical kebab-case name, parser, optional default, and metadata (`hidden`, `required`, `alias`, `abbr`). |
| `Secret[T]` | Type-level redacted wrapper (`secret(v)` / `.reveal()`) whose `$` prints `<redacted>` for non-empty values across structs, sessions, `explain()`, `diff()`, notices, and `--help`. |
| `knobs` struct | A typed Nim `object` of knobs — either declared with `knobs Name:` or an existing plain Nim object annotated with `{.knob.}`, `{.knobGroup.}`, and `{.knobOptGroup.}`. |
| Panel | A compile-time-verified specification (`panel Name(...):` or `compilePanel`) uniting one or more `knobs` structs, an open `precedence` order, graph `laws`, and native `check` invariants. |
| Rank | One level (`KnobRank`, `distinct string`) in a panel's strict total hierarchy (`a > b > c > default`). Precedence is defined exclusively by `outranks(panel.precedence, a, b)`. |
| Overlay | A ranked, named collection of typed entries (`KnobOverlay`, keyed by `(rank, name)`). Re-applying `(rank, name)` replaces it in place; `retract(rank, name)` removes it atomically. |
| Lock (`mandatory`) | An entry postcondition asserting that the final live value equals this entry (rejecting conflicting higher/same-rank scalar overrides, any other overlay altering a `mandatory` `prepend` list, or closing a gate over a locked child). |
| Surface | A Layer 2 wire projection (`surface Name:`) over a panel specifying `speaks`, `admits`, `forbids`, `requires`, surface-specific `defaults`, `rename`, and `describe`. |
| Session | An encapsulated `KnobSession[T]` with private storage, read-only `lent` getters (`state`, `provenance`, `notices`) plus redacted `overlays` copy, and mutations gated solely through `apply`, `retract`, `retractMany`, and `updatePriv`. |

## Modules and Layer Stratification

`nim-knobs` is split into clean opt-in layers (7,979 LOC across 18 pure-Nim modules; external dependencies are `nim >= 2.2.4` and `results >= 0.5.1` only).

| Layer | Modules | Imports Allowed | Responsibility |
| --- | --- | --- | --- |
| **Layer 1 Core** | `knobs/core.nim`, `knobs/internal/{types, gates, parsers, reflect, prover, resolver}.nim` | `std/{algorithm, enumutils, hashes, math, parseutils, sets, strutils, tables, typetraits}`, `results` (plus `std/macros` in `reflect.nim` and `resolver.nim` for pragma reflection and `invokeKnobCheck`). **Zero `std/os`, zero `std/net`, zero wire codecs, zero surface/CLI types.** | Core types, `Secret[T]`, pragmas, scalar parsers, gate-parent helpers, compile-time struct reflection, CTFE law prover (`compilePanel`), and the single deterministic 5-step replay resolver (`resolveSession`, `KnobSession`, `initSession`, `apply`, `retract`, `retractMany`, `verify`, `explain`, `diff`). |
| **Layer 1 Scalar Toolkit** | `knobs/scalars.nim` | Layer 1 + `std/strutils` + `internal/wire_json` | Opt-in `Seconds` duration type, `knobJsonObject`, `parseJsonFlatObject`, and custom `parseKnobScalar` building blocks (`KnobScalar`, `parseSignedValue`, `parseUnsignedValue`, `parseFloatValue`, `parseDurationSeconds`, `parseEnumIgnoreCase`, `expectStringScalar`). |
| **Layer 2 Wire & DSL** | `knobs.nim`, `knobs/internal/{wire_toml, wire_json, wire_cli, surface, schema, panel}.nim` | Layer 1 + `knobs/scalars` + `std/{macros, os, unicode}` | Pure-Nim flat TOML 1.0 parser, pure-Nim strict RFC 8259 cursor JSON reader (zero `std/json`, zero `std/parsejson`), CLI/env parser & help formatter, Layer 2 surface compiler (`compileSurface`, `KnobLoad[T]` case object), wire-to-overlay drivers, `knobs` macro, and `panel` macro. |
| **Optional Layer 3 (`knobs/expand`, `knobs/facade`)** | `knobs/expand.nim`, `knobs/facade.nim` | Layer 1 only (`std/{algorithm, macros, sets, strutils, tables}`, `results`). **Zero `std/os`, zero `std/net`, zero wire codecs.** | Precedence-ordered derived-overlay expanders with fixed-point replay and automatic retract (`ExpandSession`, `resolveExpanded`), compile-time key/type-checked facade `emit`, and automatic per-knob effect coverage (`verifyFacadeEffects`). |
| **Optional Net Extension** | `knobs/net.nim` | `std/[net, strutils]`, `results`, `./internal/[parsers, types]` | Opt-in `IpAddress` and `Port` parsers (isolating `std/net` from core and `knobs`). |

`tests/test_core_layer1.nim` exercises `import knobs/core` directly to guarantee Layer 1 compiles and runs cleanly with zero OS, network, wire-codec, or surface coupling.

## Single-Engine Compilation & Execution

### 1. The `knobs` macro (`knobs/internal/schema.nim`)

1. Parses field declarations (`name Type, "desc", default = ..., abbr = ..., alias = ..., hidden, required`), optional standalone app metadata (`prog`, `version`, `env`, `toml via = ...`), `priv` fields (excluded from knob reflection and preserved across replays; `priv` fields inside a `knobOptGroup` reset if that optGroup closes), and `check expr: "msg"` blocks.
2. Emits a plain Nim `object` type annotated with `{.knob(...).}` pragmas, plus `$` backed by `formatKnobs` (`Secret[T]` fields self-redact automatically).
3. If `check` clauses are present, attaches `{.knobCheck(checkerProc).}` directly to the generated struct type so invariants survive selective imports, type aliases, nested `{.knobGroup.}` / `{.knobOptGroup.}` composition, and raw Layer 1 `initSession` / `apply` / `verify` calls.
4. Compiles a single-group `CompiledSurface` at CTFE (when `prog` is set) and delegates `parse`, `parseCliOverlays`, `load`, `loadToml`, and `parseToml` directly to Layer 1 `resolveSession` — zero duplicate resolution engines.

### 2. The `panel` macro (`knobs/internal/panel.nim`)

1. Parses `knobs` group slots (`panel P(a: ConfA, b: ConfB):`), `precedence`, `laws` (`==>`, `-->`, `?>`, `><`, `prepend`, `hidden`, `removed`, `check`), and `surface` blocks.
2. Emits `PState` (wrapping each member struct in `{.knobGroup.}` plus a `{.knobCheck.}` pragma for panel `check` clauses) and `const P = compilePanel(...)`, running the Layer 1 CTFE prover (`prover.nim`) before codegen.
3. For each `surface`, emits `const <Surf>Surface = syncSurfaceDefaults(..., compileSurface(...))` proving surface admission closure, forced-active conflict freedom, CLI-reserved name safety, and surface defaults via Layer 1 `initSession`.
4. Emits bound Layer 1 verbs (`init<Panel>Session`, `apply`, `retract`, `verify<Panel>`) and per-surface wire drivers (`init<Surf>`, `load<Surf>` / `parse<Surf>` returning `Result[KnobLoad[PState], string]`, `parse<Surf>Overlays` / `parse<Surf>Overlay` returning named overlays, and `help<Surf>`).

## Compile-Time Prover (`knobs/internal/prover.nim` & `surface.nim`)

- **Layer 1 (`compilePanel`):** Proves canonical kebab-case uniqueness (`assertSchemaUnique`), unique `precedence` ranks (`default` lowercase & last if declared), collision-free `removed` tombstones, acyclicity across `==>`, `-->`, `?>`, `==> + ?>`, and `==> + -->`, gate consistency (forbidding `child --> ancestor` and transitive `child ==> ... ==> ancestor`), and forced-active conflict freedom against every `a >< b` rule.
- **Layer 2 (`compileSurface` & `syncSurfaceDefaults`):** Proves every surface codec exists in `panel.precedence`, admission closure across `?>`, `==>`, and `-->`, `rename` kebab-case and collision freedom (against live knobs, aliases, env/JSON keys, `forbids`, and `removed` tombstones), `describe` target admission, forced-active conflict freedom accounting for non-admitted active defaults, CLI-reserved names (`help`/`version`/`h`/`v`) on CLI surfaces only, and concrete `check` validity on every surface's compiled defaults.

## Deterministic 5-Step Replay Resolver (`knobs/internal/resolver.nim`)

Every authority — Layer 1 overlays, panel surfaces (after `applySurfaceBaseDefaults` seeds surface defaults onto `baseState`), and standalone `knobs` CLI/TOML loaders — executes the exact same 5-step `resolveSession` pipeline:

1. **`mergeRankedOverlays`:** Sorts active overlays (keyed by `(rank, name)`) strictly by `panel.precedence`, collects winning scalar entries and ranked `prepend` buckets, and rejects higher-rank conflicts against `mandatory` `prepend` entries.
2. **`applyMergedByGateDepth`:** Applies winning values onto a fresh copy of `baseState` from gate depth `0` downward, seeding toggle-coupled `knobOptGroup`s from base defaults, validating and parking closed-gate children in `deferred`, and queuing deferred surface defaults.
3. **`stabilizeLawsAndReplay`:** Runs `applyImpliesStep` (`computeImpliesClosure`) and `replayReadyDeferred` to a fixed point so implications open gates (and gate ancestors) at the implying source's rank and replay parked children automatically.
4. **`verifyMandatoryAndNotices`:** Probes every entry against live/deferred state with zero struct copies, enforces `mandatory` scalar/prepend/gate postconditions, and emits structured `KnobNotice(kind: nkShadowed)` records.
5. **Priv copy, invariants & gate notices:** Copies `priv` fields from live `session.data`, validates active `required`, `-->`, `><`, type-bound `{.knobCheck.}` invariants, stored session `invariant`, and per-call `invariant=`, collects `KnobNotice(kind: nkGateIgnored)` entries into the unified `notices` sequence, and commits atomically (rolling back untouched on any error).

## Wire Codecs and Type-Level Secrets

- **Flat TOML 1.0 (`wire_toml.nim`):** Pure-Nim recursive-descent parser for flat key-value pairs (strings, booleans, decimal/hex/oct/bin signed and `uint64` integers, finite floats, flat arrays bounded by `MaxTomlArrayItems`) with bounded regular-file reads (`info.kind == pcFile and not info.isSpecial`, rejecting `/dev/zero`, FIFOs, and oversized files) and UTF-8 BOM handling. Rejects `[tables]`, dotted keys, bare `\r`, `inf`/`nan`, and TOML dates/times.
- **Streaming JSON (`wire_json.nim`):** Pure-Nim strict RFC 8259 cursor parser (zero `std/json`, zero `std/parsejson`, zero `std/streams`). Parses full `uint64` from raw token text, enforces strict RFC 3629 UTF-8 (rejecting overlong sequences, surrogates, and `> U+10FFFF`) and valid UTF-16 surrogate pairs, rejects NUL truncation, comments, leading zeros, raw control characters, and duplicate keys, forwards nested objects and object arrays as `ksJsonObject` to custom `parseKnobScalar` hooks while built-in scalar types reject objects with exact type errors, and enforces `O(U)` unknown-key dedup and bounded caps.
- **Type-level `Secret[T]` (`types.nim`):** Secrets are a Nim type, not a string-key sideband table. `Secret[T]` hides its raw value behind `.reveal()`, prints `"<redacted>"` from `$` everywhere (struct `$`, `KnobSession.$`, `KnobLoad.$`, `explain()`, `diff()`, `deferredVal()`, `notices`, `mandatory` errors, and `--help` defaults), and masks parse errors (`"invalid secret value"`). Unknown CLI options strip `=`/`:` values and truncate glued short options (`-t...`) before echoing, and JSON/TOML syntax errors never echo raw values.

## Rules for Macro & Library Code

- **`{.push raises: [].}` everywhere:** Every library module under `knobs/` is exception-safe (`raises: []`) and returns `Result[T, string]` on every failure path.
- **ARC/ORC and REFC parity:** Every test suite runs under both `--mm:orc --threads:on --warning:UnusedImport:on` and `--mm:refc --threads:on --warning:UnusedImport:on`.
- **Strict Layer 1 purity:** Keep `knobs/core.nim` and `knobs/internal/{types, gates, parsers, reflect, prover, resolver}.nim` free of `std/os`, `std/net`, wire codecs, and CLI/surface assumptions.
- **Encapsulation:** `KnobSession[T]` keeps `data`, `prov`, `notic`, and `replay` private; callers inspect via read-only `lent` getters (`state`, `provenance`, `notices`) and redacted copies (`overlays`, `deferredVal`), and mutate only via `apply`, `retract`, `retractMany`, and `updatePriv`.

## Tests & Verification Commands

| Command | What It Checks |
| --- | --- |
| `nimble test` | All 12 test suites on both `--mm:orc` and `--mm:refc` (`--threads:on --warning:UnusedImport:on`) |
| `nimble examples` | Compiles and runs all 4 standalone examples in `examples/` |
| `nimble book` | Compiles and runs every `docs/code/chNN/*.nim`, refreshes `.out` files, and syncs book listings |
| `nimble bookcheck` | Verifies every book listing (and every `_fails.nim` compile error) matches the Markdown pages verbatim |
| `nimble html` | Builds static HTML docs and the editorial `story.html` in `build/book-html/` |

## Where a Change Starts

| Change | Start Here |
| --- | --- |
| New scalar parser type | `knobs/internal/parsers.nim` (or `knobs/scalars.nim` overload) + `tests/test_knobs.nim` |
| New graph law or CTFE check | `knobs/internal/types.nim`, `prover.nim`, `resolver.nim`, `tests/test_panel_prover.nim` |
| Replay / precedence / lock behavior | `resolveSession` in `knobs/internal/resolver.nim` + `tests/test_overlays.nim` |
| Surface compilation or wire drivers | `knobs/internal/surface.nim`, `wire_cli.nim` + `tests/test_panel_surfaces.nim` |
| TOML or JSON wire syntax | `knobs/internal/wire_toml.nim` or `wire_json.nim` + `tests/test_wire_codecs.nim` |
| `knobs` or `panel` DSL syntax | `knobs/internal/schema.nim` or `panel.nim` + `tests/test_cross_module.nim` |
| Derived overlays or checked facades | `knobs/expand.nim`, `knobs/facade.nim` + `tests/test_layer3.nim` |
