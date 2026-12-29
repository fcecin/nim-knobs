# Architecture

This page is for a person who changes the code of `nim-knobs`. It shows how Layer 1 and Layer 2 separate, how the `knobs`, `panel`, and `surface` macros generate code, and which invariants the prover, resolver, wire codecs, and `Secret[T]` type must obey. The [book](docs/README.md) explains how to use the library.

## Terms

| Term | Meaning |
| --- | --- |
| Knob | One typed configuration field with canonical kebab-case name, parser, optional default, and metadata (`hidden`, `required`, `alias`, `abbr`). |
| `Secret[T]` | Type-level redacted wrapper (`secret(v)` / `.reveal()`) whose `$` prints `<redacted>` for non-empty values across structs, sessions, `explain()`, `overlays()`, `deferredVal()`, `toToml()`, `toJson()`, notices, and `--help`. |
| `knobs` struct | A typed Nim `object` of knobs — either declared with `knobs Name:` or an existing plain Nim object annotated with `{.knob.}`, `{.knobGroup.}`, and `{.knobOptGroup.}`. |
| Panel | A compile-time-verified Layer 1 specification (`panel Name(...):` or `compilePanel`) uniting one or more `knobs` structs, an open `precedence` order, graph `laws`, and native `check` invariants. |
| Rank | One level (`KnobRank`, `distinct string`) in a panel's strict total hierarchy (`a > b > c > default`). Precedence is defined exclusively by `outranks(panel.precedence, a, b)`. |
| Overlay | A ranked, named collection of typed entries (`KnobOverlay`, keyed by `(rank, name)`). Built directly via `KnobOverlay`/`knobEntry` or compile-time-checked via `OverlayBuilder` (`initOverlayBuilder`/`emit`/`finish`). Re-applying `(rank, name)` replaces it in place; `retract`/`retractMany` remove overlays atomically. |
| Lock (`mandatory`) | An entry postcondition asserting that the final live value equals this entry (rejecting conflicting higher/same-rank scalar overrides, any other overlay altering a `mandatory` `prepend` list, or closing a gate over a locked child, except a boolean locked to `false` whose live typed value is already `false`, or inside a closed `optGroup`). |
| Surface | A top-level Layer 2 wire projection (`surface Name(PanelOrKnobs):`) specifying `speaks`, `admits`, `forbids`, `requires`, `removed`, `hidden`, surface-specific `defaults`, `rename`, and `describe`. |
| Session | An encapsulated `KnobSession[T]` with private storage, read-only `lent` getters (`state`, `provenance`, `notices`) plus redacted `overlays` copy, and mutations gated solely through `apply`, `retract`, `retractMany`, and transactional `updatePriv`. |

## Modules and Layer Stratification

`nim-knobs` is split into two clean opt-in layers across 19 pure-Nim modules (external dependencies are `nim >= 2.2.4` and `results >= 0.5.1` only).

| Layer | Modules | Imports Allowed | Responsibility |
| --- | --- | --- | --- |
| **Layer 1 Core** | `knobs/core.nim`, `knobs/internal/{types, gates, parsers, reflect, prover, resolver, builder, core_dsl}.nim` | `std/{algorithm, enumutils, hashes, math, parseutils, sets, strutils, tables, typetraits}`, `results`, `std/macros` (for reflection, `emit`, and `knobs`/`panel` DSLs). **Zero `std/os`, zero `std/net`, zero wire codecs, zero surface/CLI types.** | Core types, `Secret[T]`, pragmas, scalar parsers, gate-parent helpers, compile-time struct reflection, CTFE law prover (`compilePanel`), the single deterministic 5-step replay resolver (`KnobSession`, `initSession`, `apply`, `retract`, `retractMany`, `verify`, `explain`, `diff`, `fieldsDiffer`, transactional `updatePriv`, structured `KnobNotice` with `rank`/`winnerRank`), CTFE-checked `OverlayBuilder`/`emit`, and the pure Layer 1 `knobs` and `panel` macros. |
| **Layer 1 Scalar Toolkit** | `knobs/scalars.nim` | Layer 1 + `std/strutils` (**zero `std/os`, zero `std/net`, zero wire codecs**) | Opt-in `Seconds` duration type and custom `parseKnobScalar` building blocks (`KnobScalar`, `knobJsonObject`, `parseSignedValue`, `parseUnsignedValue`, `parseFloatValue`, `parseDurationSeconds`, `parseEnumIgnoreCase`, `expectStringScalar`, `toKnobScalar`, `toKnobVal`). |
| **Layer 1 Testing Toolkit** | `knobs/testing.nim` | Layer 1 + `std/{algorithm, enumutils, macros, sets, strutils, tables, typetraits}` | Opt-in bounded empirical effect-coverage probing (`knobSamples`, `KnobEffectReport`, `auditKnobEffects`, `verifyKnobEffects`) using real `KnobOverlay` resolution, atomic bool-prerequisite gate opening, baseline stability canaries, and structural `fieldsDiffer`. |
| **Layer 2 JSON Toolkit** | `knobs/json.nim` | Layer 1 + `wire_json` (no `std/os`, `std/net`, `std/json`, or `std/parsejson`) | Opt-in strict RFC 8259 flat JSON helpers (`parseJsonFlatObject`, `peekJsonScalar`, `escapeJsonStr`, `toJson`, `FlatJsonKind`, `FlatJsonEntry`, `knobJsonObject`, `kebabToCamel`) for custom `ksJsonObject` leaf parsers and multi-surface JSON dispatch. |
| **Layer 2 Wire & Surfaces** | `knobs.nim`, `knobs/internal/{wire_toml, wire_json, wire_cli, surface, surface_dsl}.nim` | Layer 1 + `std/{algorithm, macros, os, sets, strutils, tables, unicode}` | Pure-Nim flat TOML 1.0 parser + redacted `toToml`, pure-Nim strict RFC 8259 cursor JSON reader + redacted `toJson` (with `ksJsonObject` leaf support and destination-codec `camelKeys`), CLI/env parser & help formatter, Layer 2 surface compiler (`compileSurface`, `syncSurfaceDefaults`, `KnobLoad[T]`), wire-to-overlay drivers, and the top-level `surface` macro. |
| **Optional Net Extension** | `knobs/net.nim` | `std/[net, strutils]`, `results`, `./internal/[parsers, types]` | Opt-in `IpAddress` and `Port` parsers and `toKnobScalar` formatters (isolating `std/net` from core and `knobs`). |

CI verifies Layer 1 purity on `examples/e01_policy_panel.nim`, `examples/e04_pure_core.nim`, `knobs/scalars.nim`, and `knobs/testing.nim` via `nim c --compileOnly`, confirming zero generated C files for `std/os`, `std/cmdline`, `std/envvars`, `std/net`, `std/json`, `std/parsejson`, `std/unicode`, `wire_*`, or `surface*`, and verifies `knobs/json.nim` pulls zero `std/os`, `std/net`, `std/json`, or `std/parsejson`.

## Single-Engine Compilation & Execution

### 1. Layer 1 `knobs` and `panel` macros (`knobs/internal/core_dsl.nim`)

1. **`knobs Name:`** parses field declarations (`name Type, "desc", default = ..., abbr = ..., alias = ..., name = ..., hidden, required`), nested `group` / `optGroup` fields, `priv` fields (excluded from knob reflection and preserved across replays; `priv` fields inside a `knobOptGroup` reset if that optGroup closes), `check expr: "msg"` blocks, and optional schema-bound `laws:` blocks (`==>`, `-->`, `?>`, `><`; `prepend` is rejected as panel-level authority policy). It emits a plain Nim `object` with `{.knob(...).}` pragmas, secret-redacting `$`, type-bound defining-module codec hooks (`{.knobCodec.}`), `{.knobCheck(checkerProc).}`, and `{.knobLaws(lawsProc).}` (binding local references and globs early into ordinals against `Name`'s own metas so repeated/nested prefix embeddings rebase losslessly and `optGroup` refines inner `?>` into a single-parent tree). Whenever `Name` (or a nested group) carries declared laws, `static:` proves the schema graph and asserts fixpoint defaults (`diff(closed.state, Name()).len == 0`).
2. **`panel Name(a: ConfA, b: ConfB):`** parses group slots, `precedence`, and `laws` (`==>`, `-->`, `?>`, `><`, `prepend`, `check`). It emits `NameState`, `const Name* = compilePanel(...)` (carrying `groups` and enriched `allMetas` inside `CompiledPanel`), `check<Name>Invariants*`, `init<Name>Session*`, `verify<Name>*`, and `$`, verifying panel defaults inside `static:`. Session mutations (`session.apply`, `session.retract`, `session.retractMany`, and `panel.apply(session, ...)` with panel-match verification) live once in `resolver.nim` and dispatch through defining-module `{.nimcall.}` callbacks captured at session creation so custom parsers and `$` formatters stay isolated across modules.

### 2. Layer 2 `surface` macro (`knobs/internal/surface_dsl.nim`)

1. Accepts `surface SurfName(PanelOrKnobs):` or `surface SurfName(RawPanel, RawState):` where the target is a `panel` constant (including module-qualified `mod.Panel`), a raw `compilePanel` pair, or a standalone `knobs` struct type (for which it synthesizes a single-group panel with an empty slot name so knob names like `root` or the struct's own name never collide).
2. Parses `prog`, `version`, `speaks`, `admits`, `forbids`, `requires`, `removed`, `hidden`, `defaults`, `rename`, and `describe`.
3. Emits `const <Surf>Surface = syncSurfaceDefaults(..., compileSurface(...))`, `init<Surf>()`, `init<Surf>Session(...)`, `metas<Surf>()`, `wireMetas<Surf>()`, plus additive wire drivers accepting optional `overlays`: `load<Surf>` (returning `Result[KnobLoad[State], string]`) and `parse<Surf>Overlays` when speaking `cli`, `env`, or `toml`; `help<Surf>` when speaking `cli`; and `parse<Surf>` (returning `Result[KnobSession[State], string]` directly) plus `parse<Surf>Overlay` when speaking `json` (with `keys = flexible|kebab|camel`). Library code never calls `quit()`.

## Compile-Time Prover (`knobs/internal/prover.nim` & `surface.nim`)

- **Layer 1 (`compilePanel`):** Merges schema-bound domain laws carried on `KnobMeta.declaredLaws` with panel-local `PanelSpec` laws (deduplicating identical edges and rejecting conflicting custom messages at CTFE), populates `KnobMeta.isPrepend`, proves canonical kebab-case uniqueness (`assertSchemaUnique`, allowing case-distinct POSIX short options `-p`/`-P` while rejecting `\r`/`\n` in aliases), unique `precedence` ranks (`default` lowercase & last if declared), acyclicity across `==>`, `?>`, and `==> + ?>` with origin-aware diagnostics (allowing mutual `a --> b; b --> a` pairs while forbidding `a --> a`), single-chain gate refinement and gate consistency (`child --> ancestor` and transitive `child ==> ... ==> ancestor` rejected), and forced-active conflict freedom against every `a >< b` rule. Both `assertPanelMatchesState` (CTFE) and `initSession` (runtime, across both law-bearing and law-free types) verify the compiled panel against reflected `T` metadata (`checkPanelHasSchemaLaws` / `reduceGateGraph` / `validatePanelLawGraph`, rejecting duplicate canonical names, missing or tampered schema laws, inconsistent rules/duplicates, gate cycles, and neutralized implications/structural gates; passing `validate = false` to `initSession`/`apply` defers active `required`, `-->`, `><`, and `check` invariants while gate resolution, implication consistency, and `mandatory` locks remain enforced). Standalone `parseToml`/`loadToml` compiles a CTFE schema panel for `T` whenever `hasTypeSchemaLaws[T]()` holds, preserving custom `initVal` and ignoring caller-supplied `metas[].parent` (extra gates on law-bearing types belong on a `panel`; law-free types preserve reflected `optGroup` gates and allow validated compatible caller gate refinements).
- **Layer 2 (`compileSurface` & `syncSurfaceDefaults`):** Proves every surface codec exists in `panel.precedence`, admission closure across `?>`, `==>`, and `-->` (admitting `a` unconditionally requires admitting `b`, while a non-admitted default-active `a` requires `b` to be admitted or provably always-on with no mutable admitted gate ancestor), collision-free `removed` tombstones (checked against post-rename live wire names), `rename` kebab-case and collision freedom (against live knobs, aliases, env/JSON keys, `forbids`, and `removed`), `describe` and `hidden` target admission, forced-active conflict freedom accounting for non-admitted active defaults and irrevocable surface defaults, CLI-reserved names (`help`/`version`/`h`/`v`) on CLI surfaces only, and concrete `check` validity on every surface's compiled defaults (when no active `required` knob is empty).

## Deterministic 5-Step Replay Resolver (`knobs/internal/resolver.nim`)

Every authority — Layer 1 overlays, panel surfaces, and standalone `loadToml`/`parseToml` — executes the exact same 5-step `resolveSession` pipeline:

1. **`mergeRankedOverlays`:** Sorts active overlays (keyed by `(rank, name)`) strictly by `panel.precedence`, collects winning scalar entries and ranked `prepend` buckets.
2. **`applyMergedByGateDepth`:** Applies surface defaults (lowest tier, recording `baseDefaultKeys` so surface defaults satisfy `required` and `-->` on non-sentinel scalars) and merged explicit values onto a fresh copy of `baseState` from gate depth `0` downward, seeding toggle-coupled `knobOptGroup`s from base defaults and parking closed-gate children in `deferred`.
3. **`stabilizeLawsAndReplay`:** Runs `applyImpliesStep` (`computeImpliesClosure`) and `replayReadyDeferred` to a fixed point so implications open gates (and gate ancestors) at the implying source's rank and replay parked children automatically.
4. **`verifyMandatoryAndNotices`:** Probes every entry against live/deferred state, enforces exact `mandatory` postconditions on scalars, `prepend` lists, and gates, and automatically emits structured `KnobNotice(kind: nkShadowed)` records whenever a higher rank shadows a differing lower-rank value.
5. **Priv copy, invariants & gate notices:** Copies `priv` fields from live `core.data`, validates active `required`, `-->`, `><`, type-bound `{.knobCheck.}` invariants, stored session `invariant`, and per-call `invariant=`, translates wire names via `canonicalToWire` for renamed surfaces, collects `KnobNotice(kind: nkGateIgnored)` entries into `notices`, and commits atomically (rolling back untouched on any error).

## Wire Codecs and Type-Level Secrets

- **Flat TOML 1.0 (`wire_toml.nim`):** Pure-Nim recursive-descent parser for flat key-value pairs (strings, booleans, decimal/hex/oct/bin signed and `uint64` integers, finite floats, flat arrays bounded by `MaxTomlArrayItems` and `MaxTomlTotalItems`) with bounded regular-file reads (`info.kind == pcFile and not info.isSpecial`, rejecting `/dev/zero`, FIFOs, and oversized files with overflow-safe length checks) and UTF-8 BOM handling. Rejects `[tables]`, dotted keys, bare `\r`, `inf`/`nan`, and TOML dates/times. Also provides redacted flat serialization via `toToml`.
- **Flat Streaming JSON (`wire_json.nim` & `knobs/json.nim`):** Pure-Nim strict RFC 8259 cursor parser (zero `std/json`, zero `std/parsejson`, zero `std/streams`). Parses full `uint64` from raw token text, enforces strict RFC 3629 UTF-8 and valid UTF-16 surrogate pairs, rejects NUL truncation, comments, leading zeros, raw control characters, raw duplicate keys (both top-level and inside leaf objects), nested arrays, and null array elements, and bounds total visited items across all subtrees. Captures validated `{...}` leaf objects (and arrays of leaf objects) as `KnobScalarKind.ksJsonObject` for custom `parseKnobScalar` hooks while built-in parsers continue rejecting nested JSON objects; also provides `peekJsonScalar` for multi-surface dispatch and redacted `toJson` (supporting validated raw `ksJsonObject` output and optional `camelKeys = true`).
- **Type-level `Secret[T]` (`types.nim`):** `Secret[T]` hides its raw value behind `.reveal()`, prints `"<redacted>"` from `$` everywhere (struct `$`, `KnobSession.$`, `KnobLoad.$`, `explain()`, `overlays()`, `deferredVal()`, `toToml()`, `toJson()`, `notices`, `mandatory` errors, and `--help` defaults), masks parse errors (`"invalid secret value"`), and rejects `"<redacted>"` as a parsed secret input so redacted dumps/overlays cannot silently become live credentials. `OverlayBuilder.emit` rejects emitting `Secret[T]` into non-`Secret` targets at compile time.

## Rules for Macro & Library Code

- **`{.push raises: [].}` everywhere:** Every library module under `knobs/` is exception-safe (`raises: []`) and returns `Result[T, string]` on runtime failure paths (`init<Surf>()` and zero-arg `init<Panel>Session()` assert on CTFE-proved defaults).
- **ARC/ORC and REFC parity:** Every test suite runs under both `--mm:orc` and `--mm:refc` with `--threads:on --warning:UnusedImport:on --warningAsError:UnusedImport:on`.
- **Strict Layer 1 purity:** Keep `knobs/core.nim`, `knobs/scalars.nim`, and `knobs/internal/{types, gates, parsers, reflect, prover, resolver, builder, core_dsl}.nim` free of `std/os`, `std/net`, wire codecs, and CLI/surface assumptions.
- **Encapsulation:** `KnobSession[T]` keeps its panel, callbacks, and state core private; callers inspect via read-only `lent` getters (`state`, `provenance`, `notices`) and redacted copies (`overlays`, `deferredVal`), and mutate only via `apply`, `retract`, `retractMany`, and transactional `updatePriv`.

## Tests & Verification Commands

| Command | What It Checks |
| --- | --- |
| `nimble test` | All 14 test suites on both `--mm:orc` and `--mm:refc` (`--threads:on --warningAsError:UnusedImport:on`) |
| `nimble examples` | Compiles and runs all 4 standalone examples in `examples/` |
| `nimble lint` | Verifies `nph --check` formatting across library, examples, tests, and docs tooling |
| `nimble book` | Compiles and runs every `docs/code/chNN/*.nim`, refreshes `.out` files, and syncs book listings |
| `nimble bookcheck` | Verifies every book listing (and every `_fails.nim` compile error) matches the Markdown pages verbatim |
| `nimble html` | Builds static HTML docs and the editorial `story.html` in `build/book-html/` |

## Where a Change Starts

| Change | Start Here |
| --- | --- |
| New scalar parser type | `knobs/internal/parsers.nim` (or `knobs/scalars.nim` overload) + `tests/test_knobs.nim` |
| New graph law or CTFE check | `knobs/internal/types.nim`, `prover.nim`, `resolver.nim`, `tests/test_panel_prover.nim` |
| Replay / precedence / lock behavior | `resolveSession` in `knobs/internal/resolver.nim` + `tests/test_overlays.nim` |
| Checked overlay builder (`emit`) | `knobs/internal/builder.nim` + `tests/test_surfaces_and_builder.nim` |
| Surface compilation or wire drivers | `knobs/internal/surface.nim`, `wire_cli.nim` + `tests/test_panel_surfaces.nim` |
| TOML or JSON wire syntax / serializers | `knobs/internal/wire_toml.nim` or `wire_json.nim` + `tests/test_wire_codecs.nim` |
| `knobs`, `panel`, or `surface` DSL syntax | `knobs/internal/core_dsl.nim` or `surface_dsl.nim` + `tests/test_cross_module.nim` |
