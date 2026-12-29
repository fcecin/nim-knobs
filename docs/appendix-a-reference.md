**Appendices**

# Appendix A. Syntax & API Reference

## A.1 Module Imports

| Import | Contents | External / Stdlib Scope |
| --- | --- | --- |
| `import knobs/core` | Pure Layer 1 DSLs, resolver, CTFE prover, and checked overlay builder (`knobs` macro, `panel` macro, `compilePanel`, `PanelSpec`, `KnobEdge`, `KnobRequiresRule`, `KnobConflictRule`, `KnobSession`, `KnobRank`, `krDefault`, `rank`, `outranks`, `Secret`, `secret`, `reveal`, `$`, `==`, `hash`, `KnobOverlay`, `OverlayEntry`, `knobEntry`, `OverlayBuilder`, `initOverlayBuilder`, `emit`, `finish`, `diffOverlay`, `toKnobScalar`, `toKnobVal`, `KnobInvariant`, `KnobNotice`, `KnobNoticeKind`, `KnobLawKind`, `DeclaredKnobLaw`, `KnobProvenance`, `KnobMeta`, `CompiledPanel`, `KnobScalar`, `KnobScalarKind`, `KnobVal`, `{.knob.}`, `{.knobGroup.}`, `{.knobOptGroup.}`, `parseKnobScalar`, `schemaMetas`, `formatKnobs`, `diff`, `fieldsDiffer`, `readKnobStr`, `initSession`, `apply`, `retract`, `retractMany`, `verify`, `state`, `provenance`, `notices`, `overlays`, `source`, `explain`, `deferredVal`, `updatePriv`, `results`, `Table` accessors). | Zero `std/os`, zero `std/net`, zero wire codecs, zero surface types. |
| `import knobs` | Re-exports all of `knobs/core` plus `KnobLoadKind`, `CliWireOutput`, `krCli`, `krEnv`, `krToml`, `krJson`, `KnobLoad`, `$`, `surface` macro, `loadToml`, `parseToml`, `toToml`, `toJson`. | Layer 1 + CLI/Env/TOML/JSON wire adapters. Zero `std/net`, zero `std/json`, zero `std/parsejson`. |
| `import knobs/scalars` | Opt-in `Seconds` duration type, `MaxDurationSeconds`, `Secret[T]`, `secret`, `reveal`, `results`, `<`, `<=`, `==`, `$`, `parseKnobScalar`, and custom parser helpers (`KnobScalar`, `KnobScalarKind`, `KnobVal`, `knobRaw`, `knobStr`, `knobBool`, `knobInt`, `knobFloat`, `knobJsonObject`, `knobVal`, `knobSeq`, `parseBaseUInt64`, `parseBoolValue`, `parseSignedValue`, `parseUnsignedValue`, `parseFloatValue`, `parseDurationSeconds`, `parseEnumIgnoreCase`, `expectStringScalar`, `toKnobScalar`, `toKnobVal`). | Pure Layer 1 (zero `std/os`, zero `std/net`, zero wire codecs). |
| `import knobs/json` | Pure-Nim strict RFC 8259 flat JSON helpers (`FlatJsonKind`, `FlatJsonEntry`, `parseJsonFlatObject`, `peekJsonScalar`, `escapeJsonStr`, `toJson`, `knobJsonObject`, `kebabToCamel`, `MaxJsonBytes`, `MaxJsonEntries`, `MaxJsonArrayItems`, `MaxJsonTotalItems`, `MaxJsonNesting`). | Zero `std/os`, zero `std/net`, zero `std/json`, zero `std/parsejson`. |
| `import knobs/testing` | Opt-in testing helpers (`fieldsDiffer`, `knobSamples`, `KnobEffectReport`, `auditKnobEffects`, `verifyKnobEffects`, `results`). | Pure Layer 1 (zero `std/os`, zero `std/net`, zero wire codecs). |
| `import knobs/net` | Re-exports `IpAddress`, `Port`, `parseIpAddress`, `==`, `$`, plus `parseKnobScalar` and `toKnobScalar` overloads for `IpAddress` and `Port`. | Isolates `std/net`. |

## A.2 `knobs` Struct DSL (Layer 1 — `knobs/core`)

```nim
knobs ConfName:
  # Knob fields (or explicit `knob fieldName, Type, "Help text."`, wrap secrets in `Secret[T]`):
  fieldName Type, "Help text.",
    default = expr,
    abbr = "x",
    alias = "old-name",
    name = "custom-kebab",
    hidden,
    required

  # Nested struct groups and toggle-coupled optional groups:
  group sub, SubConf, "sub-prefix"             # optional prefix and `, default = expr`
  optGroup tls, Opt[TlsConf], "tls", "tls", "Enable TLS."

  # Private non-knob fields (preserved across overlay replays):
  priv runtimeTag, string                      # optional `, default = expr`

  # Pure CTFE-evaluable type-bound invariants (`{.knobCheck.}`):
  check expr: "error message"

  # Optional schema-bound domain laws (`{.knobLaws.}`, precedence-invariant only;
  # `prepend` belongs on `panel`):
  laws:
    a ==> b
    a --> b: "optional message"
    a ?> b
    a >< b: "optional message"
```

Generated for every `knobs` struct:
- Exported `ConfName*` object type annotated with `{.knob.}` / `{.knobGroup.}` / `{.knobOptGroup.}` pragmas and type-bound defining-module codec hooks (`knobReadConfName*`, `knobCodecConfName*`) so downstream modules keep custom `parseKnobScalar`, `toKnobScalar`, `$`, and `==` isolated
- `$` (non-empty `Secret[T]` fields render as `<redacted>`)
- `checkConfNameInvariants*` (always emitted, delegating to `runKnobInvariants`, checked at CTFE on struct defaults whenever no `required` field is empty), plus exported generic `checkConfNameSelf*` attached via `{.knobCheck.}` when `check` clauses are present
- Exported generic `lawsConfNameSelf*` attached via `{.knobLaws.}` when `laws:` graph rules are present (proved at CTFE with fixpoint defaults — so any custom `parseKnobScalar` overloads for fields on `ConfName`, such as `knobs/net` for `Port`/`IpAddress`, must be imported where `ConfName` is defined — and propagated automatically via `KnobMeta.declaredLaws` into `panel`, raw `compilePanel`, standalone `surface`, and `parseToml`/`loadToml`)

Direct Layer 2 TOML & JSON helpers on any `knobs` struct (via `import knobs`):
- `ConfName.loadToml(path, ignoreUnknown = false, tomlFlag = "")` / `ConfName().loadToml(...)` -> `Result[ConfName, string]` (enforces schema-bound `laws:` automatically and returns the resolved struct directly; use a `surface` load if you also need `nkGateIgnored` notices or provenance)
- `ConfName.parseToml(content, ignoreUnknown = false, tomlFlag = "")` / `ConfName().parseToml(...)` -> `Result[ConfName, string]` (enforces schema-bound `laws:` automatically and returns the resolved struct directly; use a `surface` load if you also need `nkGateIgnored` notices or provenance)
- `toToml(obj)` / `toToml(session)` -> redacted flat TOML 1.0 string (`session` overloads project strictly admitted surface keys with kebab `rename`s)
- `toJson(obj, camelKeys = false)` / `toJson(session, camelKeys = false)` -> redacted flat RFC 8259 JSON string (`session` overloads project strictly admitted surface keys, surface `rename`s, and camelCase automatically on every `keys = camel` surface)

## A.3 `panel` DSL (Layer 1 — `knobs/core`)

```nim
panel PanelName(slotA: ConfA, slotB: ConfB):
  precedence rank1 > rank2 > ... > default

  laws:
    a ==> b                         # bool implies bool (supports {a, b} sets & globs)
    a --> b                         # active a requires active b (mutual pairs allowed; optional `: "msg"`)
    a ?> b                          # bool a gates b (supports {b, c} sets)
    a >< b: "conflict message"      # mutually exclusive when both active
    prepend {listKnob}              # precedence-ordered seq composition
    check slotA.x <= slotB.y: "msg" # pure CTFE-evaluable invariant
```

Generated panel symbols:
- `PanelNameState*` (composite object holding member `knobs` structs with type-bound defining-module codec hooks `knobReadPanelNameState*` / `knobCodecPanelNameState*`), `const PanelName*` (carrying `PanelName.groups` and enriched `PanelName.allMetas` including `isPrepend`, `implies`, `requires`, `conflicts`, and `parent`)
- `PanelName.rank("rankName")` (compile-time-checked `KnobRank` lookup)
- `checkPanelNameInvariants*` (and `checkPanelNameSelf*` attached via `{.knobCheck.}` when `check` clauses are present)
- `initPanelNameSession*(): KnobSession[PanelNameState]` and `initPanelNameSession*(baseState, validate = true): Result[KnobSession[PanelNameState], string]`
- `verifyPanelName*(overlay, baseState = ..., invariant = nil, validate = true, checkRequired = true)` and `verifyPanelName*(overlays, ...)` (usable inside `static:`)
- `$` on `PanelNameState` (secret-redacted)

Session operations (`session.apply`, `session.retract`, `session.retractMany`, plus panel-checked `PanelName.apply(session, ...)` / `retract` / `retractMany`) are exported universally from `knobs/core` and work on `panel` sessions, raw `compilePanel` sessions, and standalone `surface` sessions alike.

## A.4 `surface` DSL (Layer 2 — `knobs`)

```nim
surface SurfaceName(PanelOrKnobs): # target may be a `panel` (incl. `mod.Panel`), `(RawPanel, RawState)`, or `knobs` struct
  prog "bin-name"                  # for cli surfaces
  version "1.0.0"
  speaks cli, env("PFX", "PFX2"), toml(via = configFile) # or `speaks json` / `json(keys = flexible|kebab|camel)`
  admits ConfA, knobB              # defaults to `*` on standalone `knobs` structs
  forbids knobC: "$key forbidden"  # explicit rejection message
  requires knobD: "msg"            # surface-specific required knob
  removed oldKey: "migration msg"  # retired key tombstone (collision-checked at CTFE)
  hidden {internalKnob}            # hide from --help on this surface
  defaults knobB = 42, "kebab-x" = false
  rename knobB as "wire-b"         # surface-local wire key (collision-checked at CTFE)
  describe knobB: "Surface help."  # surface-local help / catalog description
```

Generated per-surface symbols:
- `init<Surface>*()`: initialized surface state with compiled defaults applied
- `init<Surface>Session*(overlays = [], validate = true, invariant = nil)`: initialized `Result[KnobSession[State], string]` carrying this surface's `defaults`, `requires`, admitted key set, and wire-name mappings (`forbids` is enforced at wire ingress; programmatic overlays on unadmitted keys appear in `explain()` but are excluded from `toJson`/`toToml`)
- `metas<Surface>*()`: canonical `seq[KnobMeta]` admitted on this surface
- `wireMetas<Surface>*()`: wire-projected `seq[KnobMeta]` applying `rename` (and camelCase projection on JSON-only `keys = camel` surfaces)
- When speaking `cli`, `env`, or `toml`: `load<Surface>*(args = ..., readEnv = true, version = ..., validate = true, invariant = nil, overlays = []): Result[KnobLoad[State], string]` and `parse<Surface>Overlays*(...): Result[CliWireOutput, string]`
- When speaking `cli`: `help<Surface>*(version = ...): string`
- When speaking `json`: `parse<Surface>*(jsonStr, validate = true, invariant = nil, overlays = []): Result[KnobSession[State], string]` and `parse<Surface>Overlay*(jsonStr, rank = krJson, name = "json"): Result[KnobOverlay, string]`

## A.5 Layer 1 Session, Overlay & Builder API

- `knobEntry(key, val, mandatory = false, mandatoryMsg = "", source = "")`
- `initOverlayBuilder(TargetState, panel, rankName, name = "")` -> `OverlayBuilder[TargetState]`
- `builder.emit(key, val, mandatory = false, mandatoryMsg = "", source = "")` (CTFE key/type/`Secret[T]` checked)
- `builder.finish()` -> `KnobOverlay`
- `outranks(panel.precedence, rankA, rankB)` -> `true` when `rankA` strictly outranks `rankB`
- `session.state` -> read-only `lent T` live resolved state
- `session.provenance` -> read-only `lent KnobProvenance` map (`key -> KnobRank`)
- `session.overlays` -> `seq[KnobOverlay]` active replay ledger copy (with `Secret[T]` payloads redacted)
- `session.notices` -> read-only `lent seq[KnobNotice]` (`nkShadowed`, `nkGateIgnored`, `nkUnknownKey`, with structured `rank` and `winnerRank`)
- `session.updatePriv(proc(st: var T) {.gcsafe, raises: [].} = ...)` -> `Result[void, string]` (re-validates invariants and rolls back on failure)
- `session.source(key)` -> provenance label (e.g. `"orgPolicy (corp-sec)"`, `"cli (--port)"`, `"default"`)
- `session.explain()` -> formatted ledger (`Secret[T]` fields render as `<redacted>`)
- `session.deferredVal(key)` -> `Opt[KnobVal]` parked behind a closed gate (redacted for `Secret[T]`)
- `diff(stateA, stateB)` -> canonical knob names differing between two states
- `fieldsDiffer(valA, valB)` -> structural inequality check (`NaN == NaN`, `Secret[T]`, `Opt`, `seq`, `object`, `case object`; trusts user `==` first and falls back to `!=` on `ref` pointers)
- `diffOverlay(rank, cur, base, name = "")` -> overlay containing knobs differing between `cur` and `base`

---

[Contents](README.md) · Previous: [8. Secrets, Provenance, and Honest Limits](08-secrets-provenance-and-limits.md) · Next: [B. Compiler & Runtime Diagnostics Guide](appendix-b-diagnostics.md)
