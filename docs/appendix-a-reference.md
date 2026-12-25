**Appendices**

# Appendix A. Syntax & API Reference

## A.1 Module Imports

| Import | Contents | External / Stdlib Scope |
| --- | --- | --- |
| `import knobs/core` | Pure Layer 1 resolver + CTFE prover (`compilePanel`, `PanelSpec`, `KnobEdge`, `KnobKeyMsgRule`, `KnobRequiresRule`, `KnobConflictRule`, `KnobSession`, `KnobRank`, `krDefault`, `rank`, `outranks`, `Secret`, `secret`, `initSecret`, `reveal`, `KnobOverlay`, `OverlayEntry`, `knobEntry`, `diffOverlay`, `toKnobScalar`, `toKnobVal`, `KnobInvariant`, `KnobNotice`, `KnobNoticeLevel`, `KnobNoticeKind`, `KnobProvenance`, `KnobMeta`, `CompiledPanel`, `KnobScalar`, `KnobScalarKind`, `KnobVal`, `{.knob.}`, `{.knobGroup.}`, `{.knobOptGroup.}`, `parseKnobScalar`, `schemaMetas`, `formatKnobs`, `diff`, `readKnobStr`, `initSession`, `apply`, `retract`, `retractMany`, `verify`, `state`, `provenance`, `notices`, `overlays`, `source`, `explain`, `deferredVal`, `updatePriv`, `results`, `Table` accessors). | Zero `std/os`, zero `std/net`, zero wire codecs, zero surface types. |
| `import knobs` | Re-exports all of `knobs/core` plus `Seconds`, `MaxDurationSeconds`, `WireCodec`, `KnobLoadKind`, `CliWireOutput`, `krCli`, `krEnv`, `krToml`, `krJson`, `SurfaceSpec`, `CompiledSurface`, `KnobLoad`, `compileSurface`, `canonicalSurfaceMetas`, `peekJsonBool`, `knobs` macro, `panel` macro, `loadToml`, `parseToml`. | Layer 1 + CLI/Env/TOML/JSON wire adapters. Zero `std/net`, zero `std/json`, zero `std/parsejson`. |
| `import knobs/scalars` | Opt-in `Seconds` duration type, `Secret[T]`, and custom `parseKnobScalar` helpers (`KnobScalar`, `KnobScalarKind`, `KnobVal`, `knobRaw`, `knobStr`, `knobBool`, `knobInt`, `knobFloat`, `knobJsonObject`, `knobVal`, `knobSeq`, `parseBaseUInt64`, `parseBoolValue`, `parseSignedValue`, `parseUnsignedValue`, `parseFloatValue`, `parseDurationSeconds`, `parseEnumIgnoreCase`, `expectStringScalar`, `FlatJsonKind`, `FlatJsonEntry`, `parseJsonFlatObject`, `toKnobScalar`, `toKnobVal`). | Pure Layer 1 + RFC 8259 object scanner (zero `std/json`, zero `std/os`). |
| `import knobs/expand` | Optional Layer 3 derived-overlay expanders (`KnobExpander`, `KnobExpanderFn`, `ExpandSession`, `expander`, `resolveExpanded`, `initExpandSession`, `apply`, `retract`, plus forwarding accessors `state`, `provenance`, `notices`, `overlays`, `source`, `explain`, `deferredVal`, `updatePriv`, `$`). | Pure Layer 1 consumer (zero `std/os`, zero wire codecs). |
| `import knobs/facade` | Optional Layer 3 compile-time-checked facade lowering & effect checks (`TargetOverlayBuilder`, `initTargetOverlay`, `emit`, `finish`, `FacadeProbe`, `facadeProbe`, `verifyFacadeEffects`). | Pure Layer 1 consumer (zero `std/os`, zero wire codecs). |
| `import knobs/net` | `parseKnobScalar` overloads for `IpAddress` and `Port`. | Isolates `std/net`. |

## A.2 `knobs` Struct DSL

```nim
knobs ConfName:
  # Optional standalone CLI directives:
  prog "app-name"
  version "1.0.0"
  env "APP_PREFIX", "LEGACY_PREFIX"
  toml via = configFile            # optional: ignoreUnknown = true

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
```

Always generated for every `knobs` struct:
- `$` (non-empty `Secret[T]` fields render as `<redacted>`)
- `checkConfNameInvariants` (attached via `{.knobCheck.}` when `check` clauses are present)
- `ConfName.loadToml(path: string, ignoreUnknown = false): Result[ConfName, string]`
- `ConfName.parseToml(content: string, ignoreUnknown = false): Result[ConfName, string]`

Additionally generated when `prog` is present:
- `ConfName.parse(args = commandLineParams(), readEnv = true, version = ...): Result[KnobLoad[ConfName], string]`
- `ConfName.parseCliOverlays(args = commandLineParams(), readEnv = true, version = ...): Result[CliWireOutput, string]`
- `ConfName.load(): ConfName` (prints help/version or quits on error)
- `ConfName.help(version = ...): string`

## A.3 `panel` DSL

```nim
panel PanelName(slotA: ConfA, slotB: ConfB):
  precedence rank1 > rank2 > ... > default

  laws:
    a ==> b                         # bool implies bool (supports {a, b} sets & globs)
    a --> b                         # active a requires active b (optional `: "msg"`)
    a ?> b                          # bool a gates b (supports {b, c} sets)
    a >< b: "conflict message"      # mutually exclusive when both active
    prepend {listKnob}              # precedence-ordered seq composition
    hidden {internalKnob}           # hide from --help
    removed oldKey: "migration msg" # retired key tombstone
    check slotA.x <= slotB.y: "msg" # pure CTFE-evaluable invariant

  surface SurfaceName:
    prog "bin-name"                 # for cli surfaces
    version "1.0.0"
    speaks cli, env("PFX", "PFX2"), toml(via = configFile) # or `speaks json`
    admits ConfA, knobB             # `knobs` structs, knob names, field names, or globs
    forbids knobC: "$key forbidden" # explicit rejection message
    requires knobD: "msg"           # surface-specific required knob
    defaults knobB = 42, flagX = false
    rename knobB as "wire-b"        # surface-local wire key (collision-checked at CTFE)
    describe knobB: "Surface help." # surface-local help / catalog description
```

Generated panel symbols:
- `PanelNameState` (composite object holding member `knobs` structs) and `const PanelName: CompiledPanel`
- `PanelName.rank("rankName")` (compile-time-checked `KnobRank` lookup)
- `initPanelNameSession(): KnobSession[PanelNameState]` and `initPanelNameSession(baseState, validate = true): Result[KnobSession[PanelNameState], string]`
- `session.apply(overlay, ...)` and `session.apply(overlays, ...)`
- `session.retract(rank, name, ...)`
- `verifyPanelName(overlay, baseState = ..., invariant = nil, validate = true, checkRequired = true)` and `verifyPanelName(overlays, ...)` (usable inside `static:`)
- Per surface: `init<Surface>()`, `load<Surface>(...)` / `parse<Surface>(jsonStr, validate = true)` returning `Result[KnobLoad[PanelNameState], string]`, `parse<Surface>Overlays(...)` / `parse<Surface>Overlay(jsonStr)`, and `help<Surface>()`

## A.4 Layer 1 Session, Overlay & Inspection API

- `knobEntry(key, val, overrideLevel = KnobNoticeLevel.knWarn, overrideMsg = "", mandatory = false, mandatoryMsg = "", source = "")`
- `outranks(panel.precedence, rankA, rankB)` -> `true` when `rankA` strictly outranks `rankB`
- `session.state` -> read-only `lent T` live resolved state
- `session.provenance` -> read-only `lent KnobProvenance` map (`key -> KnobRank`)
- `session.overlays` -> `seq[KnobOverlay]` active replay ledger copy (with `Secret[T]` payloads redacted)
- `session.notices` -> read-only `lent seq[KnobNotice]` (`nkShadowed`, `nkGateIgnored`, `nkUnknownEnv`)
- `session.updatePriv(proc(st: var T) {.gcsafe, raises: [].} = ...)` -> safely updates non-knob `priv` fields
- `session.source(key)` -> provenance label (e.g. `"orgPolicy (corp-sec)"`, `"cli (--port)"`, `"default"`)
- `session.explain()` -> formatted ledger (`Secret[T]` fields render as `<redacted>`)
- `session.deferredVal(key)` -> `Opt[KnobVal]` parked behind a closed gate
- `diff(stateA, stateB)` -> canonical knob names differing between two states

## A.5 Optional Layer 3 (`knobs/expand`, `knobs/facade`)

- `expander[T](rank, name, proc(s: KnobSession[T]): Result[Opt[KnobOverlay], string] {.gcsafe, raises: [].})`
- `resolveExpanded(panel, session, expanders, invariant = nil, validate = true, checkRequired = true, maxPasses = 8)`
- `initExpandSession(panel, session, expanders, invariant = nil, validate = true, checkRequired = true, maxPasses = 8)`
- `initTargetOverlay(TargetState, rank, name = "")` or CTFE-checked `initTargetOverlay(TargetState, panel, rankName, name = "")`
- `builder.emit(panel, key, val, overrideLevel = KnobNoticeLevel.knWarn, overrideMsg = "", mandatory = false, mandatoryMsg = "", source = "")`
- `builder.finish()` -> `KnobOverlay`
- `facadeProbe(key, overlayOrOverlays, setup = @[])`
- `verifyFacadeEffects(frontendPanel, baseFrontend, lower, probes, ignoreKeys = @[], probeMetas = @[], validateFrontend = false, checkRequired = false)`

---

[Contents](README.md) · Previous: [8. Secrets, Provenance, and Honest Limits](08-secrets-provenance-and-limits.md) · Next: [B. Compiler & Runtime Diagnostics Guide](appendix-b-diagnostics.md)
