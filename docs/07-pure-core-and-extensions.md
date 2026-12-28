# 7. Pure Layer 1 (`knobs/core`), Custom Scalars, and Domain Structs

Layer 1 (`import knobs/core`) has zero `std/os`, zero `std/net`, zero wire codecs, and zero surface types. It includes both the declarative `knobs`/`panel` macros and the low-level pragma API (`{.knob.}`, `{.knobGroup.}`, `{.knobOptGroup.}`, `compilePanel`), plus the compile-time-checked `OverlayBuilder` (`initOverlayBuilder`, `emit`, `finish`).

- **`import knobs/core`** exposes Layer 1 directly: `knobs`, `panel`, `compilePanel`, `PanelSpec`, `KnobSession`, `Secret[T]`, `OverlayBuilder`, `initOverlayBuilder`, `emit`, `finish`, `initSession`, `apply`, `retract`, `retractMany`, `verify`, `diff`, `fieldsDiffer`, `diffOverlay`, `outranks`, `source`, `explain`, transactional `updatePriv`, and the struct pragmas `{.knob.}`, `{.knobGroup.}`, and `{.knobOptGroup.}`.
- **`import knobs/scalars`** is also pure Layer 1 (zero `std/os`, zero `std/net`, zero wire codecs). It exposes `Seconds` and custom parser helpers (`KnobScalar`, `knobJsonObject`, `expectStringScalar`, `parseSignedValue`, `parseUnsignedValue`, `parseFloatValue`, `parseBoolValue`, `parseDurationSeconds`, `parseEnumIgnoreCase`, `toKnobScalar`, `toKnobVal`) so any user-defined Nim type plugs cleanly into overlays and every Layer 2 wire format.
- **`import knobs/json`** is an opt-in, OS-free, `std/json`-free helper module (`parseJsonFlatObject`, `peekJsonScalar`, `escapeJsonStr`, `toJson`, `FlatJsonKind`, `FlatJsonEntry`, `knobJsonObject`, `kebabToCamel`) letting custom `parseKnobScalar` hooks decode and safely encode typed leaf JSON objects (and arrays of them) and letting FFI hosts peek a JSON discriminator key across independent surfaces.
- **`import knobs/testing`** is a pure Layer 1 opt-in testing module (`fieldsDiffer`, `knobSamples`, `KnobEffectReport`, `auditKnobEffects`, `verifyKnobEffects`) that empirically probes whether every non-ignored knob in canonical `metas` (pass `metas<Surf>()`, not `wireMetas<Surf>()`) changes a lowered target config across valid baseline sessions, opening non-conflicting bool gate prerequisite sets atomically and checking baseline stability (supply `setupOverlays`/`sampleOverrides` for custom or tightly constrained domains).

## 7.1 Annotating existing structs, `{.knobOptGroup.}`, custom `parseKnobScalar`, and `OverlayBuilder`

Existing domain structs stay plain Nim objects:

- `{.knob("desc").}` exposes a field as a knob without changing its Nim type.
- `{.knobGroup(prefix = "...").}` flattens a nested sub-struct into kebab-case keys.
- `{.knobOptGroup(prefix = "metrics", toggle = "metrics", desc = "...").}` binds a boolean toggle directly onto an `Opt[SubConf]` field: while `metrics` is off, `app.metrics` stays `Opt.none(MetricsSub)` and `metrics-port` is gated; turning `metrics` on constructs `Opt.some(MetricsSub(...))` and replays any deferred child values.
- Defining `parseKnobScalar*(T: type Percent, s: KnobScalar): Result[Percent, string]` and `toKnobScalar*(p: Percent): KnobScalar` teaches Layer 1 overlays, `OverlayBuilder`, and all Layer 2 wire codecs (`parseToml`, `toToml`, `toJson`, CLI, JSON) how to parse and serialize `Percent`.
- `initOverlayBuilder(CoreState, CorePanel, "policy", name = "canary")` proves at compile time that `"policy"` exists in `CorePanel.precedence`, and each `b.emit(key, val)` proves at compile time that `key` exists on `CoreState`, that `val` matches the target field's type, and that `Secret[T]` values are never downgraded into non-`Secret` fields.

<!-- listing: code/ch07/pure_core_and_scalars.nim -->
```nim
# ch07/pure_core_and_scalars.nim
import std/strutils
import knobs/core, knobs/scalars

type
  Percent = distinct int

func `$`(p: Percent): string =
  $int(p) & "%"

func toKnobScalar*(p: Percent): KnobScalar =
  knobStr($p)

func parseKnobScalar*(T: type Percent, s: KnobScalar): Result[Percent, string] =
  let raw = (?expectStringScalar(s)).strip()
  let trimmed = if raw.endsWith("%"): raw[0 .. ^2] else: raw
  let n = ?parseSignedValue[int](trimmed)
  if n < 0 or n > 100:
    return err("percent must be between 0 and 100")
  ok(Percent(n))

type
  MetricsSub = object
    port {.knob("Metrics listen port.").}: uint16 = 9100'u16

  AppDomain = object
    sampleRate {.knob("Sampling percentage.").}: Percent = Percent(25)
    metrics {.knobOptGroup(
      prefix = "metrics",
      toggle = "metrics",
      desc = "Enable metrics exporter.",
    ).}: Opt[MetricsSub]

  CoreState = object
    app {.knobGroup.}: AppDomain

const CorePanel = compilePanel(
  PanelSpec(precedence: @["policy", "local", "default"]),
  [("app", "AppDomain", schemaMetas(AppDomain()))],
)

var session = initSession(CorePanel, CoreState()).valueOr:
  quit(error)

var b = initOverlayBuilder(CoreState, CorePanel, "policy", name = "canary")
b.emit("sample-rate", Percent(75))
b.emit("metrics", true)
b.emit("metrics-port", 9200)

doAssert CorePanel.apply(session, b.finish()).isOk()
echo "sample-rate:  ", session.state.app.sampleRate
echo "metrics on:   ", session.state.app.metrics.isSome()
echo "metrics port: ", session.state.app.metrics.get().port
```

Run it:

<!-- output: code/ch07/pure_core_and_scalars.nim -->
```
sample-rate:  75%
metrics on:   true
metrics port: 9200
```

Notice the one API difference between raw `compilePanel` and the `panel` macro (both in `knobs/core`): raw `compilePanel` calls `initSession(CorePanel, CoreState())` explicitly (while `session.apply`, `session.retract`, and `session.retractMany` work identically on every session, and `surface Name(CorePanel, CoreState):` attaches Layer 2 surfaces directly), whereas the `panel` macro also generates `initOrgPanelSession()` and `verifyOrgPanel(...)`.

---

[Contents](README.md) · Previous: [6. Surfaces, Defaults Sync, and Wire Overlays](06-surfaces-and-wire-overlays.md) · Next: [8. Secrets, Provenance, and Honest Limits](08-secrets-provenance-and-limits.md)
