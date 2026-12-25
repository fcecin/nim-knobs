# 7. Pure Layer 1 (`knobs/core`), Custom Scalars, and Domain Structs

You do not need the `knobs` or `panel` macros—or any OS, filesystem, network, or wire-codec imports—to use the resolver and compile-time law prover.

- **`import knobs/core`** exposes Layer 1 directly: `compilePanel`, `PanelSpec`, `KnobSession`, `Secret[T]`, `initSession`, `apply`, `retract`, `verify`, `diff`, `outranks`, `source`, `explain`, and the struct pragmas `{.knob.}`, `{.knobGroup.}`, and `{.knobOptGroup.}`. It imports zero `std/os`, zero `std/net`, zero wire codecs, and zero surface types.
- **`import knobs/scalars`** exposes `Seconds` and custom parser helpers (`KnobScalar`, `expectStringScalar`, `parseSignedValue`, `parseUnsignedValue`, `parseFloatValue`, `parseBoolValue`, `parseDurationSeconds`, `parseEnumIgnoreCase`) so any user-defined Nim type can plug cleanly into every wire format and overlay.

## 7.1 Annotating existing structs, `{.knobOptGroup.}`, and custom `parseKnobScalar`

Existing domain structs stay plain Nim objects:

- `{.knob("desc").}` exposes a field as a knob without changing its Nim type.
- `{.knobGroup(prefix = "...").}` flattens a nested sub-struct into kebab-case keys.
- `{.knobOptGroup(prefix = "metrics", toggle = "metrics", desc = "...").}` binds a boolean toggle directly onto an `Opt[SubConf]` field: while `metrics` is off, `app.metrics` stays `Opt.none(MetricsSub)` and `metrics-port` is gated; turning `metrics` on constructs `Opt.some(MetricsSub(...))` and replays any deferred child values.
- Defining `parseKnobScalar*(T: type Percent, s: KnobScalar): Result[Percent, string]` teaches both Layer 1 overlays and all Layer 2 wire surfaces how to parse `Percent`.

<!-- listing: code/ch07/pure_core_and_scalars.nim -->
```nim
# ch07/pure_core_and_scalars.nim
import std/strutils
import knobs/core, knobs/scalars

type
  Percent = distinct int

func `$`(p: Percent): string =
  $int(p) & "%"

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

let ov = KnobOverlay(
  rank: CorePanel.rank("policy"),
  name: "canary",
  entries: @[
    knobEntry("sample-rate", "75%"),
    knobEntry("metrics", true),
    knobEntry("metrics-port", 9200),
  ],
)
doAssert CorePanel.apply(session, ov).isOk()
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

Notice the one API difference between raw Layer 1 (`knobs/core`) and Layer 2 (`panel` macro): Layer 1 calls `initSession(CorePanel, CoreState())` and `CorePanel.apply(session, ov)` explicitly, whereas the `panel` macro generates bound convenience helpers `initOrgPanelSession()` and `session.apply(ov)`.

---

[Contents](README.md) · Previous: [6. Surfaces, Defaults Sync, and Wire Overlays](06-surfaces-and-routers.md) · Next: [8. Secrets, Provenance, and Honest Limits](08-secrets-provenance-and-limits.md)
