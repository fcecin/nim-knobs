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
