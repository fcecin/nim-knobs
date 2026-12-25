# ch06/layer3_expand_and_facade.nim
import knobs, knobs/expand, knobs/facade

type BatteryProfile = enum
  bpBalanced = "balanced"
  bpLowPower = "low-power"

knobs EngineConf:
  preset   string, "Deployment preset."
  tcpPort  uint16, "TCP port.",     default = 60000'u16
  relay    bool,   "Enable relay.", default = true
  maxPeers int,    "Max peers.",    default = 50

panel EnginePanel(eng: EngineConf):
  precedence cli > json > preset > default

  surface OperatorCli:
    prog "engine"
    speaks cli
    admits EngineConf
    rename tcpPort as "listen-port"
    describe tcpPort: "Operator TCP listen port."

knobs MobileUxConf:
  batteryProfile BatteryProfile, "Power profile.", default = bpBalanced

panel MobileUxPanel(ux: MobileUxConf):
  precedence json > default
  surface MobileJson:
    speaks json
    admits MobileUxConf

const PresetRank = EnginePanel.rank("preset")
let presetExp = expander[EnginePanelState](
  PresetRank,
  "preset-expand",
  proc(s: KnobSession[EnginePanelState]): Result[Opt[KnobOverlay], string] {.
      gcsafe, raises: []
  .} =
    if s.state.eng.preset == "edge":
      var b = initTargetOverlay(EnginePanelState, PresetRank, "preset-expand")
      b.emit(EnginePanel, "relay", false)
      b.emit(EnginePanel, "max-peers", 12)
      return ok(Opt.some(b.finish()))
    ok(Opt.none(KnobOverlay)),
)

# 1. Surface rename decouples CLI flag name from core panel knob name.
let cli = loadOperatorCli(@["--listen-port=61000", "--preset=edge"], readEnv = false).get()
var es = initExpandSession(EnginePanel, cli.session, [presetExp]).get()
echo "CLI tcp-port: ", es.state.eng.tcpPort, " [", es.source("tcp-port"), "]"
echo "CLI relay:    ", es.state.eng.relay, " [", es.source("relay"), "]"

# 2. Optional Layer 3 facade lowers high-level UX knobs with compile-time target checks.
proc lowerMobile(
    uxSess: KnobSession[MobileUxPanelState]
): Result[EnginePanelState, string] {.gcsafe, raises: [].} =
  var b = initTargetOverlay(EnginePanelState, krJson, "mobile-sdk")
  if uxSess.state.ux.batteryProfile == bpLowPower:
    b.emit(EnginePanel, "relay", false, source = "battery-profile=low-power")
    b.emit(EnginePanel, "max-peers", 8, source = "battery-profile=low-power")
  var target = initEnginePanelSession()
  ?target.apply(b.finish())
  ok(target.state)

let mob = parseMobileJson("""{"battery-profile": "low-power"}""").get()
let lowered = lowerMobile(mob.session).get()
echo "SDK relay:    ", lowered.eng.relay, ", max-peers: ", lowered.eng.maxPeers
