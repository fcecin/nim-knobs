**Part III. Multi-Surface Architecture & Wire Codecs**

*Projecting one panel across CLI, Env, TOML, and JSON without shadow structs.*

# 6. Surfaces, Defaults Sync, and Wire Overlays

Real services rarely have a single front door. The same core node often ships as both a CLI daemon (speaking flags, legacy environment prefixes, and a flat TOML file) and an embedded C/FFI library initialized from a single flat JSON string.

Copying fields into two separate structs creates competing defaults and O(N) mirroring edits whenever a new setting is added. A **`surface`** projects a checked subset of a `panel` onto one wire doorway without duplicating the underlying domain types.

## 6.1 Multiple surfaces, `removed` tombstones, and named wire overlays

In `surfaces_and_router.nim`, one `NodePanel` serves three doors:

- **`OperatorCli`**: speaks `cli`, `env("MYNODE")`, and `toml(via = configFile)`, admitting both `knobs` structs.
- **`RelayJson`**: speaks flat `json`, forbids `configFile`, and defaults `relayMode = true, port = 9000`.
- **`LightJson`**: speaks flat `json`, omits and forbids `maxPeers`, and defaults `relayMode = false, port = 0` (ephemeral OS port).
- **`removed legacyKey`**: reserves a retired key at compile time (forbidding collisions with live knobs, aliases, or abbreviations) and returns a clear migration error across every surface.

<!-- listing: code/ch06/surfaces_and_router.nim -->
```nim
# ch06/surfaces_and_router.nim
import knobs

knobs ControlConf:
  configFile string, "Path to flat TOML config."
  relayMode  bool,   "Run in full relay mode.", default = true

knobs NodeConf:
  port     uint16,         "Listen port.", default = 8080'u16
  maxPeers int,            "Maximum peers.", default = 50
  apiToken Secret[string], "API bearer token."

panel NodePanel(ctrl: ControlConf, node: NodeConf):
  precedence cli > env > toml > json > default

  laws:
    removed legacyKey: "legacy-key was removed; use api-token"
    check node.port == 0 or node.port >= 1024: "port must be 0 or >= 1024"

  surface OperatorCli:
    prog "mynode"
    version "2.0.0"
    speaks cli, env("MYNODE"), toml(via = configFile)
    admits ControlConf, NodeConf

  surface RelayJson:
    speaks json
    admits relayMode, NodeConf
    forbids configFile: "$key is CLI-only"
    defaults relayMode = true, port = 9000

  surface LightJson:
    speaks json
    admits relayMode, port, apiToken
    forbids maxPeers: "light mode manages peer count automatically"
    defaults relayMode = false, port = 0

let cliRes = loadOperatorCli(args = @["--port=9090"], readEnv = false).valueOr:
  quit(error)
echo "CLI port:        ", cliRes.session.state.node.port

let relayRes = parseRelayJson("""{"relay-mode": true}""").valueOr:
  quit(error)
echo "RelayJson port:  ", relayRes.session.state.node.port

let lightRes = parseLightJson("""{"relay-mode": false}""").valueOr:
  quit(error)
echo "LightJson port:  ", lightRes.session.state.node.port

let badLight = parseLightJson("""{"relay-mode": false, "max-peers": 10}""")
echo "LightJson err:   ", badLight.error()

let badRemoved = parseRelayJson("""{"relay-mode": true, "legacy-key": "old"}""")
echo "Tombstone err:   ", badRemoved.error()
```

Run it:

<!-- output: code/ch06/surfaces_and_router.nim -->
```
CLI port:        9090
RelayJson port:  9000
LightJson port:  0
LightJson err:   light mode manages peer count automatically
Tombstone err:   legacy-key was removed; use api-token
```

At compile time, `panel` verified every surface's compiled defaults (`8080`, `9000`, and `0`) against `check node.port == 0 or node.port >= 1024` via Layer 1 `initSession`, synced every surface's displayed defaults automatically, and generated `loadOperatorCli`, `parseOperatorCliOverlays`, `helpOperatorCli`, `parseRelayJson`, `parseRelayJsonOverlay`, `parseLightJson`, `parseLightJsonOverlay`, `initRelayJson`, and `initLightJson`.

Every loader returns `Result[KnobLoad[NodePanelState], string]`: `KnobLoad` is a case object whose `klLoaded` branch holds a live `session: KnobSession[NodePanelState]`, while `klHelp` and `klVersion` carry `text: string`. Callers that want live file reloads or custom composition can call `parseOperatorCliOverlays(...)` or `parseRelayJsonOverlay(jsonStr)` directly to obtain named `KnobOverlay`s (`"cli"`, `"env"`, `"toml"`, `"json"`) and apply or retract them on any existing `KnobSession`.

## 6.2 Compile-time proof: surfaces cannot expose orphaned gated knobs

A common drift bug in multi-surface binaries is exposing a child option (`tls-cert`) on a JSON surface while forgetting to expose its enabling switch (`tls`), leaving callers able to set a key that can never activate.

<!-- listing: code/ch06/surface_gate_fails.nim -->
```nim
# ch06/surface_gate_fails.nim
import knobs

knobs TlsConf:
  tls     bool,   "Enable TLS."
  tlsCert string, "TLS certificate path."

panel BrokenSurfacePanel(t: TlsConf):
  precedence json > default

  laws:
    tls ?> tlsCert

  surface MissingGateJson:
    speaks json
    admits tlsCert
```

The CTFE prover rejects the surface before compilation finishes:

<!-- error: code/ch06/surface_gate_fails.nim -->
```
fatal.nim(53, 5) Error: unhandled exception: knobs/internal/surface.nim(362, 7) `em.parent in admittedSet` surface 'MissingGateJson' admits 'tls-cert' without gate parent 'tls' [AssertionDefect]
```

The same admission-closure rule applies to `a --> b`: any surface admitting `a` must also admit `b`.

## 6.3 Surface decoupling (`rename`, `describe`) and optional Layer 3 (`knobs/expand`, `knobs/facade`)

A Layer 2 `surface` stays a **1:1 projection** over panel knobs (`admits`, `forbids`, `requires`, `defaults`), plus two compile-time-checked decoupling clauses:

- **`rename knob as "wire-name"`:** decouples external wire keys across surfaces (so a CLI can rename `--tcp-port` to `--listen-port` without affecting an embedded JSON contract). All collisions across CLI, env, TOML, JSON, `forbids`, and `removed` tombstones are rejected at CTFE.
- **`describe knob: "audience help"`:** overrides per-surface help and metadata strings so CLI `--help` and library option catalogs speak to their own audiences.

When a service needs **derived overlays** (expanding a `preset` or `mode` knob into a ranked overlay inside the session lifecycle) or **1-to-N semantic translation** (lowering a high-level mobile SDK UX struct into multiple kernel knobs without inheriting from another frontend), import the optional Layer 3 modules—`knobs/expand` and `knobs/facade` (both pure Layer 1 consumers with zero `std/os` or wire imports):

<!-- listing: code/ch06/layer3_expand_and_facade.nim -->
```nim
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
```

Run it:

<!-- output: code/ch06/layer3_expand_and_facade.nim -->
```
CLI tcp-port: 61000 [cli (--listen-port)]
CLI relay:    false [preset (preset-expand)]
SDK relay:    false, max-peers: 8
```

`ExpandSession` re-runs registered expanders in panel precedence order until a fixed point on every `apply` and `retract`, rolling back atomically on error or non-convergence. `TargetOverlayBuilder.emit(EnginePanel, key, val)` checks target knob existence and type compatibility at compile time, and `verifyFacadeEffects` checks that every non-ignored frontend knob changes the lowered target state.

---

[Contents](README.md) · Previous: [5. Gates, Deferred Replay, `prepend`, and `mandatory` Locks](05-gates-prepend-locks.md) · Next: [7. Pure Layer 1 (`knobs/core`), Custom Scalars, and Domain Structs](07-pure-core-and-extensions.md)
