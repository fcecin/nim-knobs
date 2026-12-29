**Part III. Multi-Surface Architecture & Wire Codecs**

*Projecting one panel across CLI, Env, TOML, and JSON without shadow structs.*

# 6. Surfaces, Defaults Sync, and Wire Overlays

Real services rarely have a single front door. The same core node often ships as both a CLI daemon (speaking flags, legacy environment prefixes, and a flat TOML file) and an embedded C/FFI library initialized from a single flat JSON string.

Copying fields into two separate structs creates competing defaults and O(N) mirroring edits whenever a new setting is added. A top-level Layer 2 **`surface`** (`surface Name(Panel):` or `surface Name(KnobsStruct):`) projects a checked subset of a `panel` onto one wire doorway without duplicating the underlying domain types—and without forcing wire codecs or `std/os` into the Layer 1 module where the `panel` lives.

## 6.1 Multiple surfaces, `removed` tombstones, `rename`/`describe`, and named wire overlays

In `surfaces_and_overlays.nim`, one `NodePanel` serves three doors:

- **`OperatorCli`**: speaks `cli`, `env("MYNODE")`, and `toml(via = configFile)`, admits both `knobs` structs, renames `port` to `--listen-port` (`MYNODE_LISTEN_PORT`), and attaches operator-specific `--help` text via `describe`.
- **`RelayJson`**: speaks flat `json`, forbids `configFile`, and defaults `relayMode = true, port = 9000`.
- **`LightJson`**: speaks flat `json`, omits and forbids `maxPeers`, and defaults `relayMode = false, port = 0` (ephemeral OS port).
- **`removed legacyKey`**: declared per surface so retired wire keys return a clear migration error (rejected at compile time if they collide with live knobs, aliases, or abbreviations) while keeping wire deprecation concerns out of Layer 1 panels.

<!-- listing: code/ch06/surfaces_and_overlays.nim -->
```nim
# ch06/surfaces_and_overlays.nim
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
    check node.port == 0 or node.port >= 1024: "port must be 0 or >= 1024"

surface OperatorCli(NodePanel):
  prog "mynode"
  version "2.0.0"
  speaks cli, env("MYNODE"), toml(via = configFile)
  admits ControlConf, NodeConf
  removed legacyKey: "legacy-key was removed; use api-token"
  rename port as "listen-port"
  describe port: "Static TCP listen port for node operators."

surface RelayJson(NodePanel):
  speaks json
  admits relayMode, NodeConf
  removed legacyKey: "legacy-key was removed; use api-token"
  forbids configFile: "$key is CLI-only"
  defaults relayMode = true, port = 9000

surface LightJson(NodePanel):
  speaks json
  admits relayMode, port, apiToken
  removed legacyKey: "legacy-key was removed; use api-token"
  forbids maxPeers: "light mode manages peer count automatically"
  defaults relayMode = false, port = 0

let cliRes = loadOperatorCli(args = @["--listen-port=9090"], readEnv = false).valueOr:
  quit(error)
echo "CLI port:        ", cliRes.session.state.node.port, " [", cliRes.session.source("port"), "]"

let relaySess = parseRelayJson("""{"relay-mode": true}""").valueOr:
  quit(error)
echo "RelayJson port:  ", relaySess.state.node.port

let lightSess = parseLightJson("""{"relay-mode": false}""").valueOr:
  quit(error)
echo "LightJson port:  ", lightSess.state.node.port

let badLight = parseLightJson("""{"relay-mode": false, "max-peers": 10}""")
echo "LightJson err:   ", badLight.error()

let badRemoved = parseRelayJson("""{"relay-mode": true, "legacy-key": "old"}""")
echo "Tombstone err:   ", badRemoved.error()
```

Run it:

<!-- output: code/ch06/surfaces_and_overlays.nim -->
```
CLI port:        9090 [cli (--listen-port)]
RelayJson port:  9000
LightJson port:  0
LightJson err:   light mode manages peer count automatically
Tombstone err:   legacy-key was removed; use api-token
```

At compile time, each `surface` verifies its compiled defaults (`8080`, `9000`, and `0`) against `check node.port == 0 or node.port >= 1024` via Layer 1 `initSession` (whenever no active `required` knob is empty), proves `rename` collision freedom across CLI/env/TOML/JSON/`forbids`/`removed`, syncs displayed defaults automatically, and generates:

- **CLI / env / TOML surfaces:** `load<Surf>(..., overlays = [])` returning `Result[KnobLoad[State], string]` (where `klLoaded` wraps `session: KnobSession[State]` and `klHelp`/`klVersion` carry `text: string`), `parse<Surf>Overlays(...)`, `help<Surf>()` (when `cli` is spoken), `init<Surf>()`, `init<Surf>Session(...)`, `metas<Surf>()`, and `wireMetas<Surf>()`. Caller `overlays` also participate in rank-ordered `toml(via = ...)` path selection.
- **JSON-only surfaces:** `parse<Surf>(jsonStr, validate = true, overlays = [])` returning `Result[KnobSession[State], string]` directly (zero dead `klHelp`/`klVersion` branches), `parse<Surf>Overlay(jsonStr, rank = krJson, name = "json")`, `init<Surf>()`, `init<Surf>Session(...)`, `metas<Surf>()`, and `wireMetas<Surf>()`. Pass `speaks json(keys = kebab)` or `speaks json(keys = camel)` to enforce strict case-sensitive JSON key spelling instead of the default `flexible` matching.

Callers that want live file reloads or custom composition can call `parseOperatorCliOverlays(...)` or `parseRelayJsonOverlay(jsonStr, rank = ..., name = ...)` directly to obtain named `KnobOverlay`s and apply or retract them on any existing `KnobSession`. Passing a caller overlay whose `(rank, name)` collides with a loader's reserved wire overlay (such as `(krJson, "json")` in `parse<Surf>`) returns an explicit error instead of silently overwriting it. On renamed surfaces, runtime diagnostics (`-->`, `><`, `mandatory`, `required`, `nkGateIgnored`, and `explain()`) translate canonical knob names into that surface's wire names automatically.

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

surface MissingGateJson(BrokenSurfacePanel):
  speaks json
  admits tlsCert
```

The CTFE prover rejects the surface before compilation finishes:

<!-- error: code/ch06/surface_gate_fails.nim -->
```
fatal.nim(53, 5) Error: unhandled exception: knobs/internal/surface.nim(596, 7) `em.parent in admittedSet` surface 'MissingGateJson' admits 'tls-cert' without gate parent 'tls' [AssertionDefect]
```

The same admission-closure rule applies to `a ==> b` and `a --> b`: any surface admitting `a` must also admit `b` (and if `a` in `a --> b` is non-admitted but default-active, `b` must be admitted or provably always-on with no mutable admitted gate ancestor).

## 6.3 Surface decoupling (`rename`, `describe`) and flat snapshots (`toToml`, `toJson`)

A Layer 2 `surface` stays a strict **1:1 projection** over panel knobs (`admits`, `forbids`, `requires`, `removed`, `hidden`, `defaults`, `rename`, `describe`):

- **`rename knob as "wire-name"`:** decouples external wire keys across surfaces (so a CLI can rename `--port` to `--listen-port` without affecting an embedded JSON contract). All collisions across CLI, env, TOML, JSON, `forbids`, and `removed` tombstones are rejected at CTFE.
- **`describe knob: "audience help"`:** overrides per-surface help and metadata strings so CLI `--help` and library option catalogs speak to their own audiences.
- **`toToml(state)` and `toJson(state, camelKeys = false)`:** serialize any `knobs` struct or `panel` state back into flat TOML 1.0 or flat RFC 8259 JSON for snapshots and diagnostics, formatting `Secret[T]` values as `"<redacted>"` automatically (and rejecting `"<redacted>"` if fed back to a `Secret[T]` parser). On surface sessions, both project strictly admitted surface keys: `toJson(session)` projects camelCase automatically on every `speaks json(keys = camel)` surface (JSON-only or mixed, regardless of entry point), while `toToml(session)` always emits kebab-case wire keys.
- **Typed leaf JSON objects & multi-surface JSON dispatch (`import knobs/json`):** `parseJsonFlatObject`, `peekJsonScalar`, `escapeJsonStr`, and `knobJsonObject` let custom `parseKnobScalar` hooks decode and safely format structured leaf objects (and arrays of leaf objects) on flat keys—while built-in scalar types still reject nested objects—and let FFI dispatchers peek a discriminator key across independent surfaces with zero `std/os` or `std/json`.

When a higher-level product needs 1-to-N lowering (for instance, mapping a mobile `batteryProfile` enum into several kernel knobs), write a plain Nim proc that builds a Layer 1 `KnobOverlay` using `initOverlayBuilder` and `emit` (Chapter 7), which checks every target knob key, rank, type, and `Secret[T]` boundary at compile time without any separate framework layer.

---

[Contents](README.md) · Previous: [5. Gates, Deferred Replay, `prepend`, and `mandatory` Locks](05-gates-prepend-locks.md) · Next: [7. Pure Layer 1 (`knobs/core`), Custom Scalars, and Domain Structs](07-pure-core-and-extensions.md)
