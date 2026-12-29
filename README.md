# nim-knobs

Compile-time-checked configuration and policy panels for Nim, with optional CLI, environment, flat TOML, and flat JSON surfaces.

- **[Design rationale](docs/story.md)** — background and design overview (`./docs/open.sh story`).
- **[Book](docs/README.md)** — 8 chapters and 2 appendices with compiled executable listings (`nimble bookcheck`, `./docs/open.sh`).
- **[Architecture](ARCHITECTURE.md)** — module layers, CTFE prover, replay resolver, and wire codecs.
- **[Examples](examples/)** — standalone runnable examples (`nimble examples`).

Configuration usually breaks when multiple authorities (CLI flags, env vars, config files, presets, modes, policy baselines) override the same fields while cross-field rules live in scattered `if` branches.

`nim-knobs` splits cleanly into two layers backed by one resolution engine:

- **Layer 1 (`import knobs/core`):** pure `knobs` and `panel` DSL macros (or raw `{.knob.}` / `{.knobGroup.}` / `{.knobOptGroup.}` pragmas + `compilePanel`), open ranked precedence (`a > b > c > default`), four compile-time-checked graph laws (`==>`, `-->`, `?>`, `><` — attachable either directly on `knobs` as reusable schema-bound domain laws or on `panel`), Nim `check` invariants (`KnobInvariant[T]`), list `prepend` (on `panel`), `mandatory` locks, `Secret[T]` redaction, compile-time-checked `OverlayBuilder` (`initOverlayBuilder`/`emit`/`finish`), replaceable/retractable named overlays (`apply`, `retract`, `retractMany`), transactional `updatePriv`, structured `KnobNotice` diagnostics (`nkShadowed`, `nkGateIgnored`, `nkUnknownKey` with `rank`/`winnerRank`), CTFE `verify`, `diff`, `fieldsDiffer`, `diffOverlay`, `outranks`, and `source()`/`explain()`. Pure Layer 1 has no OS, network, wire-codec, or surface imports.
- **Layer 2 (`import knobs`):** top-level `surface Name(PanelOrKnobs):` macro projecting a `panel` or standalone `knobs` struct onto CLI flags, OS environment prefixes, flat TOML 1.0, and strict flat RFC 8259 JSON (`speaks json` / `json(keys = flexible|kebab|camel)`, `admits`, `forbids`, `requires`, `removed`, `hidden`, `defaults`, `rename`, `describe`), emitting `init<Surf>Session`, `wireMetas<Surf>`, `overlays` composition on `load<Surf>`/`parse<Surf>`, plus `loadToml`, `parseToml`, `toToml`, and `toJson` (with optional `camelKeys = true`).
- **Opt-in extensions:** `import knobs/scalars` (`Seconds` and custom scalar parser helpers), `import knobs/json` (`parseJsonFlatObject`, `peekJsonScalar`, `knobJsonObject`, `escapeJsonStr`, `toJson` for typed leaf JSON objects and multi-surface JSON dispatch), `import knobs/testing` (bounded automatic effect-coverage probing via `verifyKnobEffects` / `auditKnobEffects`), and `import knobs/net` (`IpAddress` / `Port`).

## Quick start: Layer 1 pure policy panel

A `panel` with `import knobs/core` needs zero OS, filesystem, or wire-codec imports:

```nim
import knobs/core

knobs PolicyConf:
  minWorkers  int,            "Minimum worker threads.",  default = 2
  maxWorkers  int,            "Maximum worker threads.",  default = 16
  sampleRate  float64,        "Telemetry sample rate.",   default = 0.1
  tlsRequired bool,           "Require TLS."
  mtls        bool,           "Require mutual TLS."
  ephemeral   bool,           "Run without persistence."
  dataDir     string,         "Persistent data directory."
  allowCidrs  seq[string],    "Allowed CIDR blocks."
  auditSecret Secret[string], "Audit signing key."

panel OrgPanel(org: PolicyConf):
  precedence orgPolicy > cluster > tenant > default

  laws:
    prepend {allowCidrs}
    mtls ==> tlsRequired
    ephemeral >< dataDir: "cannot combine ephemeral with data-dir"

    check org.minWorkers >= 1: "min-workers must be >= 1"
    check org.minWorkers <= org.maxWorkers: "min-workers cannot exceed max-workers"
    check org.sampleRate >= 0.0 and org.sampleRate <= 1.0: "sample-rate must be in [0, 1]"

const CorpBaseline = KnobOverlay(
  rank: OrgPanel.rank("orgPolicy"),
  name: "corp-sec",
  entries: @[
    knobEntry("tls-required", true, mandatory = true, mandatoryMsg = "corp mandates TLS"),
    knobEntry("allow-cidrs", @["10.0.0.0/8"]),
    knobEntry("min-workers", 4),
  ],
)

# Proved at compile time against every parser, rank, law, and `check` invariant:
static:
  doAssert verifyOrgPanel(CorpBaseline).isOk()

var session = initOrgPanelSession()
let tenantOv = KnobOverlay(
  rank: OrgPanel.rank("tenant"),
  name: "team-alpha",
  entries: @[
    knobEntry("min-workers", 2),
    knobEntry("allow-cidrs", @["192.168.0.0/16"]),
    knobEntry("audit-secret", "sk_live_secret"),
  ],
)

# Batch `apply([a, b])` is atomic and commutative across distinct ranks, even when
# cross-field `check` invariants span two overlays. Re-applying a named overlay
# with the same `(rank, name)` replaces it in place; `retract(rank, name)` and
# `retractMany(...)` remove overlays atomically.
doAssert session.apply([tenantOv, CorpBaseline]).isOk()
assert session.state.org.minWorkers == 4
assert session.state.org.allowCidrs == @["10.0.0.0/8", "192.168.0.0/16"]
assert session.source("min-workers") == "orgPolicy (corp-sec)"
assert session.notices[0].kind == KnobNoticeKind.nkShadowed
echo session.explain() # Secret[T] always renders as <redacted>.
```

## Multi-surface wire frontends (`surface`)

Attach one or more top-level `surface Name(Panel):` declarations (in the same module or a downstream wire module) to generate drift-free surface initializers (`init<Surf>`, `init<Surf>Session`), canonical and wire-projected metadata (`metas<Surf>`, `wireMetas<Surf>`), wire-to-overlay parsers (`parse<Surf>Overlays` / `parse<Surf>Overlay`), `--help` text (`help<Surf>`), and full loaders accepting optional extra `overlays`: CLI/env/TOML surfaces return `Result[KnobLoad[State], string]`, while JSON-only surfaces return `Result[KnobSession[State], string]` directly. JSON surfaces default to case- and dash-insensitive `flexible` matching (`api-token`, `apiToken`, `apitoken`) and can enforce exact case-sensitive contracts with `speaks json(keys = kebab)` or `speaks json(keys = camel)`.

```nim
import knobs

knobs ControlsConf:
  configFile string, "Path to flat TOML config."
  apiMode    bool,   "Enable API mode.", default = true

knobs ServiceConf:
  port      uint16,         "Listen port.", default = 8080'u16
  tls       bool,           "Enable TLS."
  tlsCert   string,         "TLS certificate path."
  tlsKey    string,         "TLS private key path."
  apiToken  Secret[string], "API bearer token.", alias = "apiToken"

panel ServicePanel(ctrl: ControlsConf, svc: ServiceConf):
  precedence cli > env > toml > json > preset > default

  laws:
    tls ?> {tlsCert, tlsKey}
    tlsCert --> tlsKey
    tlsKey --> tlsCert
    check svc.port == 0 or svc.port >= 1024: "port must be 0 or >= 1024"

surface OperatorCli(ServicePanel):
  prog "myservice"
  version "1.0.0"
  speaks cli, env("MYSERVICE", "MYSERVICE_LEGACY"), toml(via = configFile)
  admits ControlsConf, ServiceConf
  defaults apiMode = false

surface EmbeddedJson(ServicePanel):
  speaks json
  admits apiMode, ServiceConf
  forbids configFile: "$key is only for the command line"
  requires apiToken: "api-token is required for embedded JSON"
  defaults port = 0

let cliRes = loadOperatorCli()      # Result[KnobLoad[ServicePanelState], string]
let jsonSess = parseEmbeddedJson(js) # Result[KnobSession[ServicePanelState], string]
```

`KnobLoad[T]` is a type-safe case object: `klHelp` and `klVersion` carry `text: string`, while `klLoaded` wraps a live `session: KnobSession[T]`. Library code never calls `quit()`.

## Standalone single-app CLI (`surface` over a `knobs` struct)

For a single binary with zero `panel` ceremony, point `surface` directly at a `knobs` struct (backed by the same Layer 1 resolver underneath — including any schema-bound `laws:` declared directly on `knobs`, which also travel automatically across isolated `panel`s, nested `group`/`optGroup`s, and standalone `parseToml`/`loadToml`):

```nim
import knobs, knobs/[net, scalars]

knobs ServerConf:
  configFile string,         "TOML config file."
  host       IpAddress,      "Bind address.", default = static parseIpAddress("127.0.0.1")
  port       Port,           "TCP port.",     abbr = "p", default = Port(8080)
  minPeers   int,            "Min peers.",    default = 2
  maxPeers   int,            "Max peers.",    default = 50
  timeout    Seconds,        "Timeout.",      abbr = "t", default = Seconds(10)
  token      Secret[string], "API token.",    required

  check minPeers <= maxPeers: "min-peers cannot exceed max-peers"

surface ServerCli(ServerConf):
  prog "myserver"
  version "1.0.0"
  speaks cli, env("MYSERVER"), toml(via = configFile)

let loaded = loadServerCli().valueOr:
  quit(error)
if loaded.kind != KnobLoadKind.klLoaded:
  echo loaded.text
  quit(0)
echo loaded.session.state # Secret[T] fields automatically render as <redacted>.
```

Existing domain structs can stay plain Nim objects and be annotated in place with `{.knob(...).}`, `{.knobGroup(...).}`, and toggle-coupled `{.knobOptGroup(...).}` (binding a boolean flag directly onto `Opt[SubConf]`).

## Laws & compile-time proofs

Both `-->` and `><` share one unified definition of an active knob: behind a disabled gate a knob is inert; booleans are active when `true`; strings are active when non-whitespace; `Opt[T]` is active when `isSome()` with a non-empty/true inner value (`Opt.some("")` and `Opt.some(false)` are inactive); `seq[T]` is active when any element is non-empty (so `@[" "]` is inactive while `@[false]` is active); numeric/enum/non-sentinel distinct scalar knobs are active when provenanced (or explicitly seeded by a surface `defaults` rule).

| Law | Meaning | Proved at compile time (`static:`) |
| --- | --- | --- |
| `a ==> b` | Enabling `a` activates `b` (and `b`'s gate ancestors) with `a`'s rank | Both sides `bool`; acyclic alone & with `?>`; gated child cannot imply its own gate ancestor; every surface admitting `a` admits `b` (and a reachable default-true `a` must be admitted) |
| `a --> b` | Active `a` requires active `b` (any knob type; mutual pairs `tlsCert --> tlsKey; tlsKey --> tlsCert` and `parent ?> child; parent --> child` are supported) | No self-requires (`a --> a`); cannot contradict a soft gate (`child --> ancestor`); every surface admitting `a` admits `b` (and non-admitted default-active `a` requires `b` to be admitted or provably always-on) |
| `a ?> b` | `a` gates `b`; when `a` is off, `b` is validated, deferred (replayed if a later overlay opens `a`), and emits `nkGateIgnored` in `notices` for non-default ranks (except explicit `false` booleans and empty lists); closing a gate cannot suppress a `mandatory` child (except a boolean locked to `false` whose live typed value is already `false`, or inside a closed `optGroup`) | Parent is `bool`; acyclic; multiple parents on one child must form one chain; surface admitting `b` admits `a` |
| `a >< b` | `a` and `b` are mutually exclusive (respects active gates) | No self-conflict; forced-active closure over `==>`/`-->`/`?>`, required knobs, gated required children, and irrevocable or non-admitted defaults across both zero-surface and surfaced panels |
| `check expr: "msg"` | Native Nim value/range/cross-knob invariant (type-bound on `knobs` structs so selective imports, type aliases, and nested groups compose automatically) | Executed on struct, panel, and surface defaults at CTFE whenever no active `required` knob is empty; always enforced at runtime once required values are supplied |
| `prepend {k}` (on `panel`) | Composes `seq` lists across overlays in precedence order (and application order within the same rank), replacing any static struct default; `mandatory` asserts the exact final resolved list (`KnobMeta.isPrepend` exposes it) | Target knob must be a `seq`; rejected inside `knobs` `laws:` (authority policy stays on `panel`) |
| `hidden {k}` / `removed k: "msg"` (on `surface`) | Hides keys from `--help` or emits a migration error on retired keys across CLI/env/TOML/JSON | `hidden` targets are admitted; `removed` keys cannot collide with live knobs, aliases, or abbreviations |
| `verify<Panel>` | Validates constant policy/preset/mode overlays (pass `checkRequired = false` for partial overlays when a `knobs` struct has `required` knobs; `check` invariants still execute) | Runs full parser + precedence + law + `check` validation inside `static:` |

## Modules & dependencies

- **`import knobs/core`** — pure Layer 1 resolver, CTFE law prover, `knobs` and `panel` DSL macros, `OverlayBuilder` (`initOverlayBuilder`/`emit`/`finish`), `KnobSession[T]`, `KnobOverlay`, `Secret[T]`, `{.knob.}` / `{.knobGroup.}` / `{.knobOptGroup.}` pragmas, `apply`/`retract`/`retractMany`/`verify`/`diff`/`fieldsDiffer`/`explain` (no OS, network, wire-codec, or surface imports).
- **`import knobs`** — Layer 1 + Layer 2 barrel adding the `surface` macro (`cli`, `env`, `toml`, `json`, `json(keys = flexible|kebab|camel)`), `KnobLoad[T]`, `loadToml`, `parseToml`, `toToml`, and `toJson`.
- **`import knobs/scalars`** — Layer 1 opt-in `Seconds` duration type, `Secret[T]`, `KnobScalar` constructors (including `knobJsonObject`), and strict primitive/enum/duration parsers for custom `parseKnobScalar` hooks.
- **`import knobs/json`** — opt-in OS-free strict RFC 8259 flat JSON toolkit (`parseJsonFlatObject`, `peekJsonScalar`, `escapeJsonStr`, `toJson`, `FlatJsonKind`, `FlatJsonEntry`, `knobJsonObject`, `kebabToCamel`) for custom leaf-object parsers and multi-surface JSON dispatch.
- **`import knobs/testing`** — Layer 1 opt-in testing helpers (`fieldsDiffer`, `knobSamples`, `KnobEffectReport`, `auditKnobEffects`, `verifyKnobEffects`) that empirically probe whether every non-ignored knob affects a lowered target config (supply `setupOverlays`/`sampleOverrides` for custom or constrained domains).
- **`import knobs/net`** — optional `IpAddress` and `Port` parsers (`std/net` is isolated here and never imported by `knobs/core` or `knobs`).

See [Appendix A: Reference](docs/appendix-a-reference.md) for the full exported symbol index.

**Dependencies:** Nim `>= 2.2.4` and `results >= 0.5.1` only. Zero `std/json`, `std/parsejson`, `std/net` (in core), `confutils`, or `-d:nimOldCaseObjects`.

## Boundaries (by design)

- **Strictly flat wire schemas with opt-in typed leaf JSON objects:** TOML 1.0 flat key-value pairs (`string`, `bool`, decimal/hex/oct/bin `int`/`uint64`, finite `float`, flat arrays; rejects `[tables]`, dotted keys, `inf`/`nan`, dates) and strict RFC 8259 streaming flat JSON objects (full `uint64` range, finite floats, flat arrays; top-level arrays reject nested arrays and `null` elements, and duplicate keys are rejected everywhere). Built-in scalar parsers reject `{...}` values with `"nested JSON objects are not supported"`, while custom `parseKnobScalar` hooks can explicitly decode validated `ksJsonObject` leaf payloads (bounded RFC 8259 JSON up to depth 32, including object arrays) via `knobs/json` and serialize them back through `toJson`. `toJson(session)` and `toToml(session)` project strictly admitted surface keys (redacting `Secret[T]` as `"<redacted>"`, which `Secret[T]` parsers reject on reload). On JSON surfaces, `"forbiddenKey": null` is ignored as absent for FFI convenience while `"removedKey": null` still triggers its tombstone error.
- **Hierarchical precedence:** ranks are strictly ordered (`a > b > c > default`) with `mandatory` postcondition locks and rank-ordered list `prepend`; there is no peer-merge CRDT lattice.
- **Focused CLI grammar:** no subcommands, shell completions, positional arguments, `--` end-of-options terminator, or glued short option values like `-p9000` (use `-p 9000`, `-p=9000`, or `--port=9000`).

## Running tests & building docs

```sh
nimble test       # all 14 test suites on both --mm:orc and --mm:refc
nimble examples   # compile and run all 4 standalone examples
nimble lint       # verify formatting with nph --check
nimble bookcheck  # verify every book listing and compiler-error block
nimble html       # build static HTML docs and story.html in build/book-html/
./docs/open.sh story
```

`nimble test` compiles and runs every `tests/test_*.nim` suite under both `--mm:orc --threads:on --warning:UnusedImport:on --warningAsError:UnusedImport:on` and `--mm:refc --threads:on --warning:UnusedImport:on --warningAsError:UnusedImport:on`. To verify in an isolated environment without Nimble search paths:

```sh
for f in tests/test_*.nim; do
  nim c -r --skipParentCfg --noNimblePath --path:. --path:/path/to/results --mm:orc --threads:on --warning:UnusedImport:on --warningAsError:UnusedImport:on "$f"
done
```
