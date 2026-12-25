# nim-knobs

Compile-time-checked configuration and policy panels for Nim, with optional CLI, environment, flat TOML, and JSON surfaces.

- **[Design rationale](docs/story.md)** — background and design overview (`./docs/open.sh story`).
- **[Book](docs/README.md)** — 8 chapters and 2 appendices with compiled executable listings (`nimble bookcheck`, `./docs/open.sh`).
- **[Architecture](ARCHITECTURE.md)** — module layers, CTFE prover, replay resolver, and wire codecs.
- **[Examples](examples/)** — standalone runnable examples (`nimble examples`).

Configuration usually breaks when multiple sources (CLI flags, env vars, config files, presets, modes, policy baselines) override the same fields while cross-field rules live in scattered `if` branches.

`nim-knobs` splits into two core layers plus an optional Layer 3, backed by one resolution engine:

- **Layer 1 (`import knobs/core`, `KnobSession[T]`):** open ranked precedence (`a > b > c > default`), four compile-time-checked graph laws (`==>`, `-->`, `?>`, `><`), Nim `check` invariants (`KnobInvariant[T]`), list `prepend`, `mandatory` locks, `Secret[T]` redaction, replaceable/retractable named overlays (`apply`, `retract`, `retractMany`), structured `KnobNotice` diagnostics (`nkShadowed`, `nkGateIgnored`, `nkUnknownEnv`), CTFE `verify`, `diff`, `diffOverlay`, `outranks`, and `source()`/`explain()`. Imports zero `std/os`, `std/net`, wire codecs, or surface types.
- **Layer 2 (`import knobs`, `knobs`, `panel`, `surface`, `loadToml`, `parseToml`):** declarative `knobs` and `panel` macros plus wire surfaces (`admits`, `forbids`, `requires`, `defaults`, `rename`, `describe`) that parse CLI flags, env vars, flat TOML 1.0, and streaming JSON into named `KnobOverlay`s (`"cli"`, `"env"`, `"toml"`, `"json"`) fed into Layer 1.
- **Layer 3 (`import knobs/expand`, `import knobs/facade`):** optional pure Layer 1 consumers providing precedence-ordered fixed-point derived overlays (`KnobExpander`, `resolveExpanded`, `ExpandSession`), compile-time key/type-checked target `emit`, and per-knob effect coverage (`verifyFacadeEffects`).

## Quick start: Layer 1 pure policy panel

A `panel` with no wire surfaces resolves ranked overlays over plain typed Nim structs:

```nim
import knobs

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
    knobEntry("min-workers", 2, overrideMsg = "raised by orgPolicy"),
    knobEntry("allow-cidrs", @["192.168.0.0/16"]),
    knobEntry("audit-secret", "sk_live_secret"),
  ],
)

# Batch `apply([a, b])` is atomic and commutative across distinct ranks, even when
# cross-field `check` invariants span two overlays. Re-applying a named overlay
# with the same `(rank, name)` replaces it in place; `retract(rank, name)` removes it.
doAssert session.apply([tenantOv, CorpBaseline]).isOk()
assert session.state.org.minWorkers == 4
assert session.state.org.allowCidrs == @["10.0.0.0/8", "192.168.0.0/16"]
assert session.source("min-workers") == "orgPolicy (corp-sec)"
echo session.explain() # Secret[T] always renders as <redacted>.
```

## Multi-surface wire frontends (`surface`)

Attach one or more `surface` blocks to the same `panel` to generate drift-free surface initializers (`init<Surf>`), wire-to-overlay parsers (`parse<Surf>Overlays` / `parse<Surf>Overlay`), full loaders (`load<Surf>` / `parse<Surf>` returning `Result[KnobLoad[State], string]`), and `--help` text. Surfaces can also tailor audience wire names with `rename knob as "wire-name"` (collision-proved across CLI/env/TOML/JSON/`forbids`/`removed` at CTFE) and per-surface help text with `describe knob: "audience help"`. JSON surfaces also forward nested JSON objects and arrays of objects as `KnobScalarKind.ksJsonObject` so custom `parseKnobScalar` hooks can accept structured JSON alongside legacy CLI strings (using `parseJsonFlatObject` from `knobs/scalars`, with zero `std/json`), while standard scalar knobs reject objects with exact type errors.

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
  apiToken  Secret[string], "API bearer token."

panel ServicePanel(ctrl: ControlsConf, svc: ServiceConf):
  precedence cli > env > toml > json > preset > default

  laws:
    tls ?> {tlsCert, tlsKey}
    tlsCert --> tlsKey
    check svc.port == 0 or svc.port >= 1024: "port must be 0 or >= 1024"

  surface OperatorCli:
    prog "myservice"
    version "1.0.0"
    speaks cli, env("MYSERVICE", "MYSERVICE_LEGACY"), toml(via = configFile)
    admits ControlsConf, ServiceConf
    defaults apiMode = false

  surface EmbeddedJson:
    speaks json
    admits apiMode, ServiceConf
    forbids configFile: "$key is only for the command line"
    requires apiToken: "api-token is required for embedded JSON"
    defaults port = 0

let cliRes = loadOperatorCli()      # Result[KnobLoad[ServicePanelState], string]
let jsonRes = parseEmbeddedJson(js) # Flat JSON with ephemeral port=0 default
```

`KnobLoad[T]` is a type-safe case object: `klHelp` and `klVersion` carry `text: string`, while `klLoaded` wraps a live `session: KnobSession[T]` on which you call `session.apply(...)`, `session.retract(...)`, `session.source(...)`, `session.explain()`, and `session.state`.

## Standalone single-app CLI (`knobs`)

For a single CLI binary with zero panel ceremony (backed by the same Layer 1 resolver underneath):

```nim
import knobs, knobs/net

knobs ServerConf:
  prog "myserver"
  version "1.0.0"
  env "MYSERVER"
  toml via = configFile

  configFile string,         "TOML config file."
  host       IpAddress,      "Bind address.", default = static parseIpAddress("127.0.0.1")
  port       Port,           "TCP port.",     abbr = "p", default = Port(8080)
  minPeers   int,            "Min peers.",    default = 2
  maxPeers   int,            "Max peers.",    default = 50
  timeout    Seconds,        "Timeout.",      abbr = "t", default = Seconds(10)
  token      Secret[string], "API token.",    required

  check minPeers <= maxPeers: "min-peers cannot exceed max-peers"

let conf = ServerConf.load()
echo conf # Secret[T] fields automatically render as <redacted>.
```

Existing domain structs can stay plain Nim objects and be annotated in place with `{.knob(...).}`, `{.knobGroup(...).}`, and toggle-coupled `{.knobOptGroup(...).}` (binding a boolean flag directly onto `Opt[SubConf]`).

## Laws & compile-time proofs

Both `-->` and `><` share one unified definition of an active knob: behind a disabled gate a knob is inert; booleans are active when `true`; strings, `Opt`, and `seq` are active when non-empty; numeric/enum/distinct scalar knobs are active when provenanced.

| Law | Meaning | Proved at compile time (`static:`) |
| --- | --- | --- |
| `a ==> b` | Enabling `a` activates `b` (and `b`'s gate ancestors) with `a`'s rank | Both sides `bool`; acyclic alone & with `?>`/`-->`; gated child cannot imply its own gate ancestor (gated siblings may imply each other) |
| `a --> b` | Active `a` requires active `b` (any knob type; works on gated siblings and `parent ?> child; parent --> child`) | Acyclic alone & with `==>`; cannot contradict a soft gate (`child --> ancestor`); every surface admitting `a` admits `b` |
| `a ?> b` | `a` gates `b`; when `a` is off, `b` is validated, deferred (replayed if a later overlay opens `a`), and emits `nkGateIgnored` in `notices` for all non-default ranks; closing a gate cannot suppress a `mandatory` child | Parent is `bool`; acyclic; surface admitting `b` admits `a` |
| `a >< b` | `a` and `b` are mutually exclusive (respects active gates) | No self-conflict; forced-active closure over `==>`/`-->`/`?>`, required knobs, gated required children, and irrevocable or non-admitted defaults across both zero-surface and surfaced panels |
| `check expr: "msg"` | Native Nim value/range/cross-knob invariant (type-bound on `knobs` structs so selective imports, type aliases, and nested groups compose automatically) | Executed on struct defaults, panel defaults (so `init<Panel>Session()` never fails), and every surface's compiled defaults before codegen |
| `prepend {k}` | Composes `seq` lists across overlays in precedence order (and application order within the same rank), replacing any static struct default; `mandatory` forbids edits from any other overlay | Target knob must be a `seq` |
| `hidden {k}` / `removed k: "msg"` | Hides keys from `--help` or emits a migration error on retired keys across all codecs | Targets exist; `removed` keys cannot collide with live knobs, aliases, or abbreviations |
| `verify<Panel>` | Validates constant policy/preset/mode overlays (pass `checkRequired = false` for partial policy overlays when a `knobs` struct has `required` knobs) | Runs full parser + precedence + law + `check` validation inside `static:` |

## Modules & dependencies

- **`import knobs/core`** — pure Layer 1 resolver, CTFE law prover, `KnobSession[T]`, `KnobOverlay`, `Secret[T]`, `{.knob.}` / `{.knobGroup.}` / `{.knobOptGroup.}` pragmas, `apply`/`retract`/`retractMany`/`verify`/`diff`/`explain` (zero `std/os`, zero `std/net`, zero wire codecs, zero surface types).
- **`import knobs`** — full Layer 1 + Layer 2 barrel adding the `knobs` and `panel` DSL macros, `surface` wire drivers (`cli`, `env`, `toml`, `json`), `KnobLoad[T]`, `peekJsonBool`, `loadToml`, and `parseToml`.
- **`import knobs/expand`** — optional Layer 3 precedence-ordered fixed-point derived overlays (`KnobExpander`, `resolveExpanded`, `ExpandSession`). Pure Layer 1 consumer.
- **`import knobs/facade`** — optional Layer 3 compile-time key/type-checked lowering (`TargetOverlayBuilder`, `emit`) and per-knob effect coverage (`verifyFacadeEffects`). Pure Layer 1 consumer.
- **`import knobs/scalars`** — opt-in `Seconds` duration type, `Secret[T]`, `KnobScalar` constructors (`knobJsonObject`, etc.), `parseJsonFlatObject`, and strict primitive/enum/duration parsers for custom `parseKnobScalar` hooks.
- **`import knobs/net`** — optional `IpAddress` and `Port` parsers (`std/net` is isolated here and never imported by `knobs/core` or `knobs`).

See [Appendix A: Reference](docs/appendix-a-reference.md) for the full exported symbol index.

**Dependencies:** Nim `>= 2.2.4` and `results >= 0.5.1` only. Zero `std/json`, zero `std/parsejson`, zero `std/net` in core, zero `confutils`, zero `-d:nimOldCaseObjects`.

## Boundaries (by design)

- **Flat files with opt-in structured JSON values:** TOML 1.0 flat key-value pairs (`string`, `bool`, decimal/hex/oct/bin `int`/`uint64`, finite `float`, flat arrays; rejects `[tables]`, dotted keys, `inf`/`nan`, dates) and strict RFC 8259 streaming JSON objects (full `uint64` range, finite floats, scalar arrays, plus opt-in nested JSON objects and object arrays forwarded as `ksJsonObject` to custom `parseKnobScalar` hooks).
- **Hierarchical precedence:** ranks are strictly ordered (`a > b > c > default`) with `mandatory` postcondition locks and rank-ordered list `prepend`; there is no peer-merge CRDT lattice.
- **No subcommands or shell completions:** focused on configuration and policy panels.

## Running tests & building docs

```sh
nimble test       # all 12 test suites on both --mm:orc and --mm:refc
nimble examples   # compile and run all 4 standalone examples
nimble bookcheck  # verify every book listing and compiler-error block
nimble html       # build static HTML docs and story.html in build/book-html/
./docs/open.sh story
```

`nimble test` compiles and runs every `tests/test_*.nim` suite under both `--mm:orc --threads:on --warning:UnusedImport:on` and `--mm:refc --threads:on --warning:UnusedImport:on`. To verify in an isolated environment without Nimble search paths:

```sh
for f in tests/test_*.nim; do
  nim c -r --skipParentCfg --noNimblePath --path:. --path:/path/to/results --mm:orc --threads:on --warning:UnusedImport:on "$f"
done
```
