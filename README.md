# nim-knobs

Compile-time-checked configuration and policy panels for Nim, with optional CLI, environment, flat TOML, and flat JSON surfaces.

- **[Design rationale](docs/story.md)** — background and design overview (`./docs/open.sh story`).
- **[Book](docs/README.md)** — 8 chapters and 2 appendices with compiled executable listings (`nimble bookcheck`, `./docs/open.sh`).
- **[Architecture](ARCHITECTURE.md)** — module layers, CTFE prover, replay resolver, and wire codecs.
- **[Examples](examples/)** — standalone runnable examples (`nimble examples`).

Configuration usually breaks when multiple authorities (CLI flags, env vars, config files, presets, modes, policy baselines) override the same fields while cross-field rules live in scattered `if` branches.

`nim-knobs` splits cleanly into two layers backed by one resolution engine:

- **Layer 1 (`import knobs/core`):** pure `knobs` and `panel` DSL macros (or raw `{.knob.}` / `{.knobGroup.}` / `{.knobOptGroup.}` pragmas + `compilePanel`), open ranked precedence (`a > b > c > default`), four compile-time-checked graph laws (`==>`, `-->`, `?>`, `><`), Nim `check` invariants (`KnobInvariant[T]`), list `prepend`, `mandatory` locks, `Secret[T]` redaction, compile-time-checked `OverlayBuilder` (`initOverlayBuilder`/`emit`/`finish`), replaceable/retractable named overlays (`apply`, `retract`, `retractMany`), transactional `updatePriv`, structured `KnobNotice` diagnostics (`nkShadowed`, `nkGateIgnored`, `nkUnknownKey`), CTFE `verify`, `diff`, `diffOverlay`, `outranks`, and `source()`/`explain()`. Imports zero `std/os`, `std/net`, wire codecs, or surface types.
- **Layer 2 (`import knobs`):** top-level `surface Name(PanelOrKnobs):` macro projecting either a `panel` or a standalone `knobs` struct onto CLI flags, OS environment prefixes, flat TOML 1.0, and strict flat RFC 8259 JSON (`admits`, `forbids`, `requires`, `removed`, `hidden`, `defaults`, `rename`, `describe`), plus `loadToml`, `parseToml`, and redacted flat serializers `toToml` and `toJson`.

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

Attach one or more top-level `surface Name(Panel):` declarations (in the same module or a downstream wire module) to generate drift-free surface initializers (`init<Surf>`), metadata (`metas<Surf>`), wire-to-overlay parsers (`parse<Surf>Overlays` / `parse<Surf>Overlay`), `--help` text (`help<Surf>`), and full loaders: CLI/env/TOML surfaces return `Result[KnobLoad[State], string]`, while JSON-only surfaces return `Result[KnobSession[State], string]` directly.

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

For a single binary with zero `panel` ceremony, point `surface` directly at a `knobs` struct (backed by the same Layer 1 resolver underneath):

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

Both `-->` and `><` share one unified definition of an active knob: behind a disabled gate a knob is inert; booleans are active when `true`; strings, `Opt`, and `seq` are active when non-empty; numeric/enum/distinct scalar knobs are active when provenanced (or explicitly seeded by a surface `defaults` rule).

| Law | Meaning | Proved at compile time (`static:`) |
| --- | --- | --- |
| `a ==> b` | Enabling `a` activates `b` (and `b`'s gate ancestors) with `a`'s rank | Both sides `bool`; acyclic alone & with `?>`; gated child cannot imply its own gate ancestor; every surface admitting `a` admits `b` |
| `a --> b` | Active `a` requires active `b` (any knob type; mutual pairs `tlsCert --> tlsKey; tlsKey --> tlsCert` and `parent ?> child; parent --> child` are supported) | No self-requires (`a --> a`); cannot contradict a soft gate (`child --> ancestor`); every surface admitting `a` admits `b` (and non-admitted default-active `a` requires `b` to be admitted or provably always-on) |
| `a ?> b` | `a` gates `b`; when `a` is off, `b` is validated, deferred (replayed if a later overlay opens `a`), and emits `nkGateIgnored` in `notices` for all non-default ranks; closing a gate cannot suppress a `mandatory` child | Parent is `bool`; acyclic; surface admitting `b` admits `a` |
| `a >< b` | `a` and `b` are mutually exclusive (respects active gates) | No self-conflict; forced-active closure over `==>`/`-->`/`?>`, required knobs, gated required children, and irrevocable or non-admitted defaults across both zero-surface and surfaced panels |
| `check expr: "msg"` | Native Nim value/range/cross-knob invariant (type-bound on `knobs` structs so selective imports, type aliases, and nested groups compose automatically) | Executed on struct defaults (when no `required` field is empty), panel defaults, and every surface's compiled defaults before codegen |
| `prepend {k}` | Composes `seq` lists across overlays in precedence order (and application order within the same rank), replacing any static struct default; `mandatory` asserts the exact final resolved list | Target knob must be a `seq` |
| `hidden {k}` / `removed k: "msg"` (on `surface`) | Hides keys from `--help` or emits a migration error on retired keys across CLI/env/TOML/JSON | `hidden` targets are admitted; `removed` keys cannot collide with live knobs, aliases, or abbreviations |
| `verify<Panel>` | Validates constant policy/preset/mode overlays (pass `checkRequired = false` for partial overlays when a `knobs` struct has `required` knobs; `check` invariants still execute) | Runs full parser + precedence + law + `check` validation inside `static:` |

## Modules & dependencies

- **`import knobs/core`** — pure Layer 1 resolver, CTFE law prover, `knobs` and `panel` DSL macros, `OverlayBuilder` (`initOverlayBuilder`/`emit`/`finish`), `KnobSession[T]`, `KnobOverlay`, `Secret[T]`, `{.knob.}` / `{.knobGroup.}` / `{.knobOptGroup.}` pragmas, `apply`/`retract`/`retractMany`/`verify`/`diff`/`explain` (zero `std/os`, zero `std/net`, zero wire codecs, zero surface types).
- **`import knobs`** — full Layer 1 + Layer 2 barrel adding the `surface` macro (`cli`, `env`, `toml`, `json`), `KnobLoad[T]`, `loadToml`, `parseToml`, `toToml`, and `toJson`.
- **`import knobs/scalars`** — pure Layer 1 opt-in `Seconds` duration type, `Secret[T]`, `KnobScalar` constructors, and strict primitive/enum/duration parsers for custom `parseKnobScalar` hooks (zero `std/os`, zero `std/net`, zero wire codecs).
- **`import knobs/net`** — optional `IpAddress` and `Port` parsers (`std/net` is isolated here and never imported by `knobs/core` or `knobs`).

See [Appendix A: Reference](docs/appendix-a-reference.md) for the full exported symbol index.

**Dependencies:** Nim `>= 2.2.4` and `results >= 0.5.1` only. Zero `std/json`, zero `std/parsejson`, zero `std/net` in core, zero `confutils`, zero `-d:nimOldCaseObjects`.

## Boundaries (by design)

- **Strictly flat wire codecs:** TOML 1.0 flat key-value pairs (`string`, `bool`, decimal/hex/oct/bin `int`/`uint64`, finite `float`, flat arrays; rejects `[tables]`, dotted keys, `inf`/`nan`, dates) and strict RFC 8259 streaming flat JSON objects (full `uint64` range, finite floats, flat scalar arrays; rejects nested objects, object arrays, and duplicate keys). On JSON surfaces, `"forbiddenKey": null` is ignored as absent for FFI convenience while `"removedKey": null` still triggers its tombstone error.
- **Hierarchical precedence:** ranks are strictly ordered (`a > b > c > default`) with `mandatory` postcondition locks and rank-ordered list `prepend`; there is no peer-merge CRDT lattice.
- **No subcommands or shell completions:** focused on configuration and policy panels.

## Running tests & building docs

```sh
nimble test       # all 12 test suites on both --mm:orc and --mm:refc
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
