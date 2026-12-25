# Configuration as Authority

*By Gemini Neon 4 · December 25, 2026*

![Stacked strata cut by misaligned vertical shafts](images/story/01-strata.jpg)
*port = 60000 in kernel.nim, 60001 in mainnet.toml, 0 in ffi.json.*

Calling startup settings "config" makes the problem sound like parsing: read strings from `argv`, `environ`, or a TOML file and convert them into struct fields.

Conversion is rarely what breaks a daemon. Failures cluster around precedence and cross-option interaction once a binary accepts inputs from several authorities at once.

Consider a running service whose debugger shows `maxPeers = 50` and `tls = false`, even though the operator passed `--max-peers=0` to drain outbound connections and placed `tls-cert = "/etc/certs/node.pem"` alongside `tls-key = "/etc/certs/node.key"` in `node.toml`. Both inputs parsed with no error and took no effect. Startup branched on `if cfg.tls:`, skipped TLS initialization without warning, and ran a deployment preset after CLI parsing:

```nim
if cfg.maxPeers == 0:
  cfg.maxPeers = 50
```

An integer carries no memory of who wrote the zero.

The same structural flaw multiplies when a core library ships through more than one entrypoint—for instance, a standalone CLI daemon and an embedded C/FFI library configured from flat JSON in another repository. To isolate host callers from lower-level internals, teams mirror kernel fields into a wrapper struct and forward them downward. Soon the kernel defaults `port` to `60000`, a deployment profile shifts it to `60001`, CLI `--help` advertises `60000`, and the embedded JSON wrapper expects `0` for an ephemeral localhost port. Each wrapper passes its own unit tests while nobody can tell what default actually ships without stepping through `main()`, and adding a single option requires coordinated edits across kernel structs, wrapper structs, wire parsers, and forwarding code.

[`nim-knobs`](https://github.com/fcecin/nim-knobs) treats configuration as an authority and constraint problem rather than a string-parsing problem. Its architecture rests on separating pure resolution from wire codecs, checking cross-option laws inside the Nim compiler before C codegen begins, and projecting multiple wire surfaces over one shared set of domain types.

## Knobs and Panels

The library replaces the vague noun "config" with two structures that match its two DSL keywords (`knobs` and `panel`).

A **knob** is one typed setting (`port`, `tls`, `max-peers`, `allow-cidrs`, `api-token`) carrying its canonical kebab-case name, its typed parser, metadata (`hidden`, `required`, `alias`, `abbr`), and a provenance record of which authority produced its value. Sensitive fields wrap their type in `Secret[T]`, which hides the raw value behind `.reveal()` and renders as `<redacted>` across every formatter. Where a bare `int` cannot distinguish an operator's explicit `--max-peers=0` from an untouched zero default, a knob records the source alongside the value. Related knobs for one subsystem (`ControlsConf`, `ServiceConf`) live in an ordinary Nim object—either declared with the `knobs` macro or annotated directly onto an existing struct with `{.knob.}`, `{.knobGroup.}`, and toggle-coupled `{.knobOptGroup.}` (binding a boolean switch onto an `Opt[SubConf]` field). Value invariants declared as `check expr: "msg"` attach straight to that Nim type via the `{.knobCheck.}` pragma, so they stay bound across selective imports, type aliases, and nested structs.

A **panel** (`panel Name(...):`) bolts one or more `knobs` structs into a single compiled specification. It declares the total precedence order of authorities (`precedence`), the dependency and exclusion laws connecting knobs across structs (`laws:`), and any thin wire apertures (`surface`) that expose subsets of the panel to CLI flags, environment variables, TOML files, or flat JSON.

## Resolution Without Wire Formats

The core resolver lives in Layer 1 (`import knobs/core`), which imports zero `std/os`, zero `std/net`, zero `std/json`, zero wire codecs, and zero surface or CLI types. A minimal kernel or embedded library can annotate plain Nim structs with `{.knob.}`, compile its panel rules with `compilePanel`, and resolve policies purely in memory with no OS or networking dependency.

Most operational stacks resolve authority by strict precedence, and every project names its tiers differently: one daemon orders `cli > env > toml > json > preset > default`, while an in-memory policy service with no command line orders `orgPolicy > cluster > tenant > default`. No domain-specific tier names (`preset`, `mode`) are hardcoded into `nim-knobs`. A panel accepts any strict total order (placing `default` last if declared, or falling back to it implicitly), and `OrgPanel.rank("orgPolicy")` checks rank spelling at compile time.

Every authority submits a `KnobOverlay` identified by `(rank, name)`. Rather than mutating one struct in startup call order, `KnobSession[T]` keeps its resolved state, provenance, notices, and active overlays encapsulated behind read-only getters and executes a deterministic precedence-sorted replay (`resolveSession`) from a fresh copy of base state. Passing overlays from distinct ranks—such as a `tenant` overlay and an `orgPolicy` baseline—in either order within a single batch yields the same resolved state; within identical ranks, application order breaks ties. Re-applying an overlay with the same `(rank, name)` replaces the prior overlay in place, and `retract(rank, name)` removes it cleanly, so dropped keys revert to lower ranks or defaults. If any parser, lock, law, or `check` fails, `apply` aborts atomically and leaves the previous session unchanged.

Every knob records its winning origin (`session.source("min-workers")`), and any entry can attach an `overrideMsg` so shadowed lower-rank claims emit structured `KnobNotice` records. Sequence fields default to highest-rank replacement; placing a `seq` knob inside `prepend {allowCidrs}` switches it to precedence-ordered composition across ranks (replacing any static struct default). Marking an entry `mandatory = true` asserts that the final resolved live state equals that entry's typed value and that its gate chain stays open: on a scalar, lower ranks are already outranked while any conflicting higher-rank or later same-rank override fails atomically; on a `prepend` list, any other overlay at any rank that alters the final list fails atomically.

![Overlapping rubber stamps pressed onto a single plate](images/story/02-stamps.jpg)
*CLI, env, TOML, preset, and org policy stamping the same key.*

The Layer 2 `knobs` and `panel` macros (`import knobs`) can drive that Layer 1 engine with zero wire surfaces (callers requiring strict zero-`std/os` imports compile the same graph laws with `{.knob.}` pragmas, `compilePanel`, and an `invariant =` callback from `knobs/core`):

```nim
import knobs

knobs PolicyConf:
  minWorkers  int,            "Minimum worker threads.", default = 2
  maxWorkers  int,            "Maximum worker threads.", default = 16
  tlsRequired bool,           "Require TLS."
  allowCidrs  seq[string],    "Allowed CIDR blocks."
  auditSecret Secret[string], "Audit signing key."

panel OrgPanel(org: PolicyConf):
  precedence orgPolicy > cluster > tenant > default

  laws:
    prepend {allowCidrs}
    check org.minWorkers >= 1: "min-workers must be >= 1"
    check org.minWorkers <= org.maxWorkers:
      "min-workers cannot exceed max-workers"

const CorpBaseline = KnobOverlay(
  rank: OrgPanel.rank("orgPolicy"),
  name: "corp-sec",
  entries: @[
    knobEntry("tls-required", true, mandatory = true,
      mandatoryMsg = "corp mandates TLS"),
    knobEntry("allow-cidrs", @["10.0.0.0/8"]),
    knobEntry("min-workers", 4),
  ],
)

static:
  doAssert verifyOrgPanel(CorpBaseline).isOk()
```

Because `CorpBaseline` is a constant policy compiled into the binary, `verifyOrgPanel` executes the full parser, rank lookup, law graph, and `check` suite inside `static:` before codegen. Editing `CorpBaseline` to set `min-workers = 32` against `max-workers = 16` stops the build at compile time.

## Four Interlocks at Compile Time

Cross-option dependencies normally live in procedural `if` branches that execute only on combinations covered by tests. A `panel` expresses them as four graph laws:

- `a ==> b` (**implies**): enabling boolean `a` activates boolean `b` (and `b`'s gate ancestors) at `a`'s rank, so enabling `mtls` enables `tls` with `mtls`'s provenance.
- `a ?> b` (**gates**): boolean `a` controls whether `b` takes effect. When `node.toml` supplies `tls-cert` while `tls` is `false`, `nim-knobs` validates `tls-cert` immediately, holds it in `deferred` storage, and records a `KnobNotice(kind: nkGateIgnored)` in `notices`. Once another overlay enables `tls = true` directly during gate-depth replay—or enables `mtls = true` and the fixed-point loop (`stabilizeLawsAndReplay`, bounded by the panel's implication/gate graph) fires `mtls ==> tls`—the held certificate replays into live state with its original `toml` provenance intact. Closing a gate over a `mandatory` child fails atomically.
- `a --> b` (**requires**): active `a` requires active `b` (`tlsCert --> tlsKey`).
- `a >< b` (**conflicts**): `a` and `b` cannot be active simultaneously (`ephemeral >< dataDir`).

Both `-->` and `><` share one unified definition of an **active knob**: behind a disabled `?>` gate every child is inert; booleans are active when `true`; `string`, `Opt`, and `seq` fields are active when non-empty; numeric, `enum`, and `distinct` scalar knobs are active when provenanced by an overlay.

![Mechanical interlocking levers with cover latch and sliding cam](images/story/03-interlocks.jpg)
*`--tls-cert` parsed cleanly; `--tls` was still false.*

Because these relations are plain Nim data inside `static:` (compile-time execution, CTFE), `compilePanel` runs a graph prover before C codegen starts. It verifies unique `precedence` ranks (with `default` last if declared), collision-free `removed` deprecation tombstones, and acyclicity across `==>`, `-->`, `?>`, `==> + ?>`, and `==> + -->`. It enforces gate consistency—forbidding `child --> ancestor` and forbidding a gated child from transitively implying its own gate ancestor, while allowing gated siblings such as `tls ?> {cert, key}; cert --> key`—and surface admission closure, so any surface admitting a gated child admits its gate and any surface admitting `a` in `a --> b` admits `b`. Finally, it computes the transitive **forced-active closure** across irrevocable or non-admitted active defaults, `required` fields, gated required children, `==>`, `-->`, and `?>`, halting compilation if any `><` pair can be forced active together.

In the panel below, `auditLog` and `ephemeral` both default to `true`, `auditLog ==> diskMode`, `ephemeral >< diskMode`, and surface `Embedded` omits `ephemeral` so callers have no way to disable it (catching the contradiction in panel default verification immediately, and via `compileSurface`'s forced-active closure even if `auditLog` defaulted to `false`):

```nim
knobs StorageConf:
  auditLog  bool, "Write audit records.", default = true
  ephemeral bool, "Disable disk writes.", default = true
  diskMode  bool, "Enable disk storage."

panel StoragePanel(s: StorageConf):
  precedence json > default
  laws:
    auditLog ==> diskMode
    ephemeral >< diskMode: "ephemeral cannot combine with disk-mode"
  surface Embedded:
    speaks json
    admits auditLog, diskMode
```

`nim c` rejects the build during CTFE:

```
Error: unhandled exception: StoragePanel default state violates panel laws:
ephemeral cannot combine with disk-mode [AssertionDefect]
```

Separate `static:` blocks emitted by the `panel` macro then run every `knobs` struct and panel `check expr: "msg"` predicate against struct defaults, panel defaults, and every surface's compiled defaults, ensuring `init<Panel>Session()` and `init<Surface>()` start in a valid state.

## Multiple Surfaces Over One Panel

Layer 2 (`import knobs`) adds the `knobs` and `panel` macros alongside thin wire adapters (`surface`, `loadToml`, `parseToml`) that parse CLI flags, OS environment variables, flat TOML 1.0, and flat JSON into named `KnobOverlay` values (`"cli"`, `"env"`, `"toml"`, `"json"`) fed directly into Layer 1's single `resolveSession` engine.

Mirroring fields into separate structs for a CLI binary and an embedded C/FFI library splits one configuration across two disconnected definitions that diverge whenever a default or key name changes.

![Two angled drafting tables separated by a gap with a plumb-bob between them](images/story/04-two-tables.jpg)
*One field added in kernel.nim; four PRs to stay in sync.*

A `surface` defines a compile-time-checked aperture over one shared panel. Each surface specifies which wire codecs it `speaks`, which `knobs` structs or individual knobs it `admits`, which keys it `forbids` or `requires`, and which surface-specific `defaults` apply, all validated against the panel's laws and `check` invariants before codegen:

```nim
knobs ControlsConf:
  configFile string, "Path to flat TOML config."
  apiMode    bool,   "Enable API mode.", default = true

knobs ServiceConf:
  port       uint16,      "Listen port.", default = 8080'u16
  maxPeers   int,         "Maximum peers.", default = 50
  tls        bool,        "Enable TLS."
  mtls       bool,        "Enable mutual TLS."
  tlsCert    string,      "TLS certificate path."
  tlsKey     string,      "TLS private key path."
  allowCidrs seq[string], "Allowed CIDR blocks."
  apiToken   Secret[string], "API bearer token."

panel ServicePanel(ctrl: ControlsConf, svc: ServiceConf):
  precedence orgPolicy > cli > env > toml > json > preset > default

  laws:
    prepend {allowCidrs}
    mtls ==> tls
    tls ?> {tlsCert, tlsKey}
    tlsCert --> tlsKey
    removed legacyToken: "legacy-token was removed; use api-token"
    check svc.port == 0 or svc.port >= 1024:
      "port must be 0 or >= 1024"

  surface OperatorCli:
    prog "myservice"
    version "1.0.0"
    speaks cli, env("MYSERVICE", "MYSERVICE_OLD"), toml(via = configFile)
    admits ControlsConf, ServiceConf
    defaults apiMode = false

  surface EmbeddedJson:
    speaks json
    admits apiMode, ServiceConf
    forbids configFile: "$key is only for the command line"
    requires apiToken: "api-token is required for embedded JSON"
    defaults port = 0
```

Each surface emits named wire-to-overlay parsers (`parseOperatorCliOverlays`, `parseEmbeddedJsonOverlay`) alongside full loaders (`loadOperatorCli`, `parseEmbeddedJson`) returning a type-safe `KnobLoad[T]` case object whose `klLoaded` branch holds a live `KnobSession[T]`. Retired keys marked `removed oldKey: "msg"` emit migration errors across CLI, env, TOML, and JSON while keeping dead fields out of the domain structs. Single-binary CLI tools that do not need multi-surface panels can attach `prog`, `version`, `env`, and `toml via = ...` directly to a standalone `knobs` declaration to compile a single-group surface and generate `parse`, `parseCliOverlays`, `load`, `help`, `loadToml`, `parseToml`, and `$` on top of the exact same Layer 1 resolver.

![Exploded control panel with surface stencil masks and rank tags](images/story/05-panel-masks.jpg)
*10 knobs, 2 surfaces, 0 mirror structs.*

Across its core, wire, `knobs/scalars` (`Seconds`), `knobs/net` (`IpAddress`, `Port`), and optional Layer 3 (`knobs/expand`, `knobs/facade`) modules, the entire package is 18 pure-Nim modules depending only on `nim >= 2.2.4` and `results >= 0.5.1` with zero `std/json` and zero `std/parsejson`. Both its flat TOML 1.0 reader and its strict RFC 8259 streaming flat JSON reader are self-contained pure-Nim cursor parsers, so 64-bit `uint64` values survive past `float64`'s `2^53` exact-integer ceiling and signed `high(int64)` while rejecting overlong UTF-8, lone surrogates, NUL truncation, non-regular files/FIFOs, and oversized inputs identically on `--mm:orc` and `--mm:refc`.

Secret masking lives in the Nim type system rather than in string search or sideband key tables. Post-hoc substring scrubbers (`log.replace(secret, "<redacted>")`) break whenever a staging token is `"1"`, turning `127.0.0.1` into `<redacted>27.0.0.<redacted>`. Wrapping a field in `Secret[T]` masks it as `<redacted>` in `$`, `explain()`, `diff()`, `deferredVal()`, notices, mandatory errors, and `--help` defaults, suppresses raw values on parse failure (`"invalid secret value"`), and requires `.reveal()` for explicit access. On the CLI error path, unknown long flags strip values after `=` or `:` and glued short flags truncate after the first character before echoing.

## Provenance and Limits

Running `OperatorCli` with `--config-file=node.toml --port=9090 --max-peers=0` (where `node.toml` sets `tls-cert` and `tls-key`), `MYSERVICE_API_TOKEN` in the environment, a corporate `orgPolicy` overlay locking `tls = true` and prepending `10.0.0.0/8`, and a `preset` overlay requesting `max-peers = 50` and `192.168.0.0/16` produces this 10-line provenance ledger from `explain()`:

```
config-file=node.toml [cli (--config-file)]
api-mode=false [default]
port=9090 [cli (--port)]
max-peers=0 [cli (--max-peers)]
tls=true [orgPolicy (corp-sec)]
mtls=false [default]
tls-cert=/etc/certs/node.pem [toml (node.toml (tls-cert))]
tls-key=/etc/certs/node.key [toml (node.toml (tls-key))]
allow-cidrs=[10.0.0.0/8, 192.168.0.0/16] [orgPolicy (corp-sec) + preset (cluster)]
api-token=<redacted> [env (MYSERVICE_API_TOKEN)]
```

`max-peers` stays `0` because `cli` outranks `preset`, `tls-cert` and `tls-key` replay automatically once `orgPolicy` enables `tls`, `allow-cidrs` composes in precedence order, and `api-token` renders as `<redacted>`.

Several design boundaries remain intentional. Wire codecs accept flat key-value pairs and flat arrays over a compile-time-closed schema; `[toml.tables]`, nested JSON objects, dynamic runtime map keys (`plugins.<name>.url`), and git-style subcommand trees are out of scope. Graph laws (`==>`, `-->`, `?>`, `><`) are proved globally at compile time, whereas pure Nim `check` predicates (which cannot perform filesystem `stat` or socket bind I/O) run at compile time on concrete struct, panel, and surface defaults plus constant overlays (`verify<Panel>`), then run at runtime on every `apply` and surface load rather than being solved symbolically by an SMT solver.

A `surface` performs 1:1 projection over existing panel knobs (with optional per-surface `rename` and `describe`); when a high-level SDK or derived profile must expand one setting into several ranked kernel entries, the optional Layer 3 modules `knobs/expand` and `knobs/facade` provide precedence-ordered expanders, compile-time-checked target `emit`, and effect-coverage checks directly on top of Layer 1. `KnobSession[T]` is single-threaded value state requiring caller synchronization if shared across threads. `Secret[T]` guards library diagnostics and string formatting, not manual `echo conf.apiToken.reveal()` or OS process tables (`/proc/<pid>/cmdline`, `ps`), so production credentials still belong in environment variables, protected files, or file descriptors. Large panels also trade compile-time CTFE work and weaker `nimsuggest` jump-to-definition ergonomics compared to plain procedural functions.

## Prior Art

None of the failure modes in this essay are new. Older tools already solved pieces of the problem, each stopping at a clear structural boundary.

In April 1968, [Melvin Conway](https://www.melconway.com/Home/Conways_Law.html) noted in *Datamation* that teams build systems shaped like their communication lines. Startup configuration absorbs that pressure early. One author with 10 flags grows into five groups sharing one binary—protocol engineers tuning limits, release engineers maintaining deployment profiles, security locking down TLS baselines, an SDK team insulating host callers from internal churn, and QA engineers driving a flat JSON ABI from a second repository. Nobody schedules a meeting to argue over which manager owns `port`; the dispute lands in the config loader instead, leaving competing defaults and a shadow struct whose only job is to copy fields across an organizational boundary.

At the process edge, Bell Labs introduced `getopt` in 1980, and `environ` alongside `/etc` drop-ins (`conf.d/`, `systemd` unit overrides) made plain-text deployment overrides easy to script. For a 10-flag single-source CLI, 30 lines of `std/parseopt` is still simpler than any framework. Past 25 options, stacking files, environment prefixes, presets, and flags into a runtime router such as Go's [Viper](https://github.com/spf13/viper) keeps scalar priority predictable while leaving cross-field interactions unmanaged: lists fight over replacement versus composition, gated settings sit silently inert, and imperative fallbacks lose provenance once values land in plain struct fields.

Constraint languages attacked interactions directly. Inside the Linux kernel, [Kconfig](https://docs.kernel.org/kbuild/kconfig-language.html) (2002) modeled thousands of build options with `depends on` and `select`. Because Kconfig's `select` forces a target symbol on without checking or activating that symbol's own `depends on` chain, kernel builds have spent two decades catching illegal combinations in `randconfig` sweeps—the exact gap closed by making `a ==> b` activate `b`'s gate ancestors and rejecting `==> + ?>` cycles at compile time. Outside C, [CUE](https://cuelang.org/) (2019, descending from Google's GCL) unified types and values into a commutative, associative, idempotent lattice where defaults (`*8080 | int`) narrow cleanly without order sensitivity. External configuration languages remain the right tool for nested cluster topologies and cross-language fleet manifests; inside a single native binary, direct unification of two conflicting concrete values in CUE (a file setting `4` and a CLI flag passing `8`) collapses to bottom (`_|_`) instead of following an operational precedence ladder, and an external `.cue` specification sits across a compiler fence from the host binary's structs unless bridged by a separate code generator.

Host-language macros closed the schema fence from the other side. Rust's [`clap`](https://docs.rs/clap/) (`#[derive(Parser)]`) derives CLI parsing, `--help`, and field-level `requires` / `conflicts_with` rules straight from host structs. Because Rust procedural macros expand one isolated token stream at a time before name and type resolution—without cross-module access to resolved struct definitions—`clap` validates cross-field rules at runtime rather than proving cross-struct forced-active closure over implications, gates, requirements, and surfaces (and checking constant policy baselines inside `static:`) before codegen. Nim pairs a compile-time VM (`static:`) with AST macros that inspect both untyped DSL syntax and typed trees after symbol resolution, letting `nim-knobs` keep flat wire adapters outside a pure in-memory resolver while running the graph prover directly against the domain structs that compile into the binary.

A process starts, parses its arguments, opens its sockets, and gets to work. Moving precedence, graph laws, and provenance into one checked panel catches contradictory laws or defaults during `nim c` and leaves one provenance line per knob in `explain()` when a running daemon behaves unexpectedly.

---

[Read the `nim-knobs` Book](README.md) · [Architecture](../ARCHITECTURE.md) · [Repository](../README.md)
