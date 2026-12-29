# Configuration as Authority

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

The same defect multiplies when a core library ships through more than one front door: a standalone CLI daemon and an embedded C/FFI library initialized from flat JSON in another repository. Teams mirror kernel fields into a wrapper struct and forward them downward. Before long the kernel defaults `port` to `60000`, a deployment profile shifts it to `60001`, CLI `--help` advertises `60000`, and the embedded JSON wrapper expects `0` for an ephemeral localhost port. Each wrapper passes its own unit tests while nobody can tell what default actually ships without stepping through `main()`, and adding one option takes coordinated edits across kernel structs, wrapper structs, wire parsers, and forwarding glue.

[`nim-knobs`](https://github.com/fcecin/nim-knobs) separates authority resolution from wire parsing, checks cross-option laws inside the Nim compiler before C codegen begins, and projects multiple wire surfaces over one shared set of domain types.

## Knobs and Panels

The library organizes settings around two Layer 1 DSL keywords (`knobs` and `panel`) and one Layer 2 keyword (`surface`).

A **knob** is one typed setting (`port`, `tls`, `max-peers`, `allow-cidrs`, `api-token`) carrying its canonical kebab-case name, typed parser, metadata (`hidden`, `required`, `alias`, `abbr`), and a provenance record of which authority produced its value. Sensitive fields wrap their type in `Secret[T]`, hiding raw bytes behind `.reveal()` and rendering `<redacted>` across every formatter. Where a bare `int` blurs an operator's explicit `--max-peers=0` into an untouched zero default, a knob records the source alongside the value. Related knobs for one subsystem (`ControlsConf`, `ServiceConf`) live in an ordinary Nim object—declared with `knobs` or annotated in place on an existing struct via `{.knob.}`, `{.knobGroup.}`, and toggle-coupled `{.knobOptGroup.}` (binding a boolean switch directly onto `Opt[SubConf]`). Value invariants declared as `check expr: "msg"` attach straight to that Nim type via `{.knobCheck.}`, so they stay bound across selective imports, type aliases, and nested structs.

A **panel** (`panel Name(...):`) bolts one or more `knobs` structs into a compiled specification declaring an open `precedence` order and cross-struct `laws:`. Wire doors (`surface Name(Panel):`) live outside the panel in Layer 2, so core domain modules never import `std/os` or wire codecs.

## Resolution Without Wire Formats

Layer 1 (`import knobs/core`) imports zero `std/os`, zero `std/net`, zero `std/json`, zero wire codecs, and zero surface types. Both the `knobs`/`panel` DSL macros and the raw pragma API (`{.knob.}` + `compilePanel`) live there, alongside `OverlayBuilder` (`initOverlayBuilder`/`emit`/`finish`), which proves rank names, target knob keys, field types, and `Secret[T]` boundaries at compile time.

Operational stacks order authority differently: one daemon runs `cli > env > toml > json > preset > default`, while an in-memory policy engine with no command line runs `orgPolicy > cluster > tenant > default`. No tier names are hardcoded into `nim-knobs` beyond `default` at the bottom. `OrgPanel.rank("orgPolicy")` verifies rank spelling at compile time.

Every authority submits a `KnobOverlay` keyed by `(rank, name)`. Instead of mutating one struct in startup call order, `KnobSession[T]` keeps its resolved state, provenance, notices, and active overlays encapsulated behind read-only getters and replays active overlays in strict precedence order from a fresh copy of base state. Passing overlays from distinct ranks—a `tenant` overlay and an `orgPolicy` baseline—in either order within a batch yields the same resolved state; within identical ranks, application order breaks ties. Re-applying `(rank, name)` replaces the prior overlay in place, and `retract(rank, name)` or `retractMany(...)` removes overlays cleanly so dropped keys revert to lower ranks or defaults. If any parser, lock, law, or `check` invariant fails, the operation aborts atomically and leaves the previous session untouched.

Every knob stamps its winning origin (`session.source("min-workers")`), and any higher-rank override that changes a lower rank's value emits a structured `KnobNotice(kind: nkShadowed)` with `used=... discarded=...`. Sequence fields default to highest-rank replacement; placing a `seq` knob inside `prepend {allowCidrs}` composes entries from highest rank to lowest rank (replacing any static struct default). Marking an entry `mandatory = true` asserts that the final resolved live state equals that exact typed value and that its gate chain stays open: lower-rank scalar disagreements are already outranked, while conflicting higher-rank or same-rank overrides, any extra items added to a `mandatory` `prepend` list, or closing a gate over a locked child all fail atomically.

![Overlapping rubber stamps pressed onto a single plate](images/story/02-stamps.jpg)
*CLI, env, TOML, preset, and org policy stamping the same key.*

Here is a pure Layer 1 policy panel with zero OS or wire imports:

```nim
import knobs/core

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

Because `CorpBaseline` is compiled into the binary as a constant, `verifyOrgPanel` runs the parser, rank check, law graph, and `check` suite inside `static:` before codegen. Editing `CorpBaseline` to set `min-workers = 32` against `max-workers = 16` stops `nim c` before linking.

## Four Interlocks at Compile Time

Cross-option dependencies usually hide in procedural `if` branches that only run when tests happen to hit that combination. A `panel` states them directly as four graph laws:

- `a ==> b` (**implies**): enabling boolean `a` activates boolean `b` (and `b`'s gate ancestors) at `a`'s rank, so enabling `mtls` enables `tls` with `mtls`'s provenance.
- `a ?> b` (**gates**): boolean `a` controls whether `b` takes effect. When `node.toml` supplies `tls-cert` while `tls` is `false`, `nim-knobs` validates `tls-cert` immediately, parks it in `deferred` storage, and appends `KnobNotice(kind: nkGateIgnored)` to `notices`. Once another overlay enables `tls = true`—directly or through `mtls ==> tls`—the parked certificate replays into live state with its original `toml` provenance intact. Closing a gate over a `mandatory` child fails atomically (except a boolean locked to `false` whose live typed value is already `false`, or inside a closed `optGroup`).
- `a --> b` (**requires**): active `a` requires active `b`, including mutual pairs (`tlsCert --> tlsKey` and `tlsKey --> tlsCert`).
- `a >< b` (**conflicts**): `a` and `b` cannot be active together (`ephemeral >< dataDir`).

Both `-->` and `><` use one definition of an **active knob**: behind a disabled `?>` gate every child is inert; booleans are active when `true`; strings are active when non-whitespace; `Opt[T]` is active when `isSome()` with a non-empty/true inner value; `seq[T]` is active when any element is non-empty; numeric, `enum`, and non-sentinel `distinct` scalar knobs are active when provenanced by an overlay or seeded by a surface `defaults` rule.

![Mechanical interlocking levers with cover latch and sliding cam](images/story/03-interlocks.jpg)
*`--tls-cert` parsed cleanly; `--tls` was still false.*

Because those four relations are plain Nim data inside `static:`, `compilePanel` and `compileSurface` run a graph prover before C codegen starts. `compilePanel` checks unique `precedence` ranks, acyclicity across `==>`, `?>`, and `==> + ?>` (while allowing mutual `-->` pairs), gate consistency (rejecting `child --> ancestor` and transitive `child ==> ... ==> ancestor`, while allowing gated siblings such as `tls ?> {tlsCert, tlsKey}; tlsCert --> tlsKey`), and panel-level conflict freedom. `compileSurface` then checks surface admission closure so every surface admitting a gated child admits its gate and every surface admitting `a` in `a ==> b` or `a --> b` admits `b`. Both provers compute the transitive **forced-active closure** across irrevocable or non-admitted active defaults, `required` fields, gated required children, `==>`, `-->`, and `?>`, halting compilation if any `><` pair can be forced active together.

In the panel below, `StoragePanel`'s defaults are completely valid (`auditDir = ""`, `ephemeral = true`, `diskMode = false`). Then surface `Embedded` makes `auditDir` required while omitting `ephemeral` from `admits`: every valid call must supply `auditDir`, `auditDir --> diskMode` requires `diskMode`, and no JSON caller can turn `ephemeral` off:

```nim
knobs StorageConf:
  auditDir  string, "Audit log directory."
  ephemeral bool,   "Disable disk writes.", default = true
  diskMode  bool,   "Enable disk storage."

panel StoragePanel(s: StorageConf):
  precedence json > default
  laws:
    auditDir --> diskMode
    ephemeral >< diskMode: "ephemeral cannot combine with disk-mode"

surface Embedded(StoragePanel):
  speaks json
  admits auditDir, diskMode
  requires auditDir: "audit-dir is required"
```

`nim c` rejects `Embedded` during CTFE before codegen starts:

```
Error: unhandled exception: ... unsatisfiable surface 'Embedded':
required knobs force mutually exclusive 'ephemeral' and 'disk-mode' [AssertionDefect]
```

Separate `static:` checks then run every `knobs` struct and panel `check expr: "msg"` predicate against struct defaults (when no `required` field is empty), panel defaults, and every surface's compiled defaults so `init<Panel>Session()` and `init<Surface>()` start valid.

## Multiple Surfaces Over One Panel

Layer 2 (`import knobs`) adds the top-level `surface` macro alongside flat TOML and JSON helpers (`loadToml`, `parseToml`, `toToml`, `toJson`). Every surface parses CLI flags, OS environment prefixes, flat TOML 1.0, or strict flat JSON into named `KnobOverlay` values (`"cli"`, `"env"`, `"toml"`, `"json"`) fed straight into Layer 1.

Mirroring fields into separate structs for a CLI daemon and an embedded C/FFI library splits one configuration across disconnected definitions that drift whenever a default or key name changes.

![Two angled drafting tables separated by a gap with a plumb-bob between them](images/story/04-two-tables.jpg)
*One field added in kernel.nim; four PRs to stay in sync.*

A `surface` declares a compile-time-checked aperture over a shared panel (or directly over a standalone `knobs` struct for a single-binary CLI). Each surface declares which codecs it `speaks`, which structs or knobs it `admits`, which keys it `forbids`, `requires`, hides (`hidden`), or retires (`removed`), plus surface-specific `defaults`, `rename`, and `describe`:

```nim
knobs ControlsConf:
  configFile string, "Path to flat TOML config."
  apiMode    bool,   "Enable API mode.", default = true

knobs ServiceConf:
  port       uint16,         "Listen port.", default = 8080'u16
  maxPeers   int,            "Maximum peers.", default = 50
  tls        bool,           "Enable TLS."
  mtls       bool,           "Enable mutual TLS."
  tlsCert    string,         "TLS certificate path."
  tlsKey     string,         "TLS private key path."
  allowCidrs seq[string],    "Allowed CIDR blocks."
  apiToken   Secret[string], "API bearer token."

panel ServicePanel(ctrl: ControlsConf, svc: ServiceConf):
  precedence orgPolicy > cli > env > toml > json > preset > default

  laws:
    prepend {allowCidrs}
    mtls ==> tls
    tls ?> {tlsCert, tlsKey}
    tlsCert --> tlsKey
    tlsKey --> tlsCert
    check svc.port == 0 or svc.port >= 1024:
      "port must be 0 or >= 1024"

surface OperatorCli(ServicePanel):
  prog "myservice"
  version "1.0.0"
  speaks cli, env("MYSERVICE", "MYSERVICE_OLD"), toml(via = configFile)
  admits ControlsConf, ServiceConf
  removed legacyToken: "legacy-token was removed; use api-token"
  defaults apiMode = false

surface EmbeddedJson(ServicePanel):
  speaks json
  admits apiMode, ServiceConf
  removed legacyToken: "legacy-token was removed; use api-token"
  forbids configFile: "$key is only for the command line"
  requires apiToken: "api-token is required for embedded JSON"
  defaults port = 0
```

CLI/env/TOML surfaces emit `load<Surf>` returning `Result[KnobLoad[State], string]` (where `klLoaded` carries `session: KnobSession[State]` and `klHelp`/`klVersion` carry `text: string`), `parse<Surf>Overlays`, and `help<Surf>`. JSON-only surfaces emit `parse<Surf>` returning `Result[KnobSession[State], string]` directly alongside `parse<Surf>Overlay`. Library code never calls `quit()`.

![Exploded control panel with surface stencil masks and rank tags](images/story/05-panel-masks.jpg)
*10 knobs, 2 surfaces, 0 mirror structs.*

Across Layer 1, pure `knobs/scalars` (`Seconds`), pure `knobs/testing`, OS-free `knobs/json`, Layer 2 wire codecs, and optional `knobs/net` (`IpAddress`, `Port`), the entire library is 19 pure-Nim modules depending only on `nim >= 2.2.4` and `results >= 0.5.1`, with zero `std/json` and zero `std/parsejson`. Both its flat TOML 1.0 parser and its strict RFC 8259 streaming flat JSON parser are self-contained pure-Nim cursor readers: 64-bit `uint64` values survive past `float64`'s `2^53` integer ceiling and signed `high(int64)` while rejecting overlong UTF-8, lone surrogates, NUL truncation, duplicate raw keys, non-regular files/FIFOs, and oversized inputs identically on `--mm:orc` and `--mm:refc`.

Secret masking lives in the Nim type system rather than string search. Post-hoc substring scrubbers (`log.replace(secret, "<redacted>")`) break when a staging token happens to be `"1"`, turning `127.0.0.1` into `<redacted>27.0.0.<redacted>`. Wrapping a field in `Secret[T]` masks it as `<redacted>` in `$`, `explain()`, `overlays()`, `deferredVal()`, `toToml()`, `toJson()`, notices, mandatory errors, and `--help` defaults, rejects downgrading `Secret[T]` into plain fields inside `OverlayBuilder.emit` at compile time, suppresses raw values on parse failure (`"invalid secret value"`), and requires `.reveal()` for explicit access. On the CLI error path, unknown long flags strip values after `=` or `:` and glued short flags (`-tSECRET`) truncate after the first character before echoing.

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

The design boundaries are deliberate. Wire schemas stay flat and compile-time-closed: `[toml.tables]`, nested config sections, dynamic runtime map keys (`plugins.<name>.url`), and git-style subcommand trees are out of scope (while custom `parseKnobScalar` hooks can explicitly opt into validated leaf JSON objects via `knobs/json`). Graph laws (`==>`, `-->`, `?>`, `><`) are proved globally at compile time, whereas pure Nim `check` predicates (which cannot perform filesystem `stat` or socket bind I/O) run at compile time on concrete defaults and constant overlays (`verify<Panel>`), then at runtime on every `apply` and load rather than via an SMT solver.

A `surface` stays a 1:1 projection over existing panel knobs (`rename` and `describe` adjust wire keys and help text). When a product needs 1-to-N lowering from a high-level SDK struct into multiple kernel knobs, write a plain Nim function using `initOverlayBuilder` and `emit` to keep target key, rank, type, and `Secret[T]` checks inside the compiler. `KnobSession[T]` is single-threaded value state requiring caller synchronization if shared across threads. `Secret[T]` guards library diagnostics and formatters, not manual `echo conf.apiToken.reveal()` or OS process tables (`/proc/<pid>/cmdline`, `ps`), so production credentials belong in environment variables, protected files, or file descriptors. Large panels also trade compile-time CTFE work and weaker `nimsuggest` jump-to-definition ergonomics compared to plain procedural functions.

## Prior Art

The failure modes here come from two older fault lines in configuration design: unconstrained implication rules and orderless unification lattices.

Inside the Linux kernel, [Kconfig](https://docs.kernel.org/kbuild/kconfig-language.html) (2002) models thousands of build symbols with `depends on` and `select`. The notorious trap in Kconfig is that `select` forces a target symbol on without checking or activating that target's own `depends on` chain. Because `select` jumps over unmet dependencies, kernel maintainers have spent two decades running `randconfig` build sweeps just to catch broken symbol graphs that Kconfig accepted. Making `a ==> b` transitively activate `b`'s gate ancestors—and rejecting `==> + ?>` cycles and upward `child ==> ... ==> ancestor` edges during `compilePanel`—closes that exact failure class before compilation finishes.

Outside C, [CUE](https://cuelang.org/) (2019, descending from Google's GCL) took the opposite architectural bet: unify schemas and values in a commutative, associative, idempotent lattice where defaults (`*8080 | int`) narrow cleanly without caring about evaluation order. That lattice is unmatched for nested cluster topologies and cross-language fleet manifests. Inside a single native daemon, though, operational overrides are not lattice intersections: when `node.toml` sets `workers = 4` and an operator passes `--workers=8`, unifying `4 & 8` collapses to bottom (`_|_`) unless you build an explicit override layer outside the lattice, and a `.cue` schema still sits across a compiler fence from the binary's native structs unless bridged by code generation.

Other tools stay cleanly on their own sides of the boundary: `getopt` (1980) and Nim's `std/parseopt` beat any macro library for a 10-flag single-source tool; Go's [Viper](https://github.com/spf13/viper) routes files, env, and flags predictably without trying to model cross-field law graphs; Rust's [`clap`](https://docs.rs/clap/) derives CLI parsers and `requires`/`conflicts_with` straight from structs, checking cross-field rules at runtime because Rust procedural macros expand one isolated token stream at a time before type resolution. Nim pairs a compile-time VM (`static:`) with macros that see resolved struct definitions across modules, which is what lets `nim-knobs` keep flat wire adapters outside a pure Layer 1 resolver while running its graph prover directly against the domain structs compiled into the binary.

The practical payoff shows up in two places: contradictory laws or defaults fail inside `nim c`, and when a live service misbehaves, `explain()` prints one provenance line per knob instead of leaving an engineer to grep four config loaders for where `port = 60000` came from.

---

[Read the `nim-knobs` Book](README.md) · [Architecture](../ARCHITECTURE.md) · [Repository](../README.md)
