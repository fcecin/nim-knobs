# 2. Knobs Structs, Types, and Standalone CLIs

A **`knobs` struct** is a pure Layer 1 Nim object holding one subsystem's typed settings. You can declare one with the `knobs` macro—or annotate an existing plain Nim object in place (Chapter 7). When a single binary only needs one CLI/env/TOML entry point, point a Layer 2 `surface` directly at your `knobs` struct to generate the loader, `--help`, and wire overlay parser with zero `panel` boilerplate.

## 2.1 A standalone server configuration

<!-- listing: code/ch02/standalone_server.nim -->
```nim
# ch02/standalone_server.nim
import knobs, knobs/[net, scalars]

knobs ServerConf:
  configFile string,    "Flat TOML config file."
  host       IpAddress, "Bind address.", default = static parseIpAddress("127.0.0.1")
  port       Port,      "TCP port.",     abbr = "p", default = Port(8080)
  minPeers   int,       "Min peers.",    default = 2
  maxPeers   int,       "Max peers.",    default = 50
  timeout    Seconds,   "Dial timeout.", abbr = "t", default = Seconds(10)
  token      Secret[string], "API token.", required

  check minPeers >= 1: "min-peers must be >= 1"
  check minPeers <= maxPeers: "min-peers cannot exceed max-peers"

surface ServerCli(ServerConf):
  prog "myserver"
  version "1.0.0"
  speaks cli, env("MYSERVER"), toml(via = configFile)

let loaded = loadServerCli(
  args = @["-p", "9000", "--min-peers=4", "--timeout=30s", "--token=sk_live_99"],
  readEnv = false,
).valueOr:
  quit(error)

if loaded.kind != KnobLoadKind.klLoaded:
  echo loaded.text
  quit(0)

let sess = loaded.session
echo "host:      ", sess.state.host
echo "port:      ", sess.state.port
echo "min-peers: ", sess.state.minPeers
echo "timeout:   ", sess.state.timeout
echo "summary:   ", $sess.state
```

Walk through every piece introduced in `standalone_server.nim`:

- **`import knobs, knobs/[net, scalars]`**: `knobs` gives the `knobs` and `surface` macros, built-in scalar parsers (`string`, `bool`, signed/unsigned integers, floats, enums, `Opt[T]`, `seq[T]`), and wire adapters. Opt-in `Seconds` lives in `knobs/scalars` and network types (`IpAddress`, `Port`) live in `knobs/net` so core libraries never pull `std/net` transitively.
- **`knobs ServerConf:`**: declares a pure data struct with fields, defaults, metadata (`abbr`, `alias`, `hidden`, `required`), and type-bound `check` invariants—with zero CLI or OS coupling.
- **`surface ServerCli(ServerConf):`**: attaches a Layer 2 wire surface (`prog`, `version`, `speaks cli, env("MYSERVER"), toml(via = configFile)`) directly onto `ServerConf`, generating `loadServerCli(...)`, `parseServerCliOverlays(...)`, `helpServerCli()`, `initServerCli()`, and `metasServerCli()`—all running through Layer 1 `KnobSession` with `cli > env > toml > default` precedence. Library code never calls `quit()`, so your `main` decides how to handle `klHelp` / `klVersion` or errors.
- **Field syntax**: `fieldName Type, "help text", [default = expr], [abbr = "x"], [alias = "..."], [hidden], [required]`. CamelCase field names (`minPeers`, `configFile`) automatically map to canonical kebab-case wire keys (`min-peers`, `config-file`) and uppercase snake-case env variables (`MYSERVER_MIN_PEERS`). Short options (`abbr`) are case-sensitive POSIX single characters, so `-p` and `-P` can coexist.
- **`Seconds`**: parses duration strings with an `s` suffix (`30s`) or raw integer seconds into `Seconds` (`distinct int64`, defined in `knobs/scalars`).
- **`Secret[T]` and `required`**: `required` rejects a load if no authority supplies a non-empty value; wrapping a field in `Secret[string]` (from `knobs/core`) masks its value as `<redacted>` in `$`, `explain()`, `overlays()`, `deferredVal()`, `toToml()`, `toJson()`, notices, and `--help` defaults, exposing the raw value only via `.reveal()`.
- **`check expr: "msg"`**: attaches a pure Nim invariant directly to the `ServerConf` type via `{.knobCheck.}`.

Run the listing:

<!-- output: code/ch02/standalone_server.nim -->
```
host:      127.0.0.1
port:      9000
min-peers: 4
timeout:   30s
summary:   config-file=, host=127.0.0.1, port=9000, min-peers=4, max-peers=50, timeout=30s, token=<redacted>
```

Notice `summary:` at the bottom: `token` rendered as `<redacted>` automatically while `port`, `min-peers`, and `timeout` parsed from `-p`, `--min-peers=4`, and `30s`.

## 2.2 Struct `check` invariants run at compile time on defaults

Because `check` clauses bind directly to the struct type via `{.knobCheck.}`, they are not merely runtime assertions. When a `knobs` struct, `panel`, or `surface` has no empty `required` fields, the compiler executes every `check` against the compiled default state inside `static:`. (When any active `required` field has an empty default, `check` defers until overlays supply the required value rather than failing on the empty zero struct.)

Here is a `knobs` struct whose own defaults contradict its `check` rule (`minWorkers = 16`, `maxWorkers = 4`):

<!-- listing: code/ch02/default_check_fails.nim -->
```nim
# ch02/default_check_fails.nim
import knobs/core

knobs BrokenConf:
  minWorkers int, "Minimum workers.", default = 16
  maxWorkers int, "Maximum workers.", default = 4
  check minWorkers <= maxWorkers: "min-workers cannot exceed max-workers"

panel BrokenPanel(b: BrokenConf):
  precedence fleet > default

discard initBrokenPanelSession()
```

It does not wait for startup or a unit test. The Nim compiler stops the build immediately:

<!-- error: code/ch02/default_check_fails.nim -->
```
fatal.nim(53, 5) Error: unhandled exception: BrokenConf defaults violate check invariant: min-workers cannot exceed max-workers [AssertionDefect]
```

And because `{.knobCheck.}` travels with the Nim type symbol itself, struct invariants continue to execute even when another module selectively imports only the type (`from myconfs import ServerConf`), aliases it, or embeds it inside a larger nested struct.

## 2.3 Schema-bound domain `laws:` on `knobs`

Intrinsic domain rules (`==>`, `-->`, `?>`, `><`) that hold wherever a struct's fields appear can also be declared directly inside a `laws:` block on `knobs` (leaving `precedence` and `prepend` on `panel`):

- **Proved at definition time with fixpoint defaults:** `knobs` compiles its own local graph inside `static:` and checks that `T()` is already a fixpoint of its laws (`diff(closed, T()) == @[]`). Because this proof instantiates `initSession[T]` at definition time, any custom scalar parser used by a field on that struct (such as `knobs/net` for `Port` or `IpAddress`) must already be imported in the defining module (zero-law `knobs` structs have no such requirement).

<!-- listing: code/ch02/non_fixpoint_fails.nim -->
```nim
# ch02/non_fixpoint_fails.nim
import knobs/core

knobs NonFixpointConf:
  secure bool, "Require secure mode.", default = true
  tls bool, "Enable TLS.", default = false

  laws:
    secure ==> tls
```

<!-- error: code/ch02/non_fixpoint_fails.nim -->
```
fatal.nim(53, 5) Error: unhandled exception: knobs/internal/core_dsl.nim(415, 13) `drifted`gensym2.len == 0` NonFixpointConf defaults are not a fixpoint of its laws (resolved values differ for: tls; update default values explicitly) [AssertionDefect]
```

- **Travels automatically with the type:** Just like `{.knobCheck.}`, schema-bound laws bind early to local field ordinals (`{.knobLaws.}` -> `KnobMeta.declaredLaws`), so local globs never capture outer frontend knobs, repeated prefixed `group` embeddings (`primary` / `backup`) rebase cleanly with prefixed custom messages, `optGroup` refines inner `?>` gates into a single-parent tree, and standalone `surface S(MyConf):`, `parseToml`/`loadToml`, raw `compilePanel`, and isolated `panel`s all enforce the exact same domain laws automatically.

---

[Contents](README.md) · Previous: [1. The Problem: Defaults, Precedence, and Flag Soup](01-the-problem.md) · Next: [3. Your First Panel: Ranks, Overlays, and Provenance](03-first-panel.md)
