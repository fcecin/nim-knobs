# 2. Knobs Structs, Types, and Standalone CLIs

A **`knobs` struct** is a cohesive Nim object holding one subsystem's typed settings. You can declare one with the `knobs` macro—or annotate an existing plain Nim object in place (Chapter 7). When a single binary only needs one CLI/env/TOML entry point, a standalone `knobs` declaration generates the struct, parser, `--help`, TOML loader, redacting `$`, and `check` invariants with zero `panel` boilerplate.

## 2.1 A standalone server configuration

<!-- listing: code/ch02/standalone_server.nim -->
```nim
# ch02/standalone_server.nim
import knobs, knobs/net

knobs ServerConf:
  prog "myserver"
  version "1.0.0"
  env "MYSERVER"
  toml via = configFile

  configFile string,    "Flat TOML config file."
  host       IpAddress, "Bind address.", default = static parseIpAddress("127.0.0.1")
  port       Port,      "TCP port.",     abbr = "p", default = Port(8080)
  minPeers   int,       "Min peers.",    default = 2
  maxPeers   int,       "Max peers.",    default = 50
  timeout    Seconds,   "Dial timeout.", abbr = "t", default = Seconds(10)
  token      Secret[string], "API token.", required

  check minPeers >= 1: "min-peers must be >= 1"
  check minPeers <= maxPeers: "min-peers cannot exceed max-peers"

let loaded = ServerConf.parse(
  args = @["-p", "9000", "--min-peers=4", "--timeout=30s", "--token=sk_live_99"],
  readEnv = false,
).valueOr:
  quit(error)

let sess = loaded.session
echo "host:      ", sess.state.host
echo "port:      ", sess.state.port
echo "min-peers: ", sess.state.minPeers
echo "timeout:   ", sess.state.timeout
echo "summary:   ", $sess.state
```

Walk through every piece introduced in `standalone_server.nim`:

- **`import knobs, knobs/net`**: `knobs` gives the `knobs` macro, built-in scalar parsers (`string`, `bool`, signed/unsigned integers, floats, enums, `Seconds`, `Opt[T]`, `seq[T]`), and wire adapters. Network types (`IpAddress`, `Port`) live in `knobs/net` so core libraries never import `std/net` transitively.
- **Header directives (`prog`, `version`, `env`, `toml via = configFile`)**: tell the macro to compile a single-group surface at CTFE and emit `ServerConf.parse(...)`, `ServerConf.parseCliOverlays(...)`, `ServerConf.load()`, `ServerConf.help()`, `ServerConf.loadToml(path)`, and `ServerConf.parseToml(content)` — all running through Layer 1 `KnobSession` with `cli > env > toml > default` precedence.
- **Field syntax**: `fieldName Type, "help text", [default = expr], [abbr = "x"], [alias = "..."], [hidden], [required]`. CamelCase field names (`minPeers`, `configFile`) automatically map to canonical kebab-case wire keys (`min-peers`, `config-file`) and uppercase snake-case env variables (`MYSERVER_MIN_PEERS`).
- **`Seconds`**: parses human duration strings (`30s`) or raw integer seconds into `Seconds` (`distinct int64`, defined in `knobs/scalars` and re-exported by `knobs`).
- **`Secret[T]` and `required`**: `required` rejects a load if no authority supplies a non-empty value; wrapping a field in `Secret[string]` (from `knobs/core`) masks its value as `<redacted>` in `$`, `explain()`, `diff()`, notices, and `--help` defaults, exposing the raw value only via `.reveal()`.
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

Because `check` clauses bind directly to the struct type via `{.knobCheck.}`, they are not merely runtime assertions. When a `knobs` struct joins a `panel`, the compiler executes every struct and panel `check` against the compiled default state inside `static:`.

Here is a `knobs` struct whose own defaults contradict its `check` rule (`minWorkers = 16`, `maxWorkers = 4`):

<!-- listing: code/ch02/default_check_fails.nim -->
```nim
# ch02/default_check_fails.nim
import knobs

knobs BrokenConf:
  minWorkers int, "Minimum workers.", default = 16
  maxWorkers int, "Maximum workers.", default = 4
  check minWorkers <= maxWorkers: "min-workers cannot exceed max-workers"

panel BrokenPanel(b: BrokenConf):
  precedence cli > default

discard initBrokenPanelSession()
```

It does not wait for startup or a unit test. The Nim compiler stops the build immediately:

<!-- error: code/ch02/default_check_fails.nim -->
```
fatal.nim(53, 5) Error: unhandled exception: BrokenConf defaults violate check invariant: min-workers cannot exceed max-workers [AssertionDefect]
```

And because `{.knobCheck.}` travels with the Nim type symbol itself, struct invariants continue to execute even when another module selectively imports only the type (`from myconfs import ServerConf`), aliases it, or embeds it inside a larger nested struct.

---

[Contents](README.md) · Previous: [1. The Problem: Defaults, Precedence, and Flag Soup](01-the-problem.md) · Next: [3. Your First Panel: Ranks, Overlays, and Provenance](03-first-panel.md)
