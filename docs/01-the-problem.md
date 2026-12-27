**Part I. Foundations**

*Why configuration breaks, knobs structs, and your first compiled panel.*

# 1. The Problem: Defaults, Precedence, and Flag Soup

Before introducing any macro or library call, look at 23 lines of ordinary Nim configuration code. It has no external dependencies, parses cleanly, and already exhibits two bugs that survive code review in real services.

## 1.1 A plain loader with two silent failures

Suppose a node reads `maxPeers` from a CLI flag and a deployment preset, and reads TLS certificate paths from a config file.

<!-- listing: code/ch01/plain_config_bugs.nim -->
```nim
# ch01/plain_config_bugs.nim
type
  NodeConf = object
    maxPeers: int
    tls: bool
    tlsCert: string
    tlsKey: string

proc loadPlain(cliMaxPeers: int, presetMaxPeers: int): NodeConf =
  var c = NodeConf(maxPeers: 50, tls: false)
  # Bug 1: Setting `tlsCert` without `tls = true` is silently ignored.
  c.tlsCert = "/etc/certs/node.pem"
  # Bug 2: Cannot distinguish explicit `--max-peers=0` from "unset".
  c.maxPeers = cliMaxPeers
  if c.maxPeers == 0:
    c.maxPeers = presetMaxPeers
  c

let conf = loadPlain(cliMaxPeers = 0, presetMaxPeers = 25)
echo "max-peers (wanted 0): ", conf.maxPeers
echo "tls active:           ", conf.tls
echo "tls-cert on disk:     ", conf.tlsCert
```

Run it when an operator explicitly passes `--max-peers=0` to disable outbound peering, while a config file sets `tlsCert` without enabling `tls`:

<!-- output: code/ch01/plain_config_bugs.nim -->
```
max-peers (wanted 0): 25
tls active:           false
tls-cert on disk:     /etc/certs/node.pem
```

Two bugs happened without raising a single error or printing a warning:

1. **Zero provenance.** `loadPlain` checked `if c.maxPeers == 0` to decide whether the CLI supplied a value. Because `0` is both the zero value of `int` and a valid explicit choice, the lower-ranked preset (`25`) silently overwrote the operator's explicit `0`.
2. **Ghost setting behind a closed toggle.** `tlsCert` holds `"/etc/certs/node.pem"`, while `tls` is `false`. Nothing in the parser warned that the certificate path is inert, and nothing checked that `tlsKey` is missing. The file on disk looks TLS-hardened while the process listens in cleartext.

## 1.2 Why small patches stop scaling

You can patch both bugs in 23 lines: wrap `maxPeers` in `Option[int]` and add `if c.tlsCert.len > 0 and not c.tls: echo "warning: ..."`.

At 50 settings and 4 authorities, that approach breaks down along four axes:

| Failure Mode | What Plain Code Does | What Breaks at Scale |
| --- | --- | --- |
| **Competing defaults** | Struct init sets `port = 8080`, CLI `--help` documents `8080`, embedded JSON wrapper sets `port = 0`. | Changing one site drifts the others; tests on each wrapper pass in isolation while production binds the wrong port. |
| **Precedence drift** | `applyCli`, `applyEnv`, `applyToml`, `applyPreset` mutate one struct in sequence. | Reordering two function calls inverts precedence; replacing a runtime policy leaves stale fields behind from the previous one. |
| **Scattered laws** | Mutual exclusions (`ephemeral` vs `dataDir`), implications (`mtls` enables `tls`), and range checks live in procedural `if`s. | Nothing checks whether two defaults and a law contradict each other before deployment, or whether a surface exposes `tlsCert` without `tls`. |
| **Leak-prone diagnostics** | Unknown-flag handlers echo `argv` verbatim; log scrubbers run string `.replace(secret, "<redacted>")`. | Flag values (`--api-token=SECRET` or glued `-tSECRET`) hit stderr; short staging secrets (`"1"`, `"on"`) corrupt unrelated log lines. |

## 1.3 Separating authority from wire parsing

`nim-knobs` splits the problem into two layers:

1. **Knobs and Panels (Chapters 2–5).** Declare typed settings once in a `knobs` struct (or annotate existing plain Nim structs). Compose `knobs` structs into a `panel` with an explicit `precedence` order, four compile-time-proved graph laws (`==>`, `-->`, `?>`, `><`), `prepend` list rules, and native `check` invariants. Every authority enters as a ranked `KnobOverlay` replayed in one pass with full `source()` provenance.
2. **Thin Surfaces (Chapters 6–8).** Project CLI flags, OS environment prefixes, flat TOML 1.0, and flat streaming JSON over the same compiled panel—without shadow structs, without duplicated defaults, and with structural `<redacted>` hygiene across every output.

If your binary has 8 flat flags from one source and no cross-field policy hierarchy, keep `std/parseopt` (Chapter 8 documents the exact boundary). When authorities collide, start with a `knobs` struct.

---

[Contents](README.md) · Previous: [Preface](00-preface.md) · Next: [2. Knobs Structs, Types, and Standalone CLIs](02-knobs-and-standalone.md)
