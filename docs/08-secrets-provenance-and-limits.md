**Part IV. Operations & Boundaries**

*Secret redaction, wire safety, diagnostics, and where not to use `nim-knobs`.*

# 8. Secrets, Provenance, and Honest Limits

Configuration touches the most sensitive credentials in a process and sits directly on the error-reporting path. This chapter covers structural secret redaction, flat wire codec guarantees, and the exact boundaries where simpler or rival tools fit better.

## 8.1 Type-level `Secret[T]` redaction (and why regex scrubbing fails)

Post-hoc log scrubbers (`log.replace(secretVal, "<redacted>")`) break on short staging secrets: if a test token happens to be `"1"`, substring scrubbing turns `127.0.0.1` into `<redacted>27.0.0.<redacted>`, corrupting logs and leaking the secret's characters through redaction positions.

`nim-knobs` redacts **at the Nim type level** via `Secret[T]` (`secret(v)` / `.reveal()`), with zero string-key sideband tables:

1. Wrapping a field in `Secret[T]` masks non-empty values as `<redacted>` everywhere `$` runs — the field itself (`$sess.state.apiToken`), the struct (`$sess.state`), `KnobSession.$`, `KnobLoad.$`, `explain()`, `overlays()`, `deferredVal()`, `toToml()`, `toJson()`, `notices`, `mandatory` error messages, and `--help` defaults — while leaving identical text in unrelated fields (`host = "127.0.0.1"`) untouched.
2. Parse errors on a `Secret[T]` field return `"invalid secret value"` without echoing the raw input, `Secret[T]` parsers reject the literal `"<redacted>"` marker so redacted `toJson`/`toToml`/`overlays()` dumps can never silently reload as real credentials, unknown CLI flags strip `=` / `:` values before echoing the key (so `--api-tokne=SUPERSECRET` prints `unknown option: --api-tokne`), glued short options (`-tSECRET`) never echo trailing characters, `deferredVal()` redacts gated `Secret[T]` values, `OverlayBuilder.emit` forbids downgrading `Secret[T]` into a non-`Secret` target at compile time, and JSON/TOML syntax errors never echo raw values.
3. Application code only accesses the raw value through an explicit `.reveal()` call, keeping secret access visible in code review.

<!-- listing: code/ch08/secrets_and_redaction.nim -->
```nim
# ch08/secrets_and_redaction.nim
import std/strutils
import knobs

knobs SecretConf:
  apiToken Secret[string], "API bearer token.", abbr = "t"
  host     string,         "Bind host.",        default = "127.0.0.1"

surface SecretCli(SecretConf):
  prog "vault"
  version "1.0.0"
  speaks cli

let loaded = loadSecretCli(
  args = @["--api-token=1", "--host=127.0.0.1"],
  readEnv = false,
).valueOr:
  quit(error)

let sess = loaded.session

# Type-level `Secret[T]` masks itself everywhere without touching "1" in "127.0.0.1".
echo "field:   ", $sess.state.apiToken
echo "struct:  ", $sess.state
echo sess.explain()
echo "reveal:  ", sess.state.apiToken.reveal()

# Unknown option values are stripped before formatting diagnostics.
let splitUnknown = loadSecretCli(args = @["--api-tokne=SUPERSECRET"], readEnv = false)
echo "split typo: ", splitUnknown.error()

# `overlays()`, `toToml()`, and `toJson()` inherit Secret[T] redaction too.
let rotated = SecretConf(apiToken: secret("sk_live_probe_999"), host: "127.0.0.1")
doAssert "sk_live_probe_999" notin toToml(rotated)
doAssert "sk_live_probe_999" notin toJson(rotated)
echo "diff keys: ", diff(sess.state, rotated)
```

Run it:

<!-- output: code/ch08/secrets_and_redaction.nim -->
```
field:   <redacted>
struct:  api-token=<redacted>, host=127.0.0.1
api-token=<redacted> [cli (--api-token)]
host=127.0.0.1 [cli (--host)]
reveal:  1
split typo: unknown option: --api-tokne
diff keys: @["api-token"]
```

**Operational boundary:** `Secret[T]` redacts every library formatter and diagnostic path automatically, including direct prints of member structs (`echo sess.state.svc`) and single fields (`echo sess.state.apiToken`). Redaction does **not** stop application code from explicitly printing `sess.state.apiToken.reveal()`, and no user-space parser can hide command-line flags from OS process tables (`/proc/<pid>/cmdline`, `ps`, shell history) before the process starts. Pass production credentials via environment variables, protected files, or file descriptors rather than `argv`.

## 8.2 Flat wire codec guarantees

- **Flat TOML 1.0 (`loadToml` / `parseToml` / `toToml` / `toml(via = ...)`):** Pure-Nim parser supporting strings, booleans, decimal/hex/oct/bin signed and `uint64` integers, finite floats, and flat arrays (validated against each knob's element type and bounded by `MaxTomlBytes`, `MaxTomlArrayItems`, and `MaxTomlTotalItems`), with bounded regular-file reads rejecting non-regular files and oversized inputs. Explicitly rejects `[tables]`, dotted keys, bare `\r`, `inf`/`nan`, and TOML dates/times.
- **Flat streaming JSON (`speaks json` / `toJson` / `knobs/json`):** Pure-Nim strict RFC 8259 cursor parser with zero `std/json` and zero `std/parsejson`. Parses full 64-bit unsigned integers (`uint64`) from raw tokens without `int64`/`float64` precision loss, enforces strict UTF-8 and valid UTF-16 surrogate pairs, rejects NUL truncation, comments, leading zeros, raw control characters, top-level nested arrays, top-level `null` array elements, and duplicate raw keys (even inside leaf objects), bounds total visited items, and runs identically on `--mm:orc` and `--mm:refc`. Built-in scalar types reject nested JSON objects (`"nested JSON objects are not supported"`), while custom `parseKnobScalar` hooks can explicitly decode validated `ksJsonObject` leaf payloads (bounded RFC 8259 JSON up to depth 32, including object arrays) via `knobs/json` (`parseJsonFlatObject`). On JSON surfaces, `"forbiddenKey": null` is treated as absent so FFI host structs with nullable fields serialize without extra plumbing, while `"removedKey": null` still rejects with the tombstone migration error.

## 8.3 Hard limits and when not to use `nim-knobs`

Every library pays a trade. Use a simpler or specialized tool instead of `nim-knobs` when your problem sits outside these boundaries:

| Your Situation | Better Choice | Why |
| --- | --- | --- |
| **5–12 flat flags from one source**, no policy hierarchy | `std/parseopt` | 30 lines, zero macro compile time, trivial to read. |
| **I/O validation inline** (`stat` cert files, bind sockets) or strict zero-macro code policy | Explicit procedural Nim/Go/Zig code | `check` predicates must be pure CTFE-evaluable Nim; macro-generated procs have weaker `nimsuggest` jump-to-definition than hand-written procs. |
| **Git-style subcommand trees** and shell completions | `cligen` or a CLI command framework | `nim-knobs` handles options and multi-surface configuration, not multi-level subcommands. |
| **Deeply nested document schemas or dynamic map keys** (Envoy routes, Kubernetes CRDs, TOML `[tables]`) | Tree-structured TOML/YAML/JSON codec | Wire codecs are strictly flat key-value by design and panel schemas are statically closed. |
| **Cross-language fleet manifest generation** (Terraform, K8s, OS images) | CUE, Dhall, or NixOS modules | `nim-knobs` lives inside the Nim compiler (`>= 2.2.4`). |
| **External security compliance** decoupled from binary releases | OPA / Rego or admission webhooks | In-binary locks complement external fleet admission rather than replacing it. |
| **Distributed live feature-flag streaming** (percentage rollouts, remote push) | OpenFeature / Envoy xDS / Consul | `KnobSession[T]` is single-threaded deterministic in-process value state (synchronize externally across threads). |
| **Symbolic proofs over unbounded numeric formulas** (`for all x, y: f(x, y)`) | SMT solver (Z3) or proof assistant | Finite graph laws (`==>`, `-->`, `?>`, `><`) are proved globally at CTFE; pure `check` predicates are executed on concrete defaults, constant overlays (`verify<Panel>`), and runtime states. |

---

[Contents](README.md) · Previous: [7. Pure Layer 1 (`knobs/core`), Custom Scalars, and Domain Structs](07-pure-core-and-extensions.md) · Next: [A. Syntax & API Reference](appendix-a-reference.md)
