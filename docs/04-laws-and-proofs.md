**Part II. Laws & Compile-Time Proofs**

*Implication, requirement, gates, conflicts, lists, and `check` invariants.*

# 4. Graph Laws and Compile-Time Proofs

Procedural validation checks only the single flag combination currently being executed. `nim-knobs` expresses structural cross-knob relationships as four declarative **graph laws** inside `laws:`, which `compilePanel` proves statically inside `static:` before codegen.

## 4.1 The four graph laws and the "active" predicate

| Law | Type Domain | Runtime Semantics | Compile-Time Proof |
| --- | --- | --- | --- |
| `a ==> b` | `bool ==> bool` | Enabling `a` activates `b` (and `b`'s gate ancestors) at `a`'s rank | Both sides `bool`; acyclic alone and with `?>`; gated child cannot imply its own gate ancestor; every surface admitting `a` admits `b` (and any reachable default-true `a` must be admitted) |
| `a --> b` | `any --> any` | Active `a` requires active `b`; fails validation if `b` is inactive (mutual pairs like `tlsCert --> tlsKey; tlsKey --> tlsCert` are allowed) | No self-requires (`a --> a`); forbids `child --> ancestor`; every surface admitting `a` admits `b` (and non-admitted default-active `a` requires `b` to be admitted or provably always-on) |
| `a ?> b` | `bool ?> any` | `a` gates `b`; when `a` is `false`, `b` is validated, deferred, and warned (except explicit `false` booleans and empty lists) | Parent is `bool`; acyclic; multiple parents on one child must form one chain; every surface admitting `b` admits `a` |
| `a >< b` | `any >< any` | `a` and `b` cannot be active together | No self-conflict; forced-active closure cannot force both `a` and `b` active |

Both `-->` and `><` share one unified definition of an **active knob**:

- Behind a disabled `?>` gate, a knob is always **inert** (not active).
- A `bool` knob is active when `true`.
- A `string` knob is active when non-whitespace; an `Opt[T]` knob is active when `isSome()` and its inner value is non-empty / `true` (`Opt.some("")` and `Opt.some(false)` are inactive); a `seq[T]` knob is active when it has at least one non-empty element (so `@[" "]` is inactive while `@[false]` is active).
- Numeric, `enum`, and non-sentinel `distinct` scalar knobs are active when **provenanced** (set by an overlay or explicitly seeded by a surface `defaults` rule, rather than untouched default).

## 4.2 Laws in action

<!-- listing: code/ch04/laws_live.nim -->
```nim
# ch04/laws_live.nim
import knobs/core

knobs NetConf:
  tls       bool,   "Enable TLS."
  mtls      bool,   "Enable mutual TLS."
  tlsCert   string, "TLS certificate path."
  tlsKey    string, "TLS private key path."
  ephemeral bool,   "Disable persistence."
  dataDir   string, "Data directory."

panel NetPanel(net: NetConf):
  precedence cli > preset > default

  laws:
    mtls ==> tls
    tls ?> {tlsCert, tlsKey}
    tlsCert --> tlsKey
    tlsKey --> tlsCert
    ephemeral >< dataDir: "cannot combine ephemeral with data-dir"

var session = initNetPanelSession()
let okOv = KnobOverlay(
  rank: NetPanel.rank("cli"),
  name: "args",
  entries: @[
    knobEntry("mtls", true),
    knobEntry("tls-cert", "/etc/cert.pem"),
    knobEntry("tls-key", "/etc/key.pem"),
  ],
)
doAssert session.apply(okOv).isOk()
echo "tls (implied by mtls): ", session.state.net.tls, " [", session.source("tls"), "]"

let badConflict = KnobOverlay(
  rank: NetPanel.rank("cli"),
  name: "conflict",
  entries: @[
    knobEntry("ephemeral", true),
    knobEntry("data-dir", "/var/lib/node"),
  ],
)
echo "conflict err: ", session.apply(badConflict).error()
```

Run it:

<!-- output: code/ch04/laws_live.nim -->
```
tls (implied by mtls): true [cli (implied by mtls)]
conflict err: cannot combine ephemeral with data-dir
```

Setting `mtls = true` automatically threw `tls = true` at rank `cli` (provenance `cli (implied by mtls)`), which opened the `tls ?> {tlsCert, tlsKey}` gate so `tls-cert` and `tls-key` applied live and satisfied mutual `tlsCert --> tlsKey; tlsKey --> tlsCert`. Attempting to combine `ephemeral = true` with a non-empty `data-dir` failed with the declared conflict message.

## 4.3 Compile-time proof: cyclic implications fail compilation

If two implications form a cycle (`alpha ==> beta` and `beta ==> alpha`), the compiler stops during `compilePanel`:

<!-- listing: code/ch04/cycle_fails.nim -->
```nim
# ch04/cycle_fails.nim
import knobs/core

knobs CycleConf:
  alpha bool, "Enable alpha."
  beta  bool, "Enable beta."

panel CyclePanel(c: CycleConf):
  precedence fleet > default

  laws:
    alpha ==> beta
    beta ==> alpha
```

Compiler output:

<!-- error: code/ch04/cycle_fails.nim -->
```
fatal.nim(53, 5) Error: unhandled exception: knobs/internal/prover.nim(72, 3) `res.isOk()` panel implies (==>) cycle at 'beta' (via 'alpha' from panel) [AssertionDefect]
```

The prover checks acyclicity across `==>`, `?>`, and the combined graph `==> + ?>`. Mutual requirements (`tlsCert --> tlsKey` and `tlsKey --> tlsCert`) are allowed because `-->` is a check rather than a state mutation.

## 4.4 Compile-time proof: forced-active closure vs. `><` conflicts

Contradictions rarely appear as an obvious `a >< a` line. They hide across chains of defaults, requirements, implications, and surface restrictions.

In `forced_conflict_fails.nim`, `StoragePanel`'s own defaults are completely valid (`auditDir = ""`, `ephemeral = true`, `diskMode = false`), so `StoragePanel` compiles cleanly. Then surface `Embedded` makes `auditDir` required while omitting `ephemeral` from `admits`: every valid call must supply `auditDir`, `auditDir --> diskMode` forces `diskMode` active, and `ephemeral` cannot be turned off on `Embedded`, making `Embedded` mathematically unsatisfiable:

<!-- listing: code/ch04/forced_conflict_fails.nim -->
```nim
# ch04/forced_conflict_fails.nim
import knobs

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

`compileSurface`'s forced-active closure catches the contradiction at compile time before a binary can link:

<!-- error: code/ch04/forced_conflict_fails.nim -->
```
fatal.nim(53, 5) Error: unhandled exception: knobs/internal/surface.nim(301, 7) `not (c.a in forced and c.b in forced)` unsatisfiable surface 'Embedded': required knobs force mutually exclusive 'ephemeral' and 'disk-mode' [AssertionDefect]
```

Note the exact proof boundary: the four graph laws are proved globally across all forced-active paths at compile time, whereas arbitrary pure Nim `check expr: "msg"` predicates are executed at compile time on concrete default states (whenever no active `required` knob is empty) and on constant overlays passed to `verify<Panel>`, and enforced at runtime on every `apply` and load.

## 4.5 Where laws live: schema-bound (`knobs`) vs. assembly (`panel`)

When two isolated frontends share a core schema `{b, c, d, e, f}` while owning disjoint outer knobs (`{a, b..f}` for a CLI binary and `{b..f, g}` for an embedded library), place each law on the narrowest owner:

- **On `knobs` (`laws:` with `==>`, `-->`, `?>`, `><`):** intrinsic domain physics over `{b..f}` that must hold in every binary, library, standalone `surface`, or `loadToml`/`parseToml` consumer. Endpoints and globs bind early to schema-local ordinals (preventing outer glob capture and handling repeated `group` / `optGroup` embeddings losslessly), defaults must be a fixpoint of the schema's laws, and every consuming `panel` re-proves the merged graph globally while `assertPanelMatchesState` (CTFE) and `initSession` (runtime) verify the panel against reflected `T` metadata (note that explicit `validate = false` on `initSession`/`apply` still allows staging partial overlays before validation).
- **On `panel` (`precedence`, `prepend`, and cross-group `laws:`):** entrypoint authority order, list accumulation policy (`prepend`, exposed via `KnobMeta.isPrepend`), and rules spanning frontend-specific groups (`a` or `g` interacting with `{b..f}`). Placing `prepend` inside a `knobs` `laws:` block fails at compile time:

<!-- listing: code/ch04/prepend_on_knobs_fails.nim -->
```nim
# ch04/prepend_on_knobs_fails.nim
import knobs/core

knobs BadPrependConf:
  peers seq[string], "Bootstrap peers."

  laws:
    prepend {peers}
```

<!-- error: code/ch04/prepend_on_knobs_fails.nim -->
```
docs/code/ch04/prepend_on_knobs_fails.nim(8, 5) Error: `prepend` is an overlay-authority rule; declare it inside a `panel` `laws:` block
```

---

[Contents](README.md) · Previous: [3. Your First Panel: Ranks, Overlays, and Provenance](03-first-panel.md) · Next: [5. Gates, Deferred Replay, `prepend`, and `mandatory` Locks](05-gates-prepend-locks.md)
