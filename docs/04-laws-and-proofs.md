**Part II. Laws & Compile-Time Proofs**

*Implication, requirement, gates, conflicts, lists, and `check` invariants.*

# 4. Graph Laws and Compile-Time Proofs

Procedural validation checks only the single flag combination currently being executed. `nim-knobs` expresses structural cross-knob relationships as four declarative **graph laws** inside `laws:`, which `compilePanel` proves statically inside `static:` before codegen.

## 4.1 The four graph laws and the "active" predicate

| Law | Type Domain | Runtime Semantics | Compile-Time Proof |
| --- | --- | --- | --- |
| `a ==> b` | `bool ==> bool` | Enabling `a` activates `b` (and `b`'s gate ancestors) at `a`'s rank | Both sides `bool`; acyclic alone, with `?>`, and with `-->`; gated child cannot imply its own gate ancestor |
| `a --> b` | `any --> any` | Active `a` requires active `b`; fails validation if `b` is inactive | Acyclic alone and with `==>`; forbids `child --> ancestor`; every surface admitting `a` admits `b` |
| `a ?> b` | `bool ?> any` | `a` gates `b`; when `a` is `false`, `b` is validated, deferred, and warned | Parent is `bool`; acyclic; every surface admitting `b` admits `a` |
| `a >< b` | `any >< any` | `a` and `b` cannot be active together | No self-conflict; forced-active closure cannot force both `a` and `b` active |

Both `-->` and `><` share one unified definition of an **active knob**:

- Behind a disabled `?>` gate, a knob is always **inert** (not active).
- A `bool` knob is active when `true`.
- A `string`, `Opt[T]`, or `seq[T]` knob is active when non-empty / `isSome()`.
- Numeric, `enum`, and `distinct` scalar knobs are active when **provenanced** (set by an overlay rather than untouched default).

## 4.2 Laws in action

<!-- listing: code/ch04/laws_live.nim -->
```nim
# ch04/laws_live.nim
import knobs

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

Setting `mtls = true` automatically threw `tls = true` at rank `cli` (provenance `cli (implied by mtls)`), which opened the `tls ?> {tlsCert, tlsKey}` gate so `tls-cert` and `tls-key` applied live and satisfied `tlsCert --> tlsKey`. Attempting to combine `ephemeral = true` with a non-empty `data-dir` failed with the declared conflict message.

## 4.3 Compile-time proof: cyclic implications fail compilation

If two implications form a cycle (`alpha ==> beta` and `beta ==> alpha`), the compiler stops during `compilePanel`:

<!-- listing: code/ch04/cycle_fails.nim -->
```nim
# ch04/cycle_fails.nim
import knobs

knobs CycleConf:
  alpha bool, "Enable alpha."
  beta  bool, "Enable beta."

panel CyclePanel(c: CycleConf):
  precedence cli > default

  laws:
    alpha ==> beta
    beta ==> alpha
```

Compiler output:

<!-- error: code/ch04/cycle_fails.nim -->
```
fatal.nim(53, 5) Error: unhandled exception: knobs/internal/prover.nim(69, 7) `state.getOrDefault(v) != 1` panel implies (==>) cycle at 'beta' [AssertionDefect]
```

The prover checks acyclicity across `==>`, `-->`, `?>`, the combined graph `==> + ?>`, and the combined graph `==> + -->`.

## 4.4 Compile-time proof: forced-active closure vs. `><` conflicts

Contradictions rarely appear as an obvious `a >< a` line. They hide across chains of defaults, implications, required fields, and surface restrictions.

In `forced_conflict_fails.nim`, `auditLog` and `ephemeral` both default to `true`, `auditLog ==> diskMode`, and `ephemeral >< diskMode`. Because surface `Embedded` does not even admit `ephemeral`, no JSON input could ever turn `ephemeral` off—making the surface mathematically unsatisfiable:

<!-- listing: code/ch04/forced_conflict_fails.nim -->
```nim
# ch04/forced_conflict_fails.nim
import knobs

knobs StorageConf:
  auditLog  bool,   "Write audit records.", default = true
  ephemeral bool,   "Disable disk writes.", default = true
  diskMode  bool,   "Enable disk storage."

panel StoragePanel(s: StorageConf):
  precedence json > default

  laws:
    auditLog ==> diskMode
    ephemeral >< diskMode: "ephemeral cannot combine with disk-mode"

  surface Embedded:
    speaks json
    admits auditLog, diskMode
```

The panel's compile-time verification catches the default contradiction immediately (and `compileSurface` additionally proves forced-active closure across `==>`, `-->`, `?>`, `required`, gated required children, and non-admitted active defaults even when `auditLog` defaults to `false`), rejecting the build before a binary can link:

<!-- error: code/ch04/forced_conflict_fails.nim -->
```
fatal.nim(53, 5) Error: unhandled exception: StoragePanel default state violates panel laws: ephemeral cannot combine with disk-mode [AssertionDefect]
```

Note the exact proof boundary: the four graph laws are proved globally across all forced-active paths at compile time, whereas arbitrary pure Nim `check expr: "msg"` predicates are executed at compile time on concrete default states (`knobs` struct, panel, and every surface) and on constant overlays passed to `verify<Panel>`, and enforced at runtime on every `apply` and load.

---

[Contents](README.md) · Previous: [3. Your First Panel: Ranks, Overlays, and Provenance](03-first-panel.md) · Next: [5. Gates, Deferred Replay, `prepend`, and `mandatory` Locks](05-gates-prepend-locks.md)
