# 3. Your First Panel: Ranks, Overlays, and Provenance

A standalone `surface` over a `knobs` struct covers a single CLI binary. Real systems have multiple authorities competing over shared settings: an organization security baseline, a cluster profile, a tenant preference, an emergency override, or a mix of CLI, environment, TOML, and JSON inputs.

A **panel** lives in pure Layer 1 (`import knobs/core`) and separates *authority resolution* from *wire parsing*. You do not need `std/os`, CLI flags, environment variables, or JSON to define or run a panel.

## 3.1 Open precedence, overlays, and provenance

<!-- listing: code/ch03/first_panel.nim -->
```nim
# ch03/first_panel.nim
import knobs/core

knobs PolicyConf:
  minWorkers  int,         "Minimum worker threads.", default = 2
  maxWorkers  int,         "Maximum worker threads.", default = 16
  tlsRequired bool,        "Require TLS."
  auditSecret Secret[string], "Audit signing key."

panel OrgPanel(org: PolicyConf):
  precedence orgPolicy > cluster > tenant > default

  laws:
    check org.minWorkers >= 1: "min-workers must be >= 1"
    check org.minWorkers <= org.maxWorkers: "min-workers cannot exceed max-workers"

const CorpBaseline = KnobOverlay(
  rank: OrgPanel.rank("orgPolicy"),
  name: "corp-sec",
  entries: @[
    knobEntry("tls-required", true),
    knobEntry("min-workers", 4),
  ],
)

static:
  doAssert verifyOrgPanel(CorpBaseline).isOk()

var session = initOrgPanelSession()
let tenantOv = KnobOverlay(
  rank: OrgPanel.rank("tenant"),
  name: "team-alpha",
  entries: @[
    knobEntry("min-workers", 2),
    knobEntry("audit-secret", "sk_live_secret"),
  ],
)

# Batch `apply([a, b])` is atomic and rank-ordered regardless of argument order.
doAssert session.apply([tenantOv, CorpBaseline]).isOk()
echo "min-workers: ", session.state.org.minWorkers
echo "source:      ", session.source("min-workers")
echo "notices:     ", session.notices.len
for n in session.notices:
  echo "  ", n.key, ": ", n.reason, " (", n.detail, ")"
echo session.explain()
```

Key pieces introduced here:

- **`import knobs/core`**: imports Layer 1 alone—including `knobs`, `panel`, `KnobSession`, `KnobOverlay`, `OverlayBuilder`, and `Secret[T]`—with zero `std/os` or wire-codec dependencies.
- **`panel OrgPanel(org: PolicyConf):`**: binds one or more `knobs` structs into a composite state struct (`OrgPanelState`, with field `org: PolicyConf`), compiles the law prover at CTFE, and generates `initOrgPanelSession()`, `checkOrgPanelInvariants`, and `verifyOrgPanel(...)` (while universal `session.apply`, `session.retract`, and `session.retractMany` come from `knobs/core`).
- **`precedence orgPolicy > cluster > tenant > default`**: an open, user-declared total order ending in `default`. Rank names are not hardcoded (`preset` and `mode` are not special built-ins); `OrgPanel.rank("orgPolicy")` checks at compile time that `"orgPolicy"` exists in `OrgPanel`'s precedence list.
- **`KnobOverlay` and `knobEntry`**: each authority submits a typed batch tagged with `(rank, name)`. Whenever a strictly higher rank overrides a lower rank's entry with a different typed value, the resolver automatically records a structured `KnobNotice(kind: nkShadowed)` with the winning source and `used=... discarded=...` detail.
- **`static: doAssert verifyOrgPanel(CorpBaseline).isOk()`**: proves a constant baseline overlay at compile time against every parser, rank, law, and `check` invariant before the binary links.
- **`session.apply([tenantOv, CorpBaseline])`**: replays all active overlays in strict rank order from base state. Even though `tenantOv` is listed first in the array, `orgPolicy` outranks `tenant`, so `[tenantOv, CorpBaseline]` and `[CorpBaseline, tenantOv]` produce the exact same resolved state.

Run `first_panel.nim`:

<!-- output: code/ch03/first_panel.nim -->
```
min-workers: 4
source:      orgPolicy (corp-sec)
notices:     1
  min-workers: overridden by orgPolicy (corp-sec) (used=4 discarded=2)
min-workers=4 [orgPolicy (corp-sec)]
max-workers=16 [default]
tls-required=true [orgPolicy (corp-sec)]
audit-secret=<redacted> [tenant (team-alpha)]
```

Every dial now carries stamped provenance: `session.source("min-workers")` reports `orgPolicy (corp-sec)`, `session.notices` records that `tenant` requested `2` and received `4`, and `session.explain()` prints the entire live ledger while redacting `audit-secret`.

## 3.2 In-place replacement, retraction, and atomic rollback

Because `KnobSession` replays active overlays from base state in one pass, two operational properties follow naturally:

1. **In-place replacement & retraction:** Applying a new overlay with the exact same `(rank, name)` replaces the old overlay cleanly, and `session.retract(rank, name)` (or batch `session.retractMany([(r1, n1), (r2, n2)])`) removes named overlays atomically—dropped keys revert to the next highest authority or base default rather than lingering as stale mutations.
2. **Atomic rollback:** If any overlay in a batch fails type parsing, a law check, a `mandatory` lock, or a `check` invariant, `apply` returns `err(...)` and leaves `session.state`, `session.provenance`, `session.notices`, and active overlays completely untouched.

<!-- listing: code/ch03/replace_and_rollback.nim -->
```nim
# ch03/replace_and_rollback.nim
import knobs/core

knobs WorkerConf:
  minWorkers int, "Minimum workers.", default = 2
  maxWorkers int, "Maximum workers.", default = 8

panel WorkerPanel(w: WorkerConf):
  precedence cluster > tenant > default

  laws:
    check w.minWorkers <= w.maxWorkers: "min-workers cannot exceed max-workers"

var session = initWorkerPanelSession()
let t1 = KnobOverlay(
  rank: WorkerPanel.rank("tenant"),
  name: "team-a",
  entries: @[knobEntry("min-workers", 6)],
)
doAssert session.apply(t1).isOk()
echo "after t1:       min=", session.state.w.minWorkers, " max=", session.state.w.maxWorkers

# Same `(rank, name)` replaces `t1` cleanly in place.
let t2 = KnobOverlay(
  rank: WorkerPanel.rank("tenant"),
  name: "team-a",
  entries: @[knobEntry("min-workers", 4)],
)
doAssert session.apply(t2).isOk()
echo "after replace:  min=", session.state.w.minWorkers, " max=", session.state.w.maxWorkers

# Violating `check` rolls back atomically; previous session stays intact.
let bad = KnobOverlay(
  rank: WorkerPanel.rank("cluster"),
  name: "shrink",
  entries: @[knobEntry("max-workers", 2)],
)
let res = session.apply(bad)
echo "bad apply err:  ", res.error()
echo "after rollback: min=", session.state.w.minWorkers, " max=", session.state.w.maxWorkers
```

Run it:

<!-- output: code/ch03/replace_and_rollback.nim -->
```
after t1:       min=6 max=8
after replace:  min=4 max=8
bad apply err:  min-workers cannot exceed max-workers
after rollback: min=4 max=8
```

`t2` replaced `t1` cleanly under `("tenant", "team-a")`, dropping `min-workers` from `6` to `4`. When `bad` attempted to shrink `max-workers` below `min-workers`, the check rejected the batch and preserved `min=4 max=8`.

---

[Contents](README.md) · Previous: [2. Knobs Structs, Types, and Standalone CLIs](02-knobs-and-standalone.md) · Next: [4. Graph Laws and Compile-Time Proofs](04-laws-and-proofs.md)
