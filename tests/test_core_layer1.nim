## Pure Layer 1 test: imports ONLY `knobs/core` (zero `std/os`, zero `std/net`,
## zero wire codecs, zero surface types, zero `knobs/internal/*`).

import std/[strutils, unittest]
import knobs/core

type
  CorePolicyConf* = object
    minWorkers* {.knob("Min workers.").}: int = 2
    maxWorkers* {.knob("Max workers.").}: int = 16
    sampleRate* {.knob("Sample rate.").}: float64 = 0.25
    nanRatio* {.knob("Optional NaN default.").}: float64 = NaN
    tls* {.knob("Enable TLS.").}: bool = false
    mtls* {.knob("Enable mTLS.").}: bool = false
    tlsCert* {.knob("TLS cert path.").}: string
    tlsKey* {.knob("TLS key path.").}: string
    ephemeral* {.knob("Ephemeral mode.").}: bool = false
    dataDir* {.knob("Data dir.").}: string
    token* {.knob("Required API token.", required = true).}: Secret[string]
    allowCidrs* {.knob("Allowed CIDRs.").}: seq[string]
    ports* {.knob("Allowed ports.").}: seq[int]
    weights* {.knob("Weights.").}: seq[float64]
    privCap*: int

  CoreState* = object
    org* {.knobGroup.}: CorePolicyConf

func checkCore(s: CoreState): Result[void, string] =
  if s.org.minWorkers < 1:
    return err("min-workers must be >= 1")
  if s.org.minWorkers > s.org.maxWorkers:
    return err("min-workers cannot exceed max-workers")
  if s.org.privCap > 0 and s.org.maxWorkers > s.org.privCap:
    return err("max-workers exceeds privCap")
  return ok()

const CorePanel* = compilePanel(
  PanelSpec(
    precedence: @["orgPolicy", "cluster", "tenant", "default"],
    prepends: @["allow-cidrs"],
    implies: @[("mtls", "tls")],
    gates: @[("tls", "tls-cert"), ("tls", "tls-key")],
    requires: @[
      KnobRequiresRule(src: "tls-cert", dst: "tls-key"),
      KnobRequiresRule(src: "tls-key", dst: "tls-cert"),
    ],
    conflicts: @[
      KnobConflictRule(
        a: "ephemeral", b: "data-dir", msg: "ephemeral conflicts with data-dir"
      )
    ],
  ),
  [("org", "CorePolicyConf", schemaMetas(CorePolicyConf()))],
)

const
  OrgRank = CorePanel.rank("orgPolicy")
  ClusterRank = CorePanel.rank("cluster")
  TenantRank = CorePanel.rank("tenant")

const GoodBaseline = KnobOverlay(
  rank: OrgRank,
  name: "corp-sec",
  entries: @[
    knobEntry("token", secret("tok_baseline_secret")),
    knobEntry("allow-cidrs", @["10.0.0.0/8"]),
    knobEntry("min-workers", 4),
    knobEntry("ports", [80, 443]),
    knobEntry("weights", [0.25, 0.75]),
  ],
)

const BadMissingReq =
  KnobOverlay(rank: OrgRank, name: "no-token", entries: @[knobEntry("min-workers", 4)])

const BadCheckOv = KnobOverlay(
  rank: OrgRank, entries: @[knobEntry("token", "tok_x"), knobEntry("min-workers", 99)]
)

knobs CoreDslBank:
  minCap int, "Min cap.", default = 1
  maxCap int, "Max cap.", default = 8
  check minCap <= maxCap:
    "min-cap cannot exceed max-cap"

panel CoreDslPanel(b: CoreDslBank):
  precedence fleet > service > default

static:
  doAssert CorePanel.verify(CoreState(), GoodBaseline, invariant = checkCore).isOk()
  doAssert CorePanel.verify(CoreState(), BadMissingReq, invariant = checkCore).isErr()
  doAssert CorePanel.verify(CoreState(), BadCheckOv, invariant = checkCore).isErr()
  doAssert verifyCoreDslPanel(
    KnobOverlay(rank: CoreDslPanel.rank("fleet"), entries: @[knobEntry("min-cap", 4)])
  )
    .isOk()
  doAssert verifyCoreDslPanel(
    KnobOverlay(rank: CoreDslPanel.rank("fleet"), entries: @[knobEntry("min-cap", 99)])
  )
    .isErr()

suite "pure Layer 1 `import knobs/core` standalone without std/os or wire codecs":
  test "sessions, batch apply, named reload, retract, retractMany, OverlayBuilder, Secret[T], transactional priv, and purity":
    var s = CorePanel.initSession(CoreState(), invariant = checkCore).valueOr:
      raiseAssert error

    # Layer 1 purity: wire ranks and lexicographic `cmp` on `KnobRank` are absent.
    check:
      compiles(krDefault)
      not compiles(krCli)
      compiles(cmp(string(OrgRank), string(TenantRank)))
      not compiles(cmp(OrgRank, TenantRank))
      outranks(CorePanel.precedence, OrgRank, TenantRank)
      not outranks(CorePanel.precedence, TenantRank, OrgRank)

    # Cross-overlay invariant + required Secret[string] applied atomically in any rank order.
    let tenantTight = KnobOverlay(
      rank: TenantRank,
      name: "team-a",
      entries: @[
        knobEntry("max-workers", 8),
        knobEntry("token", "sk_live_core_secret"),
        knobEntry("tls-cert", "/etc/tls/a.pem"),
      ],
    )
    var orgBuilder =
      initOverlayBuilder(CoreState, CorePanel, "orgPolicy", name = "policy-1")
    orgBuilder.emit("min-workers", 6)
    orgBuilder.emit("allow-cidrs", @["10.0.0.0/8"], mandatory = true)
    orgBuilder.emit("ports", [80, 443])
    orgBuilder.emit("weights", [0.5, 1.5])
    let orgHighMin = orgBuilder.finish()

    check CorePanel.apply(s, [tenantTight, orgHighMin]).isOk()
    require s.notices.len == 1
    check:
      s.state.org.minWorkers == 6
      s.state.org.maxWorkers == 8
      s.state.org.token.reveal() == "sk_live_core_secret"
      s.state.org.ports == @[80, 443]
      s.state.org.weights == @[0.5, 1.5]
      s.source("min-workers") == "orgPolicy (policy-1)"
      # Gate notice emitted via unified `notices` channel (zero CLI `--` prose).
      s.notices[0].kind == KnobNoticeKind.nkGateIgnored
      s.notices[0].key == "tls-cert"
      s.notices[0].detail == "tls"
      # Type-level `Secret[T]` redacts everything.
      "sk_live_core_secret" notin $s
      "sk_live_core_secret" notin s.explain()
      "sk_live_core_secret" notin $s.state.org
      "sk_live_core_secret" notin $s.state.org.token
      $s.state.org.token == "<redacted>"
      "sk_live_core_secret" notin $tenantTight
      "sk_live_core_secret" notin $tenantTight.entries[1]

    # Universal `session.apply`/`retract` works on raw `compilePanel` sessions too.
    check s
      .apply(
        KnobOverlay(
          rank: ClusterRank,
          name: "tmp-cluster",
          entries: @[knobEntry("max-workers", 7)],
        )
      )
      .isOk()
    check s.state.org.maxWorkers == 7
    check s.retract(ClusterRank, "tmp-cluster").isOk()
    check s.state.org.maxWorkers == 8

    # Direct `s.state` mutation fails at CTFE; `updatePriv` validates atomically.
    check:
      compiles(s.state.org.minWorkers)
      not compiles((s.state.org.minWorkers = 99))
    check s
      .updatePriv(
        proc(st: var CoreState) {.raises: [].} =
          st.org.privCap = 10
          st.org.minWorkers = 99 # Ignored by `copyPrivFields`!
      )
      .isOk()
    check:
      s.state.org.privCap == 10
      s.state.org.minWorkers == 6
    # Violating invariant inside `updatePriv` fails and rolls back `privCap`!
    check s
      .updatePriv(
        proc(st: var CoreState) {.raises: [].} =
          st.org.privCap = 4
      )
      .isErr()
    check s.state.org.privCap == 10
    check CorePanel
      .apply(s, KnobOverlay(rank: OrgRank, entries: @[knobEntry("max-workers", 20)]))
      .isErr()
    check s.state.org.maxWorkers == 8

    # Mandatory `prepend` rejects lower-rank list extensions too.
    let lowerExtend = KnobOverlay(
      rank: TenantRank,
      name: "evil-extend",
      entries: @[knobEntry("allow-cidrs", @["0.0.0.0/0"])],
    )
    check CorePanel.apply(s, lowerExtend).isErr()
    check s.state.org.allowCidrs == @["10.0.0.0/8"]

    # Named policy reload replaces `(rank, name)` in place without history growth.
    let prevLen = s.overlays.len
    let orgReloaded = KnobOverlay(
      rank: OrgRank,
      name: "policy-1",
      entries:
        @[knobEntry("min-workers", 5), knobEntry("allow-cidrs", @["10.1.0.0/16"])],
    )
    check CorePanel.apply(s, orgReloaded).isOk()
    check:
      s.state.org.minWorkers == 5
      s.state.org.allowCidrs == @["10.1.0.0/16"]
      s.overlays.len == prevLen
      "min-workers" in diff(CoreState(), s.state)

    # Retracting `(OrgRank, "policy-1")` reverts min-workers & allow-cidrs cleanly.
    check CorePanel.retract(s, OrgRank, "policy-1").isOk()
    check:
      s.state.org.minWorkers == 2
      s.state.org.allowCidrs.len == 0
      s.overlays.len == prevLen - 1

    # Opening `tls` via `mtls ==> tls` replays `tls-cert` and triggers mutual `-->`.
    check CorePanel
      .apply(
        s,
        KnobOverlay(rank: ClusterRank, name: "c1", entries: @[knobEntry("mtls", true)]),
      )
      .isErr()
    check CorePanel
      .apply(
        s,
        KnobOverlay(
          rank: ClusterRank,
          name: "c1",
          entries: @[knobEntry("mtls", true), knobEntry("tls-key", "/etc/tls/a.key")],
        ),
      )
      .isOk()
    check:
      s.state.org.tls
      s.state.org.tlsCert == "/etc/tls/a.pem"
      s.state.org.tlsKey == "/etc/tls/a.key"
      s.notices.len == 0

    # Pure Layer 1 `panel` DSL supports `retractMany` atomically too.
    var dslSess = initCoreDslPanelSession()
    check dslSess
      .apply(
        [
          KnobOverlay(
            rank: CoreDslPanel.rank("fleet"),
            name: "f1",
            entries: @[knobEntry("min-cap", 6)],
          ),
          KnobOverlay(
            rank: CoreDslPanel.rank("service"),
            name: "s1",
            entries: @[knobEntry("max-cap", 12)],
          ),
        ]
      )
      .isOk()
    check dslSess
      .retractMany(
        [(CoreDslPanel.rank("fleet"), "f1"), (CoreDslPanel.rank("service"), "s1")]
      )
      .isOk()
    check:
      dslSess.state.b.minCap == 1
      dslSess.state.b.maxCap == 8
      dslSess.overlays.len == 0
