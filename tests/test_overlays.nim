import std/[os, strutils, tables, unittest]
import knobs, knobs/scalars
import knobs/internal/surface

func gateNoticeKeys(s: KnobSession): seq[tuple[key, gate: string]] =
  for n in s.notices:
    if n.kind == KnobNoticeKind.nkGateIgnored:
      result.add((n.key, n.detail))

func shadowNotices(s: KnobSession): seq[KnobNotice] =
  for n in s.notices:
    if n.kind == KnobNoticeKind.nkShadowed:
      result.add(n)

type
  DistinctSecret* = distinct string
  Millis* = distinct int64

  OverlayRestSub* = object
    port* {.knob("REST port.").}: uint16 = 8645'u16
    tls* {.knob("REST TLS.").}: bool = true
    admin* {.knob("REST admin.").}: bool = false
    flush* {.knob("REST flush.").}: Millis = Millis(1000)
    apiKey* {.knob("REST API key.", required = true).}: string
    keys* {.knob("REST keys.", required = true).}: seq[string]
    privHandle*: string

  LiveOptSub* = object
    port* {.knob("Live port.").}: uint16 = 8080'u16
    child* {.knob("Live child.").}: bool = true

  NestedInnerSub* = object
    sub* {.knob("Nested inner sub.").}: bool = false

  NestedOuterSub* = object
    inner* {.knobOptGroup("inner", "inner", "Nested inner optGroup.").}:
      Opt[NestedInnerSub] = Opt.some(NestedInnerSub())

func `==`*(a, b: Millis): bool {.borrow.}
func `==`*(a, b: DistinctSecret): bool {.borrow.}

func parseKnobScalar*(T: type Millis, s: KnobScalar): Result[Millis, string] =
  let raw = (?expectStringScalar(s)).strip()
  if not raw.endsWith("s"):
    return err("expected seconds suffix like '5s'")
  let secs = ?parseUnsignedValue[uint32](raw[0 .. ^2])
  ok(Millis(int64(secs) * 1000'i64))

func parseKnobScalar*(
    T: type DistinctSecret, s: KnobScalar
): Result[DistinctSecret, string] =
  ok(DistinctSecret(?expectStringScalar(s)))

knobs NetBank:
  clusterId uint16, "Cluster ID.", default = 0'u16
  discv5 bool, "Discovery v5.", default = false
  relay bool, "Relay.", default = false
  rln bool, "RLN spam protection.", default = false
  a bool, "Chain A.", default = false
  b bool, "Chain B.", default = false
  c bool, "Chain C.", default = false
  certs bool, "TLS certs.", default = false
  certPath string, "TLS cert path."
  defTrig bool, "Default-true implies source.", default = true
  defTgt bool, "Default-true implies target.", default = true
  defDstFalse bool, "Default-false implied target.", default = false
  tlsGate bool, "Gate for tls-src.", default = false
  tlsSrc bool, "Default-true gated source implying rest-tls.", default = true
  altTlsTrig bool, "Ungated trigger implying rest-tls.", default = false
  outerTrig bool, "Implies outer optGroup.", default = false
  gateParent bool, "Plain ?> gate.", default = false
  gatedDefaultTrue bool, "Default-true behind ?>.", default = true
  gatedSrc string, "Requires gatedDefaultTrue."
  openGate bool, "Implies gateParent.", default = false
  g1 bool, "Outer nested gate.", default = false
  g2 bool, "Inner nested gate.", default = true
  gx int, "Grandchild value.", default = 0
  g2Off bool, "Inner nested gate default off.", default = false
  gxOff int, "Grandchild behind g2Off.", default = 0
  g2Src bool, "Default-true source behind g2.", default = true
  g2Target bool, "Implied by g2Src.", default = false
  optFlag Opt[bool], "Optional bool target."
  optSrc bool, "Implies optFlag.", default = false
  srcLow bool, "Lower-rank implies source.", default = false
  srcHigh bool, "Higher-rank implies source.", default = false
  multiDst bool, "Multi-source implies target.", default = false
  liveTrig bool, "Implies live-child.", default = false
  configFile string, "TOML config file."
  wsMode bool, "WS mode implying rest-admin."
  gateFollow bool, "Implied by rest toggle."
  timeout Seconds, "Timeout.", default = Seconds(5)
  wsSupport bool, "WS support.", name = "websocket-support"
  wsForceTls bool, "WS strict TLS.", name = "websocket-strict-tls"
  nodekey Secret[string], "Node secret key."
  secDist Secret[DistinctSecret], "Secret distinct."
  optSecDist Opt[Secret[DistinctSecret]], "Optional secret distinct."
  entryNodes seq[string], "Entry nodes.", name = "entry-node"
  discNodes seq[string], "Disc-gated nodes.", name = "disc-node"
  optGroup rest, Opt[OverlayRestSub], "rest", "rest", "REST."
  optGroup live,
    Opt[LiveOptSub],
    "live",
    "live-on",
    "Live optGroup.",
    default = Opt.some(LiveOptSub())
  optGroup outer,
    Opt[NestedOuterSub],
    "outer",
    "outer",
    "Nested outer optGroup.",
    default = Opt.some(NestedOuterSub())

panel OverlayPanel(net: NetBank):
  precedence cli > env > toml > json > preset > mode > default

  laws:
    prepend {entryNodes, discNodes}
    wsForceTls ==> wsSupport
    # Reverse declaration order tests order-independent provenance & conflict resolution.
    b ==> c
    a ==> b
    restTls ==> certs
    restTls ?> certPath
    tlsGate ?> tlsSrc
    tlsSrc ==> restTls
    altTlsTrig ==> restTls
    defTrig ==> defTgt
    defTrig ==> defDstFalse
    outerTrig ==> outer
    outerInnerSub ==> c
    wsMode ==> restAdmin
    rest ==> gateFollow
    openGate ==> gateParent
    gateParent ?> gatedDefaultTrue
    gatedDefaultTrue ==> certs
    gatedSrc --> gatedDefaultTrue
    g1 ?> {g2, g2Off}
    g2 ?> {gx, g2Src}
    g2Src ==> g2Target
    optSrc ==> optFlag
    g2Off ?> gxOff
    srcLow ==> multiDst
    srcHigh ==> multiDst
    liveTrig ==> liveChild
    discv5 ?> discNodes

  surface Cli:
    speaks cli
    admits NetBank

  surface DefaultOpenCli:
    speaks cli
    admits NetBank
    defaults openGate = true

  surface DefaultWsCli:
    speaks cli
    admits NetBank
    defaults wsMode = true, restPort = 9444

  surface DefaultWsTlsOffCli:
    speaks cli
    admits NetBank
    defaults wsMode = true, restTls = false

  surface LiveDefaultsCli:
    speaks cli, toml(via = configFile)
    admits NetBank
    defaults livePort = 9000

  surface ForbidRestKeyCli:
    speaks cli
    admits rest,
      restPort, restTls, restAdmin, restFlush, restKeys, relay, gateFollow, certs,
      defTrig, defTgt, defDstFalse
    forbids restApiKey

  surface OmitRestCli:
    speaks cli
    admits relay, defTrig, defTgt, defDstFalse

panel NarrowOverlayPanel(net: NetBank):
  precedence cli > default

  surface NarrowCli:
    speaks cli
    admits NetBank

# Pure Layer 1 multi-authority organizational policy panel (zero wire surfaces!).
knobs OrgBank:
  minWorkers int, "Min workers.", default = 2
  maxWorkers int, "Max workers.", default = 16
  sampleRate float64, "Telemetry sample rate.", default = 0.1
  tlsRequired bool, "Require TLS."
  mtls bool, "Require mutual TLS."
  ephemeral bool, "Ephemeral mode."
  dataDir string, "Persistent data dir."
  allowCidrs seq[string], "Allowed CIDR blocks."
  auditSecret Secret[string], "Audit signing secret."

panel OrgPanel(org: OrgBank):
  precedence orgPolicy > cluster > tenant > default

  laws:
    prepend {allowCidrs}
    mtls ==> tlsRequired
    ephemeral >< dataDir do:
      "cannot combine ephemeral with data-dir"
    check org.minWorkers >= 1:
      "min-workers must be >= 1"
    check org.minWorkers <= org.maxWorkers:
      "min-workers cannot exceed max-workers"
    check org.sampleRate >= 0.0 and org.sampleRate <= 1.0:
      "sample-rate must be in [0, 1]"

const
  PresetRank = OverlayPanel.rank("preset")
  ModeRank = OverlayPanel.rank("mode")
  OrgPolicyRank = OrgPanel.rank("orgPolicy")
  ClusterRank = OrgPanel.rank("cluster")
  TenantRank = OrgPanel.rank("tenant")

knobs NestedCheckSub:
  lo int, "Low.", default = 1
  hi int, "High.", default = 10
  check lo <= hi:
    "sub lo must be <= hi"

knobs ComposedBank:
  persist bool, "Enable persistence.", default = true
  dataDir string, "Data dir.", default = "/var/default"
  tls bool, "Enable TLS."
  mtls bool, "Enable mTLS."
  ciphers seq[string], "Allowed ciphers."
  port int, "Port.", default = 8080
  secretVal Secret[string], "Secret."
  nanDefault float64, "NaN default.", default = NaN
  nanSeq seq[float64], "NaN seq default.", default = @[NaN]
  nanOpt Opt[float64], "NaN opt default.", default = Opt.some(NaN)
  priv maxLimit, int, default = 10
  workers int, "Workers.", default = 2
  netGate bool, "Net gate.", default = true
  strict bool, "Strict mode.", default = true
  audit bool, "Audit mode."
  trigger bool, "Unused trigger."
  group sub, NestedCheckSub, "sub"
  optGroup optSub, Opt[NestedCheckSub], "opt", "opt-on", "Optional sub."
  check port >= 0:
    "port must be non-negative"
  check workers <= maxLimit:
    "workers cannot exceed priv maxLimit"

panel ComposedPanel(cb: ComposedBank):
  precedence orgPolicy > tenant > default

  laws:
    prepend {ciphers}
    persist --> dataDir
    tls --> port
    tls ?> {mtls, ciphers}
    netGate ?> strict
    strict ==> audit
    trigger ==> strict

const
  CompOrg = ComposedPanel.rank("orgPolicy")
  CompTenant = ComposedPanel.rank("tenant")

const
  CorpBaseline = KnobOverlay(
    rank: OrgPolicyRank,
    name: "corp-sec",
    entries: @[
      knobEntry(
        "tls-required", true, mandatory = true, mandatoryMsg = "corp mandates TLS"
      ),
      knobEntry("allow-cidrs", @["10.0.0.0/8"]),
      knobEntry("min-workers", 4),
    ],
  )
  ClusterProd = KnobOverlay(
    rank: ClusterRank,
    name: "us-east-1",
    entries: @[
      knobEntry("allow-cidrs", @["172.16.0.0/12"]),
      knobEntry("max-workers", 64),
      knobEntry("sample-rate", 0.25),
    ],
  )

static:
  doAssert verifyOrgPanel(CorpBaseline).isOk()
  doAssert verifyOrgPanel([CorpBaseline, ClusterProd]).isOk()

suite "Layer 1 pure authority sessions, overlays, constraints, and mandatory locks":
  test "pure Layer 1 OrgPanel resolves arbitrary organizational ranks with zero wire codecs":
    var sA = initOrgPanelSession()
    var sB = initOrgPanelSession()
    let tenantOv = KnobOverlay(
      rank: TenantRank,
      name: "team-alpha",
      entries: @[
        knobEntry(
          "min-workers",
          2,
          overrideLevel = KnobNoticeLevel.knNotice,
          overrideMsg = "min-workers raised by orgPolicy",
        ),
        knobEntry("allow-cidrs", @["192.168.0.0/16"]),
        knobEntry("audit-secret", "super-secret-hmac-999"),
        knobEntry("data-dir", "/var/lib/alpha"),
      ],
    )

    # Fully commutative across distinct authority ranks!
    check:
      sA.apply(CorpBaseline).isOk()
      sA.apply(ClusterProd).isOk()
      sA.apply(tenantOv).isOk()
      sB.apply(tenantOv).isOk()
      sB.apply(ClusterProd).isOk()
      sB.apply(CorpBaseline).isOk()

    check:
      sA.state.org.tlsRequired
      sA.state.org.minWorkers == 4 # orgPolicy > tenant
      sA.state.org.maxWorkers == 64 # cluster
      sA.state.org.sampleRate == 0.25
      sA.state.org.allowCidrs == @["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
      sA.state.org == sB.state.org
      sA.provenance == sB.provenance
      sA.source("min-workers") == "orgPolicy (corp-sec)"
      sA.source("allow-cidrs") ==
        "orgPolicy (corp-sec) + cluster (us-east-1) + tenant (team-alpha)"
      sA.notices.len == 1
      sA.notices[0].detail == "used=4 discarded=2"
      "super-secret-hmac-999" notin $sA
      "super-secret-hmac-999" notin sA.explain()
      "audit-secret=<redacted>" in sA.explain()

    # Conflict `><` and `check` invariants reject and roll back transactionally!
    let badConflict =
      KnobOverlay(rank: ClusterRank, entries: @[knobEntry("ephemeral", true)])
    let badInv =
      KnobOverlay(rank: OrgPolicyRank, entries: @[knobEntry("min-workers", 100)])
    check:
      sA.apply(badConflict).isErr()
      "cannot combine ephemeral with data-dir" in sA.apply(badConflict).error()
      not sA.state.org.ephemeral
      sA.apply(badInv).isErr()
      "min-workers cannot exceed max-workers" in sA.apply(badInv).error()
      sA.state.org.minWorkers == 4

  test "preset automatically outranks mode without special-case ifs":
    var loaded = loadCli(@["--cluster-id=99"], readEnv = false).get().session

    let presetOverlay = KnobOverlay(
      rank: PresetRank,
      name: "mainnet",
      entries: @[
        knobEntry(
          "cluster-id",
          1,
          overrideLevel = KnobNoticeLevel.knWarn,
          overrideMsg = "Cluster id overrides preset",
        ),
        knobEntry("discv5", true),
        knobEntry("rln", true),
      ],
    )
    let modeOverlay = KnobOverlay(
      rank: ModeRank,
      name: "Core",
      entries: @[knobEntry("discv5", false), knobEntry("relay", true)],
    )

    check loaded.apply(presetOverlay).isOk()
    check loaded.apply(modeOverlay).isOk()

    check:
      loaded.state.net.clusterId == 99'u16
      loaded.state.net.discv5 == true
      loaded.state.net.relay == true
      loaded.state.net.rln == true
      loaded.provenance["cluster-id"] == krCli
      loaded.provenance["discv5"] == PresetRank
      loaded.provenance["relay"] == ModeRank
      loaded.source("discv5") == "preset (mainnet)"
      loaded.source("relay") == "mode (Core)"
      loaded.notices.len == 1
      loaded.notices[0].level == KnobNoticeLevel.knWarn
      loaded.notices[0].key == "cluster-id"
      loaded.notices[0].detail == "used=99 discarded=1"

  test "mandatory preset entry rejects conflicting user override":
    var loaded = loadCli(@["--rln=false"], readEnv = false).get().session
    let strictPreset = KnobOverlay(
      rank: PresetRank,
      entries: @[
        knobEntry("rln", true, mandatory = true, mandatoryMsg = "preset mandates RLN")
      ],
    )
    let res = loaded.apply(strictPreset)
    check:
      res.isErr()
      res.error() == "preset mandates RLN"

  test "apply automatically prepends user items before preset items":
    var loaded =
      loadCli(@["--entry-node=user-1", "--entry-node=user-2"], readEnv = false).get().session
    let preset = KnobOverlay(
      rank: PresetRank, entries: @[knobEntry("entry-node", @["preset-a", "preset-b"])]
    )
    check loaded.apply(preset).isOk()
    check:
      loaded.state.net.entryNodes == @["user-1", "user-2", "preset-a", "preset-b"]
      loaded.provenance["entry-node"] == krCli

  test "overlays redact secrets, use typed equality, run transactionally, and enforce prepend/rank/implies":
    var secLoaded = loadCli(@["--nodekey=mysecretkey42"], readEnv = false).get().session
    let ovNotice = KnobOverlay(
      rank: PresetRank,
      entries: @[knobEntry("nodekey", "presetkey99", overrideMsg = "key overridden")],
    )
    check secLoaded.apply(ovNotice).isOk()
    check:
      secLoaded.notices.len == 1
      "mysecretkey42" notin secLoaded.notices[0].detail
      "presetkey99" notin secLoaded.notices[0].detail
      "<redacted>" in secLoaded.notices[0].detail

    let ovMandatory = KnobOverlay(
      rank: PresetRank,
      entries: @[knobEntry("nodekey", "presetkey99", mandatory = true)],
    )
    let mandErr = secLoaded.apply(ovMandatory)
    check:
      mandErr.isErr()
      "mysecretkey42" notin mandErr.error()
      "presetkey99" notin mandErr.error()
      "<redacted>" in mandErr.error()

    var timeLoaded = loadCli(@["--timeout=10s", "--rln=yes"], readEnv = false).get().session
    let sameTyped = KnobOverlay(
      rank: PresetRank,
      entries: @[
        knobEntry("timeout", 10, mandatory = true),
        knobEntry("rln", true, mandatory = true),
      ],
    )
    check timeLoaded.apply(sameTyped).isOk()

    # Mandatory enforced on `prepend` knobs (including empty-array) and commutative order.
    var prepMand = loadCli(@["--entry-node=evil"], readEnv = false).get().session
    let mandList = KnobOverlay(
      rank: PresetRank, entries: @[knobEntry("entry-node", @["good"], mandatory = true)]
    )
    check prepMand.apply(mandList).isErr()

    var emptyOverrideSess = initOverlayPanelSession()
    check emptyOverrideSess
      .apply(
        KnobOverlay(rank: krCli, entries: @[knobEntry("entry-node", newSeq[string]())])
      )
      .isOk()
    check emptyOverrideSess.apply(mandList).isErr()

    var orderA = loadCli(@[], readEnv = false).get().session
    var orderB = loadCli(@[], readEnv = false).get().session
    let presetNodes =
      KnobOverlay(rank: PresetRank, entries: @[knobEntry("entry-node", @["p1"])])
    let modeNodes =
      KnobOverlay(rank: ModeRank, entries: @[knobEntry("entry-node", @["m1"])])
    check:
      orderA.apply(presetNodes).isOk()
      orderA.apply(modeNodes).isOk()
      orderB.apply(modeNodes).isOk()
      orderB.apply(presetNodes).isOk()
      orderA.state.net.entryNodes == @["p1", "m1"]
      orderB.state.net.entryNodes == @["p1", "m1"]

    var narrow = loadNarrowCli(@[], readEnv = false).get().session
    check NarrowOverlayPanel.apply(narrow, presetNodes).isErr()

    var impLoaded = loadCli(@["--websocket-strict-tls"], readEnv = false).get().session
    let modeDisablesWs =
      KnobOverlay(rank: ModeRank, entries: @[knobEntry("websocket-support", false)])
    check impLoaded.apply(modeDisablesWs).isOk()
    check impLoaded.state.net.wsSupport

    var distLoaded = loadCli(@["--sec-dist=evil"], readEnv = false).get().session
    let distMand = KnobOverlay(
      rank: PresetRank, entries: @[knobEntry("sec-dist", "good", mandatory = true)]
    )
    let distErr = distLoaded.apply(distMand)
    check:
      distErr.isErr()
      "evil" notin distErr.error()
      "good" notin distErr.error()

    var prepMatch = loadCli(@["--entry-node=good"], readEnv = false).get().session
    check prepMatch.apply(mandList).isOk()
    check prepMatch.state.net.entryNodes == @["good"]

    var triOrder = loadCli(@["--entry-node=u1"], readEnv = false).get().session
    check:
      triOrder.apply(modeNodes).isOk()
      triOrder.apply(presetNodes).isOk()
      triOrder.state.net.entryNodes == @["u1", "p1", "m1"]

    var gatedPrep = loadCli(@["--disc-node=u1"], readEnv = false).get().session
    check gatedPrep.state.net.discNodes.len == 0
    check gateNoticeKeys(gatedPrep) == @[("disc-node", "discv5")]
    let enableDiscAndAdd = KnobOverlay(
      rank: PresetRank,
      entries: @[knobEntry("disc-node", @["p1"]), knobEntry("discv5", true)],
    )
    check gatedPrep.apply(enableDiscAndAdd).isOk()
    check:
      gatedPrep.state.net.discv5
      gatedPrep.state.net.discNodes == @["u1", "p1"]
      gateNoticeKeys(gatedPrep).len == 0

    # Reverse-order `b ==> c; a ==> b` upgrades `prov["c"]` cleanly via Layer 1 session!
    var revSess = initOverlayPanelSession()
    check:
      revSess.apply(KnobOverlay(rank: krCli, entries: @[knobEntry("a", true)])).isOk()
      revSess.apply(KnobOverlay(rank: krToml, entries: @[knobEntry("b", true)])).isOk()
      revSess.apply(KnobOverlay(rank: krEnv, entries: @[knobEntry("c", false)])).isOk()
      revSess.state.net.c
      revSess.provenance["b"] == krCli
      revSess.provenance["c"] == krCli

    var optLoaded = loadCli(@[], readEnv = false).get().session
    let enableRestNoKey =
      KnobOverlay(rank: PresetRank, entries: @[knobEntry("rest", true)])
    let optReqErr = optLoaded.apply(enableRestNoKey)
    check optReqErr.isErr() and "rest-api-key" in optReqErr.error()

    let enableRestEmptySeq = KnobOverlay(
      rank: PresetRank,
      entries: @[
        knobEntry("rest", true),
        knobEntry("rest-api-key", "k1"),
        knobEntry("rest-keys", newSeq[string]()),
      ],
    )
    let seqReqErr = optLoaded.apply(enableRestEmptySeq)
    check seqReqErr.isErr() and "rest-keys" in seqReqErr.error()

    let noPremature = loadCli(
        @[
          "--rest", "--rest-tls=false", "--rest-api-key=k1", "--rest-keys=v1",
          "--certs=false",
        ],
        readEnv = false,
      )
      .get()
      .session
    check:
      noPremature.state.net.rest.isSome()
      not noPremature.state.net.rest.get().tls
      not noPremature.state.net.certs

    var ancProp =
      loadCli(@["--rest-api-key=k1", "--rest-keys=v1"], readEnv = false).get().session
    let presetWsMode =
      KnobOverlay(rank: PresetRank, entries: @[knobEntry("ws-mode", true)])
    check ancProp.apply(presetWsMode).isOk()
    check:
      ancProp.state.net.rest.isSome()
      ancProp.state.net.rest.get().admin
      ancProp.state.net.gateFollow

    var supDef =
      loadCli(@["--rest-api-key=k1", "--rest-keys=v1"], readEnv = false).get().session
    let modeAdminFalse =
      KnobOverlay(rank: ModeRank, entries: @[knobEntry("rest-admin", false)])
    check:
      supDef.apply(modeAdminFalse).isOk()
      supDef.apply(presetWsMode).isOk()
      supDef.state.net.rest.isSome()
      supDef.state.net.rest.get().admin

    let inertGate = loadCli(@["--certs=false"], readEnv = false).get().session
    check not inertGate.state.net.certs
    let disabledReq = loadCli(@["--gated-src=hello"], readEnv = false)
    check disabledReq.isErr() and "requires 'gated-default-true'" in disabledReq.error()

    # Layer 1 session replays intra-batch children unlocked by `implies`.
    var sessIntra = initOverlayPanelSession()
    let intraBatch = KnobOverlay(
      rank: PresetRank,
      entries: @[
        knobEntry("ws-mode", true),
        knobEntry("rest-port", 9444),
        knobEntry("rest-api-key", "k1"),
        knobEntry("rest-keys", @["v1"]),
      ],
    )
    check sessIntra.apply(intraBatch).isOk()
    check:
      sessIntra.state.net.rest.isSome()
      sessIntra.state.net.rest.get().port == 9444'u16

    var mandOrd = loadCli(@["--entry-node=good"], readEnv = false).get().session
    check:
      mandOrd.apply(modeNodes).isOk()
      # Mandatory `prepend` forbids lower-rank list extensions as well as higher-rank edits.
      mandOrd.apply(mandList).isErr()
      mandOrd.state.net.entryNodes == @["good", "m1"]

    var optDistLoaded = loadCli(@["--opt-sec-dist=evil"], readEnv = false).get().session
    let optDistMand = KnobOverlay(
      rank: PresetRank, entries: @[knobEntry("opt-sec-dist", "good", mandatory = true)]
    )
    check optDistLoaded.apply(optDistMand).isErr()

    var txLoaded = loadCli(@["--rln=false"], readEnv = false).get().session
    let partialBad = KnobOverlay(
      rank: PresetRank,
      entries: @[knobEntry("cluster-id", 7), knobEntry("rln", true, mandatory = true)],
    )
    check txLoaded.apply(partialBad).isErr()
    check:
      txLoaded.state.net.clusterId == 0'u16
      not txLoaded.provenance.hasKey("cluster-id")

  test "gate-open fixpoint, nested replay, optGroup snapshot, mandatory recheck, and implies retraction":
    let openCli = loadCli(@["--open-gate"], readEnv = false).get().session
    check:
      openCli.state.net.gateParent
      openCli.state.net.certs
    check loadCli(@["--open-gate", "--certs=false"], readEnv = false).isErr()
    let initOpen = initDefaultOpenCli()
    let loadOpen = loadDefaultOpenCli(@[], readEnv = false).get().session
    check:
      initOpen.net.certs
      loadOpen.state.net.certs

    let openExplicitFalse = loadCli(
        @["--open-gate", "--gated-default-true=false", "--certs=false"], readEnv = false
      )
      .get()
      .session
    check:
      openExplicitFalse.state.net.gateParent
      not openExplicitFalse.state.net.gatedDefaultTrue
      not openExplicitFalse.state.net.certs

    var nestedCli = loadCli(@["--g2=false", "--gx=999"], readEnv = false).get().session
    let enableG1 = KnobOverlay(rank: PresetRank, entries: @[knobEntry("g1", true)])
    check nestedCli.apply(enableG1).isOk()
    check:
      nestedCli.state.net.g1
      not nestedCli.state.net.g2
      nestedCli.state.net.gx == 0
      nestedCli.deferredVal("gx").isSome()
      ("gx", "g2") in gateNoticeKeys(nestedCli)

    var sameOvA = loadCli(@["--gx=999"], readEnv = false).get().session
    let presetG1OnG2Off = KnobOverlay(
      rank: PresetRank, entries: @[knobEntry("g1", true), knobEntry("g2", false)]
    )
    check sameOvA.apply(presetG1OnG2Off).isOk()
    check:
      sameOvA.state.net.g1
      not sameOvA.state.net.g2
      sameOvA.state.net.gx == 0
      sameOvA.deferredVal("gx").isSome()

    var sameOvB = loadCli(@["--gx-off=999"], readEnv = false).get().session
    check sameOvB
      .apply(KnobOverlay(rank: ModeRank, entries: @[knobEntry("g2-off", true)]))
      .isOk()
    let presetBlockG2Off = KnobOverlay(
      rank: PresetRank,
      entries: @[
        knobEntry("g1", true),
        knobEntry("g2-off", false),
        knobEntry("gx-off", 777, overrideMsg = "gx-off overridden"),
      ],
    )
    check sameOvB.apply(presetBlockG2Off).isOk()
    check:
      sameOvB.state.net.gxOff == 0
      sameOvB.deferredVal("gx-off").isSome()
      shadowNotices(sameOvB).len == 1
      shadowNotices(sameOvB)[0].detail == "used=999 discarded=777"

    var liveA =
      loadCli(@["--live-port=9999", "--live-child=false"], readEnv = false).get().session
    let modeLiveOff =
      KnobOverlay(rank: ModeRank, entries: @[knobEntry("live-on", false)])
    let presetLiveOn =
      KnobOverlay(rank: PresetRank, entries: @[knobEntry("live-on", true)])
    check:
      liveA.apply(modeLiveOff).isOk()
      liveA.state.net.live.isNone()
      liveA.apply(presetLiveOn).isOk()
      liveA.state.net.live.isSome()
      liveA.state.net.live.get().port == 9999'u16
      not liveA.state.net.live.get().child

    var liveB =
      loadCli(@["--live-port=9999", "--live-child=false"], readEnv = false).get().session
    check liveB.apply(modeLiveOff).isOk()
    let liveConf = liveB.apply(
      KnobOverlay(rank: PresetRank, entries: @[knobEntry("live-trig", true)])
    )
    check liveConf.isErr() and "'live-child'=false" in liveConf.error()

    # Uninitialized KnobSession fails closed!
    var rawBad = KnobSession[OverlayPanelState]()
    let manErr = OverlayPanel.apply(
      rawBad, KnobOverlay(rank: PresetRank, entries: @[knobEntry("ws-mode", true)])
    )
    check manErr.isErr() and "initSession" in manErr.error()

    # Post-stabilization mandatory recheck catches replayed source overriding false.
    var mandReplayed = loadCli(@["--gated-default-true=true"], readEnv = false).get().session
    let presetMandFalse = KnobOverlay(
      rank: PresetRank,
      entries:
        @[knobEntry("gate-parent", true), knobEntry("certs", false, mandatory = true)],
    )
    check mandReplayed.apply(presetMandFalse).isErr()

    # Multi-source `implies` checks converged target rank via Layer 1 session.
    var multiSess = initOverlayPanelSession()
    check:
      multiSess
        .apply(KnobOverlay(rank: krToml, entries: @[knobEntry("src-low", true)]))
        .isOk()
      multiSess
        .apply(KnobOverlay(rank: krCli, entries: @[knobEntry("src-high", true)]))
        .isOk()
      multiSess
        .apply(KnobOverlay(rank: krEnv, entries: @[knobEntry("multi-dst", false)]))
        .isOk()
      multiSess.state.net.multiDst
      multiSess.provenance["multi-dst"] == krCli

    # Retracting invalidated implications keeps out-of-order overlays commutative.
    var commA = loadCli(@[], readEnv = false).get().session
    var commB = loadCli(@[], readEnv = false).get().session
    let modeAOn = KnobOverlay(rank: ModeRank, entries: @[knobEntry("a", true)])
    let presetAOff = KnobOverlay(rank: PresetRank, entries: @[knobEntry("a", false)])
    check:
      commA.apply(modeAOn).isOk()
      commA.state.net.b and commA.state.net.c
      commA.apply(presetAOff).isOk()
      commB.apply(presetAOff).isOk()
      commB.apply(modeAOn).isOk()
      not commA.state.net.a and not commA.state.net.b and not commA.state.net.c
      not commB.state.net.a and not commB.state.net.b and not commB.state.net.c
      not commA.provenance.hasKey("b") and not commA.provenance.hasKey("c")

  test "pure sorted replay: zero snapshot corruption, surface defaults, nested gates, priv, and compile-time encapsulation":
    var p11 = loadCli(@["--rest-api-key=k1", "--rest-keys=v1"], readEnv = false).get().session
    check:
      p11
        .apply(KnobOverlay(rank: krDefault, entries: @[knobEntry("ws-mode", true)]))
        .isOk()
      p11
        .apply(
          KnobOverlay(
            rank: ModeRank,
            entries: @[knobEntry("ws-mode", false), knobEntry("rest", false)],
          )
        )
        .isOk()
      p11.apply(KnobOverlay(rank: PresetRank, entries: @[knobEntry("rest", true)])).isOk()
      p11.state.net.rest.isSome()
      not p11.state.net.rest.get().admin
      not p11.state.net.wsMode

    # Non-round-tripping custom `Millis` parser survives unrelated bool flip.
    var p12 = loadCli(
        @[
          "--ws-mode", "--rest-flush=5s", "--rest-api-key=k1", "--rest-keys=v1",
          "--relay=true",
        ],
        readEnv = false,
      )
      .get()
      .session
    check:
      p12.apply(KnobOverlay(rank: PresetRank, entries: @[knobEntry("relay", false)])).isOk()
      p12.state.net.rest.isSome()
      p12.state.net.rest.get().flush == Millis(5000)

    var p13 = loadCli(@["--g2=false", "--g2-target=false"], readEnv = false).get().session
    check:
      p13.apply(KnobOverlay(rank: PresetRank, entries: @[knobEntry("g1", true)])).isOk()
      not p13.state.net.g2
      not p13.state.net.g2Target

    var p21 = loadCli(@[], readEnv = false).get().session
    check:
      p21.apply(KnobOverlay(rank: ModeRank, entries: @[knobEntry("a", true)])).isOk()
      p21.apply(KnobOverlay(rank: krDefault, entries: @[knobEntry("c", true)])).isOk()
      p21.apply(KnobOverlay(rank: PresetRank, entries: @[knobEntry("a", false)])).isOk()
      not p21.state.net.a and not p21.state.net.b and p21.state.net.c
      p21.provenance["c"] == krDefault

    var p22a = loadLiveDefaultsCli(@[], readEnv = false).get().session
    check:
      p22a
        .apply(KnobOverlay(rank: ModeRank, entries: @[knobEntry("live-on", false)]))
        .isOk()
      p22a
        .apply(KnobOverlay(rank: PresetRank, entries: @[knobEntry("live-on", true)]))
        .isOk()
      p22a.state.net.live.isSome()
      p22a.state.net.live.get().port == 9000'u16

    let liveToml = getTempDir() / "knobs_r5_live_off.toml"
    writeFile(liveToml, "live-on = false\n")
    defer:
      removeFile(liveToml)
    let p22b = loadLiveDefaultsCli(
        @["--config-file=" & liveToml, "--live-trig"], readEnv = false
      )
      .get()
      .session
    check:
      p22b.state.net.live.isSome()
      p22b.state.net.live.get().port == 9000'u16
      p22b.state.net.live.get().child

    var p23 = loadCli(@["--disc-node=u1"], readEnv = false).get().session
    check:
      p23
        .apply(KnobOverlay(rank: ModeRank, entries: @[knobEntry("discv5", true)]))
        .isOk()
      p23.state.net.discNodes == @["u1"]
      p23
        .apply(KnobOverlay(rank: PresetRank, entries: @[knobEntry("discv5", false)]))
        .isOk()
      p23.state.net.discNodes.len == 0
      ("disc-node", "discv5") in gateNoticeKeys(p23)

    var gp23 = loadCli(@[], readEnv = false).get().session
    check:
      gp23
        .apply(KnobOverlay(rank: ModeRank, entries: @[knobEntry("opt-src", true)]))
        .isOk()
      gp23.state.net.optFlag == Opt.some(true)
      gp23
        .apply(KnobOverlay(rank: PresetRank, entries: @[knobEntry("opt-src", false)]))
        .isOk()
      gp23.state.net.optFlag.isNone()
      not gp23.provenance.hasKey("opt-flag")

    var p33 =
      loadForbidRestKeyCli(@["--rest", "--rest-keys=v1"], readEnv = false).get().session
    check p33
      .apply(KnobOverlay(rank: PresetRank, entries: @[knobEntry("relay", true)]))
      .isOk()

    var p34 = loadCli(@[], readEnv = false).get().session
    check p34
      .apply(
        KnobOverlay(rank: ModeRank, entries: @[knobEntry("rln", true, mandatory = true)])
      )
      .isOk()
    check p34
      .apply(KnobOverlay(rank: PresetRank, entries: @[knobEntry("rln", false)]))
      .isErr()

    let tlsOffToml = getTempDir() / "knobs_r6_tls_off.toml"
    writeFile(tlsOffToml, "rest-tls = false\n")
    defer:
      removeFile(tlsOffToml)
    var r6a = loadLiveDefaultsCli(
        @[
          "--config-file=" & tlsOffToml, "--rest", "--rest-api-key=k1",
          "--rest-keys=v1", "--certs=false",
        ],
        readEnv = false,
      )
      .get()
      .session
    check r6a
      .apply(KnobOverlay(rank: PresetRank, entries: @[knobEntry("relay", true)]))
      .isOk()
    check:
      not r6a.state.net.rest.get().tls
      not r6a.state.net.certs
      r6a.state.net.relay

    var r6b = loadCli(@[], readEnv = false).get().session
    check:
      r6b
        .apply(KnobOverlay(rank: PresetRank, entries: @[knobEntry("gate-parent", true)]))
        .isOk()
      r6b
        .apply(
          KnobOverlay(
            rank: ModeRank, entries: @[knobEntry("gated-default-true", false)]
          )
        )
        .isOk()
      not r6b.state.net.gatedDefaultTrue
      not r6b.state.net.certs

    var r6c = loadCli(@[], readEnv = false).get().session
    check:
      r6c.apply(KnobOverlay(rank: PresetRank, entries: @[knobEntry("a", true)])).isOk()
      r6c.apply(KnobOverlay(rank: PresetRank, entries: @[knobEntry("a", false)])).isOk()
      not r6c.state.net.a and not r6c.state.net.b and not r6c.state.net.c
      not r6c.provenance.hasKey("b") and not r6c.provenance.hasKey("c")

    let trigOffToml = getTempDir() / "knobs_r6_trig_off.toml"
    writeFile(trigOffToml, "def-trig = false\n")
    defer:
      removeFile(trigOffToml)
    var g1a = loadLiveDefaultsCli(
        @["--config-file=" & trigOffToml, "--def-tgt=false"], readEnv = false
      )
      .get()
      .session
    check g1a.apply(KnobOverlay(rank: PresetRank, entries: @[])).isOk()
    check:
      not g1a.state.net.defTrig
      not g1a.state.net.defTgt

    let mandCertsOff = KnobOverlay(
      rank: PresetRank, entries: @[knobEntry("certs", false, mandatory = true)]
    )
    let modeOpenGate =
      KnobOverlay(rank: ModeRank, entries: @[knobEntry("gate-parent", true)])
    var m1 = loadCli(@["--gated-default-true=true"], readEnv = false).get().session
    check m1.apply(mandCertsOff).isOk()
    check m1.apply(modeOpenGate).isErr()

    var m2 = loadCli(@["--gated-default-true=true"], readEnv = false).get().session
    check m2.apply(modeOpenGate).isOk()
    check m2.apply(mandCertsOff).isErr()

    var mNotice = loadCli(@["--gated-default-true=true"], readEnv = false).get().session
    let warnCertsOff = KnobOverlay(
      rank: PresetRank,
      entries: @[knobEntry("certs", false, overrideMsg = "certs overridden")],
    )
    check:
      mNotice.apply(warnCertsOff).isOk()
      mNotice.apply(modeOpenGate).isOk()
      mNotice.state.net.certs
      shadowNotices(mNotice).len == 1
      shadowNotices(mNotice)[0].key == "certs"
      shadowNotices(mNotice)[0].detail == "used=true discarded=false"

    var sameMand = loadCli(@[], readEnv = false).get().session
    check sameMand
      .apply(
        KnobOverlay(
          rank: PresetRank, entries: @[knobEntry("rln", true, mandatory = true)]
        )
      )
      .isOk()
    check sameMand
      .apply(KnobOverlay(rank: PresetRank, entries: @[knobEntry("rln", false)]))
      .isErr()

    var samePrepMand = loadCli(@[], readEnv = false).get().session
    check samePrepMand
      .apply(
        KnobOverlay(
          rank: PresetRank,
          entries: @[knobEntry("entry-node", @["good"], mandatory = true)],
        )
      )
      .isOk()
    check samePrepMand
      .apply(KnobOverlay(rank: PresetRank, entries: @[knobEntry("entry-node", @["evil"])]))
      .isErr()

    var p21Nest = loadLiveDefaultsCli(
        @[
          "--config-file=" & tlsOffToml, "--rest", "--rest-api-key=k1",
          "--rest-keys=v1", "--cert-path=/x",
        ],
        readEnv = false,
      )
      .get()
      .session
    check:
      p21Nest.state.net.certPath == ""
      p21Nest.deferredVal("cert-path").isSome()
    check p21Nest
      .apply(KnobOverlay(rank: PresetRank, entries: @[knobEntry("relay", true)]))
      .isOk()
    check:
      p21Nest.state.net.certPath == ""
      p21Nest.deferredVal("cert-path").isSome()
      ("cert-path", "rest-tls") in gateNoticeKeys(p21Nest)

    var g13 = loadCli(@["--outer-trig", "--outer-inner-sub"], readEnv = false).get().session
    check g13
      .apply(
        KnobOverlay(
          rank: PresetRank,
          entries: @[knobEntry("outer", false), knobEntry("outer-inner", false)],
        )
      )
      .isOk()
    check:
      g13.state.net.outer.isSome()
      g13.state.net.outer.get().inner.isNone()
      g13.deferredVal("outer-inner-sub").isSome()
      not g13.state.net.c
      not g13.provenance.hasKey("c")

    var g24a = loadCli(@["--gx=99"], readEnv = false).get().session
    check:
      g24a.apply(KnobOverlay(rank: PresetRank, entries: @[knobEntry("g1", true)])).isOk()
      g24a.state.net.gx == 99
      g24a.apply(KnobOverlay(rank: PresetRank, entries: @[knobEntry("g1", false)])).isOk()
      g24a.state.net.gx == 0
      g24a.deferredVal("gx").isSome()
      g24a.apply(KnobOverlay(rank: PresetRank, entries: @[knobEntry("g1", true)])).isOk()
      g24a.state.net.gx == 99

    var g24b = loadCli(@["--g1", "--gx=99"], readEnv = false).get().session
    check:
      g24b.apply(KnobOverlay(rank: krCli, entries: @[knobEntry("g1", false)])).isOk()
      not g24b.state.net.g1
      g24b.state.net.gx == 0
      g24b.deferredVal("gx").isSome()

    var privLoaded =
      loadCli(@["--rest", "--rest-api-key=k1", "--rest-keys=v1"], readEnv = false)
      .get()
      .session
    privLoaded.updatePriv(
      proc(st: var OverlayPanelState) {.raises: [].} =
        var restWithPriv = st.net.rest.get()
        restWithPriv.privHandle = "live-handle"
        st.net.rest = Opt.some(restWithPriv)
    )
    check privLoaded
      .apply(KnobOverlay(rank: PresetRank, entries: @[knobEntry("relay", true)]))
      .isOk()
    check privLoaded.state.net.rest.isSome()
    check privLoaded.state.net.rest.get().privHandle == "live-handle"

    # Encapsulation prevents external mutation of state/provenance at compile time.
    var mutated = loadCli(@[], readEnv = false).get().session
    check:
      not compiles((mutated.state.net.rln = true))
      not compiles((mutated.provenance["rln"] = PresetRank))
      not compiles(mutated.replay)

    # Pre-implies baseState: disabling default-on `openGate`, `wsMode`, `defTrig`.
    let openOffCli =
      loadDefaultOpenCli(@["--open-gate=false", "--certs=false"], readEnv = false)
      .get()
      .session
    check:
      not openOffCli.state.net.openGate
      not openOffCli.state.net.gateParent
      not openOffCli.state.net.certs

    let wsOff = loadDefaultWsCli(@["--ws-mode=false"], readEnv = false).get().session
    check:
      not wsOff.state.net.wsMode
      wsOff.state.net.rest.isNone()
    let wsOn =
      loadDefaultWsCli(@["--rest-api-key=k1", "--rest-keys=v1"], readEnv = false)
      .get()
      .session
    check:
      wsOn.state.net.wsMode
      wsOn.state.net.rest.isSome()
      wsOn.state.net.rest.get().port == 9444'u16
      wsOn.state.net.rest.get().apiKey == "k1"
    check loadDefaultWsCli(@[], readEnv = false).isErr()

    check initCli().net.defDstFalse
    let bankOffCli = loadCli(@["--def-trig=false"], readEnv = false).get().session
    check not bankOffCli.state.net.defDstFalse

    # Deferred surface default `restTls=false` superseded by `krDefault` implies.
    let r8TrigA = loadDefaultWsTlsOffCli(
        @["--rest-api-key=k1", "--rest-keys=v1", "--tls-gate"], readEnv = false
      )
      .get()
      .session
    check:
      r8TrigA.state.net.rest.isSome()
      r8TrigA.state.net.rest.get().tls
      r8TrigA.state.net.certs

    var r8TrigB = loadDefaultWsTlsOffCli(
        @["--rest-api-key=k1", "--rest-keys=v1"], readEnv = false
      )
      .get()
      .session
    check:
      r8TrigB.state.net.rest.isSome()
      not r8TrigB.state.net.rest.get().tls
      not r8TrigB.state.net.certs
    check r8TrigB
      .apply(KnobOverlay(rank: krDefault, entries: @[knobEntry("alt-tls-trig", true)]))
      .isOk()
    check:
      r8TrigB.state.net.rest.get().tls
      r8TrigB.state.net.certs

    # Unadmitted (non-forbidden) `knobOptGroup` still enforces its required children.
    var omitRest = loadOmitRestCli(@[], readEnv = false).get().session
    let openUnadmitted =
      omitRest.apply(KnobOverlay(rank: PresetRank, entries: @[knobEntry("rest", true)]))
    check openUnadmitted.isErr() and "rest-api-key" in openUnadmitted.error()

    # Single-engine `loadSurfaceCli` with custom plain-bool gate parent defers cleanly.
    var customMetas = schemaMetas(NetBank())
    for i in 0 ..< customMetas.len:
      if customMetas[i].name == "gx":
        customMetas[i].parent = "g1"
    let customSurf = CompiledSurface(
      name: "Test",
      prog: "test",
      version: "1.0",
      speaks: {WireCodec.wcCli},
      envPrefixes: @["test"],
      metas: customMetas,
    )
    let schemaLoaded = loadSurfaceCli(
        CompiledPanel(precedence: @[krCli, krDefault]),
        customSurf,
        NetBank(),
        @["--gx=77"],
        readEnv = false,
      )
      .get()
      .session
    check:
      schemaLoaded.state.gx == 0
      schemaLoaded.deferredVal("gx").isSome()
      ("gx", "g1") in gateNoticeKeys(schemaLoaded)

  test "Wave 2 regressions: composed bank checks, unified active -->, batch apply, named reload, Secret[T]":
    var cs = initComposedPanelSession()
    # Bank `check` and nested `group`/`optGroup` `check` invariants compose into panel!
    check cs.apply(KnobOverlay(rank: CompOrg, entries: @[knobEntry("port", -1)])).isErr()
    check cs
      .apply(KnobOverlay(rank: CompOrg, entries: @[knobEntry("sub-lo", 50)]))
      .isErr()
    check cs
      .apply(
        KnobOverlay(
          rank: CompOrg, entries: @[knobEntry("opt-on", true), knobEntry("opt-lo", 50)]
        )
      )
      .isErr()

    # Unified active predicate: default-true `persist` triggers `-->` when `dataDir` cleared,
    # and disabling `persist` clears it; non-bool scalar target `port` requires provenance!
    check cs
      .apply(KnobOverlay(rank: CompOrg, entries: @[knobEntry("data-dir", "")]))
      .isErr()
    check cs
      .apply(
        KnobOverlay(
          rank: CompOrg,
          entries: @[knobEntry("persist", false), knobEntry("data-dir", "")],
        )
      )
      .isOk()
    check cs.apply(KnobOverlay(rank: CompOrg, entries: @[knobEntry("tls", true)])).isErr()
    check cs
      .apply(
        KnobOverlay(
          rank: CompOrg, entries: @[knobEntry("tls", true), knobEntry("port", 8443)]
        )
      )
      .isOk()

    # Type-level Secret[T] redacts everywhere without any sideband table!
    check ComposedPanel
      .apply(
        cs, KnobOverlay(rank: CompTenant, entries: @[knobEntry("secret-val", "sec999")])
      )
      .isOk()
    check:
      "sec999" notin $cs
      "sec999" notin cs.explain()
      cs.state.cb.secretVal.reveal() == "sec999"

    # Cross-overlay atomic batch `apply([a, b])` succeeds where sequential `apply(a); apply(b)` fails.
    var batchA = initOrgPanelSession()
    var batchB = initOrgPanelSession()
    let ovMaxLo = KnobOverlay(rank: TenantRank, entries: @[knobEntry("max-workers", 1)])
    let ovMinLo =
      KnobOverlay(rank: OrgPolicyRank, entries: @[knobEntry("min-workers", 1)])
    check batchA.apply(ovMaxLo).isErr() # minWorkers=2 > maxWorkers=1 sequentially!
    check:
      batchA.apply([ovMaxLo, ovMinLo]).isOk()
      batchB.apply([ovMinLo, ovMaxLo]).isOk()
      batchA.state.org.minWorkers == 1
      batchA.state.org.maxWorkers == 1
      batchA.state.org == batchB.state.org

    # Named policy replacement bounds overlay history and updates mandatory entries cleanly.
    var relSess = initOrgPanelSession()
    let p1 = KnobOverlay(
      rank: OrgPolicyRank,
      name: "baseline",
      entries: @[knobEntry("min-workers", 4, mandatory = true)],
    )
    let p2 = KnobOverlay(
      rank: OrgPolicyRank,
      name: "baseline",
      entries: @[knobEntry("min-workers", 8, mandatory = true)],
    )
    check:
      relSess.apply(p1).isOk()
      relSess.overlays.len == 1
      relSess.apply(p2).isOk()
      relSess.overlays.len == 1
      relSess.state.org.minWorkers == 8

    # Wave 3 regressions:
    # 1. Lower rank closing gate cannot defeat mandatory lock on gated child/prepend.
    var gateMand = initComposedPanelSession()
    check gateMand
      .apply(
        [
          KnobOverlay(rank: CompTenant, entries: @[knobEntry("tls", true)]),
          KnobOverlay(
            rank: CompOrg,
            name: "sec-tls",
            entries: @[
              knobEntry("port", 8443),
              knobEntry(
                "mtls", true, mandatory = true, mandatoryMsg = "corp mandates mTLS"
              ),
              knobEntry("ciphers", @["TLS_AES_256_GCM"], mandatory = true),
            ],
          ),
        ]
      )
      .isOk()
    let closeGateErr =
      gateMand.apply(KnobOverlay(rank: CompTenant, entries: @[knobEntry("tls", false)]))
    check:
      closeGateErr.isErr()
      closeGateErr.error() == "corp mandates mTLS"
      gateMand.state.cb.tls and gateMand.state.cb.mtls

    # 2. `check` reading a `priv` field sees live `priv` data and rolls back on error.
    var privCheck = initComposedPanelSession()
    privCheck.updatePriv(
      proc(st: var ComposedPanelState) {.raises: [].} =
        st.cb.maxLimit = 3
    )
    let privErr =
      privCheck.apply(KnobOverlay(rank: CompOrg, entries: @[knobEntry("workers", 8)]))
    check:
      privErr.isErr()
      "workers cannot exceed priv maxLimit" in privErr.error()
      privCheck.state.cb.workers == 2

    # 3. Same-rank differently-named `prepend` overlays compose instead of dropping.
    var sameRankPrep = initOrgPanelSession()
    check sameRankPrep
      .apply(
        [
          KnobOverlay(
            rank: OrgPolicyRank,
            name: "corp-sec",
            entries: @[knobEntry("allow-cidrs", @["10.0.0.0/8"])],
          ),
          KnobOverlay(
            rank: OrgPolicyRank,
            name: "corp-net",
            entries: @[knobEntry("allow-cidrs", @["172.16.0.0/12"])],
          ),
        ]
      )
      .isOk()
    check sameRankPrep.state.org.allowCidrs == @["10.0.0.0/8", "172.16.0.0/12"]

    # 4. Unused `trigger ==> strict` does not rewrite `strict` source or `netGate` provenance.
    var unusedImp = initComposedPanelSession()
    check:
      unusedImp.source("strict") == "default"
      unusedImp.source("net-gate") == "default"
      not unusedImp.provenance.hasKey("net-gate")
    check unusedImp
      .apply(KnobOverlay(rank: CompOrg, entries: @[knobEntry("strict", true)]))
      .isOk()
    check:
      unusedImp.source("strict") == "orgPolicy"
      not unusedImp.provenance.hasKey("net-gate")

    # 5. Custom invalid `baseState` returns Result error instead of panicking.
    var badBase = OrgPanelState()
    badBase.org.minWorkers = 99
    check initOrgPanelSession(badBase).isErr()

    # 6. Type-level Secret[T] redacts in `$session` and `explain()`, and ledger stays private.
    var defSec = loadCli(@["--nodekey=supersecret_def"], readEnv = false).get().session
    check:
      "supersecret_def" notin $defSec
      "supersecret_def" notin defSec.explain()
      not compiles(defSec.replay)

    # Wave 4 & Wave 5 regressions:
    # 1. Generated `session.apply` AND raw `P.apply(..., invariant = other)` preserve BOTH
    #    type-bound bank/panel checks AND the session's custom `invariant=`!
    proc customCap(s: OrgPanelState): Result[void, string] {.raises: [].} =
      if s.org.maxWorkers > 32:
        return err("custom cap maxWorkers <= 32")
      return ok()

    proc extraNoop(s: OrgPanelState): Result[void, string] {.raises: [].} =
      ok()

    var badOrg = OrgPanelState()
    badOrg.org.minWorkers = 99
    check OrgPanel.initSession(badOrg).isErr()
    var customSess = OrgPanel.initSession(OrgPanelState(), invariant = customCap).get()
    let overCap =
      KnobOverlay(rank: OrgPolicyRank, entries: @[knobEntry("max-workers", 64)])
    let badMin =
      KnobOverlay(rank: OrgPolicyRank, entries: @[knobEntry("min-workers", 99)])
    check:
      OrgPanel.apply(customSess, overCap).isErr()
      customSess.apply(overCap).isErr()
      customSess.apply([overCap]).isErr()
      OrgPanel.apply(customSess, overCap, invariant = extraNoop).isErr()
      OrgPanel.apply(customSess, badMin, invariant = extraNoop).isErr()
      customSess.state.org.maxWorkers == 16

    proc compExtraNoop(s: ComposedPanelState): Result[void, string] {.raises: [].} =
      ok()

    var rawComp = initComposedPanelSession()
    check ComposedPanel
      .apply(
        rawComp,
        KnobOverlay(rank: CompOrg, entries: @[knobEntry("port", -5)]),
        invariant = compExtraNoop,
      )
      .isErr()

    # Per-call `invariant=` applies only to that call and never sticks onto the session.
    var tempInvSess = initOrgPanelSession()
    check OrgPanel
      .apply(
        tempInvSess,
        KnobOverlay(rank: OrgPolicyRank, entries: @[knobEntry("max-workers", 20)]),
        invariant = customCap,
      )
      .isOk()
    check tempInvSess
      .apply(KnobOverlay(rank: OrgPolicyRank, entries: @[knobEntry("max-workers", 64)]))
      .isOk()
    check tempInvSess.state.org.maxWorkers == 64

    # 2. Same-rank mandatory `prepend` with agreeing higher rank rejects other same-rank lists!
    var prepSameRankMandA = initOrgPanelSession()
    var prepSameRankMandB = initOrgPanelSession()
    let orgB = KnobOverlay(
      rank: ClusterRank, name: "c1", entries: @[knobEntry("allow-cidrs", @["b"])]
    )
    let orgAMand = KnobOverlay(
      rank: ClusterRank,
      name: "c2",
      entries: @[knobEntry("allow-cidrs", @["a"], mandatory = true)],
    )
    let cliA =
      KnobOverlay(rank: OrgPolicyRank, entries: @[knobEntry("allow-cidrs", @["a"])])
    check prepSameRankMandA.apply([orgB, orgAMand, cliA]).isErr()
    check prepSameRankMandB.apply([orgAMand, orgB, cliA]).isErr()
    var prepCleanAgree = initOrgPanelSession()
    check prepCleanAgree.apply([orgAMand, cliA]).isOk()
    check prepCleanAgree.state.org.allowCidrs == @["a"]
