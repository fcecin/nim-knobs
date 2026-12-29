## Tests for `0.0.4` schema-bound domain laws (`laws:` on `knobs`):
## - `{a..f}` / `{b..g}` strict frontend isolation via selective imports & aliases
## - Early local ordinal binding (glob hygiene + repeated/nested prefix elision)
## - `optGroup` single-parent refinement & embedding closure
## - Fixpoint default proof, `prepend` rejection on `knobs`, `KnobMeta.isPrepend`
## - Upward merge re-proof, deterministic dedup/message conflict checks
## - Raw `compilePanel`, unforgeable `assertPanelMatchesState` / `initSession`
## - Standalone `surface(MyKnobs)`, `parseToml`/`loadToml`, and `knobs/testing`

import std/[macros, os, strutils, tables, unittest]

import knobs
import knobs/testing
import knobs/internal/[core_dsl, prover, reflect, surface, types]
from ./schema_laws_shared import SharedCoreConf, ReplicaTlsConf, OptSubLawsConf
import ./[schema_laws_cli_fixture, schema_laws_lib_fixture]

# Single concrete lowering function shared across BOTH isolated frontend modules (zero `concept`s).
type LoweredCore = object
  tls: bool
  tlsCert: string
  tlsKey: string
  mtls: bool
  ephemeral: bool
  dataDir: string
  peers: seq[string]
  port: uint16

func lowerCore(c: SharedCoreConf): LoweredCore =
  LoweredCore(
    tls: c.tls,
    tlsCert: c.tlsCert,
    tlsKey: c.tlsKey,
    mtls: c.mtls,
    ephemeral: c.ephemeral,
    dataDir: c.dataDir,
    peers: c.peers,
    port: c.port,
  )

# --- Repeated prefixed embeddings + non-homomorphic repeated-prefix test ------

knobs NestedTlsHolder:
  group tls, ReplicaTlsConf, "tls"

knobs MultiReplicaConf:
  group primary, ReplicaTlsConf, "primary"
  group backup, ReplicaTlsConf, "backup"
  group nested, NestedTlsHolder, "nested"

panel MultiReplicaPanel(r: MultiReplicaConf):
  precedence json > default

# --- `optGroup` embedding closure (single-parent tree refinement) ------------

knobs OptWrapperConf:
  optGroup sub, Opt[OptSubLawsConf], "sub", "sub", "Enable sub-system."
  unrelated string, "Unrelated knob."

panel OptWrapperPanel(w: OptWrapperConf):
  precedence json > default

# --- Standalone `surface` over a `knobs` struct with `laws:` (zero `panel`) ---

surface StandaloneLawCli(SharedCoreConf):
  prog "standalonelaw"
  speaks cli

surface StandaloneLawJson(SharedCoreConf):
  speaks json(keys = camel)

# --- Field literally named `laws` does not collide with `laws:` directive -----

knobs FieldNamedLawsConf:
  laws string, "Literal string knob named laws.", default = "newton"
  other bool, "Other knob."

# --- Valid fixpoint default (`a = true, b = true, a ==> b`) -------------------

knobs FixpointOkConf:
  secure bool, "Secure mode.", default = true
  tls bool, "TLS enabled.", default = true

  laws:
    secure ==> tls

  check not secure or tls:
    "secure mode requires TLS"

# --- Order-independent gate refinement (child before parent + reverse rules) --

knobs ChildBeforeParentConf:
  acmeDir string, "ACME cache directory."
  acme bool, "Enable ACME."

  laws:
    acme ?> acmeDir

knobs OuterNetCtlConf:
  net bool, "Enable networking."

panel OrderIndepPanel(ctl: OuterNetCtlConf, n: ChildBeforeParentConf):
  precedence json > default

  laws:
    net ?> n

knobs ReverseOrderGateConf:
  a bool, "Outer gate."
  b bool, "Inner gate."
  x string, "Leaf setting."

  laws:
    a ?> x
    b ?> x
    a ?> b

# --- Surface omitting a conflicting knob (`data-dir` not admitted) ------------

surface EphemeralOnlyJson(IsolatedLibPanel):
  speaks json(keys = camel)
  admits ephemeral, tls, tlsCert, tlsKey, mode

# --- Surface with stabilized default (`mtls = true` + scalar `port = 9000`) ---

surface MtlsDefaultJson(SharedCoreConf):
  speaks json(keys = camel)
  defaults mtls = true, port = 9000

# --- Wrapper embedding a type-aliased schema with `laws:` (alias `parseToml`) -

knobs AliasedWrapperConf:
  group core, AliasedSharedConf

# --- Mixed `==>`/`?>` cycle check & message-free schema requirement -----------

knobs MixedCycleSchemaConf:
  a bool, "A."
  b bool, "B."
  p bool, "P."
  q bool, "Q."
  reqSrc bool, "Req src."
  reqDst string, "Req dst."

  laws:
    a ==> b
    q ==> p
    reqSrc --> reqDst

# --- Law-free `optGroup` with required child (partial `metas` TOML test) ------

knobs LawFreeOptInnerConf:
  enabled bool, "Enable inner option."
  defaultOn bool, "Default-true inner option.", default = true
  x int, "Inner value."
  token string, "Required when sub enabled.", required = true

knobs LawFreeOptOuterConf:
  alt bool, "Unrelated outer bool."
  optGroup sub, Opt[LawFreeOptInnerConf], "sub", "sub", "Enable sub."

# --- Nested `optGroup` + inner `?>` + outer `==>` (Codex P1-1 regression) -----

knobs InnerGatedFlagConf:
  enabled bool, "Enable inner flag."
  flag bool, "Inner gated flag."

  laws:
    enabled ?> flag

knobs OuterForceOptConf:
  force bool, "Force inner flag."
  altGate bool, "Unrelated outer bool."
  optGroup sub, Opt[InnerGatedFlagConf], "sub", "sub", "Enable sub-group."

  laws:
    force ==> subFlag

panel OuterForceOptPanel(c: OuterForceOptConf):
  precedence cli > default

# --- Law-only struct without `check` for isolated fixpoint drift test ---------

knobs LawOnlyImpliesConf:
  secure bool, "Secure mode.", default = true
  tls bool, "TLS enabled.", default = true

  laws:
    secure ==> tls

# --- Whitespace-only seq default is inactive in surface conflict proof --------

knobs BlankSeqDefaultConf:
  enabled bool, "Enable feature."
  tags seq[string], "Tags.", default = @[" "]

  laws:
    enabled >< tags

surface BlankSeqJson(BlankSeqDefaultConf):
  speaks json
  admits enabled

# --- Law-free compiled panel preserves custom caller-meta gate deferral -------

knobs LawFreeCustomGateConf:
  enabled bool, "Enable."
  value int, "Value."

panel LawFreeCustomGatePanel(c: LawFreeCustomGateConf):
  precedence cli > default

# --- Raw wrappers with duplicate canonical knob names (law-bearing & law-free) -

type DupRawWrapperConf = object
  ephemeral {.knob("Shadow ephemeral.").}: bool
  inner {.knobGroup("").}: SharedCoreConf

type DupLawFreeWrapperConf = object
  enabled {.knob("Shadow enabled.").}: bool
  inner {.knobGroup("").}: LawFreeCustomGateConf

# --- Nested identical-message embedding (`east` -> `tls` -> `SharedCoreConf`) -

knobs MidRepeatTlsConf:
  group tls, SharedCoreConf, "tls"

  laws:
    tlsCert --> tlsKey do:
      "tls-cert requires tls-key"

knobs EastRepeatTlsConf:
  group east, MidRepeatTlsConf, "east"

# --- Mandatory `false` behind `default = true` bool & `Opt[bool]` (none) ------

knobs GateDefaultTrueConf:
  gateParent bool, "Gate parent."
  gatedDefaultTrue bool, "Default-true gated bool.", default = true
  gatedOptBool Opt[bool], "Optional gated bool (defaults none)."

  laws:
    gateParent ?> {gatedDefaultTrue, gatedOptBool}

panel GateDefaultTruePanel(g: GateDefaultTrueConf):
  precedence cli > preset > default

suite "schema-bound domain laws (0.0.4)":
  test "isolated {a..f} CLI and {b..g} Library panels share SharedCoreConf laws, presets, and lowering without cross-imports":
    const sharedPreset = KnobOverlay(
      rank: KnobRank("preset"),
      name: "corp",
      entries: @[
        knobEntry("mtls", true),
        knobEntry("tls-cert", "/etc/cert.pem"),
        knobEntry("tls-key", "/etc/key.pem"),
        knobEntry("peers", @["p1"]),
      ],
    )
    static:
      doAssert verifyIsolatedCliPanel(sharedPreset).isOk()
      doAssert verifyIsolatedLibPanel(sharedPreset, checkRequired = false).isOk()

    let cliLoaded = loadIsolatedCli(
      @["--tls-debug=true", "--peers=p2"], readEnv = false, overlays = [sharedPreset]
    ).valueOr:
      raiseAssert error
    require cliLoaded.kind == KnobLoadKind.klLoaded
    let cliSess = cliLoaded.session

    let libSess = parseIsolatedLibJson(
      """{"mode": "Core", "peers": ["p2"]}""", overlays = [sharedPreset]
    ).valueOr:
      raiseAssert error

    # Both isolated panels enforce `mtls ==> tls`, `tls ?> tls-cert`, `prepend {peers}`,
    # and share identical lowered core state via one concrete `lowerCore(SharedCoreConf)`.
    check:
      cliSess.state.cli.tlsDebug
      lowerCore(cliSess.state.core) == lowerCore(libSess.state.core)
      cliSess.state.core.tls
      cliSess.state.core.tlsCert == "/etc/cert.pem"
      cliSess.state.core.peers == @["p2", "p1"]
      libSess.state.core.peers == @["p2", "p1"]

    # Local glob hygiene: `tls ?> "tls-*"` on SharedCoreConf must NOT capture `CliOnlyConf.tlsDebug`.
    let debugOnly = loadIsolatedCli(@["--tls-debug=true"], readEnv = false).valueOr:
      raiseAssert error
    require debugOnly.kind == KnobLoadKind.klLoaded
    check:
      not debugOnly.session.state.core.tls
      debugOnly.session.state.cli.tlsDebug
      debugOnly.session.notices.len == 0

    # Both isolated frontends enforce `ephemeral >< data-dir` and mutual `tls-cert <-> tls-key`.
    check:
      loadIsolatedCli(@["--ephemeral=true", "--data-dir=/var/lib"], readEnv = false)
        .errorOr("") == "cannot combine ephemeral with data-dir"
      parseIsolatedLibJson(
        """{"mode": "Core", "ephemeral": true, "dataDir": "/var/lib"}"""
      )
        .errorOr("") == "cannot combine ephemeral with data-dir"
      parseIsolatedLibJson("""{"mode": "Core", "tls": true, "tlsCert": "/a"}""").errorOr(
        ""
      ) == "tls-cert requires tls-key"
      loadIsolatedCli(@["--mode=Core"], readEnv = false).errorOr("") ==
        "mode is library-only"
      parseIsolatedLibJson("""{"mode": "Core", "configFile": "x.toml"}""").errorOr("") ==
        "configFile is CLI-only"

    # `KnobMeta.isPrepend` exposes prepend metadata on panel and surface metas.
    var sawPeersPrepend = false
    var sawPortNotPrepend = false
    for m in wireMetasIsolatedLibJson():
      if m.name == "peers":
        sawPeersPrepend = m.isPrepend
      elif m.name == "port":
        sawPortNotPrepend = not m.isPrepend
    check:
      sawPeersPrepend
      sawPortNotPrepend

  test "repeated prefixed embeddings and nested prefix elision produce independent rebased laws":
    var sess = initMultiReplicaPanelSession()
    # Enabling `primary-tls` replays `primary-tls-cert` while `backup-tls-cert` stays gated.
    check sess
      .apply(
        KnobOverlay(
          rank: krJson,
          name: "s1",
          entries: @[
            knobEntry("primary-tls", true),
            knobEntry("primary-tls-cert", "/p.pem"),
            knobEntry("backup-tls-cert", "/b.pem"),
          ],
        )
      )
      .isOk()
    check:
      sess.state.r.primary.tlsCert == "/p.pem"
      sess.state.r.backup.tlsCert == ""
      sess.notices.len == 1
      sess.notices[0].kind == KnobNoticeKind.nkGateIgnored
      sess.notices[0].key == "backup-tls-cert"

    # Conflicting `backup` reports `"backup: ..."` prefix so operators know which replica failed.
    let backupConflict = sess.apply(
      KnobOverlay(
        rank: krJson,
        name: "bad-backup",
        entries:
          @[knobEntry("backup-ephemeral", true), knobEntry("backup-data-dir", "/d")],
      )
    )
    check:
      backupConflict.isErr()
      backupConflict.error() == "backup: replica cannot combine ephemeral with data-dir"

    # `primary-ephemeral` does NOT conflict with `backup-data-dir` (disjoint instances).
    check sess
      .apply(
        KnobOverlay(
          rank: krJson,
          name: "cross-ok",
          entries:
            @[knobEntry("primary-ephemeral", true), knobEntry("backup-data-dir", "/d")],
        )
      )
      .isOk()

    # Non-homomorphic nested prefix elision (`nested` + `tls` + `tlsCert`):
    # ordinal binding maps directly to the exact reflected names (`nested-tls-tls` and `nested-tls-tls-cert`).
    var nestedNames: seq[string]
    var nestedCertParent = ""
    for m in MultiReplicaPanel.allMetas:
      if m.name.startsWith("nested-"):
        nestedNames.add(m.name)
        if m.fieldName == "tlsCert":
          nestedCertParent = m.parent
    check:
      nestedCertParent.len > 0
      nestedCertParent in nestedNames
    var ns = initMultiReplicaPanelSession()
    check ns
      .apply(
        KnobOverlay(
          rank: krJson,
          name: "nested-off",
          entries: @[knobEntry(nestedCertParent & "-cert", "/n.pem")],
        )
      )
      .isOk()
    check:
      ns.state.r.nested.tls.tlsCert == ""
      ns.notices.len == 1
      ns.notices[0].kind == KnobNoticeKind.nkGateIgnored

  test "optGroup embedding refines inner ?> gates into a single-parent tree and keeps laws inert while off":
    var s = initOptWrapperPanelSession()
    # While `sub` is off, `mode-a` and `mode-b` are both parked inertly without tripping `><`.
    check s
      .apply(
        KnobOverlay(
          rank: krJson,
          name: "parked",
          entries: @[
            knobEntry("sub-mode-a", true),
            knobEntry("sub-mode-b", true),
            knobEntry("sub-inner-target", "hello"),
          ],
        )
      )
      .isOk()
    check s.state.w.sub.isNone()

    # Enabling `sub` replays `sub-mode-a` and `sub-mode-b` and immediately trips `><`.
    let turnOnConflict = s.apply(
      KnobOverlay(rank: krJson, name: "open-sub", entries: @[knobEntry("sub", true)])
    )
    check:
      turnOnConflict.isErr()
      turnOnConflict.error() == "sub: mode-a conflicts with mode-b"

    # With `sub` on and `sub-enable-inner` off, `sub-inner-target` stays gated by `sub-enable-inner`.
    var s2 = initOptWrapperPanelSession()
    check s2
      .apply(
        KnobOverlay(
          rank: krJson,
          name: "outer-only",
          entries: @[knobEntry("sub", true), knobEntry("sub-inner-target", "val")],
        )
      )
      .isOk()
    require s2.state.w.sub.isSome()
    check:
      s2.state.w.sub.get().innerTarget == ""
      s2.notices.len == 1
      s2.notices[0].kind == KnobNoticeKind.nkGateIgnored
      s2.notices[0].key == "sub-inner-target"
      "sub-enable-inner" in s2.notices[0].reason

    # Opening `sub-enable-inner` replays `sub-inner-target` and enforces `sub-inner-target --> sub-inner-dep`.
    let missingDep = s2.apply(
      KnobOverlay(
        rank: krJson,
        name: "open-inner",
        entries: @[knobEntry("sub-enable-inner", true)],
      )
    )
    check:
      missingDep.isErr()
      "'sub-inner-target' requires 'sub-inner-dep'" in missingDep.error()

    check s2
      .apply(
        KnobOverlay(
          rank: krJson,
          name: "open-inner-ok",
          entries:
            @[knobEntry("sub-enable-inner", true), knobEntry("sub-inner-dep", "ok")],
        )
      )
      .isOk()
    check s2.state.w.sub.get().innerTarget == "val"

  test "standalone surface, parseToml/loadToml, raw compilePanel, initSession, and knobs/testing enforce schema laws":
    # 1. Standalone CLI and JSON surfaces over SharedCoreConf (zero `panel` declaration).
    let cliOk = loadStandaloneLawCli(
      @["--mtls=true", "--tls-cert=/c", "--tls-key=/k"], readEnv = false
    ).valueOr:
      raiseAssert error
    require cliOk.kind == KnobLoadKind.klLoaded
    check:
      cliOk.session.state.tls
      cliOk.session.state.tlsCert == "/c"
    check:
      loadStandaloneLawCli(@["--ephemeral=true", "--data-dir=/d"], readEnv = false)
        .isErr()
      parseStandaloneLawJson("""{"mtls": true, "tlsCert": "/c"}""").errorOr("") ==
        "tls-cert requires tls-key"
      parseStandaloneLawJson("""{"ephemeral": true, "dataDir": "/d"}""").errorOr("") ==
        "cannot combine ephemeral with data-dir"

    # 2. Standalone `parseToml` and `loadToml` enforce schema laws, preserve custom `initVal`,
    # and cannot be bypassed by caller-supplied partial `metas`.
    let tomlOk = SharedCoreConf.parseToml(
      "mtls = true\ntls-cert = \"/c\"\ntls-key = \"/k\"\n"
    ).valueOr:
      raiseAssert error
    check:
      tomlOk.tls
      tomlOk.tlsCert == "/c"
    check:
      SharedCoreConf.parseToml("ephemeral = true\ndata-dir = \"/d\"\n").errorOr("") ==
        "cannot combine ephemeral with data-dir"
      SharedCoreConf.parseToml("tls = true\ntls-cert = \"/c\"\n").errorOr("") ==
        "tls-cert requires tls-key"
    # Custom `initVal` is preserved as replay base (not overwritten with `default(T)`).
    let customBase = SharedCoreConf(port: 9001'u16, dataDir: "/existing")
    let customConflict = customBase.parseToml("ephemeral = true\n")
    check:
      customConflict.isErr()
      customConflict.error() == "cannot combine ephemeral with data-dir"
    let customKept = customBase.parseToml("tls = false\n").valueOr:
      raiseAssert error
    check:
      customKept.port == 9001'u16
      customKept.dataDir == "/existing"
    # Partial or parent-forged caller `metas` cannot erase or suppress schema laws on TOML or `initSession`.
    let tmpToml =
      getTempDir() / ("knobs_schema_law_" & $getCurrentProcessId() & ".toml")
    writeFile(tmpToml, "ephemeral = true\ndata-dir = \"/d\"\n")
    defer:
      if fileExists(tmpToml):
        removeFile(tmpToml)
    let strippedMetas = @[
      KnobMeta(name: "ephemeral", desc: "E.", typeName: "bool", isBool: true),
      KnobMeta(name: "data-dir", desc: "D.", typeName: "string"),
    ]
    check SharedCoreConf.loadToml(tmpToml, metas = strippedMetas).isErr()

    var forgedParentMetas = schemaMetas(SharedCoreConf())
    for i in 0 ..< forgedParentMetas.len:
      if forgedParentMetas[i].name == "data-dir":
        forgedParentMetas[i].parent = "tls"
    check:
      customBase.parseToml("ephemeral = true\n", metas = forgedParentMetas).errorOr("") ==
        "cannot combine ephemeral with data-dir"
      SharedCoreConf.loadToml(tmpToml, metas = forgedParentMetas).errorOr("") ==
        "cannot combine ephemeral with data-dir"

    # 3. Raw `compilePanel(spec, groups)` inherits schema laws via `schemaMetas`,
    # while hand-built / tampered panels or forged caller `metas` cannot bypass laws.
    const RawSharedPanel = compilePanel(
      PanelSpec(precedence: @["cli", "default"]),
      [("", "SharedCoreConf", schemaMetas(SharedCoreConf()))],
    )
    var rawSess = initSession(RawSharedPanel, SharedCoreConf()).valueOr:
      raiseAssert error
    check rawSess
      .apply(
        KnobOverlay(
          rank: krCli,
          name: "bad",
          entries: @[knobEntry("ephemeral", true), knobEntry("data-dir", "/x")],
        )
      )
      .isErr()

    var forgedMetaSess = initSession(
      RawSharedPanel, customBase, metas = forgedParentMetas
    ).valueOr:
      raiseAssert error
    check forgedMetaSess
      .apply(
        KnobOverlay(
          rank: krCli, name: "bad-ephemeral", entries: @[knobEntry("ephemeral", true)]
        )
      )
      .errorOr("") == "cannot combine ephemeral with data-dir"

    let barePanel = CompiledPanel(precedence: @[krCli, krDefault])
    let missingLawSess = initSession(barePanel, SharedCoreConf())
    check:
      missingLawSess.isErr()
      "panel is missing schema law" in missingLawSess.error()

    # Forged `isBool` flags, tampered messages, or cyclic gates on a panel are rejected.
    var forgedConflictTypePanel = RawSharedPanel
    for i in 0 ..< forgedConflictTypePanel.conflicts.len:
      if forgedConflictTypePanel.conflicts[i].b == "data-dir":
        forgedConflictTypePanel.conflicts[i].bIsBool = true
    check initSession(forgedConflictTypePanel, SharedCoreConf()).isErr()

    var forgedReqTypePanel = RawSharedPanel
    for i in 0 ..< forgedReqTypePanel.requires.len:
      if forgedReqTypePanel.requires[i].src == "tls-cert":
        forgedReqTypePanel.requires[i].dstIsBool = true
    check initSession(forgedReqTypePanel, SharedCoreConf()).isErr()

    var forgedMsgPanel = RawSharedPanel
    for i in 0 ..< forgedMsgPanel.conflicts.len:
      if forgedMsgPanel.conflicts[i].a == "ephemeral":
        forgedMsgPanel.conflicts[i].msg = ""
    check initSession(forgedMsgPanel, SharedCoreConf()).isErr()

    var forgedCycleGatePanel = RawSharedPanel
    forgedCycleGatePanel.gates.add(("tls", "ephemeral"))
    forgedCycleGatePanel.gates.add(("ephemeral", "tls"))
    check "contain a cycle" in
      initSession(forgedCycleGatePanel, SharedCoreConf()).errorOr("")

    # Additional Round 2/3/4 regressions:
    # (a) Implication cannot silently reopen an explicitly-false `optGroup` via inner gate.
    var forceSess = initOuterForceOptPanelSession()
    let forceConflict = forceSess.apply(
      KnobOverlay(
        rank: krCli,
        name: "equal-rank-conflict",
        entries: @[knobEntry("force", true), knobEntry("sub", false)],
      )
    )
    check:
      forceConflict.isErr()
      "conflicts with 'sub'=false" in forceConflict.error()
      forceSess.state.c.sub.isNone()

    # (b) Adding a neutralizing gate `("mtls", "tls")` or mixed `==>`/`?>` cycle fails.
    var neutralizingGatePanel = RawSharedPanel
    neutralizingGatePanel.gates.add(("mtls", "tls"))
    check "cannot transitively imply its own gate ancestor" in
      initSession(neutralizingGatePanel, SharedCoreConf(mtls: true)).errorOr("")

    const RawMixedPanel = compilePanel(
      PanelSpec(precedence: @["cli", "default"]),
      [("", "MixedCycleSchemaConf", schemaMetas(MixedCycleSchemaConf()))],
    )
    var mixedCyclePanel = RawMixedPanel
    mixedCyclePanel.gates.add(("a", "p"))
    mixedCyclePanel.gates.add(("b", "q"))
    check "cannot transitively imply its own gate ancestor" in
      initSession(mixedCyclePanel, MixedCycleSchemaConf()).errorOr("")

    # (b2) Unknown gate parent `("tls", "ghost")` is rejected instead of diverging.
    var ghostGatePanel = RawSharedPanel
    ghostGatePanel.gates.add(("tls", "ghost"))
    check "references unknown knob" in
      initSession(ghostGatePanel, SharedCoreConf()).errorOr("")

    # (b3) Conflicting duplicate messages on a message-free schema requirement fail.
    var dupMsgFreeReqPanel = RawMixedPanel
    dupMsgFreeReqPanel.requires = @[
      KnobRequiresRule(
        src: "req-src",
        dst: "req-dst",
        msg: "msg one",
        srcIsBool: true,
        dstIsBool: false,
      ),
      KnobRequiresRule(
        src: "req-src",
        dst: "req-dst",
        msg: "msg two",
        srcIsBool: true,
        dstIsBool: false,
      ),
    ]
    check "inconsistent requires rule" in
      initSession(dupMsgFreeReqPanel, MixedCycleSchemaConf()).errorOr("")

    # (b4) Duplicate canonical knob metadata in `panel.allMetas` is rejected.
    var dupAllMetasPanel = RawSharedPanel
    dupAllMetasPanel.allMetas.add(RawSharedPanel.allMetas[0])
    check "duplicate knob metadata" in
      initSession(dupAllMetasPanel, SharedCoreConf()).errorOr("")

    # (b5) Alias-embedded `knobs` wrapper enforces schema laws through `parseToml`.
    check AliasedWrapperConf.parseToml("ephemeral = true\ndata-dir = \"/d\"\n").errorOr(
      ""
    ) == "cannot combine ephemeral with data-dir"

    # (b6) Law-free partial `metas` preserves reflected structural `optGroup` gates on TOML.
    let subToggleOnly =
      @[KnobMeta(name: "sub", desc: "Enable sub.", typeName: "bool", isBool: true)]
    let optTomlOk = LawFreeOptOuterConf.parseToml(
      "sub = false\n", metas = subToggleOnly
    ).valueOr:
      raiseAssert error
    check optTomlOk.sub.isNone()

    # (c) Duplicate canonical names in raw wrapper structs (law-bearing & law-free) are rejected.
    let dupWrapper = DupRawWrapperConf(
      ephemeral: false, inner: SharedCoreConf(ephemeral: true, dataDir: "/d")
    )
    check "duplicate canonical knob name" in
      initSession(RawSharedPanel, dupWrapper).errorOr("")

    let dupLawFreeWrapper = DupLawFreeWrapperConf(
      enabled: false, inner: LawFreeCustomGateConf(enabled: true, value: 5)
    )
    check "duplicate canonical knob name" in
      initSession(
        CompiledPanel(
          precedence: @[krCli, krDefault],
          conflicts:
            @[KnobConflictRule(a: "enabled", b: "value", aIsBool: true, bIsBool: false)],
        ),
        dupLawFreeWrapper,
      )
      .errorOr("")

    # (c2) Nested identical-message embedding (`east` -> `tls` -> `SharedCoreConf`) coalesces cleanly.
    check EastRepeatTlsConf
      .parseToml("east-tls-tls = true\neast-tls-tls-cert = \"/c\"\n")
      .errorOr("") == "east-tls: tls-cert requires tls-key"

    # (c3) Closing a gate cannot suppress a mandatory `false` over a `default = true` gated bool.
    var gdtSess = initGateDefaultTruePanelSession()
    check gdtSess
      .apply(
        KnobOverlay(
          rank: GateDefaultTruePanel.rank("preset"),
          name: "open-and-lock-false",
          entries: @[
            knobEntry("gate-parent", true),
            knobEntry(
              "gated-default-true",
              false,
              mandatory = true,
              mandatoryMsg = "gated-default-true must stay false",
            ),
          ],
        )
      )
      .isOk()
    let closeOverLock = gdtSess.apply(
      KnobOverlay(
        rank: krCli, name: "close-gate", entries: @[knobEntry("gate-parent", false)]
      )
    )
    check:
      closeOverLock.isErr()
      closeOverLock.error() == "gated-default-true must stay false"
      gdtSess.state.g.gateParent
      not gdtSess.state.g.gatedDefaultTrue

    # (c4) Closing a gate cannot suppress a mandatory `false` on `Opt[bool]` defaulting to `none`.
    var gdtOptSess = initGateDefaultTruePanelSession()
    check gdtOptSess
      .apply(
        KnobOverlay(
          rank: GateDefaultTruePanel.rank("preset"),
          name: "open-and-lock-opt-false",
          entries: @[
            knobEntry("gate-parent", true),
            knobEntry(
              "gated-opt-bool",
              false,
              mandatory = true,
              mandatoryMsg = "gated-opt-bool must stay some(false)",
            ),
          ],
        )
      )
      .isOk()
    let closeOverOptLock = gdtOptSess.apply(
      KnobOverlay(
        rank: krCli, name: "close-gate-opt", entries: @[knobEntry("gate-parent", false)]
      )
    )
    check:
      closeOverOptLock.isErr()
      closeOverOptLock.error() == "gated-opt-bool must stay some(false)"
      gdtOptSess.state.g.gateParent
      gdtOptSess.state.g.gatedOptBool == Opt.some(false)

    # (c5) Mandatory `false` on a `default = true` child inside a disabled `optGroup` is accepted.
    var closedOptMandSess = initSession(
      CompiledPanel(precedence: @[krCli, krDefault]), LawFreeOptOuterConf()
    ).valueOr:
      raiseAssert error
    check closedOptMandSess
      .apply(
        KnobOverlay(
          rank: krCli,
          name: "lock-closed-opt-child-false",
          entries: @[knobEntry("sub-default-on", false, mandatory = true)],
        )
      )
      .isOk()
    check closedOptMandSess.state.sub.isNone()

    # (c6) Duplicate `panel.allMetas` and duplicate caller `metas` are rejected on law-free `initSession`.
    var dupLfAllMetasPanel = LawFreeCustomGatePanel
    dupLfAllMetasPanel.allMetas.add(LawFreeCustomGatePanel.allMetas[0])
    check "duplicate knob metadata" in
      initSession(dupLfAllMetasPanel, LawFreeCustomGatePanelState()).errorOr("")

    var dupLfCallerMetas = schemaMetas(LawFreeCustomGateConf())
    dupLfCallerMetas.add(dupLfCallerMetas[0])
    check "duplicate knob metadata" in
      initSession(
        LawFreeCustomGatePanel, LawFreeCustomGatePanelState(), metas = dupLfCallerMetas
      )
      .errorOr("")

    # (d) Replacing structural `optGroup` gate in `panel.gates` (keeping stale `allMetas`) fails.
    var forgedOptGatePanel = OuterForceOptPanel
    var mutatedOptGate = false
    for i in 0 ..< forgedOptGatePanel.gates.len:
      if forgedOptGatePanel.gates[i].src == "sub-enabled":
        forgedOptGatePanel.gates[i].dst = "alt-gate"
        mutatedOptGate = true
    check:
      mutatedOptGate
      "missing structural gate" in
        initSession(forgedOptGatePanel, OuterForceOptPanelState()).errorOr("")

    # (e) Prepending a forged duplicate conflict/requires rule before the real one is rejected.
    var dupConflictPanel = RawSharedPanel
    dupConflictPanel.conflicts.insert(
      KnobConflictRule(
        a: "ephemeral", b: "data-dir", msg: "forged msg", aIsBool: true, bIsBool: false
      ),
      0,
    )
    check "inconsistent conflict rule" in
      initSession(dupConflictPanel, SharedCoreConf()).errorOr("")

    var dupReqPanel = RawSharedPanel
    dupReqPanel.requires.insert(
      KnobRequiresRule(
        src: "tls-cert",
        dst: "tls-key",
        msg: "forged req",
        srcIsBool: false,
        dstIsBool: false,
      ),
      0,
    )
    check "inconsistent requires rule" in
      initSession(dupReqPanel, SharedCoreConf()).errorOr("")

    var forgedReqMsgPanel = RawSharedPanel
    for i in 0 ..< forgedReqMsgPanel.requires.len:
      if forgedReqMsgPanel.requires[i].src == "tls-cert":
        forgedReqMsgPanel.requires[i].msg = "forged req"
    check "inconsistent requires rule for schema law" in
      initSession(forgedReqMsgPanel, SharedCoreConf()).errorOr("")

    # (f) Law-free compiled panel preserves custom caller-meta gate deferral.
    var lfMetas = schemaMetas(LawFreeCustomGateConf())
    for i in 0 ..< lfMetas.len:
      if lfMetas[i].name == "value":
        lfMetas[i].parent = "enabled"
    var lfSess = initSession(
      LawFreeCustomGatePanel, LawFreeCustomGatePanelState(), metas = lfMetas
    ).valueOr:
      raiseAssert error
    check lfSess
      .apply(KnobOverlay(rank: krCli, entries: @[knobEntry("value", 42)]))
      .isOk()
    check:
      lfSess.state.c.value == 0
      lfSess.deferredVal("value").isSome()

    # (g) Whitespace-only seq default `@[" "]` is inactive on JSON surface admitting `enabled`.
    let blankSeqSess = parseBlankSeqJson("""{"enabled": true}""").valueOr:
      raiseAssert error
    check blankSeqSess.state.enabled

    # (h) Surface defaults `mtls = true, port = 9000` sync `defaultActive` and `defaultIrrevocable`.
    var mtlsActive = false
    var tlsActive = false
    var portActive = false
    var portIrrevocable = false
    for m in metasMtlsDefaultJson():
      if m.name == "mtls":
        mtlsActive = m.defaultActive
      elif m.name == "tls":
        tlsActive = m.defaultActive
      elif m.name == "port":
        portActive = m.defaultActive
        portIrrevocable = m.defaultIrrevocable
    check:
      mtlsActive
      tlsActive
      portActive
      portIrrevocable

    # (i) Non-bool/unknown implies endpoints & panel-only requires/conflicts rejected at `initSession`.
    var nonBoolImpPanel = RawSharedPanel
    nonBoolImpPanel.implies.add(("mtls", "port"))
    check "implies endpoints must be bool" in
      initSession(nonBoolImpPanel, SharedCoreConf()).errorOr("")

    let rawLawFreeBadImpDst =
      CompiledPanel(precedence: @[krCli, krDefault], implies: @[("enabled", "value")])
    check "implies endpoints must be bool" in
      initSession(rawLawFreeBadImpDst, LawFreeCustomGateConf()).errorOr("")

    let rawLawFreeBadImpSrc =
      CompiledPanel(precedence: @[krCli, krDefault], implies: @[("value", "enabled")])
    check "implies endpoints must be bool" in
      initSession(rawLawFreeBadImpSrc, LawFreeCustomGateConf()).errorOr("")

    let rawLawFreeUnknownImpSrc =
      CompiledPanel(precedence: @[krCli, krDefault], implies: @[("ghost", "enabled")])
    check "implies references unknown knob" in
      initSession(rawLawFreeUnknownImpSrc, LawFreeCustomGateConf()).errorOr("")

    # Panel-only `data-dir --> tls` with wrong `srcIsBool` or unknown conflict endpoint rejected.
    const basePanelOnlyReq = compilePanel(
      PanelSpec(
        precedence: @["cli", "default"],
        requires: @[KnobRequiresRule(src: "data-dir", dst: "tls")],
      ),
      [("", "SharedCoreConf", schemaMetas(SharedCoreConf()))],
    )
    var badPanelOnlyReq = basePanelOnlyReq
    for i in 0 ..< badPanelOnlyReq.requires.len:
      if badPanelOnlyReq.requires[i].src == "data-dir":
        badPanelOnlyReq.requires[i].srcIsBool = true
    check "inconsistent requires rule" in
      initSession(badPanelOnlyReq, SharedCoreConf()).errorOr("")

    var badPanelOnlyConflict = RawSharedPanel
    badPanelOnlyConflict.conflicts.add(
      KnobConflictRule(a: "ephemeral", b: "data-dri", aIsBool: true, bIsBool: false)
    )
    check "conflict references unknown knob" in
      initSession(badPanelOnlyConflict, SharedCoreConf()).errorOr("")

    var gateReqPanel = basePanelOnlyReq
    gateReqPanel.gates.add(("data-dir", "tls"))
    check "panel gate conflicts with requires rule" in
      initSession(gateReqPanel, SharedCoreConf()).errorOr("")

    # (j) Directed `implies` cycle (`b ==> a` with zero gates) & combined `implies + gates` cycle (`a ?> b`) fail.
    var dirImpCyclePanel = RawMixedPanel
    dirImpCyclePanel.implies.add(("b", "a"))
    check "implies (==>) cycle" in
      initSession(dirImpCyclePanel, MixedCycleSchemaConf()).errorOr("")

    var combinedCyclePanel = RawMixedPanel
    combinedCyclePanel.gates.add(("b", "a"))
    check "implies + gates cycle" in
      initSession(combinedCyclePanel, MixedCycleSchemaConf()).errorOr("")

    # (k) Duplicate message-free schema requirement with `""` and `"custom"` is rejected.
    var mixedEmptyMsgReqPanel = RawMixedPanel
    mixedEmptyMsgReqPanel.requires = @[
      KnobRequiresRule(
        src: "req-src", dst: "req-dst", msg: "", srcIsBool: true, dstIsBool: false
      ),
      KnobRequiresRule(
        src: "req-src", dst: "req-dst", msg: "custom", srcIsBool: true, dstIsBool: false
      ),
    ]
    check "inconsistent requires rule" in
      initSession(mixedEmptyMsgReqPanel, MixedCycleSchemaConf()).errorOr("")

    # (l) Law-free hand-built panel with partial `allMetas` and empty `gates`/`metas` preserves `optGroup` gates;
    # valid caller refinement (`sub ?> sub-enabled ?> sub-x`) succeeds while invalid caller gates fail.
    let partialOptPanel =
      CompiledPanel(precedence: @[krCli, krDefault], allMetas: subToggleOnly)
    var partialOptSess = initSession(partialOptPanel, LawFreeOptOuterConf()).valueOr:
      raiseAssert error
    check partialOptSess
      .apply(KnobOverlay(rank: krCli, entries: @[knobEntry("sub", false)]))
      .isOk()

    var refinedOptMetas = schemaMetas(LawFreeOptOuterConf())
    for i in 0 ..< refinedOptMetas.len:
      if refinedOptMetas[i].name == "sub-x":
        refinedOptMetas[i].parent = "sub-enabled"
    var refinedOptSess = initSession(
      CompiledPanel(precedence: @[krCli, krDefault]),
      LawFreeOptOuterConf(),
      metas = refinedOptMetas,
    ).valueOr:
      raiseAssert error
    check refinedOptSess
      .apply(
        KnobOverlay(
          rank: krCli,
          entries: @[
            knobEntry("sub", true), knobEntry("sub-token", "tok"), knobEntry("sub-x", 7)
          ],
        )
      )
      .isOk()
    check:
      refinedOptSess.state.sub.get().x == 0
      refinedOptSess.deferredVal("sub-x").isSome()

    var badRefMetas = schemaMetas(LawFreeOptOuterConf())
    for i in 0 ..< badRefMetas.len:
      if badRefMetas[i].name == "sub-x":
        badRefMetas[i].parent = "alt"
    check "invalid/conflicting gate rule" in
      initSession(
        CompiledPanel(precedence: @[krCli, krDefault]),
        LawFreeOptOuterConf(),
        metas = badRefMetas,
      )
      .errorOr("")

    # (l2) Law-free hand-built `panel.gates` cannot replace structural `optGroup` parent.
    let badOptPanelGates =
      CompiledPanel(precedence: @[krCli, krDefault], gates: @[("sub-x", "alt")])
    check "invalid/conflicting gate rule" in
      initSession(badOptPanelGates, LawFreeOptOuterConf()).errorOr("")

    # (l3) Law-free caller refinement is order-independent (`sub-x -> alt` before `alt -> sub`).
    let revOrderCallerMetas = @[
      KnobMeta(name: "sub-x", desc: "X.", typeName: "int", parent: "alt"),
      KnobMeta(name: "alt", desc: "Alt.", typeName: "bool", isBool: true, parent: "sub"),
    ]
    var revOrderSess = initSession(
      CompiledPanel(precedence: @[krCli, krDefault]),
      LawFreeOptOuterConf(),
      metas = revOrderCallerMetas,
    ).valueOr:
      raiseAssert error
    check revOrderSess
      .apply(
        KnobOverlay(
          rank: krCli,
          entries: @[
            knobEntry("sub", true), knobEntry("sub-token", "tok"), knobEntry("sub-x", 7)
          ],
        )
      )
      .isOk()
    check:
      revOrderSess.state.sub.get().x == 0
      revOrderSess.deferredVal("sub-x").isSome()

    # (l4) Law-free caller gate cannot neutralize a panel `==>` implication.
    let lawFreeImpPanel =
      CompiledPanel(precedence: @[krCli, krDefault], implies: @[("alt", "sub")])
    let neutralizingCallerMetas = @[
      KnobMeta(name: "alt", desc: "Alt.", typeName: "bool", isBool: true, parent: "sub")
    ]
    check "cannot transitively imply its own gate ancestor" in
      initSession(
        lawFreeImpPanel, LawFreeOptOuterConf(), metas = neutralizingCallerMetas
      )
      .errorOr("")

    # (l5) Law-free hand-built `panel.allMetas` gate works even with empty `panel.gates` and `metas = @[]`.
    let allMetasGatePanel =
      CompiledPanel(precedence: @[krCli, krDefault], allMetas: lfMetas)
    var amGateSess = initSession(allMetasGatePanel, LawFreeCustomGateConf()).valueOr:
      raiseAssert error
    check amGateSess
      .apply(KnobOverlay(rank: krCli, entries: @[knobEntry("value", 42)]))
      .isOk()
    check:
      amGateSess.state.value == 0
      amGateSess.deferredVal("value").isSome()

    var nonBoolParentMetas = schemaMetas(LawFreeOptOuterConf())
    for i in 0 ..< nonBoolParentMetas.len:
      if nonBoolParentMetas[i].name == "sub-x":
        nonBoolParentMetas[i].parent = "sub-token"
    check "must be bool" in
      initSession(
        CompiledPanel(precedence: @[krCli, krDefault]),
        LawFreeOptOuterConf(),
        metas = nonBoolParentMetas,
      )
      .errorOr("")

    var selfGateCallerMetas = schemaMetas(LawFreeCustomGateConf())
    for i in 0 ..< selfGateCallerMetas.len:
      if selfGateCallerMetas[i].name == "enabled":
        selfGateCallerMetas[i].parent = "enabled"
    check "invalid/conflicting gate rule" in
      initSession(
        LawFreeCustomGatePanel,
        LawFreeCustomGatePanelState(),
        metas = selfGateCallerMetas,
      )
      .errorOr("")

    # Real 2-node boolean gate cycle in caller metas (`alt -> sub -> alt`).
    let twoNodeCycleMetas = @[
      KnobMeta(name: "alt", desc: "Alt.", typeName: "bool", isBool: true, parent: "sub"),
      KnobMeta(name: "sub", desc: "Sub.", typeName: "bool", isBool: true, parent: "alt"),
    ]
    check "gates (?>) cycle" in
      initSession(
        CompiledPanel(precedence: @[krCli, krDefault]),
        LawFreeOptOuterConf(),
        metas = twoNodeCycleMetas,
      )
      .errorOr("")

    # 3b. Order-independent gate refinement & wireMetas declaredLaws projection/filtering.
    var revParents = initTable[string, string]()
    for m in schemaMetas(ReverseOrderGateConf()):
      revParents[m.name] = m.parent
    check:
      revParents.getOrDefault("b") == "a"
      revParents.getOrDefault("x") == "b"

    var orderIndepParents = initTable[string, string]()
    for (child, parent) in OrderIndepPanel.gates:
      orderIndepParents[child] = parent
    check:
      orderIndepParents.getOrDefault("acme") == "net"
      orderIndepParents.getOrDefault("acme-dir") == "acme"

    var sawCamelTlsKeyLaw = false
    var sawEphemeralOnPartial = false
    var sawNonAdmittedDataDirLaw = false
    for m in wireMetasEphemeralOnlyJson():
      if m.name == "tlsCert":
        for law in m.declaredLaws:
          if law.kind == KnobLawKind.klRequires and law.target == "tlsKey":
            sawCamelTlsKeyLaw = true
      if m.name == "ephemeral":
        sawEphemeralOnPartial = true
        for law in m.declaredLaws:
          if law.target in ["data-dir", "dataDir"]:
            sawNonAdmittedDataDirLaw = true
    var sawCamelDataDirConflictOnFull = false
    for m in wireMetasIsolatedLibJson():
      if m.name == "ephemeral":
        for law in m.declaredLaws:
          if law.kind == KnobLawKind.klConflict and law.target == "dataDir":
            sawCamelDataDirConflictOnFull = true
    check:
      sawCamelTlsKeyLaw
      sawEphemeralOnPartial
      not sawNonAdmittedDataDirLaw
      sawCamelDataDirConflictOnFull

    # 4. `knobs/testing` (`verifyKnobEffects`) sees inherited schema laws on BOTH isolated panels.
    let cliBase = initIsolatedCliPanelSession()
    check verifyKnobEffects(
      IsolatedCliPanel,
      cliBase,
      metasIsolatedCli(),
      krCli,
      proc(
          s: KnobSession[IsolatedCliPanelState]
      ): Result[(string, bool, LoweredCore), string] {.gcsafe, raises: [].} =
        ok((s.state.cli.configFile, s.state.cli.tlsDebug, lowerCore(s.state.core))),
      setupOverlays = @[
        KnobOverlay(
          rank: krCli,
          name: "seed-tls-pair",
          entries: @[knobEntry("tls-cert", "/a"), knobEntry("tls-key", "/b")],
        )
      ],
      sampleOverrides = {"port": @[toKnobVal(8081'u16), toKnobVal(8082'u16)]}.toTable(),
    )
      .isOk()

    let libBase = initIsolatedLibPanelSession()
    check verifyKnobEffects(
      IsolatedLibPanel,
      libBase,
      metasIsolatedLibJson(),
      krJson,
      proc(
          s: KnobSession[IsolatedLibPanelState]
      ): Result[(Opt[string], LoweredCore), string] {.gcsafe, raises: [].} =
        ok((s.state.lib.mode, lowerCore(s.state.core))),
      setupOverlays = @[
        KnobOverlay(
          rank: krJson,
          name: "seed-lib-pair",
          entries: @[
            knobEntry("mode", "Core"),
            knobEntry("tls-cert", "/a"),
            knobEntry("tls-key", "/b"),
          ],
        )
      ],
      sampleOverrides = {"port": @[toKnobVal(8081'u16), toKnobVal(8082'u16)]}.toTable(),
    )
      .isOk()

    # 4b. `verifyKnobEffects` uses the session's refined `sessionGateParentMap()` even when
    # passed unrefined `schemaMetas` (proving `knobs/testing.nim` opens caller-refined `sub-enabled`).
    const LawFreeOptPanel = compilePanel(
      PanelSpec(precedence: @["cli", "default"]),
      [("", "LawFreeOptOuterConf", schemaMetas(LawFreeOptOuterConf()))],
    )
    let refinedTestingSess = initSession(
      LawFreeOptPanel, LawFreeOptOuterConf(), metas = refinedOptMetas
    ).valueOr:
      raiseAssert error
    check verifyKnobEffects(
      LawFreeOptPanel,
      refinedTestingSess,
      schemaMetas(LawFreeOptOuterConf()),
      krCli,
      proc(
          s: KnobSession[LawFreeOptOuterConf]
      ): Result[LawFreeOptOuterConf, string] {.gcsafe, raises: [].} =
        ok(s.state),
      setupOverlays = @[
        KnobOverlay(
          rank: krCli, name: "seed-sub-tok", entries: @[knobEntry("sub-token", "tok")]
        )
      ],
    )
      .isOk()

    # 5. Literal field named `laws` and fixpoint-valid defaults work cleanly.
    check:
      FieldNamedLawsConf().laws == "newton"
      FixpointOkConf().secure and FixpointOkConf().tls

  test "compile-time proofs reject non-fixpoint defaults, prepend on knobs, upward cycles, conflicting messages, and forged panels":
    # Paired positive & negative CTFE controls for every schema-law invariant.
    # (Full `knobs` macro rejections for non-fixpoint defaults and `prepend` on `knobs`
    # are additionally pinned end-to-end by `docs/code/ch02/non_fixpoint_fails.nim` and
    # `docs/code/ch04/prepend_on_knobs_fails.nim` under `nimble bookcheck`.)
    check:
      # 0. Fixpoint-default invariant isolated from `check`:
      # `secure = true, tls = false, secure ==> tls` closes cleanly via `initSession`
      # and drifts specifically on `tls` (`diff == @["tls"]`).
      compiles(
        (
          block:
            const p = compilePanel(
              PanelSpec(precedence: @["default"]),
              [("", "LawOnlyImpliesConf", schemaMetas(LawOnlyImpliesConf()))],
            )
            static:
              let okInit = LawOnlyImpliesConf(secure: true, tls: true)
              let okClosed = initSession(p, okInit, validate = true).get()
              doAssert diff(okClosed.state, okInit).len == 0
              let driftInit = LawOnlyImpliesConf(secure: true, tls: false)
              let driftClosed = initSession(p, driftInit, validate = true).get()
              doAssert diff(driftClosed.state, driftInit) == @["tls"]
        )
      )
      not compiles(
        (
          block:
            const p = compilePanel(
              PanelSpec(precedence: @["default"]),
              [("", "LawOnlyImpliesConf", schemaMetas(LawOnlyImpliesConf()))],
            )
            static:
              let driftInit = LawOnlyImpliesConf(secure: true, tls: false)
              let driftClosed = initSession(p, driftInit, validate = true).get()
              doAssert diff(driftClosed.state, driftInit).len == 0
        )
      )

      # 1. `prepend` rejected by `compileSchemaLaws` (valid on `compilePanel`).
      compiles(
        (
          block:
            const m = @[
              KnobMeta(
                name: "items",
                desc: "Items.",
                typeName: "seq[string]",
                isRepeatable: true,
              )
            ]
            const _ = compilePanel(
              PanelSpec(precedence: @["cli", "default"], prepends: @["items"]),
              [("", "X", m)],
            )
        )
      )
      not compiles(
        (
          block:
            const m = @[
              KnobMeta(
                name: "items",
                desc: "Items.",
                typeName: "seq[string]",
                isRepeatable: true,
              )
            ]
            const _ = compileSchemaLaws(PanelSpec(prepends: @["items"]), m, "BadSchema")
        )
      )

      # 1b. Order-independent panel gate refinement (`outer ?> child` before `outer ?> inner`).
      compiles(
        (
          block:
            const _ = compilePanel(
              PanelSpec(
                precedence: @["cli", "default"],
                gates: @[("ephemeral", "tls-cert"), ("ephemeral", "tls")],
              ),
              [("", "SharedCoreConf", schemaMetas(SharedCoreConf()))],
            )
        )
      )

      # 2. Upward cycle (`SharedCoreConf` has `mtls ==> tls`; panel adding `tls ==> mtls` fails).
      compiles(
        (
          block:
            const _ = compilePanel(
              PanelSpec(precedence: @["cli", "default"]),
              [("", "SharedCoreConf", schemaMetas(SharedCoreConf()))],
            )
        )
      )
      not compiles(
        (
          block:
            const _ = compilePanel(
              PanelSpec(precedence: @["cli", "default"], implies: @[("tls", "mtls")]),
              [("", "SharedCoreConf", schemaMetas(SharedCoreConf()))],
            )
        )
      )

      # 3. Duplicate edge (same direction, reversed direction, or empty message) coalesces to one rule;
      # conflicting non-empty custom message is rejected at CTFE.
      compiles(
        (
          block:
            const dedupP = compilePanel(
              PanelSpec(
                precedence: @["cli", "default"],
                conflicts: @[
                  KnobConflictRule(
                    a: "ephemeral",
                    b: "data-dir",
                    msg: "cannot combine ephemeral with data-dir",
                  ),
                  KnobConflictRule(a: "data-dir", b: "ephemeral", msg: ""),
                ],
              ),
              [("", "SharedCoreConf", schemaMetas(SharedCoreConf()))],
            )
            static:
              doAssert dedupP.conflicts.len == 1
              doAssert dedupP.conflicts[0].msg ==
                "cannot combine ephemeral with data-dir"
        )
      )
      not compiles(
        (
          block:
            const _ = compilePanel(
              PanelSpec(
                precedence: @["cli", "default"],
                conflicts: @[
                  KnobConflictRule(
                    a: "ephemeral", b: "data-dir", msg: "different message"
                  )
                ],
              ),
              [("", "SharedCoreConf", schemaMetas(SharedCoreConf()))],
            )
        )
      )

      # 4. Panel adding an unrelated second gate parent to an already-gated schema child fails.
      not compiles(
        (
          block:
            const _ = compilePanel(
              PanelSpec(
                precedence: @["cli", "default"], gates: @[("ephemeral", "tls-cert")]
              ),
              [("", "SharedCoreConf", schemaMetas(SharedCoreConf()))],
            )
        )
      )

      # 5. Surface over standalone `knobs` with `laws:` isolates gate admission (`tls ?> tls-cert`).
      # Both `tls-cert` and `tls-key` are admitted so `tls-cert <-> tls-key` is satisfied;
      # only the omitted gate parent `tls` triggers rejection.
      compiles(
        (
          block:
            const p = compilePanel(
              PanelSpec(precedence: @["json", "default"]),
              [("", "SharedCoreConf", schemaMetas(SharedCoreConf()))],
            )
            const _ = compileSurface(
              p,
              SurfaceSpec(
                name: "OkSurf",
                speaks: @["json"],
                admits: @["tls", "tls-cert", "tls-key"],
              ),
            )
        )
      )
      not compiles(
        (
          block:
            const p = compilePanel(
              PanelSpec(precedence: @["json", "default"]),
              [("", "SharedCoreConf", schemaMetas(SharedCoreConf()))],
            )
            const _ = compileSurface(
              p,
              SurfaceSpec(
                name: "BadSurf", speaks: @["json"], admits: @["tls-cert", "tls-key"]
              ),
            )
        )
      )

      # 6. `assertPanelMatchesState` rejects forged panels (stripped `declaredLaws` while keeping
      # `parent` intact, OR tampered `bIsBool` on `ephemeral >< data-dir`), paired with a positive control.
      compiles(
        (
          block:
            const goodP = compilePanel(
              PanelSpec(precedence: @["cli", "default"]),
              [("", "SharedCoreConf", schemaMetas(SharedCoreConf()))],
            )
            static:
              assertPanelMatchesState[SharedCoreConf](goodP)
        )
      )
      not compiles(
        (
          block:
            func strippedLawsOnlyMetas(): seq[KnobMeta] {.compileTime.} =
              var ms = schemaMetas(SharedCoreConf())
              for i in 0 ..< ms.len:
                ms[i].declaredLaws = @[]
              ms

            const forgedP = compilePanel(
              PanelSpec(precedence: @["cli", "default"]),
              [("", "SharedCoreConf", strippedLawsOnlyMetas())],
            )
            static:
              assertPanelMatchesState[SharedCoreConf](forgedP)
        )
      )
      not compiles(
        (
          block:
            func forgedBoolFlagPanel(): CompiledPanel {.compileTime.} =
              var p = compilePanel(
                PanelSpec(precedence: @["cli", "default"]),
                [("", "SharedCoreConf", schemaMetas(SharedCoreConf()))],
              )
              for i in 0 ..< p.conflicts.len:
                if p.conflicts[i].b == "data-dir":
                  p.conflicts[i].bIsBool = true
              p

            const badBoolP = forgedBoolFlagPanel()
            static:
              assertPanelMatchesState[SharedCoreConf](badBoolP)
        )
      )
      # 7. Hand-built panel neutralizing `mtls ==> tls` with gate `("mtls", "tls")` fails CTFE.
      not compiles(
        (
          block:
            func forgedNeutralizingGatePanel(): CompiledPanel {.compileTime.} =
              var p = compilePanel(
                PanelSpec(precedence: @["cli", "default"]),
                [("", "SharedCoreConf", schemaMetas(SharedCoreConf()))],
              )
              p.gates.add(("mtls", "tls"))
              p

            const badGateP = forgedNeutralizingGatePanel()
            static:
              assertPanelMatchesState[SharedCoreConf](badGateP)
        )
      )
      # 8. Replacing structural `optGroup` gate in `panel.gates` (stale `allMetas`) fails CTFE.
      compiles(
        (
          block:
            static:
              assertPanelMatchesState[OuterForceOptPanelState](OuterForceOptPanel)
        )
      )
      not compiles(
        (
          block:
            func forgedOptGatePanelCtfe(): CompiledPanel {.compileTime.} =
              var p = OuterForceOptPanel
              var mutated = false
              for i in 0 ..< p.gates.len:
                if p.gates[i].src == "sub-enabled":
                  p.gates[i].dst = "alt-gate"
                  mutated = true
              doAssert mutated
              p

            const badOptP = forgedOptGatePanelCtfe()
            static:
              assertPanelMatchesState[OuterForceOptPanelState](badOptP)
        )
      )
      # 9. Tampering `panel.groups` (clearing `declaredLaws` OR flipping `defaultActive` while
      # keeping `panel.implies` and `panel.allMetas` intact) is isolated and rejected by `compileSurface`.
      not compiles(
        (
          block:
            func clearedGroupLawPanel(): CompiledPanel {.compileTime.} =
              var p = compilePanel(
                PanelSpec(precedence: @["json", "default"]),
                [("", "SharedCoreConf", schemaMetas(SharedCoreConf()))],
              )
              for i in 0 ..< p.groups[0].metas.len:
                if p.groups[0].metas[i].name == "mtls":
                  p.groups[0].metas[i].declaredLaws = @[]
              p

            const badGroupP = clearedGroupLawPanel()
            const _ = compileSurface(
              badGroupP,
              SurfaceSpec(name: "BadGroupSurf", speaks: @["json"], admits: @["*"]),
            )
        )
      )
      not compiles(
        (
          block:
            func tamperedGroupActivePanel(): CompiledPanel {.compileTime.} =
              var p = compilePanel(
                PanelSpec(precedence: @["json", "default"]),
                [("", "SharedCoreConf", schemaMetas(SharedCoreConf()))],
              )
              for i in 0 ..< p.groups[0].metas.len:
                if p.groups[0].metas[i].name == "ephemeral":
                  p.groups[0].metas[i].defaultActive = true
              p

            const badActiveP = tamperedGroupActivePanel()
            const _ = compileSurface(
              badActiveP,
              SurfaceSpec(name: "BadActiveSurf", speaks: @["json"], admits: @["*"]),
            )
        )
      )
      # 10. Diamond gate hierarchy (`a ?> x; b ?> x; c ?> x; a ?> b; a ?> c`) rejected at CTFE.
      not compiles(
        (
          block:
            const ms = @[
              KnobMeta(name: "a", desc: "A.", typeName: "bool", isBool: true),
              KnobMeta(name: "b", desc: "B.", typeName: "bool", isBool: true),
              KnobMeta(name: "c", desc: "C.", typeName: "bool", isBool: true),
              KnobMeta(name: "x", desc: "X.", typeName: "string"),
            ]
            const _ = compilePanel(
              PanelSpec(
                precedence: @["cli", "default"],
                gates: @[("a", "x"), ("b", "x"), ("c", "x"), ("a", "b"), ("a", "c")],
              ),
              [("", "Diamond", ms)],
            )
        )
      )
      # 11. Mixed `==>`/`?>` cycle (`a ==> b`, `q ==> p`, `p ?> a`, `q ?> b`) rejected at CTFE.
      not compiles(
        (
          block:
            func forgedMixedCyclePanel(): CompiledPanel {.compileTime.} =
              var p = compilePanel(
                PanelSpec(precedence: @["cli", "default"]),
                [("", "MixedCycleSchemaConf", schemaMetas(MixedCycleSchemaConf()))],
              )
              p.gates.add(("a", "p"))
              p.gates.add(("b", "q"))
              p

            const badMixP = forgedMixedCyclePanel()
            static:
              assertPanelMatchesState[MixedCycleSchemaConf](badMixP)
        )
      )
      # 12. Duplicate `panel.allMetas` rejected by `assertPanelMatchesState`.
      not compiles(
        (
          block:
            func dupAllMetasCtfe(): CompiledPanel {.compileTime.} =
              var p = compilePanel(
                PanelSpec(precedence: @["cli", "default"]),
                [("", "SharedCoreConf", schemaMetas(SharedCoreConf()))],
              )
              p.allMetas.add(p.allMetas[0])
              p

            const badDupP = dupAllMetasCtfe()
            static:
              assertPanelMatchesState[SharedCoreConf](badDupP)
        )
      )
      # 13. Empty `panel.allMetas` rejected unconditionally by `compileSurface`.
      not compiles(
        (
          block:
            func emptyAllMetasPanel(): CompiledPanel {.compileTime.} =
              var p = compilePanel(
                PanelSpec(precedence: @["json", "default"]),
                [("", "SharedCoreConf", schemaMetas(SharedCoreConf()))],
              )
              p.allMetas = @[]
              p

            const badEmptyP = emptyAllMetasPanel()
            const _ = compileSurface(
              badEmptyP,
              SurfaceSpec(name: "BadEmptySurf", speaks: @["json"], admits: @["*"]),
            )
        )
      )
      # 14. `compileSurface` isolates `checkPanelHasSchemaLaws` even when `allMetas` matches `groups`.
      not compiles(
        (
          block:
            func missingLawSyncedPanel(): CompiledPanel {.compileTime.} =
              var p = compilePanel(
                PanelSpec(precedence: @["json", "default"]),
                [("", "SharedCoreConf", schemaMetas(SharedCoreConf()))],
              )
              p.implies = @[]
              p.allMetas = enrichPanelMetas(p, p.groups[0].metas)
              p

            const badSyncP = missingLawSyncedPanel()
            const _ = compileSurface(
              badSyncP,
              SurfaceSpec(name: "BadSyncSurf", speaks: @["json"], admits: @["*"]),
            )
        )
      )
      # 15. Non-bool implies endpoint (`mtls ==> port`) and directed implies cycle (`b ==> a`) fail CTFE.
      not compiles(
        (
          block:
            func nonBoolImpCtfe(): CompiledPanel {.compileTime.} =
              var p = compilePanel(
                PanelSpec(precedence: @["cli", "default"]),
                [("", "SharedCoreConf", schemaMetas(SharedCoreConf()))],
              )
              p.implies.add(("mtls", "port"))
              p

            const badImpP = nonBoolImpCtfe()
            static:
              assertPanelMatchesState[SharedCoreConf](badImpP)
        )
      )
      not compiles(
        (
          block:
            func dirCycleCtfe(): CompiledPanel {.compileTime.} =
              var p = compilePanel(
                PanelSpec(precedence: @["cli", "default"]),
                [("", "MixedCycleSchemaConf", schemaMetas(MixedCycleSchemaConf()))],
              )
              p.implies.add(("b", "a"))
              p

            const badDirP = dirCycleCtfe()
            static:
              assertPanelMatchesState[MixedCycleSchemaConf](badDirP)
        )
      )
      # 16. Positive helper-function control matching the mutation pattern in cases 6–15,
      # plus CTFE rejection of tampered panel-only `data-dir --> tls` `srcIsBool`.
      compiles(
        (
          block:
            func identityPanelCtfe(): CompiledPanel {.compileTime.} =
              var p = compilePanel(
                PanelSpec(precedence: @["json", "default"]),
                [("", "SharedCoreConf", schemaMetas(SharedCoreConf()))],
              )
              p

            const okHelperP = identityPanelCtfe()
            const _ = compileSurface(
              okHelperP,
              SurfaceSpec(name: "OkHelperSurf", speaks: @["json"], admits: @["*"]),
            )
            static:
              assertPanelMatchesState[SharedCoreConf](okHelperP)
        )
      )
      not compiles(
        (
          block:
            func badPanelOnlyReqCtfe(): CompiledPanel {.compileTime.} =
              var p = compilePanel(
                PanelSpec(
                  precedence: @["cli", "default"],
                  requires: @[KnobRequiresRule(src: "data-dir", dst: "tls")],
                ),
                [("", "SharedCoreConf", schemaMetas(SharedCoreConf()))],
              )
              for i in 0 ..< p.requires.len:
                if p.requires[i].src == "data-dir":
                  p.requires[i].srcIsBool = true
              p

            const badPoP = badPanelOnlyReqCtfe()
            static:
              assertPanelMatchesState[SharedCoreConf](badPoP)
        )
      )
      # 17. Empty `{}` endpoint set rejected by `extractItems` in `laws:` DSL.
      compiles(
        (
          block:
            macro testExtractOk(): untyped =
              doAssert extractItems(
                quote do:
                  {a, b}
              ) == @["a", "b"]
              newEmptyNode()

            testExtractOk()
        )
      )
      not compiles(
        (
          block:
            macro testExtractEmpty(): untyped =
              discard extractItems(
                quote do:
                  {}
              )
              newEmptyNode()

            testExtractEmpty()
        )
      )
      # 18. Unprefixed `applySchemaLaws` coalesces identical raw messages while rejecting
      # `"policy: denied"` vs `"denied"` in BOTH declaration orders (zero prefix-suffix spoofing).
      compiles(
        (
          block:
            func coalescedSameMsgPanel(): CompiledPanel {.compileTime.} =
              var ms = @[
                KnobMeta(name: "a", desc: "A.", typeName: "bool", isBool: true),
                KnobMeta(name: "b", desc: "B.", typeName: "string"),
              ]
              applySchemaLaws(
                ms,
                @[
                  SchemaLawRule(
                    kind: KnobLawKind.klRequires,
                    srcIdx: 0,
                    dstIdx: 1,
                    msg: "denied",
                    origin: "S1",
                  ),
                  SchemaLawRule(
                    kind: KnobLawKind.klRequires,
                    srcIdx: 0,
                    dstIdx: 1,
                    msg: "denied",
                    origin: "S2",
                  ),
                ],
                "",
              )
              compilePanel(PanelSpec(precedence: @["cli", "default"]), [("", "S", ms)])

            const okSameP = coalescedSameMsgPanel()
            static:
              doAssert okSameP.requires.len == 1
              doAssert okSameP.requires[0].msg == "denied"
        )
      )
      not compiles(
        (
          block:
            func conflictingPrefixLikeOrder1(): CompiledPanel {.compileTime.} =
              var ms = @[
                KnobMeta(name: "a", desc: "A.", typeName: "bool", isBool: true),
                KnobMeta(name: "b", desc: "B.", typeName: "string"),
              ]
              applySchemaLaws(
                ms,
                @[
                  SchemaLawRule(
                    kind: KnobLawKind.klRequires,
                    srcIdx: 0,
                    dstIdx: 1,
                    msg: "policy: denied",
                    origin: "S1",
                  ),
                  SchemaLawRule(
                    kind: KnobLawKind.klRequires,
                    srcIdx: 0,
                    dstIdx: 1,
                    msg: "denied",
                    origin: "S2",
                  ),
                ],
                "",
              )
              compilePanel(PanelSpec(precedence: @["cli", "default"]), [("", "S", ms)])

            const _ = conflictingPrefixLikeOrder1()
        )
      )
      not compiles(
        (
          block:
            func conflictingPrefixLikeOrder2(): CompiledPanel {.compileTime.} =
              var ms = @[
                KnobMeta(name: "a", desc: "A.", typeName: "bool", isBool: true),
                KnobMeta(name: "b", desc: "B.", typeName: "string"),
              ]
              applySchemaLaws(
                ms,
                @[
                  SchemaLawRule(
                    kind: KnobLawKind.klRequires,
                    srcIdx: 0,
                    dstIdx: 1,
                    msg: "denied",
                    origin: "S1",
                  ),
                  SchemaLawRule(
                    kind: KnobLawKind.klRequires,
                    srcIdx: 0,
                    dstIdx: 1,
                    msg: "policy: denied",
                    origin: "S2",
                  ),
                ],
                "",
              )
              compilePanel(PanelSpec(precedence: @["cli", "default"]), [("", "S", ms)])

            const _ = conflictingPrefixLikeOrder2()
        )
      )
      # 19. Prefixed embedding (`"denied"` under `"policy"`, rendered `"policy: denied"`) vs
      # unprefixed `"policy: denied"` rejects in BOTH orders for BOTH `-->` and `><`,
      # while matching raw `"denied"` coalesces cleanly to `"policy: denied"`.
      compiles(
        (
          block:
            func prefixedSameRawPanel(): CompiledPanel {.compileTime.} =
              var ms = @[
                KnobMeta(name: "policy-a", desc: "A.", typeName: "bool", isBool: true),
                KnobMeta(name: "policy-b", desc: "B.", typeName: "string"),
                KnobMeta(name: "policy-c", desc: "C.", typeName: "string"),
              ]
              applySchemaLaws(
                ms,
                @[
                  SchemaLawRule(
                    kind: KnobLawKind.klRequires,
                    srcIdx: 0,
                    dstIdx: 1,
                    msg: "denied",
                    origin: "Inner",
                  ),
                  SchemaLawRule(
                    kind: KnobLawKind.klConflict,
                    srcIdx: 0,
                    dstIdx: 2,
                    msg: "clash",
                    origin: "Inner",
                  ),
                ],
                "policy",
              )
              applySchemaLaws(
                ms,
                @[
                  SchemaLawRule(
                    kind: KnobLawKind.klRequires,
                    srcIdx: 0,
                    dstIdx: 1,
                    msg: "denied",
                    origin: "Outer",
                  ),
                  SchemaLawRule(
                    kind: KnobLawKind.klConflict,
                    srcIdx: 0,
                    dstIdx: 2,
                    msg: "clash",
                    origin: "Outer",
                  ),
                ],
                "",
              )
              compilePanel(PanelSpec(precedence: @["cli", "default"]), [("", "S", ms)])

            const okPrefP = prefixedSameRawPanel()
            static:
              doAssert okPrefP.requires.len == 1
              doAssert okPrefP.requires[0].msg == "policy: denied"
              doAssert okPrefP.conflicts.len == 1
              doAssert okPrefP.conflicts[0].msg == "policy: clash"
        )
      )
      not compiles(
        (
          block:
            func prefixedReqClashOrder1(): CompiledPanel {.compileTime.} =
              var ms = @[
                KnobMeta(name: "policy-a", desc: "A.", typeName: "bool", isBool: true),
                KnobMeta(name: "policy-b", desc: "B.", typeName: "string"),
              ]
              applySchemaLaws(
                ms,
                @[
                  SchemaLawRule(
                    kind: KnobLawKind.klRequires,
                    srcIdx: 0,
                    dstIdx: 1,
                    msg: "denied",
                    origin: "Inner",
                  )
                ],
                "policy",
              )
              applySchemaLaws(
                ms,
                @[
                  SchemaLawRule(
                    kind: KnobLawKind.klRequires,
                    srcIdx: 0,
                    dstIdx: 1,
                    msg: "policy: denied",
                    origin: "Outer",
                  )
                ],
                "",
              )
              compilePanel(PanelSpec(precedence: @["cli", "default"]), [("", "S", ms)])

            const _ = prefixedReqClashOrder1()
        )
      )
      not compiles(
        (
          block:
            func prefixedReqClashOrder2(): CompiledPanel {.compileTime.} =
              var ms = @[
                KnobMeta(name: "policy-a", desc: "A.", typeName: "bool", isBool: true),
                KnobMeta(name: "policy-b", desc: "B.", typeName: "string"),
              ]
              applySchemaLaws(
                ms,
                @[
                  SchemaLawRule(
                    kind: KnobLawKind.klRequires,
                    srcIdx: 0,
                    dstIdx: 1,
                    msg: "policy: denied",
                    origin: "Outer",
                  )
                ],
                "",
              )
              applySchemaLaws(
                ms,
                @[
                  SchemaLawRule(
                    kind: KnobLawKind.klRequires,
                    srcIdx: 0,
                    dstIdx: 1,
                    msg: "denied",
                    origin: "Inner",
                  )
                ],
                "policy",
              )
              compilePanel(PanelSpec(precedence: @["cli", "default"]), [("", "S", ms)])

            const _ = prefixedReqClashOrder2()
        )
      )
      not compiles(
        (
          block:
            func prefixedConfClashOrder1(): CompiledPanel {.compileTime.} =
              var ms = @[
                KnobMeta(name: "policy-a", desc: "A.", typeName: "bool", isBool: true),
                KnobMeta(name: "policy-b", desc: "B.", typeName: "string"),
              ]
              applySchemaLaws(
                ms,
                @[
                  SchemaLawRule(
                    kind: KnobLawKind.klConflict,
                    srcIdx: 0,
                    dstIdx: 1,
                    msg: "clash",
                    origin: "Inner",
                  )
                ],
                "policy",
              )
              applySchemaLaws(
                ms,
                @[
                  SchemaLawRule(
                    kind: KnobLawKind.klConflict,
                    srcIdx: 0,
                    dstIdx: 1,
                    msg: "policy: clash",
                    origin: "Outer",
                  )
                ],
                "",
              )
              compilePanel(PanelSpec(precedence: @["cli", "default"]), [("", "S", ms)])

            const _ = prefixedConfClashOrder1()
        )
      )
      not compiles(
        (
          block:
            func prefixedConfClashOrder2(): CompiledPanel {.compileTime.} =
              var ms = @[
                KnobMeta(name: "policy-a", desc: "A.", typeName: "bool", isBool: true),
                KnobMeta(name: "policy-b", desc: "B.", typeName: "string"),
              ]
              applySchemaLaws(
                ms,
                @[
                  SchemaLawRule(
                    kind: KnobLawKind.klConflict,
                    srcIdx: 0,
                    dstIdx: 1,
                    msg: "policy: clash",
                    origin: "Outer",
                  )
                ],
                "",
              )
              applySchemaLaws(
                ms,
                @[
                  SchemaLawRule(
                    kind: KnobLawKind.klConflict,
                    srcIdx: 0,
                    dstIdx: 1,
                    msg: "clash",
                    origin: "Inner",
                  )
                ],
                "policy",
              )
              compilePanel(PanelSpec(precedence: @["cli", "default"]), [("", "S", ms)])

            const _ = prefixedConfClashOrder2()
        )
      )
      # 20. Panel-local `PanelSpec` laws compare raw message identity against prefixed schema laws
      # (accepting matching raw `"denied"` / reversed `"clash"`, rejecting `"policy: denied"` / `"policy: clash"`).
      compiles(
        (
          block:
            func panelSpecSameRawOnPrefixed(): CompiledPanel {.compileTime.} =
              var ms = @[
                KnobMeta(name: "policy-a", desc: "A.", typeName: "bool", isBool: true),
                KnobMeta(name: "policy-b", desc: "B.", typeName: "string"),
                KnobMeta(name: "policy-c", desc: "C.", typeName: "string"),
              ]
              applySchemaLaws(
                ms,
                @[
                  SchemaLawRule(
                    kind: KnobLawKind.klRequires,
                    srcIdx: 0,
                    dstIdx: 1,
                    msg: "denied",
                    origin: "Inner",
                  ),
                  SchemaLawRule(
                    kind: KnobLawKind.klConflict,
                    srcIdx: 0,
                    dstIdx: 2,
                    msg: "clash",
                    origin: "Inner",
                  ),
                ],
                "policy",
              )
              compilePanel(
                PanelSpec(
                  precedence: @["cli", "default"],
                  requires:
                    @[KnobRequiresRule(src: "policy-a", dst: "policy-b", msg: "denied")],
                  conflicts:
                    @[KnobConflictRule(a: "policy-c", b: "policy-a", msg: "clash")],
                ),
                [("", "S", ms)],
              )

            const okPanelRaw = panelSpecSameRawOnPrefixed()
            static:
              doAssert okPanelRaw.requires.len == 1
              doAssert okPanelRaw.requires[0].msg == "policy: denied"
              doAssert okPanelRaw.conflicts.len == 1
              doAssert okPanelRaw.conflicts[0].msg == "policy: clash"
        )
      )
      not compiles(
        (
          block:
            func panelSpecRenderedReqClash(): CompiledPanel {.compileTime.} =
              var ms = @[
                KnobMeta(name: "policy-a", desc: "A.", typeName: "bool", isBool: true),
                KnobMeta(name: "policy-b", desc: "B.", typeName: "string"),
              ]
              applySchemaLaws(
                ms,
                @[
                  SchemaLawRule(
                    kind: KnobLawKind.klRequires,
                    srcIdx: 0,
                    dstIdx: 1,
                    msg: "denied",
                    origin: "Inner",
                  )
                ],
                "policy",
              )
              compilePanel(
                PanelSpec(
                  precedence: @["cli", "default"],
                  requires: @[
                    KnobRequiresRule(
                      src: "policy-a", dst: "policy-b", msg: "policy: denied"
                    )
                  ],
                ),
                [("", "S", ms)],
              )

            const _ = panelSpecRenderedReqClash()
        )
      )
      not compiles(
        (
          block:
            func panelSpecRenderedConfClash(): CompiledPanel {.compileTime.} =
              var ms = @[
                KnobMeta(name: "policy-a", desc: "A.", typeName: "bool", isBool: true),
                KnobMeta(name: "policy-c", desc: "C.", typeName: "string"),
              ]
              applySchemaLaws(
                ms,
                @[
                  SchemaLawRule(
                    kind: KnobLawKind.klConflict,
                    srcIdx: 0,
                    dstIdx: 1,
                    msg: "clash",
                    origin: "Inner",
                  )
                ],
                "policy",
              )
              compilePanel(
                PanelSpec(
                  precedence: @["cli", "default"],
                  conflicts: @[
                    KnobConflictRule(a: "policy-c", b: "policy-a", msg: "policy: clash")
                  ],
                ),
                [("", "S", ms)],
              )

            const _ = panelSpecRenderedConfClash()
        )
      )
