## Layer 2 surface `rename`/`describe` and optional Layer 3 `knobs/expand` + `knobs/facade`.

import std/[os, strutils, unittest]
import knobs, knobs/expand, knobs/facade

type
  NodeMode = enum
    nmCore = "core"
    nmEdge = "edge"

  BatteryProfile = enum
    bpBalanced = "balanced"
    bpLowPower = "low-power"
    bpFull = "full"

knobs CoreNetConf:
  configFile string, "Path to TOML file."
  preset string, "Network preset name."
  mode Opt[NodeMode], "Operating mode."
  tcpPort uint16, "TCP port.", default = 60000'u16
  relay bool, "Enable relay.", default = true
  filter bool, "Enable filter.", default = true
  discv5 bool, "Enable discv5.", default = true
  maxPeers int, "Maximum peers.", default = 50
  tls bool, "Enable TLS."
  tlsCert string, "TLS certificate path."

panel CoreNetPanel(net: CoreNetConf):
  precedence cli > env > toml > json > preset > mode > default

  laws:
    tls ?> tlsCert
    removed oldPort: "old-port was removed"
    check net.maxPeers >= 0: "max-peers must be >= 0"

  surface OperatorCli:
    prog "opnode"
    version "1.0.0"
    speaks cli, env("OPNODE"), toml(via = configFile)
    admits configFile, preset, tcpPort, relay, filter, discv5, maxPeers, tls, tlsCert
    rename tcpPort as "listen-port", tlsCert as "cert-file"
    describe tcpPort: "Static TCP listen port for node operators."
    describe tlsCert: "PEM certificate path (requires --tls)."

  surface AppJson:
    speaks json
    admits preset, mode, tcpPort, relay, filter, discv5, maxPeers, tls, tlsCert
    forbids configFile: "$key is CLI-only"
    defaults tcpPort = 0
    describe tcpPort: "TCP port for embedded apps (0 for ephemeral)."
    describe tlsCert: "PEM certificate path when tls is true."

knobs MobileUxConf:
  batteryProfile BatteryProfile, "Power profile.", default = bpBalanced
  requireTls bool, "Mandate TLS."
  extraPeers int, "Override peer cap.", default = 0

panel MobileUxPanel(ux: MobileUxConf):
  precedence json > default
  surface MobileJson:
    speaks json
    admits MobileUxConf

suite "Layer 2 surface rename & describe and Layer 3 expand & facade":
  test "surface rename and describe isolate CLI vs JSON wire names and help":
    let cliHelp = helpOperatorCli()
    check:
      "--listen-port" in cliHelp
      "--cert-file" in cliHelp
      "Static TCP listen port for node operators." in cliHelp
      "PEM certificate path (requires --tls)." in cliHelp
      "--tcp-port" notin cliHelp

    var foundJsonPortDesc = false
    for m in AppJsonSurface.metas:
      if m.name == "tcp-port":
        foundJsonPortDesc = m.desc == "TCP port for embedded apps (0 for ephemeral)."
    check foundJsonPortDesc

    let cliRes = loadOperatorCli(
      @["--listen-port=61234", "--tls", "--cert-file=/etc/a.pem"], readEnv = false
    ).get()
    check:
      cliRes.session.state.net.tcpPort == 61234'u16
      cliRes.session.state.net.tls
      cliRes.session.state.net.tlsCert == "/etc/a.pem"
      cliRes.session.source("tcp-port") == "cli (--listen-port)"
      cliRes.session.source("tls-cert") == "cli (--cert-file)"

    putEnv("OPNODE_LISTEN_PORT", "62000")
    defer:
      delEnv("OPNODE_LISTEN_PORT")
    let envRes = loadOperatorCli(@[], readEnv = true).get()
    check:
      envRes.session.state.net.tcpPort == 62000'u16
      envRes.session.source("tcp-port") == "env (OPNODE_LISTEN_PORT)"

    let tmpToml = getTempDir() / ("knobs_rename_" & $getCurrentProcessId() & ".toml")
    writeFile(tmpToml, "listen-port = 63000\n")
    defer:
      removeFile(tmpToml)
    let tomlRes = loadOperatorCli(@["--config-file=" & tmpToml], readEnv = false).get()
    check tomlRes.session.state.net.tcpPort == 63000'u16

    let jsonRes = parseAppJson("""{"tcp-port": 7000}""").get()
    check:
      jsonRes.session.state.net.tcpPort == 7000'u16
      parseAppJson("""{"listen-port": 7000}""").isErr()

    # CTFE rename collision rejection + paired positive control.
    check:
      not compiles(
        (
          block:
            const groups = [
              (
                "b",
                "B",
                @[
                  KnobMeta(name: "tcp-port", desc: "Port.", typeName: "uint16"),
                  KnobMeta(name: "alt-port", desc: "Alt.", typeName: "uint16"),
                ],
              )
            ]
            const p = compilePanel(PanelSpec(precedence: @["cli", "default"]), groups)
            const _ = compileSurface(
              p,
              SurfaceSpec(
                name: "Bad",
                speaks: @["cli"],
                admits: @["tcp-port", "alt-port"],
                renames: @[("tcp-port", "alt-port")],
              ),
              groups,
            )
        )
      )
      compiles(
        (
          block:
            const groups = [
              (
                "b",
                "B",
                @[
                  KnobMeta(name: "tcp-port", desc: "Port.", typeName: "uint16"),
                  KnobMeta(name: "alt-port", desc: "Alt.", typeName: "uint16"),
                ],
              )
            ]
            const p = compilePanel(PanelSpec(precedence: @["cli", "default"]), groups)
            const _ = compileSurface(
              p,
              SurfaceSpec(
                name: "Good",
                speaks: @["cli"],
                admits: @["tcp-port", "alt-port"],
                renames: @[("tcp-port", "listen-port")],
              ),
              groups,
            )
        )
      )

  test "Layer 3 knobs/expand runs precedence-ordered derived overlays, retract, fixed-point, and atomic rollback":
    const PresetRank = CoreNetPanel.rank("preset")
    const ModeRank = CoreNetPanel.rank("mode")
    let presetExp = expander[CoreNetPanelState](
      PresetRank,
      "preset-expand",
      proc(s: KnobSession[CoreNetPanelState]): Result[Opt[KnobOverlay], string] {.
          gcsafe, raises: []
      .} =
        if s.state.net.preset == "strict":
          var b = initTargetOverlay(CoreNetPanelState, PresetRank, "preset-expand")
          b.emit(CoreNetPanel, "discv5", false)
          b.emit(
            CoreNetPanel,
            "tls",
            true,
            mandatory = true,
            mandatoryMsg = "strict preset mandates tls",
          )
          return ok(Opt.some(b.finish()))
        return ok(Opt.none(KnobOverlay)),
    )

    let modeExp = expander[CoreNetPanelState](
      ModeRank,
      "mode-expand",
      proc(s: KnobSession[CoreNetPanelState]): Result[Opt[KnobOverlay], string] {.
          gcsafe, raises: []
      .} =
        if s.state.net.mode == Opt.some(nmEdge):
          var b = initTargetOverlay(CoreNetPanelState, ModeRank, "mode-expand")
          b.emit(CoreNetPanel, "relay", false)
          b.emit(CoreNetPanel, "filter", false)
          b.emit(CoreNetPanel, "discv5", true)
          return ok(Opt.some(b.finish()))
        return ok(Opt.none(KnobOverlay)),
    )

    # Zero Opt[bool]: plain `bool` protocol switches overridden by mode/preset, beaten by json.
    let loaded = parseAppJson("""{"preset": "strict", "mode": "edge", "relay": true}""").get()
    var es = initExpandSession(
      CoreNetPanel, loaded.session, [modeExp, presetExp]
    ).get()
    check:
      es.state.net.relay == true # json outranks mode
      es.state.net.filter == false # mode outranks default(true)
      es.state.net.discv5 == false # preset outranks mode(true)
      es.state.net.tls == true # preset mandatory
      es.source("filter") == "mode (mode-expand)"
      es.source("discv5") == "preset (preset-expand)"

    # Atomic rollback on mandatory violation leaves ExpandSession unchanged.
    let badApply = es.apply(
      KnobOverlay(rank: krJson, name: "override", entries: @[knobEntry("tls", false)])
    )
    check:
      badApply.isErr()
      "strict preset mandates tls" in badApply.error()
      es.state.net.tls == true

    # Retracting json overlay removes preset & mode triggers, cleanly retracting derived overlays!
    check es.retract(krJson, "json").isOk()
    check:
      es.state.net.preset == ""
      es.state.net.filter == true # reverted to default!
      es.state.net.discv5 == true
      es.state.net.tls == false

    # Non-converging oscillating expanders abort cleanly without mutating session.
    let flipA = expander[CoreNetPanelState](
      PresetRank,
      "flip-a",
      proc(s: KnobSession[CoreNetPanelState]): Result[Opt[KnobOverlay], string] {.
          gcsafe, raises: []
      .} =
        ok(
          Opt.some(
            KnobOverlay(
              rank: PresetRank,
              name: "flip-a",
              entries: @[knobEntry("max-peers", if s.state.net.maxPeers == 1: 2 else: 1)],
            )
          )
        ),
    )
    var oscSess = initCoreNetPanelSession()
    let oscRes = resolveExpanded(CoreNetPanel, oscSess, [flipA], maxPasses = 4)
    check:
      oscRes.isErr()
      "did not converge" in oscRes.error()
      oscSess.state.net.maxPeers == 50

  test "Layer 3 knobs/facade enforces CTFE target key/type checks and verifies per-knob effects":
    proc lowerMobile(
        uxSess: KnobSession[MobileUxPanelState]
    ): Result[CoreNetPanelState, string] {.gcsafe, raises: [].} =
      let ux = uxSess.state.ux
      var b = initTargetOverlay(CoreNetPanelState, krJson, "mobile-facade")
      case ux.batteryProfile
      of bpLowPower:
        b.emit(CoreNetPanel, "relay", false, source = "battery-profile=low-power")
        b.emit(CoreNetPanel, "filter", false, source = "battery-profile=low-power")
        b.emit(CoreNetPanel, "max-peers", 8, source = "battery-profile=low-power")
      of bpBalanced:
        b.emit(CoreNetPanel, "max-peers", 25, source = "battery-profile=balanced")
      of bpFull:
        b.emit(CoreNetPanel, "max-peers", 100, source = "battery-profile=full")
      if ux.requireTls:
        b.emit(
          CoreNetPanel,
          "tls",
          true,
          mandatory = true,
          mandatoryMsg = "mobile facade mandates tls",
          source = "require-tls",
        )
      if ux.extraPeers > 0:
        b.emit(CoreNetPanel, "max-peers", ux.extraPeers, source = "extra-peers")
      var targetSess = initCoreNetPanelSession()
      ?targetSess.apply(b.finish())
      ok(targetSess.state)

    let mob = parseMobileJson("""{"battery-profile": "low-power", "require-tls": true}""").get()
    let lowered = lowerMobile(mob.session).get()
    check:
      lowered.net.relay == false
      lowered.net.filter == false
      lowered.net.maxPeers == 8
      lowered.net.tls == true

    # CTFE emit rejects unknown target keys and type mismatches (paired with positive control).
    check:
      compiles(
        (
          block:
            var b = initTargetOverlay(CoreNetPanelState, krJson, "ok")
            b.emit(CoreNetPanel, "max-peers", 12)
        )
      )
      not compiles(
        (
          block:
            var b = initTargetOverlay(CoreNetPanelState, krJson, "bad-key")
            b.emit(CoreNetPanel, "max-pears", 12)
        )
      )
      not compiles(
        (
          block:
            var b = initTargetOverlay(CoreNetPanelState, krJson, "bad-type")
            b.emit(CoreNetPanel, "max-peers", "not-an-int")
        )
      )

    # verifyFacadeEffects catches missing probes and dead/no-op knobs automatically.
    let probes = @[
      facadeProbe(
        "battery-profile",
        KnobOverlay(rank: krJson, entries: @[knobEntry("battery-profile", bpLowPower)]),
      ),
      facadeProbe(
        "require-tls",
        KnobOverlay(rank: krJson, entries: @[knobEntry("require-tls", true)]),
      ),
      facadeProbe(
        "extra-peers",
        KnobOverlay(rank: krJson, entries: @[knobEntry("extra-peers", 77)]),
      ),
    ]
    check verifyFacadeEffects(
      MobileUxPanel, MobileUxPanelState(), lowerMobile, probes
    ).isOk()

    # Missing probe fails immediately.
    check verifyFacadeEffects(
      MobileUxPanel, MobileUxPanelState(), lowerMobile, probes[0 .. 1]
    ).isErr()

    # Dead/no-op knob fails immediately.
    proc brokenLower(
        uxSess: KnobSession[MobileUxPanelState]
    ): Result[CoreNetPanelState, string] {.gcsafe, raises: [].} =
      var s = initCoreNetPanelSession()
      if uxSess.state.ux.requireTls:
        ?s.apply(KnobOverlay(rank: krJson, entries: @[knobEntry("tls", true)]))
      ok(s.state)

    let deadRes = verifyFacadeEffects(
      MobileUxPanel, MobileUxPanelState(), brokenLower, probes
    )
    check deadRes.isErr() and "had no observable effect" in deadRes.error()

    # 1. Opt[T] values are rejected at CTFE in emit (must unwrap first), arrays accepted for seq.
    check:
      not compiles(
        (
          block:
            var b = initTargetOverlay(CoreNetPanelState, krJson, "bad-opt")
            b.emit(CoreNetPanel, "mode", Opt.some(nmEdge))
        )
      )
      compiles(
        (
          block:
            var b = initTargetOverlay(CoreNetPanelState, CoreNetPanel, "json", "ok-rank")
            b.emit(CoreNetPanel, "mode", nmEdge)
        )
      )

    # 2. verifyFacadeEffects rejects wrong-key probes, non-canonical probeMetas, and catches dead gated knobs via `setup`.
    let wrongKeyProbes = @[
      facadeProbe(
        "battery-profile",
        KnobOverlay(rank: krJson, entries: @[knobEntry("require-tls", true)]),
      ),
      probes[1],
      probes[2],
    ]
    check verifyFacadeEffects(
      MobileUxPanel, MobileUxPanelState(), lowerMobile, wrongKeyProbes
    ).isErr()

    check verifyFacadeEffects(
      CoreNetPanel,
      CoreNetPanelState(),
      proc(s: KnobSession[CoreNetPanelState]): Result[CoreNetPanelState, string] {.
          gcsafe, raises: []
      .} =
        ok(s.state),
      @[],
      probeMetas = OperatorCliSurface.metas,
    ).isErr()

    # Dead gated child `tls-cert` fails when `setup` enables `tls=true` on baseline.
    proc dropCertLower(
        s: KnobSession[CoreNetPanelState]
    ): Result[CoreNetPanelState, string] {.gcsafe, raises: [].} =
      var res = s.state
      res.net.tlsCert = ""
      ok(res)

    var coreProbes: seq[FacadeProbe]
    for m in canonicalSurfaceMetas(OperatorCliSurface):
      case m.name
      of "config-file":
        continue
      of "tls-cert":
        coreProbes.add(
          facadeProbe(
            "tls-cert",
            KnobOverlay(rank: krCli, entries: @[knobEntry("tls-cert", "/etc/a.pem")]),
            setup = @[KnobOverlay(rank: krCli, entries: @[knobEntry("tls", true)])],
          )
        )
      of "preset":
        coreProbes.add(
          facadeProbe("preset", KnobOverlay(rank: krCli, entries: @[knobEntry("preset", "p")]))
        )
      of "tcp-port":
        coreProbes.add(
          facadeProbe("tcp-port", KnobOverlay(rank: krCli, entries: @[knobEntry("tcp-port", 60001'u16)]))
        )
      of "relay":
        coreProbes.add(
          facadeProbe("relay", KnobOverlay(rank: krCli, entries: @[knobEntry("relay", false)]))
        )
      of "filter":
        coreProbes.add(
          facadeProbe("filter", KnobOverlay(rank: krCli, entries: @[knobEntry("filter", false)]))
        )
      of "discv5":
        coreProbes.add(
          facadeProbe("discv5", KnobOverlay(rank: krCli, entries: @[knobEntry("discv5", false)]))
        )
      of "max-peers":
        coreProbes.add(
          facadeProbe("max-peers", KnobOverlay(rank: krCli, entries: @[knobEntry("max-peers", 77)]))
        )
      of "tls":
        coreProbes.add(
          facadeProbe("tls", KnobOverlay(rank: krCli, entries: @[knobEntry("tls", true)]))
        )
      else:
        discard
    let gatedDeadRes = verifyFacadeEffects(
      CoreNetPanel,
      CoreNetPanelState(),
      dropCertLower,
      coreProbes,
      ignoreKeys = @["config-file"],
      probeMetas = canonicalSurfaceMetas(OperatorCliSurface),
    )
    check gatedDeadRes.isErr() and "tls-cert" in gatedDeadRes.error()

  test "ExpandSession handles mandatory transition, transient Pass-0 conflict, and canonical order":
    const PresetRank = CoreNetPanel.rank("preset")
    const ModeRank = CoreNetPanel.rank("mode")

    # Preset mandates tls=true ONLY when relay is true; Edge mode turns relay off.
    let relayMandTls = expander[CoreNetPanelState](
      PresetRank,
      "preset-tls",
      proc(s: KnobSession[CoreNetPanelState]): Result[Opt[KnobOverlay], string] {.
          gcsafe, raises: []
      .} =
        if s.state.net.preset == "strict" and s.state.net.relay:
          return ok(
            Opt.some(
              KnobOverlay(
                rank: PresetRank,
                name: "preset-tls",
                entries: @[
                  knobEntry(
                    "tls",
                    true,
                    mandatory = true,
                    mandatoryMsg = "strict relay mandates tls",
                  )
                ],
              )
            )
          )
        return ok(Opt.none(KnobOverlay)),
    )
    let edgeMode = expander[CoreNetPanelState](
      ModeRank,
      "mode-edge",
      proc(s: KnobSession[CoreNetPanelState]): Result[Opt[KnobOverlay], string] {.
          gcsafe, raises: []
      .} =
        if s.state.net.mode == Opt.some(nmEdge):
          return ok(
            Opt.some(
              KnobOverlay(
                rank: ModeRank,
                name: "mode-edge",
                entries: @[knobEntry("relay", false)],
              )
            )
          )
        return ok(Opt.none(KnobOverlay)),
    )

    # 1. Transient Pass-0 conflict: strict + edge + tls=false must converge cleanly once edge sets relay=false.
    let edgeStrict =
      parseAppJson("""{"preset": "strict", "mode": "edge", "tls": false}""").get()
    var esEdge = initExpandSession(
      CoreNetPanel, edgeStrict.session, [relayMandTls, edgeMode]
    ).get()
    check:
      not esEdge.state.net.relay
      not esEdge.state.net.tls

    # 2. Replacing user overlay to leave a mandatory preset succeeds without stale-lock wedge.
    let coreStrict = parseAppJson("""{"preset": "strict"}""").get()
    var esCore = initExpandSession(
      CoreNetPanel, coreStrict.session, [relayMandTls, edgeMode]
    ).get()
    check esCore.state.net.tls
    let leaveStrict = esCore.apply(
      KnobOverlay(
        rank: krJson,
        name: "json",
        entries: @[knobEntry("preset", "relaxed"), knobEntry("tls", false)],
      )
    )
    check:
      leaveStrict.isOk()
      esCore.state.net.preset == "relaxed"
      not esCore.state.net.tls

    # 3. Manual apply/retract targeting expander's (rank, name) is rejected.
    check:
      esCore.apply(KnobOverlay(rank: PresetRank, name: "preset-tls", entries: @[])).isErr()
      esCore.retract(PresetRank, "preset-tls").isErr()

    # 4. Dependent gated mandatory expanders retract cleanly in one batch (no wedge).
    let openTls = expander[CoreNetPanelState](
      PresetRank,
      "open-tls",
      proc(s: KnobSession[CoreNetPanelState]): Result[Opt[KnobOverlay], string] {.
          gcsafe, raises: []
      .} =
        if s.state.net.preset == "strict":
          return ok(
            Opt.some(
              KnobOverlay(
                rank: PresetRank, name: "open-tls", entries: @[knobEntry("tls", true)]
              )
            )
          )
        return ok(Opt.none(KnobOverlay)),
    )
    let mandCert = expander[CoreNetPanelState](
      ModeRank,
      "mand-cert",
      proc(s: KnobSession[CoreNetPanelState]): Result[Opt[KnobOverlay], string] {.
          gcsafe, raises: []
      .} =
        if s.state.net.preset == "strict":
          return ok(
            Opt.some(
              KnobOverlay(
                rank: ModeRank,
                name: "mand-cert",
                entries: @[knobEntry("tls-cert", "/etc/s.pem", mandatory = true)],
              )
            )
          )
        return ok(Opt.none(KnobOverlay)),
    )
    var esGate = initExpandSession(
      CoreNetPanel, parseAppJson("""{"preset": "strict"}""").get().session, [openTls, mandCert]
    ).get()
    check:
      esGate.state.net.tls
      esGate.state.net.tlsCert == "/etc/s.pem"
      esGate.apply(KnobOverlay(rank: krJson, name: "extra", entries: @[knobEntry("max-peers", 77)])).isOk()
      esGate.state.net.maxPeers == 77
      esGate.retract(krJson, "json").isOk()
      not esGate.state.net.tls

  test "surface rename rejects forbids collisions, hides unadmitted conflicts, and uses wire names in errors":
    check:
      not compiles(
        (
          block:
            const groups = [
              (
                "b",
                "B",
                @[
                  KnobMeta(name: "tcp-port", desc: "Port.", typeName: "uint16"),
                  KnobMeta(name: "config-file", desc: "Cfg.", typeName: "string"),
                ],
              )
            ]
            const p = compilePanel(PanelSpec(precedence: @["cli", "env", "json", "default"]), groups)
            const _ = compileSurface(
              p,
              SurfaceSpec(
                name: "BadRenameForbid",
                speaks: @["cli", "env", "json"],
                envPrefixes: @["APP"],
                admits: @["tcp-port"],
                forbids: @[KnobKeyMsgRule(key: "config-file", msg: "no")],
                renames: @[("tcp-port", "config-file")],
              ),
              groups,
            )
        )
      )
      compiles(
        (
          block:
            const groups = [
              (
                "b",
                "B",
                @[
                  KnobMeta(name: "tcp-port", desc: "Port.", typeName: "uint16"),
                  KnobMeta(name: "config-file", desc: "Cfg.", typeName: "string"),
                ],
              )
            ]
            const p = compilePanel(PanelSpec(precedence: @["cli", "env", "json", "default"]), groups)
            const _ = compileSurface(
              p,
              SurfaceSpec(
                name: "GoodRenameForbid",
                speaks: @["cli", "env", "json"],
                envPrefixes: @["APP"],
                admits: @["tcp-port"],
                forbids: @[KnobKeyMsgRule(key: "config-file", msg: "no")],
                renames: @[("tcp-port", "listen-port")],
              ),
              groups,
            )
        )
      )

    # Unadmitted conflict target is stripped from surface metas & canonicalSurfaceMetas.
    const cGroups = [
      (
        "g",
        "G",
        @[
          KnobMeta(name: "a", desc: "A.", typeName: "bool", isBool: true),
          KnobMeta(name: "b", desc: "B.", typeName: "bool", isBool: true),
          KnobMeta(name: "c", desc: "C.", typeName: "bool", isBool: true),
        ],
      )
    ]
    const cPanel = compilePanel(
      PanelSpec(
        precedence: @["cli", "json", "default"],
        conflicts: @[KnobConflictRule(a: "a", b: "c", msg: "a vs c", aIsBool: true, bIsBool: true)],
      ),
      cGroups,
    )
    const cSurf = compileSurface(
      cPanel,
      SurfaceSpec(
        name: "RenameSurf",
        speaks: @["cli", "json"],
        admits: @["a", "b"],
        requires: @[KnobKeyMsgRule(key: "b", msg: "")],
        renames: @[("b", "c")],
      ),
      cGroups,
    )
    check:
      cSurf.metas[0].conflicts.len == 0
      canonicalSurfaceMetas(cSurf)[0].conflicts.len == 0
      cSurf.requiredMsgs.getOrDefault("b") == "missing required knob: 'c'"

    # Named (rank, name) collision between `p.overlays` and `p.setup` is rejected.
    let collidingProbe = @[
      facadeProbe(
        "tls-cert",
        KnobOverlay(rank: krJson, name: "json", entries: @[knobEntry("tls-cert", "/etc/a.pem")]),
        setup = @[KnobOverlay(rank: krJson, name: "json", entries: @[knobEntry("tls", true)])],
      )
    ]
    let colRes = verifyFacadeEffects(
      CoreNetPanel,
      CoreNetPanelState(),
      proc(s: KnobSession[CoreNetPanelState]): Result[CoreNetPanelState, string] {.
          gcsafe, raises: []
      .} =
        ok(s.state),
      collidingProbe,
      ignoreKeys = @["config-file", "preset", "mode", "tcp-port", "relay", "filter", "discv5", "max-peers", "tls"],
    )
    check colRes.isErr() and "reuses setup overlay" in colRes.error()

    # User mandatory gated child whose gate is opened by an expander succeeds via scratch base.
    const P2Rank = CoreNetPanel.rank("preset")
    let openTls2 = expander[CoreNetPanelState](
      P2Rank,
      "open-tls",
      proc(s: KnobSession[CoreNetPanelState]): Result[Opt[KnobOverlay], string] {.
          gcsafe, raises: []
      .} =
        if s.state.net.preset == "strict":
          return ok(Opt.some(KnobOverlay(rank: P2Rank, name: "open-tls", entries: @[knobEntry("tls", true)])))
        return ok(Opt.none(KnobOverlay)),
    )
    var esUserMand = initExpandSession(
      CoreNetPanel, parseAppJson("""{"preset": "strict"}""").get().session, [openTls2]
    ).get()
    check esUserMand
      .apply(
        KnobOverlay(
          rank: krCli,
          name: "cli-cert",
          entries: @[knobEntry("tls-cert", "/etc/user.pem", mandatory = true)],
        )
      )
      .isOk()
    check esUserMand.state.net.tlsCert == "/etc/user.pem"
