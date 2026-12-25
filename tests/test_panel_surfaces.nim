import std/[os, strutils, unittest]
import knobs, knobs/scalars
import knobs/internal/[surface, wire_cli]

type
  EndpointSpec = object
    host: string
    port: uint16

  StructJsonBank = object
    primary {.knob("Primary endpoint.").}: EndpointSpec
    peers {.knob("Peer endpoints.").}: seq[EndpointSpec]
    label {.knob("Plain label.").}: string = "default"

func `$`(e: EndpointSpec): string =
  if e.host.len == 0: "" else: e.host & ":" & $e.port

proc parseKnobScalar(
    _: type EndpointSpec, s: KnobScalar
): Result[EndpointSpec, string] =
  if s.kind == KnobScalarKind.ksJsonObject:
    let fields = ?parseJsonFlatObject(s.raw)
    var host = ""
    var port = 0'u16
    for f in fields:
      if f.kind != FlatJsonKind.fjkValue or f.val.isSeq or f.val.items.len != 1:
        return err("invalid endpoint field: " & f.key)
      case f.key.toLowerAscii()
      of "host":
        host = ?expectStringScalar(f.val.items[0])
      of "port":
        port = ?parseKnobScalar(uint16, f.val.items[0])
      else:
        return err("unknown endpoint field: " & f.key)
    if host.len == 0:
      return err("endpoint requires host")
    return ok(EndpointSpec(host: host, port: port))
  let raw = ?expectStringScalar(s)
  let parts = raw.split(":")
  if parts.len != 2:
    return err("expected host:port")
  return ok(EndpointSpec(host: parts[0], port: ?parseUnsignedValue[uint16](parts[1])))

type
  AppMode = enum
    Core
    Edge

  AnonymityLevel = enum
    alNone
    alMix

  RestSub* = object
    address* {.knob("REST listen address.").}: string = "127.0.0.1"
    port* {.knob("REST HTTP port.").}: uint16 = 8645'u16
    admin* {.knob("REST admin mode.").}: bool = false

knobs ControlsConf:
  configFile string, "TOML config file.", alias = "configFile"
  mode Opt[AppMode], "Operating mode (Core or Edge)."
  messagingApi bool, "Mount the Messaging API.", default = true

knobs MessagingConf:
  reliability bool, "Confirm sends against Store.", alias = "reliabilityEnabled"
  anonymity AnonymityLevel, "Sender anonymity level.", default = alNone

knobs KernelConf:
  tcpPort uint16, "TCP port.", default = 60000'u16
  timeout Seconds, "Network timeout.", default = Seconds(5)
  sampleRate float64, "Telemetry sample rate.", default = 0.25, alias = "sampleRate"
  minPeers int, "Minimum peers.", default = 2
  maxPeers int, "Maximum peers.", default = 50
  ephemeral bool, "Run without persistent storage."
  persistPath string, "Persistent storage directory."
  tlsCert string, "TLS certificate path."
  tlsKey string, "TLS private key path."
  wsSupport bool, "Enable WebSocket.", name = "websocket-support"
  wsSecure bool, "Enable WSS.", name = "websocket-secure-support"
  wsForceTls bool, "Strict WSS mode.", name = "websocket-strict-tls",
    alias = "websocketStrictTls"
  wsPort uint16, "WebSocket port.", name = "websocket-port", default = 8000'u16
  nodekey Secret[string], "Node secret key.", name = "nodekey", abbr = "k"
  entryNodes seq[string], "Entry nodes.", name = "entry-node", alias = "entryNodes"
  mix bool, "Enable mix."
  mixRlnId string, "Mix RLN registry id.", name = "mix-rln-registry-id"
  internalJitter uint32, "Hidden jitter.", default = 5'u32
  optGroup rest, Opt[RestSub], "rest", "rest", "Enable REST server."

const AppVer = "0.9.0"

panel DemoPanel(controls: ControlsConf, messaging: MessagingConf, kernel: KernelConf):
  precedence cli > env > toml > json > preset > mode > default

  laws:
    prepend {entryNodes}
    hidden {internalJitter}

    removed messagingOverrides:
      "the config is flat; '$key' is gone"
    removed kernelConf:
      "the config is flat; '$key' is gone; set messaging-api=false"

    wsSecure ==> wsSupport
    wsForceTls ==> wsSecure

    messaging --> messagingApi do:
      "the Messaging API flags require --messaging-api"
    mixRlnId --> mix do:
      "Mix-RLN requires Mix to be enabled"
    tlsCert --> tlsKey

    ephemeral >< persistPath do:
      "cannot combine --ephemeral with --persist-path"

    wsSupport ?> wsPort

    check kernel.minPeers <= kernel.maxPeers:
      "min-peers cannot exceed max-peers"
    check kernel.sampleRate >= 0.0 and kernel.sampleRate <= 1.0:
      "sample-rate must be in [0, 1]"

  surface NodeCli:
    prog "demonode"
    version AppVer
    speaks cli, env("DEMO_NODE", "DEMONODE"), toml(via = configFile)
    admits configFile, messagingApi, messaging, kernel
    forbids mode:
      "mode is only for JSON"
    defaults messagingApi = false, timeout = 10, sampleRate = 0.5

  surface FfiMessaging:
    speaks json
    admits mode, messagingApi, messaging, kernel
    requires mode:
      "mode is required (Core or Edge)"
    forbids configFile:
      "$key is only for the command line"
    defaults tcpPort = 0, wsPort = 0

  surface FfiKernel:
    speaks json
    admits messagingApi, kernel
    forbids mode:
      "a kernel-only config takes no mode"
    forbids configFile:
      "$key is only for the command line"
    forbids messaging:
      "messaging options need messaging-api: $key"

  surface PublicCli:
    prog "publicnode"
    speaks cli
    admits tcpPort, wsSupport, wsPort
    forbids nodekey:
      "nodekey is forbidden on PublicCli"

knobs StrictConf:
  token string, "Required token.", required
  a bool, "A flag."
  b bool, "B flag."
  c bool, "C flag."
  d bool, "Default-enabled source."
  e bool, "Default-implied target."
  trigger bool, "Trigger optGroup."
  other bool, "Split-source implies c."
  wsSwitch bool, "Renamed switch.", name = "ws-mode"
  timeout Seconds, "Timeout.", default = Seconds(5)
  optGroup rest, Opt[RestSub], "rest", "rest", "REST."

panel EdgePanel(strict: StrictConf):
  precedence cli > json > preset > default

  laws:
    a ==> b
    b --> c
    d ==> e
    trigger ==> rest
    other ==> c
    restAdmin ==> c
    wsSwitch ==> restAdmin

  surface ReverseOrderCli:
    speaks cli
    admits restPort, StrictConf
    defaults d = true, timeout = 15

  surface StrictJsonOn:
    speaks json
    admits StrictConf

  surface ReqBoolCli:
    speaks cli
    admits a, b, c, token
    requires b

const PresetRank = DemoPanel.rank("preset")
const EdgePresetRank = EdgePanel.rank("preset")

suite "generated panel surfaces, constraints (><, check), wire->overlays, and drift-free defaults":
  test "NodeCli executes defaults, env, TOML, prepend across wire+overlay, implies, requires, ><, and check":
    let tmpToml = getTempDir() / "knobs_panel_demo.toml"
    writeFile(tmpToml, "tcp-port = 61000\nentry-node = [\"enr:toml\"]\n")
    putEnv("DEMONODE_TCP_PORT", "62000")
    defer:
      delEnv("DEMONODE_TCP_PORT")
      removeFile(tmpToml)

    let loaded = loadNodeCli(
        @[
          "--config-file=" & tmpToml, "--entry-node=enr:cli", "--websocket-strict-tls",
          "--rest-port=9090", "--nodekey=mysecretkey42",
        ],
        readEnv = true,
      )
      .get()
    check loaded.kind == KnobLoadKind.klLoaded
    var sess = loaded.session
    check:
      not sess.state.controls.messagingApi
      sess.state.kernel.timeout == Seconds(10)
      sess.state.kernel.sampleRate == 0.5
      sess.state.kernel.tcpPort == 62000'u16
      sess.state.kernel.entryNodes == @["enr:cli", "enr:toml"]
      sess.state.kernel.wsForceTls
      sess.state.kernel.wsSecure
      sess.state.kernel.wsSupport
      sess.state.kernel.rest.isNone()
      sess.state.kernel.nodekey.reveal() == "mysecretkey42"
      "mysecretkey42" notin $sess.state
      "mysecretkey42" notin $sess.state.kernel
      "mysecretkey42" notin $sess.state.kernel.nodekey
      "mysecretkey42" notin $loaded
      "mysecretkey42" notin sess.explain()
      "<redacted>" in $sess.state
      "implied by websocket-strict-tls" in sess.source("websocket-support")
      sess.notices.len == 1
      sess.notices[0].kind == KnobNoticeKind.nkGateIgnored
      sess.notices[0].key == "rest-port"
      sess.notices[0].detail == "rest"

    # Deferred child replays when preset enables `rest`, and prepend composes all 3.
    let presetRestOn = KnobOverlay(
      rank: PresetRank,
      name: "demo-net",
      entries: @[knobEntry("rest", true), knobEntry("entry-node", @["enr:preset"])],
    )
    check sess.apply(presetRestOn).isOk()
    check:
      sess.state.kernel.rest.isSome()
      sess.state.kernel.rest.get().port == 9090'u16
      sess.state.kernel.entryNodes == @["enr:cli", "enr:toml", "enr:preset"]
      sess.source("rest") == "preset (demo-net)"
      sess.notices.len == 0

    # Named wire layers allow reloading TOML cleanly in place!
    writeFile(tmpToml, "tcp-port = 61555\nentry-node = [\"enr:toml-reloaded\"]\n")
    let wire2 = parseNodeCliOverlays(
      @["--config-file=" & tmpToml], readEnv = false
    ).get()
    for ov in wire2.overlays:
      if ov.rank == krToml:
        check sess.apply(ov).isOk()
    check sess.state.kernel.entryNodes == @["enr:cli", "enr:toml-reloaded", "enr:preset"]

    # Constraint laws: non-bool `-->`, bool-false `-->`, `><`, and `check`.
    check:
      loadNodeCli(@["--tls-cert=/a.pem"], readEnv = false).isErr()
      loadNodeCli(@["--tls-cert=/a.pem", "--tls-key=/a.key"], readEnv = false).isOk()
      loadNodeCli(@["--reliability=false"], readEnv = false).isOk()
      loadNodeCli(@["--reliability=true"], readEnv = false).isErr()
      loadNodeCli(@["--anonymity=alMix"], readEnv = false).isErr()
      loadNodeCli(@["--messaging-api", "--anonymity=alMix"], readEnv = false).isOk()
      loadNodeCli(@["--ephemeral", "--persist-path=/tmp/d"], readEnv = false).isErr()
      "cannot combine --ephemeral with --persist-path" in
        loadNodeCli(@["--ephemeral", "--persist-path=/tmp/d"], readEnv = false).error()
      loadNodeCli(@["--ephemeral"], readEnv = false).isOk()
      loadNodeCli(@["--persist-path=/tmp/d"], readEnv = false).isOk()
      loadNodeCli(@["--min-peers=80", "--max-peers=20"], readEnv = false).isErr()
      loadNodeCli(@["--sample-rate=1.5"], readEnv = false).isErr()
    let badPeersOv =
      KnobOverlay(rank: PresetRank, entries: @[knobEntry("min-peers", 99)])
    check sess.apply(badPeersOv).isErr()
    check sess.state.kernel.minPeers == 2

    # TOML `websocket-strict-tls=true` cannot override CLI `--websocket-support=false`.
    let conflictToml = getTempDir() / "knobs_panel_conflict.toml"
    writeFile(conflictToml, "websocket-strict-tls = true\n")
    defer:
      removeFile(conflictToml)
    let conflictRes = loadNodeCli(
      @["--config-file=" & conflictToml, "--websocket-support=false"], readEnv = false
    )
    check:
      conflictRes.isErr()
      "implies 'websocket-support'" in conflictRes.error()

    # `removed` and `forbids` messages work on CLI and env.
    let cliRemoved = loadNodeCli(@["--messaging-overrides=x"], readEnv = false)
    let cliForbid = loadNodeCli(@["--mode=Core"], readEnv = false)
    check:
      cliRemoved.isErr() and "messaging-overrides" in cliRemoved.error()
      cliForbid.isErr() and cliForbid.error() == "mode is only for JSON"

    putEnv("DEMO_NODE_MODE", "Core")
    let envForbid = loadNodeCli(@[], readEnv = true)
    delEnv("DEMO_NODE_MODE")
    check envForbid.isErr() and envForbid.error() == "mode is only for JSON"

    let exactForbAbbr = loadPublicCli(@["-k=x"], readEnv = false)
    let upperForbAbbr = loadPublicCli(@["-K=x"], readEnv = false)
    check:
      exactForbAbbr.isErr() and
        exactForbAbbr.error() == "nodekey is forbidden on PublicCli"
      upperForbAbbr.isErr() and "unknown or unexpected option" in upperForbAbbr.error()

    # Ignored `?>` knob stays at default while gate off and replays when enabled.
    var wsSess = loadPublicCli(@["--websocket-port=9999"], readEnv = false).get().session
    check:
      wsSess.state.kernel.wsPort == 8000'u16
      wsSess.notices.len == 1
      wsSess.notices[0].kind == KnobNoticeKind.nkGateIgnored
      wsSess.notices[0].key == "websocket-port"
    check wsSess
      .apply(KnobOverlay(rank: PresetRank, entries: @[knobEntry("tcp-port", 60001)]))
      .isOk()
    check wsSess.notices.len == 1
    check wsSess
      .apply(
        KnobOverlay(rank: PresetRank, entries: @[knobEntry("websocket-support", true)])
      )
      .isOk()
    check:
      wsSess.state.kernel.wsSupport
      wsSess.state.kernel.wsPort == 9999'u16
      wsSess.notices.len == 0

    let badMsg = loadNodeCli(@["--reliability=true"], readEnv = false)
    check:
      badMsg.isErr()
      badMsg.error() == "the Messaging API flags require --messaging-api"

    let okMsg = loadNodeCli(@["--messaging-api", "--reliability=true"], readEnv = false)
    check okMsg.isOk() and okMsg.get().session.state.messaging.reliability

    let help = helpNodeCli()
    check:
      "CLI flags > DEMO_NODE_* env vars > DEMONODE_* env vars > --config-file TOML > preset > mode > defaults" in
        help
      "internal-jitter" notin help
      "conflicts with --persist-path" in help
      "[default: false]" in help
      "[default: 10s]" in help
      "[default: 0.5]" in help

  test "JSON surfaces FfiMessaging and FfiKernel handle floats, ><, check, removed/forbids/requires":
    let rem = parseFfiMessaging("""{"messaging-overrides": {"reliability": true}}""")
    check rem.isErr() and "messaging-overrides" in rem.error()

    let noMode = parseFfiMessaging("""{}""")
    check noMode.isErr() and noMode.error() == "mode is required (Core or Edge)"

    let msgOk = parseFfiMessaging(
      """{"mode": "Core", "reliabilityEnabled": true, "websocketStrictTls": true, "sampleRate": 0.75, "configFile": null}"""
    )
    check msgOk.isOk()
    let ms = msgOk.get().session.state
    check:
      ms.controls.messagingApi
      ms.controls.mode == Opt.some(AppMode.Core)
      ms.messaging.reliability
      ms.kernel.sampleRate == 0.75
      ms.kernel.tcpPort == 0'u16
      ms.kernel.wsPort == 0'u16
      ms.kernel.wsSupport and ms.kernel.wsSecure and ms.kernel.wsForceTls

    let kernOk = parseFfiKernel(
      """{"messaging-api": false, "mode": null, "reliability": null, "rest": true, "rest-port": 9123}"""
    )
    check kernOk.isOk()
    let ks = kernOk.get().session.state
    check:
      not ks.controls.messagingApi
      ks.kernel.tcpPort == 60000'u16
      ks.kernel.rest.isSome()
      ks.kernel.rest.get().port == 9123'u16

    let kernMode = parseFfiKernel("""{"messaging-api": false, "mode": "Core"}""")
    check kernMode.isErr() and kernMode.error() == "a kernel-only config takes no mode"

    let kernMsg = parseFfiKernel("""{"messaging-api": false, "reliability": true}""")
    check kernMsg.isErr() and
      kernMsg.error() == "messaging options need messaging-api: reliability"

    check:
      parseFfiMessaging("""{"mode": "Core", "tcp-port": 1.5}""").isErr()
      parseFfiMessaging("""{"mode": "Core", "entry-node": [{"a": 1}]}""").isErr()
      parseFfiMessaging("""{"mode": "Core", "ephemeral": true, "persist-path": "/tmp/x"}""").isErr()
      parseFfiMessaging("""{"mode": "Core", "min-peers": 60, "max-peers": 10}""").isErr()
      parseFfiMessaging("""{"mode": "Core", "config-file": "x.toml"}""").error() ==
        "config-file is only for the command line"

  test "EdgePanel: default/same-rank implies conflicts, optGroup provenance, joint fixpoint, and verify":
    let initEdge = initReverseOrderCli()
    check:
      initEdge.strict.d
      initEdge.strict.e
      initEdge.strict.timeout == Seconds(15)
      "[default: 15s]" in helpReverseOrderCli()

    let defConflict =
      loadReverseOrderCli(@["--token=tok", "--e=false"], readEnv = false)
    let sameConflict =
      loadReverseOrderCli(@["--token=tok", "--a=true", "--b=false"], readEnv = false)
    check:
      defConflict.isErr() and "implies 'e'" in defConflict.error()
      sameConflict.isErr() and "implies 'b'" in sameConflict.error()

    let optConflict = loadReverseOrderCli(
      @["--token=tok", "--ws-mode", "--rest=false"], readEnv = false
    )
    check optConflict.isErr() and "'rest'=false" in optConflict.error()

    var impliedSess = loadReverseOrderCli(
        @["--token=tok", "--ws-mode", "--rest-port=9222"], readEnv = false
      )
      .get().session
    check:
      impliedSess.state.strict.rest.isSome()
      impliedSess.state.strict.rest.get().admin
      impliedSess.state.strict.rest.get().port == 9222'u16
      impliedSess.state.strict.c
      impliedSess.provenance["rest"] == krCli
    let presetDisableRest =
      KnobOverlay(rank: EdgePresetRank, entries: @[knobEntry("rest", false)])
    check impliedSess.apply(presetDisableRest).isOk()
    check:
      impliedSess.state.strict.rest.isSome()
      impliedSess.state.strict.rest.get().port == 9222'u16

    var deferredSess =
      loadReverseOrderCli(@["--token=tok", "--rest-admin=true"], readEnv = false)
        .get().session
    check deferredSess
      .apply(KnobOverlay(rank: EdgePresetRank, entries: @[knobEntry("ws-mode", true)]))
      .isOk()
    check:
      deferredSess.state.strict.rest.isSome()
      deferredSess.state.strict.rest.get().admin
      deferredSess.state.strict.c

    var jointSess =
      loadReverseOrderCli(@["--token=tok", "--rest-admin=true"], readEnv = false)
        .get().session
    check jointSess
      .apply(KnobOverlay(rank: EdgePresetRank, entries: @[knobEntry("trigger", true)]))
      .isOk()
    check:
      jointSess.state.strict.rest.isSome()
      jointSess.state.strict.rest.get().admin
      jointSess.state.strict.c

    let revLoaded = loadReverseOrderCli(
        @["--token=tok", "--rest-port=9111", "--rest"], readEnv = false
      )
      .get().session
    check:
      revLoaded.state.strict.rest.isSome()
      revLoaded.state.strict.rest.get().port == 9111'u16

    let chainReqErr = loadReverseOrderCli(@["--token=tok", "--a=true"], readEnv = false)
    check chainReqErr.isErr() and "'b' requires 'c'" in chainReqErr.error()

    let impReqOk = loadReqBoolCli(@["--token=tok", "--a", "--c"], readEnv = false)
    let impReqMissing = loadReqBoolCli(@["--token=tok", "--c"], readEnv = false)
    check:
      impReqOk.isOk() and impReqOk.get().session.state.strict.b
      impReqMissing.isErr() and "missing required knob: 'b'" in impReqMissing.error()

    let dOffCli =
      loadReverseOrderCli(@["--token=tok", "--d=false"], readEnv = false).get().session
    check:
      not dOffCli.state.strict.d
      not dOffCli.state.strict.e
    var dOffSess = loadReverseOrderCli(@["--token=tok"], readEnv = false).get().session
    check:
      dOffSess.state.strict.e
      dOffSess
        .apply(KnobOverlay(rank: EdgePresetRank, entries: @[knobEntry("d", false)]))
        .isOk()
      not dOffSess.state.strict.d
      not dOffSess.state.strict.e

    var blankTok =
      loadReverseOrderCli(@["--token=valid"], readEnv = false).get().session
    let blankErr =
      blankTok.apply(KnobOverlay(rank: krCli, entries: @[knobEntry("token", "")]))
    check:
      blankErr.isErr() and "missing required knob: 'token'" in blankErr.error()
      blankTok.state.strict.token == "valid"

    var p13a =
      loadReverseOrderCli(@["--token=tok", "--rest-admin=true"], readEnv = false)
        .get().session
    check:
      p13a.apply(KnobOverlay(rank: krJson, entries: @[knobEntry("c", false)])).isOk()
      p13a
        .apply(KnobOverlay(rank: EdgePresetRank, entries: @[knobEntry("ws-mode", true)]))
        .isOk()
      p13a.state.strict.c
      p13a.provenance["c"] == krCli

    var p14 = loadReqBoolCli(@["--token=tok", "--a", "--c"], readEnv = false).get().session
    let p14Err =
      p14.apply(KnobOverlay(rank: krCli, entries: @[knobEntry("a", false)]))
    check p14Err.isErr() and "missing required knob: 'b'" in p14Err.error()

    # Layer 1 session and CTFE verify handle required knobs, partial overlays, and baseState.
    var edgeSess = initEdgePanelSession()
    check edgeSess.apply(KnobOverlay(rank: EdgePresetRank, entries: @[])).isErr()
    check edgeSess
      .apply(
        KnobOverlay(rank: EdgePresetRank, entries: @[knobEntry("c", true)]),
        checkRequired = false,
      )
      .isOk()
    check edgeSess
      .apply(
        KnobOverlay(rank: EdgePresetRank, entries: @[knobEntry("token", "ok_tok")])
      )
      .isOk()
    check verifyEdgePanel(
      KnobOverlay(rank: EdgePresetRank, entries: @[knobEntry("token", "ok_tok")])
    )
      .isOk()
    check verifyEdgePanel(KnobOverlay(rank: EdgePresetRank, entries: @[])).isErr()
    check verifyEdgePanel(
      KnobOverlay(rank: EdgePresetRank, entries: @[knobEntry("c", true)]),
      checkRequired = false,
    )
      .isOk()
    var withTok = EdgePanelState()
    withTok.strict.token = "pre_tok"
    check verifyEdgePanel(
      KnobOverlay(rank: EdgePresetRank, entries: @[knobEntry("c", true)]),
      baseState = withTok,
    )
      .isOk()

  test "custom precedence order (`env > cli > toml`) selects env config-file":
    let tmpDir = getTempDir()
    let envToml = tmpDir / "knobs_env_first.toml"
    let cliToml = tmpDir / "knobs_cli_second.toml"
    writeFile(envToml, "tcp-port = 7111\n")
    writeFile(cliToml, "tcp-port = 7222\n")
    putEnv("PRIO_CONFIG_FILE", envToml)
    defer:
      delEnv("PRIO_CONFIG_FILE")
      removeFile(envToml)
      removeFile(cliToml)
    let raw = parseCliWireOverlays(
        NodeCliSurface.metas,
        "prio",
        "",
        @["PRIO"],
        args = @["--config-file=" & cliToml],
        readEnv = true,
        supportToml = true,
        precedence = @[krEnv, krCli, krToml],
      )
      .get()
    var gotPort = ""
    for ov in raw.overlays:
      if ov.rank == krToml:
        for e in ov.entries:
          if e.key == "tcp-port":
            gotPort = e.val.items[0].raw
    check gotPort == "7111"

  test "JSON surfaces forward structured JSON objects and arrays of objects to custom parseKnobScalar":
    const StructPanel = compilePanel(
      PanelSpec(precedence: @["json", "default"]),
      @[("main", "", schemaMetas(StructJsonBank()))],
    )
    const StructSurf = compileSurface(
      StructPanel,
      SurfaceSpec(
        name: "StructJson",
        speaks: @["json"],
        admits: @["primary", "peers", "label"],
      ),
      @[("main", "", schemaMetas(StructJsonBank()))],
    )

    let okObj = parseSurfaceJson(
      StructPanel,
      StructSurf,
      schemaMetas(StructJsonBank()),
      StructJsonBank(),
      """{"primary": {"host": "10.0.0.1", "port": 8080}, "peers": [{"host": "10.0.0.2", "port": 9000}, "10.0.0.3:9001"], "label": "ok"}""",
    )
    check:
      okObj.isOk()
      okObj.get().session.state.primary == EndpointSpec(host: "10.0.0.1", port: 8080'u16)
      okObj.get().session.state.peers == @[
        EndpointSpec(host: "10.0.0.2", port: 9000'u16),
        EndpointSpec(host: "10.0.0.3", port: 9001'u16),
      ]
      okObj.get().session.state.label == "ok"

    # Plain scalar knobs still reject JSON objects cleanly.
    let badScalar = parseSurfaceJson(
      StructPanel,
      StructSurf,
      schemaMetas(StructJsonBank()),
      StructJsonBank(),
      """{"label": {"nested": true}}""",
    )
    check badScalar.isErr() and "expected string" in badScalar.error()

    # Unknown nested keys inside custom objects fail cleanly.
    let badNested = parseSurfaceJson(
      StructPanel,
      StructSurf,
      schemaMetas(StructJsonBank()),
      StructJsonBank(),
      """{"primary": {"host": "10.0.0.1", "bogus": 1}}""",
    )
    check badNested.isErr() and "unknown endpoint field" in badNested.error()
