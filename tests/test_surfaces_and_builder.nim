## Layer 2 `surface` features (`rename`, `describe`, `removed`, `hidden`) and `emit`.

import std/[os, strutils, unittest]
import knobs
import knobs/internal/[prover, surface, types]

type NodeMode = enum
  nmCore = "core"
  nmEdge = "edge"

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
  tlsKey string, "TLS private key path."
  ephemeral bool, "Run without persistence."
  dataDir string, "Persistent storage directory."
  tags seq[string], "Extra tags."
  apiSecret Secret[string], "API signing secret."
  plainNote string, "Plain non-secret note."

panel CoreNetPanel(net: CoreNetConf):
  precedence cli > env > toml > json > preset > mode > default

  laws:
    prepend {tags}
    tls ?> {tlsCert, tlsKey}
    tlsCert --> tlsKey
    tlsKey --> tlsCert
    ephemeral >< dataDir do:
      "cannot combine ephemeral with data-dir"
    check net.maxPeers >= 0:
      "max-peers must be >= 0"

knobs UnrelatedConf:
  otherFlag bool, "Unrelated flag."

# Macro hygiene: outer `const t` and `const HygieneCliPanel` must not collide.
const t = 42
const HygieneCliPanel = 1

knobs HygieneCheckConf:
  v int, "Value.", default = 42
  check v == t:
    "v must equal outer const t"

panel HygieneCheckPanel(h: HygieneCheckConf):
  precedence cli > default

  laws:
    check h.v == t:
      "panel h.v must equal outer const t"

surface HygieneCli(UnrelatedConf):
  prog "hygiene"
  speaks cli

type RawCoreState* = object
  net* {.knobGroup.}: CoreNetConf

const RawCorePanel* = compilePanel(
  PanelSpec(precedence: @["cli", "preset", "default"]),
  [("net", "CoreNetConf", schemaMetas(CoreNetConf()))],
)

surface RawCoreCli(RawCorePanel, RawCoreState):
  prog "rawcore"
  speaks cli
  admits tcpPort, maxPeers
  defaults "tcp-port" = 9001

surface RenamedReqCli(CoreNetPanel):
  prog "renreq"
  speaks cli
  admits apiSecret, ephemeral
  requires apiSecret
  rename apiSecret as "bearer-secret", ephemeral as "mem-only"

surface OperatorCli(CoreNetPanel):
  prog "opnode"
  version "1.0.0"
  speaks cli, env("OPNODE"), toml(via = configFile)
  admits configFile,
    preset, tcpPort, relay, filter, discv5, maxPeers, tls, tlsCert, tlsKey, ephemeral,
    dataDir, tags, apiSecret, plainNote
  removed oldPort:
    "old-port was removed"
  rename tcpPort as "listen-port",
    tlsCert as "cert-file",
    tlsKey as "key-file",
    ephemeral as "memory-only",
    dataDir as "storage-dir",
    tags as "extra-tags"
  describe tcpPort:
    "Static TCP listen port for node operators."
  describe tlsCert:
    "PEM certificate path (requires --tls)."

surface AppJson(CoreNetPanel):
  speaks json
  admits preset,
    mode, tcpPort, relay, filter, discv5, maxPeers, tls, tlsCert, tlsKey, ephemeral,
    dataDir, tags, apiSecret, plainNote
  removed oldPort:
    "old-port was removed"
  forbids configFile:
    "$key is CLI-only"
  defaults tcpPort = 0
  describe tcpPort:
    "TCP port for embedded apps (0 for ephemeral)."
  describe tlsCert:
    "PEM certificate path when tls is true."

suite "Layer 2 surface rename/describe/error translation and Layer 1 OverlayBuilder":
  test "surface rename and describe isolate CLI vs JSON wire names, help, and error translation (Probe 7)":
    let cliHelp = helpOperatorCli()
    check:
      "--listen-port" in cliHelp
      "--cert-file" in cliHelp
      "--key-file" in cliHelp
      "Static TCP listen port for node operators." in cliHelp
      "PEM certificate path (requires --tls)." in cliHelp
      "--tcp-port" notin cliHelp

    var foundJsonPortDesc = false
    for m in metasAppJson():
      if m.name == "tcp-port":
        foundJsonPortDesc = m.desc == "TCP port for embedded apps (0 for ephemeral)."
    check foundJsonPortDesc

    let cliRes = loadOperatorCli(
      @[
        "--listen-port=61234", "--tls", "--cert-file=/etc/a.pem",
        "--key-file=/etc/a.key",
      ],
      readEnv = false,
    ).valueOr:
      raiseAssert error
    require cliRes.kind == KnobLoadKind.klLoaded
    check:
      cliRes.session.state.net.tcpPort == 61234'u16
      cliRes.session.state.net.tls
      cliRes.session.state.net.tlsCert == "/etc/a.pem"
      cliRes.session.state.net.tlsKey == "/etc/a.key"
      cliRes.session.source("tcp-port") == "cli (--listen-port)"
      cliRes.session.source("tls-cert") == "cli (--cert-file)"
      "listen-port=61234" in cliRes.session.explain()

    # Renamed surfaces translate canonical keys in `-->`, `><`, notices, and locks.
    let reqErr = loadOperatorCli(@["--tls", "--cert-file=/etc/a.pem"], readEnv = false)
    check:
      reqErr.isErr()
      "'cert-file' requires 'key-file'" in reqErr.errorOr("")
      "tls-cert" notin reqErr.errorOr("")
      "tls-key" notin reqErr.errorOr("")

    let gateNoticeLoaded = loadOperatorCli(@["--cert-file=/etc/a.pem"], readEnv = false).valueOr:
      raiseAssert error
    require gateNoticeLoaded.kind == KnobLoadKind.klLoaded
    require gateNoticeLoaded.session.notices.len == 1
    check:
      gateNoticeLoaded.session.notices[0].kind == KnobNoticeKind.nkGateIgnored
      gateNoticeLoaded.session.notices[0].key == "cert-file"
      gateNoticeLoaded.session.notices[0].detail == "tls"

    var mandSess = loadOperatorCli(@["--listen-port=61234"], readEnv = false).valueOr:
      raiseAssert error
    require mandSess.kind == KnobLoadKind.klLoaded
    let mandErr = mandSess.session.apply(
      KnobOverlay(
        rank: CoreNetPanel.rank("preset"),
        entries: @[knobEntry("tcp-port", 60000'u16, mandatory = true)],
      )
    )
    check:
      mandErr.isErr()
      "listen-port" in mandErr.errorOr("")

    # Steps 1-3 translate renamed wire names when Layer 1 overlay `source` is empty.
    let badStep1Prepend = mandSess.session.apply(
      KnobOverlay(
        rank: CoreNetPanel.rank("preset"), entries: @[knobEntry("tags", "not-a-seq")]
      )
    )
    let badStep2Parse = mandSess.session.apply(
      KnobOverlay(
        rank: CoreNetPanel.rank("preset"),
        entries: @[knobEntry("tcp-port", "not-a-port")],
      )
    )
    check:
      badStep1Prepend.isErr()
      "extra-tags" in badStep1Prepend.errorOr("")
      badStep2Parse.isErr()
      "listen-port" in badStep2Parse.errorOr("")

    block:
      putEnv("OPNODE_LISTEN_PORT", "62000")
      defer:
        delEnv("OPNODE_LISTEN_PORT")
      let envRes = loadOperatorCli(@[], readEnv = true).valueOr:
        raiseAssert error
      require envRes.kind == KnobLoadKind.klLoaded
      check:
        envRes.session.state.net.tcpPort == 62000'u16
        envRes.session.source("tcp-port") == "env (OPNODE_LISTEN_PORT)"

    let tmpToml = getTempDir() / ("knobs_rename_" & $getCurrentProcessId() & ".toml")
    writeFile(tmpToml, "listen-port = 63000\n")
    defer:
      removeFile(tmpToml)
    let tomlRes = loadOperatorCli(@["--config-file=" & tmpToml], readEnv = false).valueOr:
      raiseAssert error
    require tomlRes.kind == KnobLoadKind.klLoaded
    check tomlRes.session.state.net.tcpPort == 63000'u16

    let jsonSess = parseAppJson("""{"tcp-port": 7000}""").valueOr:
      raiseAssert error
    check:
      jsonSess.state.net.tcpPort == 7000'u16
      parseAppJson("""{"listen-port": 7000}""").isErr()

    # `toToml(session)` and `toJson(session)` project surface keys and admitted subset.
    let cliSessToml = toToml(cliRes.session)
    let cliStateToml = toToml(cliRes.session.state)
    let jsonSessJson = toJson(jsonSess)
    let jsonStateJson = toJson(jsonSess.state)
    check:
      "listen-port = 61234" in cliSessToml
      "cert-file = \"/etc/a.pem\"" in cliSessToml
      "key-file = \"/etc/a.key\"" in cliSessToml
      "tcp-port =" notin cliSessToml
      "tls-cert =" notin cliSessToml
      "mode =" notin cliSessToml
      "tcp-port = 61234" in cliStateToml
      "\"tcp-port\": 7000" in jsonSessJson
      "\"config-file\"" notin jsonSessJson
      "\"config-file\"" in jsonStateJson
    let roundTrippedJson = parseAppJson(jsonSessJson).valueOr:
      raiseAssert error
    check roundTrippedJson.state.net.tcpPort == 7000'u16

    # Generated `load<Surf>` and `parse<Surf>` forward and persist `invariant=`.
    func capPeers10(s: RawCoreState): Result[void, string] =
      if s.net.maxPeers > 10:
        return err("raw max-peers cap is 10")
      return ok()

    func capJsonPeers10(s: CoreNetPanelState): Result[void, string] =
      if s.net.maxPeers > 10:
        return err("json max-peers cap is 10")
      return ok()

    check loadRawCoreCli(@["--max-peers=25"], readEnv = false, invariant = capPeers10)
      .isErr()
    var rawInvLoaded = loadRawCoreCli(
      @["--max-peers=5"], readEnv = false, invariant = capPeers10
    ).valueOr:
      raiseAssert error
    require rawInvLoaded.kind == KnobLoadKind.klLoaded
    check rawInvLoaded.session
      .apply(
        KnobOverlay(rank: krCli, name: "cli", entries: @[knobEntry("max-peers", 20)])
      )
      .isErr()
    check rawInvLoaded.session.state.net.maxPeers == 5
    check parseAppJson("""{"max-peers": 25}""", invariant = capJsonPeers10).isErr()
    var jsonInvSess = parseAppJson("""{"max-peers": 5}""", invariant = capJsonPeers10).valueOr:
      raiseAssert error
    check jsonInvSess
      .apply(KnobOverlay(rank: krCli, entries: @[knobEntry("max-peers", 20)]))
      .isErr()
    check jsonInvSess.state.net.maxPeers == 5

    # Macro hygiene checks: outer `const t` and `const HygieneCliPanel` stay intact.
    check HygieneCliPanel == 1
    let hygSess = initHygieneCheckPanelSession()
    check hygSess.state.h.v == 42
    let hygCli = loadHygieneCli(@["--other-flag"], readEnv = false).valueOr:
      raiseAssert error
    require hygCli.kind == KnobLoadKind.klLoaded
    check hygCli.session.state.otherFlag

    # Mismatched `(RawPanel, WrongState)` is rejected at CTFE in `syncSurfaceDefaults`.
    check:
      not compiles(
        (
          block:
            const badSurf = compileSurface(
              RawCorePanel,
              SurfaceSpec(name: "BadRaw", speaks: @["cli"], admits: @["tcp-port"]),
            )
            const _ = syncSurfaceDefaults(RawCorePanel, UnrelatedConf(), badSurf)
        )
      )
      compiles(
        (
          block:
            const okSurf = compileSurface(
              RawCorePanel,
              SurfaceSpec(name: "OkRaw", speaks: @["cli"], admits: @["tcp-port"]),
            )
            const _ = syncSurfaceDefaults(RawCorePanel, RawCoreState(), okSurf)
        )
      )

    # Raw `compilePanel` works with `surface Name(Panel, State):` and string `defaults`.
    let rawDef = initRawCoreCli()
    check rawDef.net.tcpPort == 9001'u16
    var rawLoaded = loadRawCoreCli(@["--max-peers=25"], readEnv = false).valueOr:
      raiseAssert error
    require rawLoaded.kind == KnobLoadKind.klLoaded
    check:
      rawLoaded.session.state.net.tcpPort == 9001'u16
      rawLoaded.session.state.net.maxPeers == 25
    check rawLoaded.session
      .apply(
        KnobOverlay(
          rank: RawCorePanel.rank("preset"),
          name: "p1",
          entries: @[knobEntry("tcp-port", 9002'u16)],
        )
      )
      .isOk()
    check rawLoaded.session.state.net.tcpPort == 9002'u16
    check rawLoaded.session.retract(RawCorePanel.rank("preset"), "p1").isOk()
    check rawLoaded.session.state.net.tcpPort == 9001'u16

    # Duplicate wire codec in `compileSurface` fails at CTFE (paired control).
    check:
      not compiles(
        (
          block:
            const groups =
              [("b", "B", @[KnobMeta(name: "port", desc: "Port.", typeName: "uint16")])]
            const p =
              compilePanel(PanelSpec(precedence: @["cli", "env", "default"]), groups)
            const _ = compileSurface(
              p,
              SurfaceSpec(
                name: "BadDupEnv",
                speaks: @["cli", "env", "env"],
                envPrefixes: @["A", "B"],
                admits: @["port"],
              ),
            )
        )
      )
      compiles(
        (
          block:
            const groups =
              [("b", "B", @[KnobMeta(name: "port", desc: "Port.", typeName: "uint16")])]
            const p =
              compilePanel(PanelSpec(precedence: @["cli", "env", "default"]), groups)
            const _ = compileSurface(
              p,
              SurfaceSpec(
                name: "GoodMultiEnv",
                speaks: @["cli", "env"],
                envPrefixes: @["A", "B"],
                admits: @["port"],
              ),
            )
        )
      )

  test "Layer 1 OverlayBuilder & emit enforce CTFE rank/key/type/Secret safety (Probe 8)":
    var b =
      initOverlayBuilder(CoreNetPanelState, CoreNetPanel, "preset", name = "strict")
    b.emit("tcp-port", 9090) # int literal accepted for uint16 target!
    b.emit("mode", nmEdge)
    b.emit("api-secret", secret("tok_builder_99"))
    b.emit("tags", @["alpha", "beta"])
    let ov = b.finish()

    var sess = initCoreNetPanelSession()
    check sess.apply(ov).isOk()
    check:
      sess.state.net.tcpPort == 9090'u16
      sess.state.net.mode == Opt.some(nmEdge)
      sess.state.net.apiSecret.reveal() == "tok_builder_99"
      sess.state.net.tags == @["alpha", "beta"]
      "tok_builder_99" notin $sess

    # Empty array literal / zero-length array accepted for seq target.
    var bEmpty =
      initOverlayBuilder(CoreNetPanelState, CoreNetPanel, "mode", name = "empty-tags")
    var emptyArr: array[0, string]
    bEmpty.emit("tags", emptyArr)
    check sess.apply(bEmpty.finish()).isOk()

    # Paired CTFE checks: rank, key, type, `Opt[T]`, and `Secret[T]` strip ban.
    check:
      compiles(
        (
          block:
            var okB = initOverlayBuilder(CoreNetPanelState, CoreNetPanel, "json", "ok")
            okB.emit("max-peers", 12)
            okB.emit("tcp-port", 8080)
            okB.emit("api-secret", "plain-into-secret-ok")
            okB.emit("api-secret", secret("secret-into-secret-ok"))
        )
      )
      not compiles(
        (
          block:
            var badRank {.used.} =
              initOverlayBuilder(CoreNetPanelState, CoreNetPanel, "nonexistent")
        )
      )
      not compiles(
        (
          block:
            var badKey = initOverlayBuilder(CoreNetPanelState, CoreNetPanel, "json")
            badKey.emit("max-pears", 12)
        )
      )
      not compiles(
        (
          block:
            var badType = initOverlayBuilder(CoreNetPanelState, CoreNetPanel, "json")
            badType.emit("max-peers", "not-an-int")
        )
      )
      not compiles(
        (
          block:
            var badOpt = initOverlayBuilder(CoreNetPanelState, CoreNetPanel, "json")
            badOpt.emit("mode", Opt.some(nmEdge))
        )
      )
      # Probe 8: NEVER allow emitting a `Secret[T]` into a non-`Secret` target field!
      not compiles(
        (
          block:
            var badSecretStrip =
              initOverlayBuilder(CoreNetPanelState, CoreNetPanel, "json")
            badSecretStrip.emit("plain-note", secret("leaked"))
        )
      )
      # Reject mismatched `(WrongState, Panel)` at compile time.
      not compiles(
        (
          block:
            var badState {.used.} =
              initOverlayBuilder(UnrelatedConf, CoreNetPanel, "json")
        )
      )

  test "surface rename rejects collisions, hides unadmitted conflicts, and translates requiredMsgs":
    # Unadmitted conflict targets (`data-dir`) are hidden from `metas` and `--help`.
    var foundEph = false
    var ephConflicts: seq[string]
    for m in metasRenamedReqCli():
      if m.name == "ephemeral":
        foundEph = true
        ephConflicts = m.conflicts
    check:
      foundEph
      ephConflicts.len == 0
      "data-dir" notin helpRenamedReqCli()
      "conflicts with" notin helpRenamedReqCli()

    # Renamed required knob translates its default missing-required error message.
    let missRenReq = loadRenamedReqCli(@[], readEnv = false)
    check:
      missRenReq.isErr()
      missRenReq.errorOr("") == "missing required knob: 'bearer-secret'"
      "api-secret" notin missRenReq.errorOr("")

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
            )
        )
      )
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
            const p = compilePanel(
              PanelSpec(precedence: @["cli", "env", "json", "default"]), groups
            )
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
            const p = compilePanel(
              PanelSpec(precedence: @["cli", "env", "json", "default"]), groups
            )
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
            )
        )
      )
      # `rename` cannot collide with non-admitted panel knobs (chained renames allowed).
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
                name: "BadRenameNonAdmitted",
                speaks: @["cli"],
                admits: @["tcp-port"],
                renames: @[("tcp-port", "alt-port")],
              ),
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
                name: "GoodRenameChain",
                speaks: @["cli"],
                admits: @["tcp-port", "alt-port"],
                renames: @[("tcp-port", "alt-port"), ("alt-port", "listen-port")],
              ),
            )
        )
      )
      # Strict JSON `removed` collision, `jsonKeys` without `json`, padded `removed`,
      # and tombstoning a renamed knob's old key — each paired with a positive control.
      compiles(
        (
          block:
            const groups = [
              (
                "g",
                "G",
                @[KnobMeta(name: "tcp-port", desc: "Port.", typeName: "uint16")],
              )
            ]
            const p = compilePanel(PanelSpec(precedence: @["json", "default"]), groups)
            const _ = compileSurface(
              p,
              SurfaceSpec(
                name: "OkCamelRemovedOldAfterRename",
                speaks: @["json"],
                jsonKeys: JsonKeyStyle.jksCamel,
                admits: @["tcp-port"],
                renames: @[("tcp-port", "listen-port")],
                removed: @[KnobKeyMsgRule(key: "tcpPort", msg: "use listenPort")],
              ),
            )
        )
      )
      not compiles(
        (
          block:
            const groups = [
              (
                "g",
                "G",
                @[KnobMeta(name: "tcp-port", desc: "Port.", typeName: "uint16")],
              )
            ]
            const p = compilePanel(PanelSpec(precedence: @["json", "default"]), groups)
            const _ = compileSurface(
              p,
              SurfaceSpec(
                name: "BadCamelRemoved",
                speaks: @["json"],
                jsonKeys: JsonKeyStyle.jksCamel,
                admits: @["tcp-port"],
                removed: @[KnobKeyMsgRule(key: "tcpPort", msg: "collides")],
              ),
            )
        )
      )
      compiles(
        (
          block:
            const groups = [
              (
                "g",
                "G",
                @[KnobMeta(name: "tcp-port", desc: "Port.", typeName: "uint16")],
              )
            ]
            const p = compilePanel(PanelSpec(precedence: @["json", "default"]), groups)
            const _ = compileSurface(
              p,
              SurfaceSpec(
                name: "OkKebabRemoved",
                speaks: @["json"],
                jsonKeys: JsonKeyStyle.jksKebab,
                admits: @["tcp-port"],
                removed: @[KnobKeyMsgRule(key: "tcpPort", msg: "use kebab")],
              ),
            )
        )
      )
      not compiles(
        (
          block:
            const groups = [
              (
                "g",
                "G",
                @[KnobMeta(name: "tcp-port", desc: "Port.", typeName: "uint16")],
              )
            ]
            const p = compilePanel(PanelSpec(precedence: @["json", "default"]), groups)
            const _ = compileSurface(
              p,
              SurfaceSpec(
                name: "BadKebabRemoved",
                speaks: @["json"],
                jsonKeys: JsonKeyStyle.jksKebab,
                admits: @["tcp-port"],
                removed: @[KnobKeyMsgRule(key: "tcp-port", msg: "collides")],
              ),
            )
        )
      )
      compiles(
        (
          block:
            const groups = [
              (
                "g",
                "G",
                @[KnobMeta(name: "tcp-port", desc: "Port.", typeName: "uint16")],
              )
            ]
            const p = compilePanel(PanelSpec(precedence: @["cli", "default"]), groups)
            const _ = compileSurface(
              p,
              SurfaceSpec(
                name: "OkCliDefaultJsonKeys", speaks: @["cli"], admits: @["tcp-port"]
              ),
            )
        )
      )
      not compiles(
        (
          block:
            const groups = [
              (
                "g",
                "G",
                @[KnobMeta(name: "tcp-port", desc: "Port.", typeName: "uint16")],
              )
            ]
            const p = compilePanel(PanelSpec(precedence: @["cli", "default"]), groups)
            const _ = compileSurface(
              p,
              SurfaceSpec(
                name: "BadCliJsonKeys",
                speaks: @["cli"],
                jsonKeys: JsonKeyStyle.jksCamel,
                admits: @["tcp-port"],
              ),
            )
        )
      )
      not compiles(
        (
          block:
            const groups = [
              (
                "g",
                "G",
                @[KnobMeta(name: "tcp-port", desc: "Port.", typeName: "uint16")],
              )
            ]
            const p =
              compilePanel(PanelSpec(precedence: @["cli", "json", "default"]), groups)
            const _ = compileSurface(
              p,
              SurfaceSpec(
                name: "BadPaddedRemoved",
                speaks: @["cli", "json"],
                jsonKeys: JsonKeyStyle.jksCamel,
                admits: @["tcp-port"],
                removed: @[KnobKeyMsgRule(key: " oldKey ", msg: "padded")],
              ),
            )
        )
      )
