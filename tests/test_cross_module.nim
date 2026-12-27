## Caller imports only `knobs` and selectively imports `CheckedRemoteBank` to prove
## root namespace hygiene, mixin isolation, and type-bound `check` composition.

import std/[strutils, unittest]
import knobs
import ./helper_custom_bank as hcb
from ./helper_custom_bank import
  CheckedRemoteBank, CustomToken, RemoteAppConf, RemotePanel, initRemotePanelSession,
  loadRemoteAppCli, loadRemoteCli, `==`, `$`

type AliasCheckedBank = CheckedRemoteBank

knobs WrappingBank:
  group qualSub, hcb.CheckedRemoteBank, "q"
  optGroup optSub, Opt[hcb.CheckedRemoteBank], "o", "o-on", "Optional remote bank."

panel SelectiveCheckPanel(sel: CheckedRemoteBank, wrap: WrappingBank):
  precedence orgPolicy > default

const
  SelOrg = SelectiveCheckPanel.rank("orgPolicy")
  BadSelOv = KnobOverlay(rank: SelOrg, entries: @[knobEntry("lo", 99)])
  BadQualOv = KnobOverlay(rank: SelOrg, entries: @[knobEntry("q-lo", 99)])
  BadOptOv = KnobOverlay(
    rank: SelOrg, entries: @[knobEntry("o-on", true), knobEntry("o-lo", 99)]
  )

static:
  doAssert verifySelectiveCheckPanel(BadSelOv).isErr()
  doAssert verifySelectiveCheckPanel(BadQualOv).isErr()
  doAssert verifySelectiveCheckPanel(BadOptOv).isErr()

panel AliasOnlyPanel(ali: AliasCheckedBank):
  precedence orgPolicy > default

const BadAliasOv =
  KnobOverlay(rank: AliasOnlyPanel.rank("orgPolicy"), entries: @[knobEntry("lo", 99)])

static:
  doAssert verifyAliasOnlyPanel(BadAliasOv).isErr()

# Downstream surfaces and panel over `hcb` without `knobs/net` or `knobs/scalars`.
surface DownstreamPanelCli(hcb.RemotePanel):
  prog "downpanel"
  speaks cli
  admits RemoteAppConf

surface DownstreamStandaloneCli(hcb.RemoteAppConf):
  prog "downstandalone"
  speaks cli

panel DownstreamComposed(app: hcb.RemoteAppConf):
  precedence orgPolicy > default

surface DownstreamPlainNetCli(hcb.PlainNetPanel):
  prog "plainnet"
  speaks cli
  admits PlainNetConf

suite "cross-module caller mixin isolation, type-bound check invariants, and root namespace":
  test "loadRemoteAppCli, KnobSession.apply, and Secret[CustomToken] isolate custom parsers":
    let loaded = loadRemoteAppCli(
      @["--host=::1", "--port=443", "--timeout=45s", "--token=tok_abc123"],
      readEnv = false,
    ).valueOr:
      raiseAssert error
    require loaded.kind == KnobLoadKind.klLoaded
    check:
      loaded.session.state.token.reveal() == CustomToken("tok_abc123")
      "tok_abc123" notin $loaded.session.state
      "tok_abc123" notin $loaded
      "tok_abc123" notin $loaded.session.state.token
      "<redacted>" in $loaded.session.state
      "<redacted>" in $loaded
      # Cross-module `$loaded`, `$session`, and `explain()` keep defining-module `$`.
      "host=::1" in $loaded
      "timeout=45s" in $loaded
      "host=::1" in $loaded.session
      "timeout=45s" in $loaded.session
      "host=::1" in loaded.session.explain()
      "timeout=45s" in loaded.session.explain()

    # Cross-module `toToml` and `toJson` keep `IpAddress`, `Port`, and `Seconds`.
    let crossToml = toToml(loaded.session.state)
    let crossJson = toJson(loaded.session.state)
    let sessToml = toToml(loaded.session)
    let sessJson = toJson(loaded.session)
    check:
      "host = \"::1\"" in crossToml
      "port = 443" in crossToml
      "timeout = 45" in crossToml
      "tok_abc123" notin crossToml
      "\"host\": \"::1\"" in crossJson
      "\"port\": 443" in crossJson
      "\"timeout\": 45" in crossJson
      "tok_abc123" notin crossJson
      sessToml == crossToml
      sessJson == crossJson

    # Downstream surfaces over imported panels/structs work without extra imports.
    let downPanelRes = loadDownstreamPanelCli(
      @["--host=2001:db8::1", "--port=8443", "--timeout=15s", "--token=tok_down1"],
      readEnv = false,
    ).valueOr:
      raiseAssert error
    require downPanelRes.kind == KnobLoadKind.klLoaded
    check:
      downPanelRes.session.state.app.token.reveal() == CustomToken("tok_down1")
      "host=2001:db8::1" in $downPanelRes
      "timeout=15s" in downPanelRes.session.explain()

    let downStandRes = loadDownstreamStandaloneCli(
      @["--host=10.0.0.2", "--port=443", "--timeout=20s", "--token=tok_down2"],
      readEnv = false,
    ).valueOr:
      raiseAssert error
    require downStandRes.kind == KnobLoadKind.klLoaded
    check:
      downStandRes.session.state.token.reveal() == CustomToken("tok_down2")
      "host=10.0.0.2" in $downStandRes
      "timeout=20s" in $downStandRes

    var downCompSess = initDownstreamComposedSession()
    check downCompSess
      .apply(
        KnobOverlay(
          rank: DownstreamComposed.rank("orgPolicy"),
          entries: @[
            knobEntry("host", "10.0.0.9"),
            knobEntry("port", 8443),
            knobEntry("timeout", "25s"),
            knobEntry("token", "tok_down3"),
          ],
        )
      )
      .isOk()
    check:
      downCompSess.state.app.token.reveal() == CustomToken("tok_down3")
      "host=10.0.0.9" in $downCompSess
      "timeout=25s" in $downCompSess

    # Plain `{.knob.}` struct wrapped in `panel` preserves defining-module codecs too.
    let plainNetRes = loadDownstreamPlainNetCli(
      @["--host=::1", "--port=8443", "--timeout=12s", "--token=tok_plain1"],
      readEnv = false,
    ).valueOr:
      raiseAssert error
    require plainNetRes.kind == KnobLoadKind.klLoaded
    let plainToml = toToml(plainNetRes.session.state)
    let plainJson = toJson(plainNetRes.session.state)
    let plainSessToml = toToml(plainNetRes.session)
    let plainSessJson = toJson(plainNetRes.session)
    check:
      plainNetRes.session.state.n.token.reveal() == CustomToken("tok_plain1")
      "host=::1" in $plainNetRes
      "timeout=12s" in plainNetRes.session.explain()
      "tok_plain1" notin $plainNetRes
      "host = \"::1\"" in plainToml
      "port = 8443" in plainToml
      "timeout = 12" in plainToml
      "tok_plain1" notin plainToml
      "\"host\": \"::1\"" in plainJson
      "\"port\": 8443" in plainJson
      "\"timeout\": 12" in plainJson
      "tok_plain1" notin plainJson
      plainSessToml == plainToml
      plainSessJson == plainJson

    let parsedCrossToml = hcb.RemoteAppConf.parseToml(
      "host = \"10.0.0.5\"\nport = 8443\ntimeout = 20\ntoken = \"tok_toml\"\n"
    ).valueOr:
      raiseAssert error
    check:
      parsedCrossToml.token.reveal() == CustomToken("tok_toml")
      "host=10.0.0.5" in $parsedCrossToml
      "timeout=20s" in $parsedCrossToml

    # Standalone `surface` sessions support universal `apply` and `retract` too.
    var standaloneSess = loaded.session
    check standaloneSess
      .apply(
        KnobOverlay(
          rank: krJson,
          name: "override",
          entries: @[knobEntry("host", "10.0.0.9"), knobEntry("timeout", "90s")],
        )
      )
      .isOk()
    check:
      "host=::1" in $standaloneSess # cli outranks json
      standaloneSess.retract(krJson, "override").isOk()

    let bad = loadRemoteAppCli(@["--token=badsecret999"], readEnv = false)
    check:
      bad.isErr()
      "badsecret999" notin bad.errorOr("")
      "invalid secret value" in bad.errorOr("")

    # Pure Layer 1 KnobSession works with zero CLI/JSON/net imports!
    var sess = initRemotePanelSession()
    let policy = KnobOverlay(
      rank: RemotePanel.rank("orgPolicy"),
      name: "corp-prod",
      entries: @[knobEntry("port", 8443), knobEntry("token", "tok_from_policy")],
    )
    check sess.apply(policy).isOk()
    check:
      sess.state.app.token.reveal() == CustomToken("tok_from_policy")
      sess.source("port") == "orgPolicy (corp-prod)"
      "tok_from_policy" notin $sess
      "tok_from_policy" notin sess.explain()
      "orgPolicy (corp-prod)" in sess.explain()

    # Unified `loaded.session.apply` preserves `check` invariants and mixin isolation.
    var pLoaded = loadRemoteCli(@["--host=::1", "--tag=PROD"], readEnv = false).valueOr:
      raiseAssert error
    require pLoaded.kind == KnobLoadKind.klLoaded
    # Defining-module custom `==` on `RemoteTag` works cross-module in `diff` and locks.
    check:
      diff(RemoteAppConf(), pLoaded.session.state.app) == @["host"]
      pLoaded.session
        .apply(
          KnobOverlay(
            rank: RemotePanel.rank("orgPolicy"),
            name: "tag-lock",
            entries: @[knobEntry("tag", "prod", mandatory = true)],
          )
        )
        .isOk()
    check pLoaded.session.apply(policy).isOk()
    check:
      pLoaded.session.state.app.token.reveal() == CustomToken("tok_from_policy")
      "tok_from_policy" notin $pLoaded.session.state
      "tok_from_policy" notin $pLoaded
    let badPort = KnobOverlay(
      rank: RemotePanel.rank("orgPolicy"), entries: @[knobEntry("port", 22)]
    )
    check pLoaded.session.apply(badPort).isErr()
    check uint16(pLoaded.session.state.app.port) == 8443'u16 # Rolled back cleanly!

    # Selective import, type alias, and module-qualified group/optGroup enforce `check`.
    var selSess = initSelectiveCheckPanelSession()
    check selSess.apply(BadSelOv).isErr()
    check selSess.apply(BadQualOv).isErr()
    check selSess.apply(BadOptOv).isErr()
    var aliSess = initAliasOnlyPanelSession()
    check aliSess.apply(BadAliasOv).isErr()

    # Root namespace keeps internal helpers, `WireCodec`, `Seconds`, and `sets` private.
    check:
      compiles(PanelSpec(precedence: @["cli"]))
      compiles(compilePanel)
      compiles(initSession)
      compiles(KnobLoadKind.klLoaded)
      not compiles(Seconds(1))
      not compiles(WireCodec)
      not compiles(initSurfaceSession)
      not compiles(compileSurface)
      not compiles(parseJsonFlatObject("{}"))
      not compiles(parseTomlFlat(""))
      not compiles(buildFlagSets(@[]))
      not compiles(initHashSet[string]())
