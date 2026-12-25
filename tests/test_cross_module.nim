## Caller imports only `knobs` and selectively imports `CheckedRemoteBank` to prove
## root namespace hygiene, mixin isolation, and type-bound `check` composition.

import std/[strutils, unittest]
import knobs
import ./helper_custom_bank as hcb
from ./helper_custom_bank import
  CheckedRemoteBank, CustomToken, RemoteAppConf, RemotePanel, initRemotePanelSession,
  loadRemoteCli, `==`, parse, apply, `$`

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

suite "cross-module caller mixin isolation, type-bound check invariants, and root namespace":
  test "RemoteAppConf.parse, KnobSession.apply, and Secret[CustomToken] isolate custom parsers":
    let res = RemoteAppConf.parse(
      @["--host=::1", "--port=443", "--token=tok_abc123"], readEnv = false
    )
    check res.isOk()
    let loaded = res.get()
    check:
      loaded.session.state.token.reveal() == CustomToken("tok_abc123")
      "tok_abc123" notin $loaded.session.state
      "tok_abc123" notin $loaded
      "tok_abc123" notin $loaded.session.state.token
      "<redacted>" in $loaded.session.state
      "<redacted>" in $loaded

    let bad = RemoteAppConf.parse(@["--token=badsecret999"], readEnv = false)
    check:
      bad.isErr()
      "badsecret999" notin bad.error()
      "invalid secret value" in bad.error()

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
    var pLoaded = loadRemoteCli(@["--host=::1"], readEnv = false).get()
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

    # Root namespace hygiene: internal helpers and `std/sets` stay unexported.
    check:
      compiles(PanelSpec(precedence: @["cli"]))
      not compiles(parseJsonFlatObject("{}"))
      not compiles(parseTomlFlat(""))
      not compiles(buildFlagSets(@[]))
      not compiles(initHashSet[string]())
