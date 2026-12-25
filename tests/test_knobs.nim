import std/[os, strutils, unittest]
import knobs, knobs/scalars

type
  LogLevel = enum
    DEBUG
    INFO
    WARN

  MembershipIndex* = uint # Deliberate non-distinct alias to test `$T` cache immunity.

  SubRestConf* = object
    host* {.knob("REST bind host.").}: string = "127.0.0.1"
    port* {.knob("REST HTTP port.").}: uint16 = 8645'u16
    apiKey* {.knob("REST key.", required = true).}: string

  OpaqueKey* = object
    bytes*: seq[byte]

  SecretDistinct* = distinct string

  EmbeddedGroup* = object
    chainId* {.knob("Chain ID.").}: uint = 1'u
    memberIdx* {.knob("Membership index.").}: Opt[MembershipIndex]

func parseKnobScalar*(T: type OpaqueKey, s: KnobScalar): Result[OpaqueKey, string] =
  let raw = ?expectStringScalar(s)
  var bs = newSeqOfCap[byte](raw.len)
  for ch in raw:
    bs.add(byte(ch))
  return ok(OpaqueKey(bytes: bs))

func parseKnobScalar*(
    T: type SecretDistinct, s: KnobScalar
): Result[SecretDistinct, string] =
  ok(SecretDistinct(?expectStringScalar(s)))

knobs PlainFieldsConf:
  env string, "Deployment environment name."
  version string, "Target protocol version."
  toml string, "Raw TOML snippet."

knobs RenamedTomlConf:
  prog "rentoml"
  toml via = customCfg
  customCfg string, "Custom TOML path.", name = "conf"
  port uint16, "TCP port.", default = 1234'u16
  rate float64, "Sampling rate.", default = 0.25

knobs CheckedCliConf:
  prog "checkedcli"
  minPeers int, "Minimum peers.", default = 2
  maxPeers int, "Maximum peers.", default = 10
  ratio float, "Sampling ratio.", default = 0.5
  check minPeers >= 0:
    "min-peers must be non-negative"
  check minPeers <= maxPeers:
    "min-peers cannot exceed max-peers"
  check ratio >= 0.0 and ratio <= 1.0:
    "ratio must be in [0, 1]"

knobs DiffTestConf:
  optStr Opt[string], "Optional string."
  opaque OpaqueKey, "Opaque without $."
  secDist Secret[SecretDistinct], "Secret distinct without $."
  secList Secret[seq[string]], "Secret list."

knobs DefaultRequiredConf:
  prog "defreq"
  endpoint string, "Endpoint.", required, default = "https://default.example"
  secretKey Secret[string], "Secret.", default = secret("super_default_secret")

knobs SampleAppConf:
  prog "sampleapp"
  version "1.2.3"
  env "SAMPLEAPP", "SAMPLE_LEGACY"
  toml via = configFile, ignoreUnknown

  configFile string, "Path to TOML config."
  logLevel LogLevel, "Log verbosity.", abbr = "l", default = LogLevel.INFO
  timeout Seconds, "Request timeout.", abbr = "t", default = Seconds(10)
  token Secret[string], "API token."
  endpoint string, "Target endpoint.", required
  tags seq[string], "Extra tags.", abbr = "g"
  debugFlag bool, "Hidden internal debug flag.", hidden
  group chain, EmbeddedGroup, "chain"
  optGroup rest, Opt[SubRestConf], "rest", "rest", "Enable REST server."

suite "knobs macro, single-engine standalone loaders, knobOptGroup, check, and Secret[T]":
  test "knobs generates parse, parseCliOverlays, help, $, and delegates to Layer 1 KnobSession":
    putEnv("SAMPLE_LEGACY_TIMEOUT", "25s")
    putEnv("SAMPLEAPP_LOG_LEVEL", "WARN")
    putEnv("SAMPLEAPP_UNKNOWN_XYZ", "1")
    defer:
      delEnv("SAMPLE_LEGACY_TIMEOUT")
      delEnv("SAMPLEAPP_LOG_LEVEL")
      delEnv("SAMPLEAPP_UNKNOWN_XYZ")

    let res = SampleAppConf.parse(
      @["--endpoint=https://example.org", "--token=supersecret99", "-g", "a", "-g=b"]
    )
    check res.isOk()
    let loaded = res.get()
    check loaded.kind == KnobLoadKind.klLoaded
    let s = loaded.session
    check:
      s.state.endpoint == "https://example.org"
      s.state.logLevel == LogLevel.WARN
      s.state.timeout == Seconds(25)
      s.state.tags == @["a", "b"]
      s.state.token.reveal() == "supersecret99"
      s.state.rest.isNone()
      s.provenance["endpoint"] == krCli
      s.provenance["log-level"] == krEnv
      s.provenance["timeout"] == krEnv
      s.source("endpoint") == "cli (--endpoint)"
      s.source("log-level") == "env (SAMPLEAPP_LOG_LEVEL)"
      s.source("timeout") == "env (SAMPLE_LEGACY_TIMEOUT)"
      s.source("config-file") == "default"
      s.notices.len == 1
      s.notices[0].kind == KnobNoticeKind.nkUnknownEnv
      s.notices[0].key == "SAMPLEAPP_UNKNOWN_XYZ"
      "supersecret99" notin $s.state
      "supersecret99" notin $s.state.token
      "supersecret99" notin $loaded
      "supersecret99" notin s.explain()
      "<redacted>" in $s.state
      "<redacted>" in s.explain()

    # Wire -> named overlays API works directly on standalone `knobs`:
    let wire = SampleAppConf.parseCliOverlays(@["--endpoint=https://wire.org"], readEnv = false).get()
    check:
      wire.kind == KnobLoadKind.klLoaded
      wire.overlays.len == 1
      wire.overlays[0].rank == krCli
      wire.overlays[0].name == "cli"

    let missingReq = SampleAppConf.parse(@[], readEnv = false)
    check:
      missingReq.isErr()
      "missing required knob: 'endpoint'" in missingReq.error()

    let emptyReq = SampleAppConf.parse(@["--endpoint="], readEnv = false)
    check:
      emptyReq.isErr()
      "missing required knob: 'endpoint'" in emptyReq.error()

    let helpRes = SampleAppConf.parse(@["--help"], readEnv = false).get()
    check:
      helpRes.kind == KnobLoadKind.klHelp
      "Usage: sampleapp [OPTIONS]" in helpRes.text
      "SAMPLEAPP_* env vars > SAMPLE_LEGACY_* env vars" in helpRes.text
      "(required)" in helpRes.text
      "debug-flag" notin helpRes.text
      "-v, --version" in helpRes.text

  test "knobs check invariants enforce value constraints at runtime and CTFE":
    let okRes = CheckedCliConf.parse(
      @["--min-peers=4", "--max-peers=8", "--ratio=0.75"], readEnv = false
    )
    check okRes.isOk()
    check okRes.get().session.state.ratio == 0.75

    let badRange =
      CheckedCliConf.parse(@["--min-peers=20", "--max-peers=5"], readEnv = false)
    let badRatio = CheckedCliConf.parse(@["--ratio=1.5"], readEnv = false)
    check:
      badRange.isErr()
      "min-peers cannot exceed max-peers" in badRange.error()
      badRatio.isErr()
      "ratio must be in [0, 1]" in badRatio.error()

    check:
      not compiles(
        (
          block:
            static:
              doAssert checkCheckedCliConfInvariants(
                CheckedCliConf(minPeers: 20, maxPeers: 10)
              ).isOk()
        )
      )
      compiles(
        (
          block:
            static:
              doAssert checkCheckedCliConfInvariants(
                CheckedCliConf(minPeers: 5, maxPeers: 10)
              ).isOk()
        )
      )

    check:
      not compiles(
        (
          block:
            type BadObj = object
              minPeers {.knob("Min.").}: int = 20
              maxPeers {.knob("Max.").}: int = 10
            func checkBadObj(x: BadObj): Result[void, string] =
              if x.minPeers <= x.maxPeers: ok() else: err("min > max")
            const p = compilePanel(
              PanelSpec(precedence: @["cli", "default"]),
              [("b", "BadObj", schemaMetas(BadObj()))],
            )
            static:
              doAssert initSession(p, BadObj(), invariant = checkBadObj).isOk()
        )
      )
      compiles(
        (
          block:
            type GoodObj = object
              minPeers {.knob("Min.").}: int = 5
              maxPeers {.knob("Max.").}: int = 10
            func checkGoodObj(x: GoodObj): Result[void, string] =
              if x.minPeers <= x.maxPeers: ok() else: err("min > max")
            const p = compilePanel(
              PanelSpec(precedence: @["cli", "default"]),
              [("b", "GoodObj", schemaMetas(GoodObj()))],
            )
            static:
              doAssert initSession(p, GoodObj(), invariant = checkGoodObj).isOk()
        )
      )

  test "knobOptGroup is order-independent, skips disabled required, and emits nkGateIgnored notices":
    let onOrderA = SampleAppConf.parse(
      @["--endpoint=x", "--rest-port=9001", "--rest-api-key=k1", "--rest"],
      readEnv = false,
    )
    let onOrderB = SampleAppConf.parse(
      @["--endpoint=x", "--rest", "--rest-port=9001", "--rest-api-key=k1"],
      readEnv = false,
    )
    check:
      onOrderA.isOk()
      onOrderB.isOk()
      onOrderA.get().session.state.rest.isSome()
      onOrderA.get().session.state.rest.get().port == 9001'u16
      onOrderB.get().session.state.rest.isSome()
      onOrderB.get().session.state.rest.get().port == 9001'u16

    let missingChildReq =
      SampleAppConf.parse(@["--endpoint=x", "--rest"], readEnv = false)
    check missingChildReq.isErr() and "rest-api-key" in missingChildReq.error()

    let offValid =
      SampleAppConf.parse(@["--endpoint=x", "--rest-port=9002"], readEnv = false)
    let offInvalid =
      SampleAppConf.parse(@["--endpoint=x", "--rest-port=notanumber"], readEnv = false)
    check:
      offValid.isOk()
      offValid.get().session.state.rest.isNone()
      offValid.get().session.provenance["rest-port"] == krCli
      offValid.get().session.deferredVal("rest-port").isSome()
      "(deferred: gate off)" in offValid.get().session.explain()
      offValid.get().session.notices.len == 1
      offValid.get().session.notices[0].kind == KnobNoticeKind.nkGateIgnored
      offValid.get().session.notices[0].key == "rest-port"
      offValid.get().session.notices[0].detail == "rest"
      offInvalid.isErr()

  test "plain field names (incl. `version` outside CLI), renamed toml via, loadToml, diff, and Secret[T]":
    let plainMetas = schemaMetas(PlainFieldsConf())
    check plainMetas.len == 3

    let tmpToml = getTempDir() / "knobs_renamed_toml.toml"
    writeFile(tmpToml, "port = 4321\nrate = 0.875\n")
    defer:
      removeFile(tmpToml)
    let loaded = RenamedTomlConf.parse(@["--conf=" & tmpToml], readEnv = false).get()
    check:
      loaded.session.state.port == 4321'u16
      loaded.session.state.rate == 0.875

    let directToml = RenamedTomlConf().loadToml(tmpToml).get()
    check:
      directToml.port == 4321'u16
      directToml.rate == 0.875

    let base = DiffTestConf()
    var modA = base
    modA.optStr = Opt.some("")
    modA.opaque = OpaqueKey(bytes: @[byte('a')])
    let d = diff(base, modA)
    check:
      "opt-str" in d
      "opaque" in d

    var withSec = base
    withSec.secDist = secret(SecretDistinct("topsecret"))
    check:
      "sec-dist=<redacted>" in $withSec
      "sec-list=[]" in $withSec
      "topsecret" notin $withSec
    withSec.secList = secret(@["s1"])
    check:
      "sec-list=<redacted>" in $withSec
      "s1" notin $withSec

  test "optionTypeName normalizes primitives and Secret[T] defaults self-redact in --help":
    let metas = schemaMetas(SampleAppConf())
    var chainType, memberType: string
    for m in metas:
      if m.name == "chain-id":
        chainType = m.typeName
      elif m.name == "chain-member-idx":
        memberType = m.typeName
    check:
      chainType == "uint"
      memberType == "Opt[uint]"

    let defReqRes = DefaultRequiredConf.parse(@[], readEnv = false)
    check:
      defReqRes.isOk()
      defReqRes.get().session.state.endpoint == "https://default.example"
      "super_default_secret" notin DefaultRequiredConf.help()
      "[default: <redacted>]" in DefaultRequiredConf.help()
      "super_default_secret" notin $schemaMetas(DefaultRequiredConf())
