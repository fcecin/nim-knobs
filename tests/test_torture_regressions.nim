## Torture-gauntlet & convergence regression suite covering every confirmed P0/P1/P2
## defect plus architectural convergence invariants (single engine, wire->overlays, Secret[T]).

import std/[os, strutils, unittest]
when defined(posix):
  import std/posix
import knobs, knobs/net, knobs/scalars
import
  knobs/internal/
    [parsers, prover, reflect, surface, types, wire_cli, wire_json, wire_toml]

type
  HoleyCode = enum
    hcZero = 0
    hcFive = 5
    hcTen = 10

  TortureRestSub* = object
    port* {.knob("REST port.").}: uint16 = 8645'u16
    admin* {.knob("REST admin.").}: bool = false

knobs TortureRequiredCheckConf:
  token Secret[string], "Required secret token.", required
  check token.reveal().len >= 8:
    "token must be at least 8 chars"

surface TortureReqStandaloneCli(TortureRequiredCheckConf):
  prog "treq"
  speaks cli

panel RequiredCheckPanel(req: TortureRequiredCheckConf):
  precedence orgPolicy > cli > default

surface ReqCheckCli(RequiredCheckPanel):
  prog "reqcheck"
  speaks cli
  admits TortureRequiredCheckConf

type
  DistinctTag = distinct string
  DistinctEndpoint = object
    tag: DistinctTag

  FloatStruct = object
    val: float64
    label: string

  CaseObjKind = enum
    ckA
    ckB

  CaseObjWithDistinct = object
    case kind: CaseObjKind
    of ckA:
      tag: DistinctTag
    of ckB:
      num: int

knobs NestedBoolConf:
  nested Secret[Opt[Secret[bool]]], "Deeply nested bool."
  target bool, "Implied target."

panel NestedBoolPanel(nb: NestedBoolConf):
  precedence cli > default

  laws:
    nested ==> target

knobs PrependSymConf:
  tags seq[string], "Tags."
  tls bool, "TLS."
  admin bool, "Admin."
  items seq[string], "Items."

panel PrependSymPanel(ps: PrependSymConf):
  precedence orgPolicy > json > tenant > default

  laws:
    prepend {tags}
    tls ?> {admin, items}

surface SymJson(PrependSymPanel):
  speaks json
  admits tags
  removed legacyCamelKey:
    "legacyCamelKey was removed"
  forbids tls:
    "tls forbidden on SymJson"

knobs DottedProgConf:
  port uint16, "Listen port.", default = 8080'u16

surface DottedProgCli(DottedProgConf):
  prog "my.service.app"
  speaks cli

knobs TortureRenamedTomlConf:
  customCfg string, "Custom TOML path.", name = "conf"
  configFile string, "Unrelated config-file field."
  port uint16, "Port.", default = 8000'u16

knobs TortureWireConf:
  configFile string, "TOML file.", default = ""
  apiToken Secret[string], "API token.", abbr = "t", alias = "legacyToken"
  port uint32, "32-bit listen port.", default = 8080'u32
  ratio float32, "32-bit ratio.", default = 0.5'f32
  wideRatio float64, "64-bit ratio.", default = 0.5
  code HoleyCode, "Holey enum code.", default = hcZero
  timeout Seconds, "Timeout.", default = Seconds(10)
  bigNum uint64, "64-bit unsigned."
  offset int, "Signed offset."

surface TortureWireCli(TortureWireConf):
  prog "twire"
  speaks cli, env("TWIRE", "TWIRE_OLD"), toml(via = configFile)

knobs TortureConf:
  tls bool, "Enable TLS."
  admin bool, "Admin endpoint."
  relay bool, "Relay."
  entryNodes seq[string], "Entry nodes.", name = "entry-node"
  secretVal Secret[string], "Redacted secret.", default = secret("panel_default_secret")
  extraHidden string, "Non-admitted knob."
  optGroup rest,
    Opt[TortureRestSub],
    "rest",
    "rest",
    "REST.",
    default = Opt.some(TortureRestSub(port: 9999'u16))
  code HoleyCode, "Code.", default = hcZero
  timeout Seconds, "Timeout.", default = Seconds(5)
  flags seq[bool], "Bool flags."

panel TorturePanel(tb: TortureConf):
  precedence orgPolicy > cli > env > toml > json > tenant > default

  laws:
    tls ?> admin
    relay --> entryNodes

surface TortureCli(TorturePanel):
  prog "torturecli"
  speaks cli, env("TORTURE", "TORTURE_LEGACY")
  admits tls,
    admin, relay, entryNodes, secretVal, rest, restPort, restAdmin, code, timeout, flags
  removed old_legacy_key:
    "old_legacy_key was removed"
  defaults rest = false

surface EnvOnlySurf(TorturePanel):
  speaks env("ENVONLY")
  admits tls, admin, secretVal

surface TortureJson(TorturePanel):
  speaks json
  admits tls, admin, secretVal

knobs GateAuditConf:
  tls bool, "Enable TLS."
  gatedSecret Secret[string], "Gated secret."
  secFlag Secret[bool], "Secret boolean flag."
  optSecFlag Opt[Secret[bool]],
    "Optional secret boolean.", default = Opt.some(secret(false))
  otherVal string, "Other conflicting value."
  forbField string, "Forbidden aliased field.", alias = "forbidCamel"

panel GateAuditPanel(ga: GateAuditConf):
  precedence orgPolicy > cli > env > default

  laws:
    tls ?> gatedSecret
    secFlag >< otherVal do:
      "sec-flag conflicts with other-val"
    optSecFlag >< otherVal do:
      "opt-sec-flag conflicts with other-val"

surface GateAuditCli(GateAuditPanel):
  prog "gateaudit"
  speaks cli, env("GAUDIT")
  admits tls, gatedSecret, secFlag, optSecFlag, otherVal
  forbids forbField:
    "$key is forbidden on GateAuditCli"

type
  CaseInsensitiveLabel = object
    raw: string

  QuantizedFloat = distinct float64

func `==`(a, b: CaseInsensitiveLabel): bool =
  return a.raw.toLowerAscii() == b.raw.toLowerAscii()

func `$`(v: CaseInsensitiveLabel): string =
  return v.raw

func parseKnobScalar(
    T: type CaseInsensitiveLabel, s: KnobScalar
): Result[CaseInsensitiveLabel, string] =
  let txt = ?expectStringScalar(s)
  return ok(CaseInsensitiveLabel(raw: txt))

func `==`(a, b: QuantizedFloat): bool =
  return int(float64(a)) == int(float64(b))

func `$`(v: QuantizedFloat): string =
  return $float64(v)

func parseKnobScalar(
    T: type QuantizedFloat, s: KnobScalar
): Result[QuantizedFloat, string] =
  let f = ?parseKnobScalar(float64, s)
  return ok(QuantizedFloat(f))

knobs ComposedOptSeqConf:
  optSecSeq Opt[seq[Secret[string]]], "Optional seq of secrets."
  secOptSeq Secret[Opt[seq[string]]], "Secret optional seq."
  optSecList Opt[Secret[seq[string]]], "Optional secret seq."
  optSecOpt Opt[Secret[Opt[string]]], "Optional secret optional string."
  optPorts Opt[seq[int]], "Optional repeatable ports."
  label CaseInsensitiveLabel,
    "Case-insensitive object scalar.", default = CaseInsensitiveLabel(raw: "Alpha")
  qval QuantizedFloat, "Quantized distinct float.", default = QuantizedFloat(1.1)

panel ComposedOptSeqPanel(c: ComposedOptSeqConf):
  precedence orgPolicy > cli > default

  laws:
    prepend {optPorts}

surface ComposedOptSeqCli(ComposedOptSeqPanel):
  prog "compopt"
  speaks cli
  admits ComposedOptSeqConf

type
  DistinctSecToken = distinct Secret[string]
  SecretCredObj = object
    user*: string
    pass*: Secret[string]

  SecretCaseKind = enum
    sckNone
    sckTok

  SecretCaseObj = object
    case kind*: SecretCaseKind
    of sckNone:
      emptyVal*: int
    of sckTok:
      tok*: Secret[string]

  DistinctBoolFlag = distinct bool
  NanPoint = object
    x*: float64

  DistinctNanPoint = distinct NanPoint

func `==`(a, b: DistinctSecToken): bool {.borrow.}
func `$`(v: DistinctSecToken): string {.borrow.}
func toKnobScalar(v: DistinctSecToken): KnobScalar {.borrow.}

func parseKnobScalar(
    T: type DistinctSecToken, s: KnobScalar
): Result[DistinctSecToken, string] =
  let raw = ?expectStringScalar(s)
  if not raw.startsWith("ds_"):
    return err("must start with ds_: " & raw)
  return ok(DistinctSecToken(secret(raw)))

func `$`(v: SecretCredObj): string =
  return v.user & ":" & $v.pass

func toKnobScalar(v: SecretCredObj): KnobScalar =
  return knobStr(v.user & ":" & v.pass.reveal())

func parseKnobScalar(
    T: type SecretCredObj, s: KnobScalar
): Result[SecretCredObj, string] =
  let raw = ?expectStringScalar(s)
  let idx = raw.find(':')
  if idx <= 0:
    return err("bad cred format: " & raw)
  return ok(SecretCredObj(user: raw[0 ..< idx], pass: secret(raw[idx + 1 .. ^1])))

func toKnobScalar(v: SecretCaseObj): KnobScalar =
  case v.kind
  of sckNone:
    return knobStr("")
  of sckTok:
    return knobStr(v.tok.reveal())

func parseKnobScalar(
    T: type SecretCaseObj, s: KnobScalar
): Result[SecretCaseObj, string] =
  let raw = ?expectStringScalar(s)
  if raw.len == 0:
    return ok(SecretCaseObj(kind: sckNone))
  return ok(SecretCaseObj(kind: sckTok, tok: secret(raw)))

func `==`(a, b: DistinctBoolFlag): bool {.borrow.}
func toKnobScalar(v: DistinctBoolFlag): KnobScalar {.borrow.}
func `$`(v: DistinctBoolFlag): string =
  return $bool(v)

func parseKnobScalar(
    T: type DistinctBoolFlag, s: KnobScalar
): Result[DistinctBoolFlag, string] =
  return ok(DistinctBoolFlag(?parseKnobScalar(bool, s)))

func `==`(a, b: DistinctNanPoint): bool {.borrow.}

func parseKnobScalar(
    T: type DistinctNanPoint, s: KnobScalar
): Result[DistinctNanPoint, string] =
  let x = ?parseKnobScalar(float64, s)
  return ok(DistinctNanPoint(NanPoint(x: x)))

func toKnobScalar(v: DistinctNanPoint): KnobScalar =
  return knobFloat($NanPoint(v).x)

knobs DeepSecretWrapConf:
  gate bool, "Gate."
  dTok DistinctSecToken, "Distinct secret token."
  optDTok Opt[DistinctSecToken], "Optional distinct secret token."
  seqDTok seq[DistinctSecToken], "Seq of distinct secret tokens."
  cred SecretCredObj, "Object containing Secret."
  caseSec SecretCaseObj, "Case object containing Secret."
  dFlag DistinctBoolFlag, "Distinct bool flag."
  optDFlag Opt[DistinctBoolFlag], "Optional distinct bool flag."
  other string, "Other conflicting knob."
  dPt DistinctNanPoint, "Distinct NaN point."

panel DeepSecretWrapPanel(ds: DeepSecretWrapConf):
  precedence orgPolicy > cli > default

  laws:
    gate ?> {dTok, cred}
    dFlag >< other
    optDFlag >< other

type OctetQuad = array[4, uint8]

func toKnobScalar(v: OctetQuad): KnobScalar =
  return knobStr($v[0] & "." & $v[1] & "." & $v[2] & "." & $v[3])

func parseKnobScalar(T: type OctetQuad, s: KnobScalar): Result[OctetQuad, string] =
  let parts = (?expectStringScalar(s)).split('.')
  if parts.len != 4:
    return err("expected 4 dot-separated octets")
  var res: OctetQuad
  for i in 0 ..< 4:
    res[i] = ?parseKnobScalar(uint8, knobRaw(parts[i]))
  return ok(res)

knobs ArrayKnobConf:
  addr4 OctetQuad, "Fixed-size 4-byte scalar."
  addrList seq[OctetQuad], "List of fixed-size 4-byte scalars."
  rawBytes seq[uint8], "Sequence of bytes."

panel ArrayKnobPanel(ak: ArrayKnobConf):
  precedence orgPolicy > default

knobs SeqSecretConf:
  tokens seq[Secret[string]], "Secret tokens."
  pins seq[Secret[int]], "Secret numeric pins."
  optTokens Opt[seq[Secret[string]]], "Optional secret tokens."
  optPort Secret[Opt[uint16]], "Secret optional port."

# Wave 6 regression types for gate rank, `updatePriv`, optGroup defaults, and floats.
knobs SharedGateConf:
  p bool, "Shared gate."
  a bool, "Child A."
  b bool, "Child B."
  c bool, "Ungated bridge C."
  x bool, "External target X."

panel SharedGatePanel(g: SharedGateConf):
  precedence org > admin > ops > tenant > default

  laws:
    p ?> {a, b}
    a ==> b
    p ==> x

panel DiamondGatePanel(g: SharedGateConf):
  precedence org > admin > ops > tenant > default

  laws:
    p ?> {a, b}
    a ==> c
    c ==> b
    p ==> x

knobs ReqUintPrivConf:
  port uint16, "Required port.", required
  tls bool, "Enable TLS."
  tlsCert string, "Gated required cert.", required
  forbTok string, "Forbidden required token.", required
  priv limit, int, default = 10
  check limit >= 1:
    "limit must be >= 1"
  check port == 0'u16 or int(port) >= limit:
    "port must be >= limit"

panel ReqUintPrivPanel(r: ReqUintPrivConf):
  precedence cli > default

  laws:
    tls ?> tlsCert

surface ReqUintPrivCli(ReqUintPrivPanel):
  prog "requintpriv"
  speaks cli
  admits port, tls, tlsCert
  forbids forbTok:
    "forb-tok forbidden"

type OptZeroSub* = object
  port* {.knob("REST port.").}: uint16 = 8645'u16
  strict* {.knob("REST strict.").}: bool = true

knobs OptZeroConf:
  trig bool, "Reopen optGroup."
  optGroup rest,
    Opt[OptZeroSub], "rest", "rest", "REST.", default = Opt.some(OptZeroSub())

panel OptZeroPanel(o: OptZeroConf):
  precedence cli > preset > mode > default

  laws:
    trig ==> rest

surface OptZeroCli(OptZeroPanel):
  prog "optzero"
  speaks cli
  admits OptZeroConf
  defaults restPort = 0, restStrict = false

type
  DistRatio* = distinct float64
  CustomEndpoint* = object
    host*: string
    port*: uint16

  NonFinObj* = object
    raw*: float64

func toKnobScalar*(e: CustomEndpoint): KnobScalar =
  return knobStr(e.host & ":" & $e.port)

func toKnobScalar*(v: NonFinObj): KnobScalar =
  return knobFloat($v.raw)

type DistFloatSerConf* = object
  r* {.knob("Distinct ratio.").}: DistRatio
  rs* {.knob("Distinct ratio list.").}: seq[DistRatio]
  ep* {.knob("Custom object endpoint.").}: CustomEndpoint
  nf* {.knob("Non-finite custom object.").}: NonFinObj
  sec* {.knob("Secret distinct ratio.").}: Secret[DistRatio]

# Round 2 regression types for `updatePriv`, NaN `toKnobScalar`, and `Secret[seq]`.
knobs MissingReqPrivConf:
  apiKey string, "API key.", required
  priv poolSize, int, default = 4
  check poolSize > 0:
    "poolSize must be positive"

panel MissingReqPrivPanel(app: MissingReqPrivConf):
  precedence cli > default

type NonFloatNanDist* = distinct int

func toKnobScalar*(v: NonFloatNanDist): KnobScalar =
  if int(v) < 0:
    return knobFloat("nan")
  return knobFloat($int(v) & ".0")

knobs EmptySecSeqConf:
  secTags Secret[seq[string]], "Secret tag list."
  badDist NonFloatNanDist, "Distinct int emitting NaN float."
  badDistList seq[NonFloatNanDist], "List of distinct NaN floats."

proc mustSess[T](r: Result[KnobLoad[T], string]): KnobSession[T] =
  let loaded = r.valueOr:
    raiseAssert error
  doAssert loaded.kind == KnobLoadKind.klLoaded
  return loaded.session

suite "torture & architectural convergence regressions (P0/P1/P2 + single engine)":
  test "P0 float exponent wrap-around, INT64_MIN UB, float32 cast bounds, uint64, duration, holey enum":
    check:
      parseFloatValue[float64]("1e18446744073709551616").isErr()
      parseFloatValue[float64]("0.5e18446744073709551616").isErr()
      parseFloatValue[float64]("1e18446744073709551617").isErr()
      parseFloatValue[float64]("1e9223372036854775808").isErr()
      parseFloatValue[float64]("1e99999999999999999999999999").isErr()
      parseFloatValue[float32]("1e300").isErr()
      parseFloatValue[float32]("-1e300").isErr()
      parseFloatValue[float32]("1e39").isErr()
      parseFloatValue[float64]("1e-18446744073709551616").valueOr(1.0) == 0.0
      parseFloatValue[float64]("0e18446744073709551616").valueOr(1.0) == 0.0
      parseFloatValue[float64]("0." & repeat('0', 1000) & "5e1000").valueOr(0.0) == 0.5
      parseFloatValue[float64]("0." & repeat('0', 1000) & "5e1001").valueOr(0.0) == 5.0

    check:
      parseUnsignedValue[uint64]("18446744073709551615").valueOr(0'u64) == high(uint64)
      parseUnsignedValue[uint64]("18446744073709551616").isErr()
      parseUnsignedValue[uint64]("30000000000000000000").isErr()
      parseUnsignedValue[uint64]("100000000000000000000").isErr()
      parseUnsignedValue[uint64]("+42").valueOr(0'u64) == 42'u64
      parseSignedValue[int]("+42").valueOr(0) == 42

    check:
      parseDurationSeconds(knobRaw("10s")).valueOr(0'i64) == 10'i64
      parseDurationSeconds(knobRaw("10 s")).isErr()
      parseDurationSeconds(knobRaw("10\tS")).isErr()

    check:
      parseEnumIgnoreCase[HoleyCode]("hcFive").valueOr(hcZero) == hcFive
      parseEnumIgnoreCase[HoleyCode]("HCTEN").valueOr(hcZero) == hcTen
      parseEnumIgnoreCase[HoleyCode]("hcBad").isErr()

  test "P0 strict RFC 8259 JSON rejects surrogate smuggling, NUL truncation, comments, leading zeros, raw ctrls":
    let emojiRes = parseJsonFlatObject("""{"a": "\uD83D\uDE00"}""").valueOr:
      raiseAssert error
    require emojiRes.len == 1 and emojiRes[0].val.items.len == 1
    check:
      parseJsonFlatObject("""{"a": "hi\uD800,"b":1}""").isErr()
      parseJsonFlatObject("""{"a": "hi\u123,"b":1}""").isErr()
      parseJsonFlatObject("""{"name": "abc\uD800}""").isErr()
      parseJsonFlatObject("""{"a": "\udc00"}""").isErr()
      parseJsonFlatObject("""{"a": "\uD800\u0041"}""").isErr()
      emojiRes[0].val.items[0].raw == "\xF0\x9F\x98\x80"

    check:
      parseJsonFlatObject("{\"port\": 8080}\0{\"port\": 9999, garbage}").isErr()
      parseJsonFlatObject("""{"port": 010}""").isErr()
      parseJsonFlatObject("""{"port": -01}""").isErr()
      parseJsonFlatObject("""{"port": +10}""").isErr()
      parseJsonFlatObject("""{"port": .5}""").isErr()
      parseJsonFlatObject("""{"port": 1.}""").isErr()
      parseJsonFlatObject("""{"port": /* comment */ 10}""").isErr()
      parseJsonFlatObject("{\"port\": 10} // comment").isErr()
      parseJsonFlatObject("{\"a\": \"x\x01y\"}").isErr()
      parseJsonFlatObject("""{"a": "\x"}""").isErr()
      parseJsonFlatObject("""{"a": "\'"}""").isErr()
      parseJsonFlatObject("{\"a\": \"\xED\xA0\x80\"}").isErr()

    check:
      parseEnvSeq("""["a\uD800]""").isErr()
      parseEnvSeq("[\"a\"]\0]").isErr()
      parseEnvSeq("""["\udc00"]""").isErr()
      parseEnvSeq("""[010]""").isErr()
      parseEnvSeq("""[/* c */ 1]""").isErr()
      parseEnvSeq("[\"\xFF\xFE\"]").isErr()

  test "Secret[T] redacts everywhere and JSON/TOML syntax errors never echo keys":
    let loaded = loadTortureCli(@["--secret-val=topsecret_99"], readEnv = false).valueOr:
      raiseAssert error
    require loaded.kind == KnobLoadKind.klLoaded
    check:
      loaded.session.state.tb.secretVal.reveal() == "topsecret_99"
      "topsecret_99" notin $loaded
      "topsecret_99" notin $loaded.session
      "topsecret_99" notin $loaded.session.state
      "topsecret_99" notin $loaded.session.state.tb
      "topsecret_99" notin $loaded.session.state.tb.secretVal
      "topsecret_99" notin loaded.session.explain()
      "panel_default_secret" notin $TorturePanel.allMetas
      "panel_default_secret" notin helpTortureCli()

    let jsonErr1 = parseTortureJson("""{"secret-valSECRET99" "x"}""")
    let jsonErr2 = parseTortureJson("""{"secret-valSECRET99": [1,]}""")
    check:
      jsonErr1.isErr()
      "SECRET99" notin jsonErr1.errorOr("")
      jsonErr2.isErr()
      "SECRET99" notin jsonErr2.errorOr("")

    let tmpToml =
      getTempDir() / ("knobs_torture_sec_err_" & $getCurrentProcessId() & ".toml")
    writeFile(tmpToml, "api-tokenSECRET99 = invalid_bare_word\n")
    defer:
      removeFile(tmpToml)
    let tomlSets = buildFlagSets(schemaMetas(TortureWireConf()))
    let tomlErr = readTomlFileValues(
      tmpToml, tomlSets.knownFlags, tomlSets.repeatableFlags, tomlSets.aliasToFlag
    )
    check:
      tomlErr.isErr()
      "SECRET99" notin tomlErr.errorOr("")

  test "P1 bounded TOML reader rejects non-regular files and handles UTF-8 BOM + parseToml":
    let tomlSets = buildFlagSets(schemaMetas(TortureWireConf()))
    when defined(posix):
      let devZero = readTomlFileValues(
        "/dev/zero", tomlSets.knownFlags, tomlSets.repeatableFlags, tomlSets.aliasToFlag
      )
      check:
        devZero.isErr()
        "regular file" in devZero.errorOr("")
      let fifoPath =
        getTempDir() / ("knobs_torture_test_" & $getCurrentProcessId() & ".fifo")
      discard unlink(fifoPath.cstring)
      require mkfifo(fifoPath.cstring, 0o600) == 0
      defer:
        discard unlink(fifoPath.cstring)
      let fifoErr = readTomlFileValues(
        fifoPath, tomlSets.knownFlags, tomlSets.repeatableFlags, tomlSets.aliasToFlag
      )
      check:
        fifoErr.isErr()
        "regular file" in fifoErr.errorOr("")
      let dirErr = readTomlFileValues(
        getTempDir(),
        tomlSets.knownFlags,
        tomlSets.repeatableFlags,
        tomlSets.aliasToFlag,
      )
      check:
        dirErr.isErr()
        "regular file" in dirErr.errorOr("")

    let parsed = TortureWireConf.parseToml("\xEF\xBB\xBFport = 9191\noffset = +7\n").valueOr:
      raiseAssert error
    check:
      parsed.port == 9191'u32
      parsed.offset == 7

    check:
      TortureRenamedTomlConf
        .parseToml("conf = \"other.toml\"\n", tomlFlag = "conf")
        .isErr()
      TortureRenamedTomlConf
        .parseToml("config-file = \"allowed\"\nport = 7777\n", tomlFlag = "conf")
        .isOk()

  test "P1 multi-prefix nkUnknownKey, env alias, APP_CONFIG_FILE='', env-only surface, removed underscore":
    block:
      putEnv("TWIRE_OLD_TYPO_XYZ", "1")
      putEnv("TWIRE_LEGACY_TOKEN", "alias_tok_val")
      defer:
        delEnv("TWIRE_OLD_TYPO_XYZ")
        delEnv("TWIRE_LEGACY_TOKEN")
      let res = mustSess(loadTortureWireCli(@[], readEnv = true))
      require res.notices.len == 1
      check:
        res.notices[0].kind == KnobNoticeKind.nkUnknownKey
        res.notices[0].key == "TWIRE_OLD_TYPO_XYZ"
        res.state.apiToken.reveal() == "alias_tok_val"

    block:
      putEnv("ENVONLY_TLS", "true")
      defer:
        delEnv("ENVONLY_TLS")
      let envOnly = mustSess(loadEnvOnlySurf(args = @[], readEnv = true))
      check envOnly.state.tb.tls

    let defToml =
      getTempDir() / ("knobs_torture_def_" & $getCurrentProcessId() & ".toml")
    writeFile(defToml, "port = 9999\n")
    defer:
      removeFile(defToml)
    var metas = schemaMetas(TortureWireConf())
    for i in 0 ..< metas.len:
      if metas[i].name == "config-file":
        metas[i].defaultValue = defToml
    block:
      putEnv("TWIRE_CONFIG_FILE", "")
      defer:
        delEnv("TWIRE_CONFIG_FILE")
      let cleared = parseCliWireOverlays(
        metas, "twire", "", @["TWIRE"], args = @[], readEnv = true, supportToml = true
      ).valueOr:
        raiseAssert error
      var hasTomlOverlay = false
      var envClearedConfigFile = false
      for ov in cleared.overlays:
        if string(ov.rank) == "toml":
          hasTomlOverlay = true
        if string(ov.rank) == "env":
          for e in ov.entries:
            if e.key == "config-file" and e.val.items.len == 1 and
                e.val.items[0].raw == "":
              envClearedConfigFile = true
      check not hasTomlOverlay and envClearedConfigFile

    block:
      putEnv("TORTURE_OLD_LEGACY_KEY", "x")
      defer:
        delEnv("TORTURE_OLD_LEGACY_KEY")
      let remErr = loadTortureCli(@[], readEnv = true)
      check:
        remErr.isErr()
        "old_legacy_key was removed" in remErr.errorOr("")

  test "P1/P2 standalone required+check, dotted prog, empty seq -->, mandatory false behind closed gate, optGroup defaults, wire->overlays reload, retract/diff/outranks":
    check:
      loadTortureReqStandaloneCli(@["--token=short"], readEnv = false).isErr()
      loadTortureReqStandaloneCli(@["--token=longenough123"], readEnv = false).isOk()

    let dotted = mustSess(loadDottedProgCli(@["--port=9000"], readEnv = false))
    check dotted.state.port == 9000'u16

    check loadTortureCli(@["--relay", "--entry-node="], readEnv = false).isErr()
    check loadTortureCli(@["--relay", "--entry-node=enr:ok"], readEnv = false).isOk()

    var s = initTorturePanelSession()
    let lockOff = KnobOverlay(
      rank: TorturePanel.rank("orgPolicy"),
      name: "no-admin",
      entries:
        @[knobEntry("admin", false, mandatory = true, mandatoryMsg = "admin forbidden")],
    )
    check s.apply(lockOff).isOk()
    check not s.state.tb.tls and not s.state.tb.admin
    check s
      .apply(
        KnobOverlay(
          rank: TorturePanel.rank("tenant"),
          name: "enable-tls",
          entries: @[knobEntry("tls", true), knobEntry("admin", true)],
        )
      )
      .isOk()
    check s.state.tb.tls and not s.state.tb.admin
    let tryAdmin = s.apply(
      KnobOverlay(
        rank: TorturePanel.rank("orgPolicy"),
        name: "enable-admin",
        entries: @[knobEntry("admin", true)],
      )
    )
    check:
      tryAdmin.isErr()
      tryAdmin.errorOr("") == "admin forbidden"

    let restReopened = mustSess(loadTortureCli(@["--rest"], readEnv = false))
    require restReopened.state.tb.rest.isSome()
    check restReopened.state.tb.rest.get().port == 9999'u16

    var surfSess = mustSess(loadTortureCli(@[], readEnv = false))
    check surfSess
      .apply(
        KnobOverlay(
          rank: TorturePanel.rank("orgPolicy"),
          name: "extra",
          entries: @[knobEntry("extra-hidden", "visible-now")],
        )
      )
      .isOk()
    check "extra-hidden=visible-now" in surfSess.explain()

    var wireSess = initTorturePanelSession()
    let jsonOv1 = parseTortureJsonOverlay("""{"tls": true, "admin": true}""").valueOr:
      raiseAssert error
    check:
      jsonOv1.rank == krJson
      jsonOv1.name == "json"
      wireSess.apply(jsonOv1).isOk()
      wireSess.state.tb.tls and wireSess.state.tb.admin
    let jsonOv2 = parseTortureJsonOverlay("""{"tls": true}""").valueOr:
      raiseAssert error
    check:
      wireSess.apply(jsonOv2).isOk()
      wireSess.state.tb.tls and not wireSess.state.tb.admin
      wireSess.overlays.len == 1
    check wireSess.retract(krJson, "json").isOk()
    check not wireSess.state.tb.tls and wireSess.overlays.len == 0

    check:
      outranks(
        TorturePanel.precedence,
        TorturePanel.rank("orgPolicy"),
        TorturePanel.rank("tenant"),
      )
      not outranks(
        TorturePanel.precedence,
        TorturePanel.rank("tenant"),
        TorturePanel.rank("orgPolicy"),
      )

    var s2 = initTorturePanelSession()
    let typedOv = KnobOverlay(
      rank: TorturePanel.rank("orgPolicy"),
      name: "typed-vals",
      entries: @[
        knobEntry("code", hcTen),
        knobEntry("timeout", Seconds(42)),
        knobEntry("flags", [true, false, true]),
      ],
    )
    check s2.apply(typedOv).isOk()
    check:
      s2.state.tb.code == hcTen
      s2.state.tb.timeout == Seconds(42)
      s2.state.tb.flags == @[true, false, true]
      s2.overlays.len == 1
      "code" in diff(TorturePanelState(), s2.state)
      "timeout" in diff(TorturePanelState(), s2.state)

    proc rejectHighTimeout(st: TorturePanelState): Result[void, string] {.raises: [].} =
      if st.tb.timeout > Seconds(30):
        return err("timeout too large")
      ok()

    check s2
      .apply(
        KnobOverlay(
          rank: TorturePanel.rank("tenant"), entries: @[knobEntry("tls", true)]
        ),
        invariant = rejectHighTimeout,
      )
      .isErr()

    check s2.retract(TorturePanel.rank("orgPolicy"), "typed-vals").isOk()
    check:
      s2.overlays.len == 0
      s2.state.tb.code == hcZero
      s2.state.tb.timeout == Seconds(5)
      s2.retract(TorturePanel.rank("orgPolicy"), "").isErr()

    const DupTypeGroups = [
      (
        "slotA",
        "SharedCfg",
        @[KnobMeta(name: "alpha", desc: "A.", typeName: "bool", isBool: true)],
      ),
      (
        "slotB",
        "SharedCfg",
        @[KnobMeta(name: "beta", desc: "B.", typeName: "bool", isBool: true)],
      ),
    ]
    const DupTypePanel =
      compilePanel(PanelSpec(precedence: @["cli", "default"]), DupTypeGroups)
    check DupTypePanel.precedence.len == 2
    check not compiles(
      (
        block:
          const BadAmb {.used.} = compileSurface(
            DupTypePanel,
            SurfaceSpec(
              name: "Bad",
              speaks: @["cli"],
              admits: @["alpha", "beta"],
              hiddens: @["SharedCfg"],
            ),
          )
      )
    )
    check compiles(
      (
        block:
          const GoodAmb {.used.} = compileSurface(
            DupTypePanel,
            SurfaceSpec(
              name: "Good",
              speaks: @["cli"],
              admits: @["alpha", "beta"],
              hiddens: @["slotA"],
            ),
          )
      )
    )

  test "P1 JSON O(U) unknown-key scaling (5,000 distinct unknown keys completes quickly)":
    var parts = newSeqOfCap[string](5000)
    for i in 0 ..< 5000:
      parts.add("\"unk_" & $i & "\": 1")
    let payload = "{" & parts.join(",") & "}"
    let res = parseTortureJson(payload)
    check:
      res.isErr()
      "unknown config fields:" in res.errorOr("")

  test "Final cold-gate fixes: RFC 3629 UTF-8, TOML array cap, glued short-opt, deferredVal secret, Secret[bool], alias collisions":
    for badUtf8 in [
      "\xE0\x80\xAF", "\xC0\xAF", "\xF0\x80\x80\xAF", "\xF4\x90\x80\x80", "\xED\xA0\x80"
    ]:
      check not isValidUtf8Strict(badUtf8)
      check parseJsonFlatObject("{\"s\":\"" & badUtf8 & "\"}").isErr()
      check parseTomlFlat("s = \"" & badUtf8 & "\"\n").isErr()
    check isValidUtf8Strict("ok \xC3\xA9 \xE2\x82\xAC \xF0\x9F\x98\x80")

    check parseTomlFlat("a = [1, 2, 3]\n", maxArrayItems = 2).isErr()
    check parseTomlFlat("a = [1, 2]\n", maxArrayItems = 2).isOk()

    let gluedShort = loadTortureWireCli(@["-tSUPERSECRET999"], readEnv = false)
    check:
      gluedShort.isErr()
      "SUPERSECRET999" notin gluedShort.errorOr("")
      "-t" in gluedShort.errorOr("")
    let gluedUnkShort = loadTortureWireCli(@["-zSUPERSECRET999"], readEnv = false)
    check:
      gluedUnkShort.isErr()
      "SUPERSECRET999" notin gluedUnkShort.errorOr("")

    var gs = initGateAuditPanelSession()
    check gs
      .apply(
        KnobOverlay(
          rank: GateAuditPanel.rank("orgPolicy"),
          entries: @[knobEntry("gated-secret", "top_secret_deferred_42")],
        )
      )
      .isOk()
    let dv = gs.deferredVal("gated-secret")
    require dv.isSome()
    require dv.get().items.len == 1
    check:
      "top_secret_deferred_42" notin $dv.get()
      dv.get().items[0].raw == "<redacted>"
    check gs
      .apply(
        KnobOverlay(
          rank: GateAuditPanel.rank("cli"), entries: @[knobEntry("tls", true)]
        )
      )
      .isOk()
    check gs.state.ga.gatedSecret.reveal() == "top_secret_deferred_42"

    var sb = initGateAuditPanelSession()
    check sb
      .apply(
        KnobOverlay(
          rank: GateAuditPanel.rank("cli"),
          entries: @[knobEntry("sec-flag", false), knobEntry("other-val", "active")],
        )
      )
      .isOk()
    check sb
      .apply(
        KnobOverlay(
          rank: GateAuditPanel.rank("orgPolicy"),
          entries: @[knobEntry("sec-flag", true)],
        )
      )
      .isErr()

    block:
      putEnv("GAUDIT_FORBID_CAMEL", "x")
      defer:
        delEnv("GAUDIT_FORBID_CAMEL")
      let forbEnv = loadGateAuditCli(@[], readEnv = true)
      check:
        forbEnv.isErr()
        "is forbidden on GateAuditCli" in forbEnv.errorOr("")

    # Alias `foo_bar` collides with valid kebab rename `foo-bar` in env keys.
    check:
      compiles(
        (
          block:
            const EnvCollGroups = [
              (
                "g",
                "G",
                @[
                  KnobMeta(
                    name: "orig", alias: "foo_bar", desc: "A.", typeName: "string"
                  ),
                  KnobMeta(name: "other", desc: "B.", typeName: "string"),
                ],
              )
            ]
            const P =
              compilePanel(PanelSpec(precedence: @["env", "default"]), EnvCollGroups)
            const S {.used.} = compileSurface(
              P,
              SurfaceSpec(
                name: "OkEnv",
                speaks: @["env"],
                envPrefixes: @["APP"],
                admits: @["orig", "other"],
                renames: @[("other", "other-key")],
              ),
            )
        )
      )
      not compiles(
        (
          block:
            const EnvCollGroups = [
              (
                "g",
                "G",
                @[
                  KnobMeta(
                    name: "orig", alias: "foo_bar", desc: "A.", typeName: "string"
                  ),
                  KnobMeta(name: "other", desc: "B.", typeName: "string"),
                ],
              )
            ]
            const P =
              compilePanel(PanelSpec(precedence: @["env", "default"]), EnvCollGroups)
            const S {.used.} = compileSurface(
              P,
              SurfaceSpec(
                name: "BadEnv",
                speaks: @["env"],
                envPrefixes: @["APP"],
                admits: @["orig", "other"],
                renames: @[("other", "foo-bar")],
              ),
            )
        )
      )

    check:
      compiles(
        (
          block:
            const groups = [
              (
                "g",
                "G",
                @[
                  KnobMeta(
                    name: "new-key", alias: "old_key", desc: "N.", typeName: "string"
                  )
                ],
              )
            ]
            const P = compilePanel(PanelSpec(precedence: @["cli", "default"]), groups)
            const _ = compileSurface(
              P,
              SurfaceSpec(
                name: "OkRem",
                speaks: @["cli"],
                admits: @["new-key"],
                removed: @[KnobKeyMsgRule(key: "retired-key", msg: "gone")],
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
                @[
                  KnobMeta(
                    name: "new-key", alias: "old_key", desc: "N.", typeName: "string"
                  )
                ],
              )
            ]
            const P = compilePanel(PanelSpec(precedence: @["cli", "default"]), groups)
            const _ = compileSurface(
              P,
              SurfaceSpec(
                name: "BadRem",
                speaks: @["cli"],
                admits: @["new-key"],
                removed: @[KnobKeyMsgRule(key: "old_key", msg: "gone")],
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
                @[
                  KnobMeta(
                    name: "new-key", alias: "oldKey", desc: "N.", typeName: "string"
                  )
                ],
              )
            ]
            const P = compilePanel(PanelSpec(precedence: @["cli", "default"]), groups)
            const _ = compileSurface(
              P,
              SurfaceSpec(
                name: "BadRemCamel",
                speaks: @["cli"],
                admits: @["new-key"],
                removed: @[KnobKeyMsgRule(key: "old-key", msg: "gone")],
              ),
            )
        )
      )

    var optSb = initGateAuditPanelSession()
    check optSb
      .apply(
        KnobOverlay(
          rank: GateAuditPanel.rank("cli"), entries: @[knobEntry("other-val", "ok")]
        )
      )
      .isOk()
    check optSb
      .apply(
        KnobOverlay(
          rank: GateAuditPanel.rank("orgPolicy"),
          entries: @[knobEntry("opt-sec-flag", true)],
        )
      )
      .isErr()

    check:
      not compiles(
        (
          block:
            type SecGateObj = object
              sec {.knob("Secret gate.").}: Secret[bool] = secret(true)
              child {.knob("Required child.", required = true).}: string
              other {.knob("Other.").}: bool

            const P = compilePanel(
              PanelSpec(precedence: @["cli", "default"], gates: @[("sec", "child")]),
              [("g", "SecGateObj", schemaMetas(SecGateObj()))],
            )
            const S {.used.} = compileSurface(
              P, SurfaceSpec(name: "BadSecGate", speaks: @["cli"], admits: @["other"])
            )
        )
      )
      compiles(
        (
          block:
            type SecGateObj = object
              sec {.knob("Secret gate.").}: Secret[bool] = secret(true)
              child {.knob("Required child.", required = true).}: string
              other {.knob("Other.").}: bool

            const P = compilePanel(
              PanelSpec(precedence: @["cli", "default"], gates: @[("sec", "child")]),
              [("g", "SecGateObj", schemaMetas(SecGateObj()))],
            )
            const S {.used.} = compileSurface(
              P,
              SurfaceSpec(
                name: "OkSecGate", speaks: @["cli"], admits: @["sec", "child", "other"]
              ),
            )
        )
      )
      not compiles(
        (
          block:
            type SecImpObj = object
              sec {.knob("Secret implies src.").}: Secret[bool] = secret(true)
              target {.knob("Implied target.").}: bool

            const P = compilePanel(
              PanelSpec(precedence: @["cli", "default"], implies: @[("sec", "target")]),
              [("g", "SecImpObj", schemaMetas(SecImpObj()))],
            )
            const S {.used.} = compileSurface(
              P, SurfaceSpec(name: "BadSecImp", speaks: @["cli"], admits: @["target"])
            )
        )
      )
      compiles(
        (
          block:
            type SecImpObj = object
              sec {.knob("Secret implies src.").}: Secret[bool] = secret(true)
              target {.knob("Implied target.").}: bool

            const P = compilePanel(
              PanelSpec(precedence: @["cli", "default"], implies: @[("sec", "target")]),
              [("g", "SecImpObj", schemaMetas(SecImpObj()))],
            )
            const S {.used.} = compileSurface(
              P,
              SurfaceSpec(
                name: "OkSecImp", speaks: @["cli"], admits: @["sec", "target"]
              ),
            )
        )
      )

  test "Wave 1 soundness: overlays redaction, distinct Secret, required+check panel, exact prepend, JSON, float, env, diffOverlay, NaN struct diff":
    let secSess =
      mustSess(loadTortureCli(@["--secret-val=overlay_secret_99"], readEnv = false))
    require secSess.overlays.len == 1 and secSess.overlays[0].entries.len == 1 and
      secSess.overlays[0].entries[0].val.items.len == 1
    check:
      secSess.overlays[0].entries[0].val.items[0].raw == "<redacted>"
      "overlay_secret_99" notin $secSess.overlays[0].entries[0].val.items[0].raw

    let emptyDist = Secret[DistinctTag]()
    let setDist = secret(DistinctTag("secret_tag"))
    check:
      $emptyDist == ""
      $setDist == "<redacted>"
      "secret_tag" notin $setDist

    var reqSess = initRequiredCheckPanelSession()
    check reqSess
      .apply(KnobOverlay(rank: RequiredCheckPanel.rank("cli"), entries: @[]))
      .isErr()
    check reqSess
      .apply(
        KnobOverlay(
          rank: RequiredCheckPanel.rank("cli"), entries: @[knobEntry("token", "short")]
        )
      )
      .isErr()
    check reqSess
      .apply(
        KnobOverlay(
          rank: RequiredCheckPanel.rank("cli"),
          entries: @[knobEntry("token", "long_enough_token")],
        )
      )
      .isOk()
    check loadReqCheckCli(@["--token=long_enough_token"], readEnv = false).isOk()
    check loadReqCheckCli(@["--token=short"], readEnv = false).isErr()

    var psSess = initPrependSymPanelSession()
    let orgMand1 = KnobOverlay(
      rank: PrependSymPanel.rank("orgPolicy"),
      name: "p1",
      entries: @[knobEntry("tags", @["a"], mandatory = true)],
    )
    let orgMandDiff = KnobOverlay(
      rank: PrependSymPanel.rank("orgPolicy"),
      name: "p3",
      entries: @[knobEntry("tags", @["b"], mandatory = true)],
    )
    let tenEmpty = KnobOverlay(
      rank: PrependSymPanel.rank("tenant"),
      name: "t0",
      entries: @[knobEntry("tags", newSeq[string]())],
    )
    let tenExtend = KnobOverlay(
      rank: PrependSymPanel.rank("tenant"),
      name: "t2",
      entries: @[knobEntry("tags", @["b"])],
    )
    check psSess.apply([orgMand1, tenEmpty]).isOk()
    check psSess.state.ps.tags == @["a"]
    check psSess.apply(orgMandDiff).isErr()
    check psSess.apply(tenExtend).isErr()

    check:
      "legacyCamelKey was removed" in
        parseSymJson("""{"legacyCamelKey": 1}""").errorOr("")
      "legacyCamelKey was removed" in
        parseSymJson("""{"legacyCamelKey": null}""").errorOr("")
      "legacyCamelKey was removed" in
        parseSymJson("""{"legacy-camel-key": null}""").errorOr("")
      parseSymJson("""{"tls": null, "TLS": null}""").isErr()

    let tmpToml =
      getTempDir() / ("knobs_multiprefix_fallback_" & $getCurrentProcessId() & ".toml")
    writeFile(tmpToml, "port = 7654\n")
    block:
      putEnv("TWIRE_OLD_CONFIG_FILE", tmpToml)
      putEnv("TWIRE_CONFIG_FILE", "")
      defer:
        delEnv("TWIRE_OLD_CONFIG_FILE")
        delEnv("TWIRE_CONFIG_FILE")
        removeFile(tmpToml)
      let clearedMulti = mustSess(loadTortureWireCli(@[], readEnv = true))
      check:
        clearedMulti.state.port == 8080'u32
        clearedMulti.state.configFile == ""

    check:
      parseEnvSeq("""["http://a", "http://b"""").isErr()
      parseEnvSeq("""[1, 2""").isErr()
      parseEnvSeq("""[true""").isErr()
      parseEnvSeq("[::1]:8080 [2001:db8::1]:9000").valueOr(KnobVal()).items.len == 2

    check:
      parseFloatValue[float64]("5" & repeat('0', 2_000_000) & "e-1000000").isErr()
      parseFloatValue[float64]("0." & repeat('0', 2_000_000) & "5e1000001").valueOr(1.0) ==
        0.0
      parseBaseUInt64("10", 0'u64).isErr()
      parseBaseUInt64("10", 1'u64).isErr()
      parseBaseUInt64("10", 17'u64).isErr()

    let badOver = """{"a": [{}, 1, 2, 3, 4, 5]}"""
    check parseJsonFlatObject(badOver, maxTotalItems = 3).isErr()
    let cumOver = """{"a": [1, 2], "b": [3, 4]}"""
    check parseJsonFlatObject(cumOver, maxTotalItems = 3).isErr()
    check parseJsonFlatObject(cumOver, maxTotalItems = 4).isOk()

    var cur = PrependSymPanelState()
    cur.ps.tags = @["x", "y"]
    cur.ps.tls = true
    let diffOv =
      diffOverlay(PrependSymPanel.rank("orgPolicy"), cur, PrependSymPanelState())
    check diffOv.entries.len == 2

    var noopSess = initPrependSymPanelSession()
    check noopSess
      .apply(
        KnobOverlay(
          rank: PrependSymPanel.rank("orgPolicy"),
          entries: @[knobEntry("admin", false), knobEntry("items", newSeq[string]())],
        )
      )
      .isOk()
    check noopSess.notices.len == 0

    let kebabAlias =
      mustSess(loadTortureWireCli(@["--legacy-token=tok123"], readEnv = false))
    check kebabAlias.state.apiToken.reveal() == "tok123"

    var nbSess = initNestedBoolPanelSession()
    check nbSess
      .apply(
        KnobOverlay(
          rank: NestedBoolPanel.rank("cli"), entries: @[knobEntry("nested", true)]
        )
      )
      .isOk()
    check nbSess.state.nb.target

    # Probe 11: `fieldsDiffer` handles `NaN == NaN` inside structs!
    check not fieldsDiffer(
      FloatStruct(val: NaN, label: "x"), FloatStruct(val: NaN, label: "x")
    )
    check fieldsDiffer(
      FloatStruct(val: NaN, label: "x"), FloatStruct(val: 1.0, label: "x")
    )

    check fieldsDiffer(
      DistinctEndpoint(tag: DistinctTag("a")), DistinctEndpoint(tag: DistinctTag("b"))
    )
    check not fieldsDiffer(
      DistinctEndpoint(tag: DistinctTag("a")), DistinctEndpoint(tag: DistinctTag("a"))
    )
    check not fieldsDiffer(
      CaseObjWithDistinct(kind: ckB, num: 1), CaseObjWithDistinct(kind: ckB, num: 1)
    )
    check fieldsDiffer(
      CaseObjWithDistinct(kind: ckB, num: 1), CaseObjWithDistinct(kind: ckB, num: 2)
    )
    check fieldsDiffer(
      CaseObjWithDistinct(kind: ckA, tag: DistinctTag("a")),
      CaseObjWithDistinct(kind: ckB, num: 1),
    )
    check fieldsDiffer(
      CaseObjWithDistinct(kind: ckA, tag: DistinctTag("a")),
      CaseObjWithDistinct(kind: ckA, tag: DistinctTag("b")),
    )
    check not fieldsDiffer(
      CaseObjWithDistinct(kind: ckA, tag: DistinctTag("a")),
      CaseObjWithDistinct(kind: ckA, tag: DistinctTag("a")),
    )
    check fieldsDiffer([DistinctTag("a")], [DistinctTag("b")])
    check not fieldsDiffer([DistinctTag("a")], [DistinctTag("a")])

  test "Round 2 regressions: gcsafe updatePriv, Secret == / $ mixin, float 494-byte cliff, forbids/alias collisions, TOML total cap, IPv6 env, mandatory prepend":
    proc bumpPrivGcSafe(
        s: var KnobSession[PrependSymPanelState]
    ) {.gcsafe, raises: [].} =
      discard s.updatePriv(
        proc(st: var PrependSymPanelState) {.gcsafe, raises: [].} =
          discard
      )

    var gcSess = initPrependSymPanelSession()
    bumpPrivGcSafe(gcSess)

    check:
      secret(Seconds(10)) == secret(Seconds(10))
      secret(Seconds(10)) != secret(Seconds(20))
      secret(Port(443)) == secret(Port(443))
      optionDefaultStr(Seconds(12)) == "12s"
      optionDefaultStr(parseIpAddress("127.0.0.1")) == "127.0.0.1"

    check:
      parseFloatValue[float64]("1." & repeat('0', 495)).valueOr(0.0) == 1.0
      parseFloatValue[float64]("1." & repeat('0', 1000)).valueOr(0.0) == 1.0
      parseFloatValue[float64]("0." & repeat('0', 500) & "5e500").valueOr(0.0) == 0.5
      parseFloatValue[float64]("5" & repeat('0', 500) & "e-500").valueOr(0.0) == 5.0
      parseFloatValue[float64]("1." & repeat('1', 500)).valueOr(0.0) ==
        1.1111111111111112
      parseFloatValue[float64](
        "0." & repeat('0', 1000) & "1" & repeat('0', 767) & "e1000"
      )
        .valueOr(0.0) == 0.1

    let tomlCum = "a = [1, 2]\nb = [3, 4]\n"
    check:
      parseTomlFlat(tomlCum, maxTotalItems = 3).isErr()
      parseTomlFlat(tomlCum, maxTotalItems = 4).isOk()

    check:
      parseEnvSeq("[::1]:8080 [2001:db8::1]").valueOr(KnobVal()).items.len == 2
      parseEnvSeq("[::1] [::2]").valueOr(KnobVal()).items.len == 2
      parseEnvSeq("[fe80::1%eth0]:8080").valueOr(KnobVal()).items.len == 1
      parseEnvSeq("[{a:b}]:1").isErr()
      parseEnvSeq("[foo:bar]:baz").isErr()

    let pMand = KnobOverlay(
      rank: PrependSymPanel.rank("orgPolicy"),
      name: "m",
      entries: @[knobEntry("tags", @["a"], mandatory = true)],
    )
    let sameEmpty = KnobOverlay(
      rank: PrependSymPanel.rank("orgPolicy"),
      name: "e",
      entries: @[knobEntry("tags", newSeq[string](), mandatory = false)],
    )
    var sEm1 = initPrependSymPanelSession()
    var sEm2 = initPrependSymPanelSession()
    check:
      sEm1.apply([pMand, sameEmpty]).isOk()
      sEm2.apply([sameEmpty, pMand]).isOk()
      sEm1.state.ps.tags == @["a"]
      sEm2.state.ps.tags == @["a"]

    let highEmpty = KnobOverlay(
      rank: PrependSymPanel.rank("orgPolicy"),
      name: "empty",
      entries: @[knobEntry("tags", newSeq[string](), mandatory = false)],
    )
    let lowMand = KnobOverlay(
      rank: PrependSymPanel.rank("tenant"),
      name: "lowm",
      entries: @[knobEntry("tags", @["a"], mandatory = true)],
    )
    var sEmptyHigh = initPrependSymPanelSession()
    check sEmptyHigh.apply([highEmpty, lowMand]).isOk()
    check sEmptyHigh.state.ps.tags == @["a"]

    let nmA = KnobOverlay(
      rank: PrependSymPanel.rank("orgPolicy"),
      name: "nma",
      entries: @[knobEntry("tags", @["a"], mandatory = false)],
    )
    let nmB = KnobOverlay(
      rank: PrependSymPanel.rank("orgPolicy"),
      name: "nmb",
      entries: @[knobEntry("tags", @["b"], mandatory = false)],
    )
    let mAB = KnobOverlay(
      rank: PrependSymPanel.rank("orgPolicy"),
      name: "mab",
      entries: @[knobEntry("tags", @["a", "b"], mandatory = true)],
    )
    var sSplit1 = initPrependSymPanelSession()
    var sSplit2 = initPrependSymPanelSession()
    check:
      sSplit1.apply([nmA, nmB, mAB]).isErr()
      sSplit2.apply([mAB, nmA, nmB]).isErr()

    check:
      not compiles(
        (
          block:
            const _ = compilePanel(
              PanelSpec(precedence: @["cli", "default"]),
              [
                (
                  "b",
                  "B",
                  @[
                    KnobMeta(
                      name: "api-token",
                      alias: "legacyToken",
                      desc: "A.",
                      typeName: "string",
                    ),
                    KnobMeta(name: "legacy-token", desc: "B.", typeName: "string"),
                  ],
                )
              ],
            )
        )
      )
      compiles(
        (
          block:
            const _ = compilePanel(
              PanelSpec(precedence: @["cli", "default"]),
              [
                (
                  "b",
                  "B",
                  @[
                    KnobMeta(
                      name: "api-token",
                      alias: "oldToken",
                      desc: "A.",
                      typeName: "string",
                    ),
                    KnobMeta(name: "legacy-token", desc: "B.", typeName: "string"),
                  ],
                )
              ],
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
                  KnobMeta(name: "foo-bar", desc: "A.", typeName: "string"),
                  KnobMeta(name: "foobar", desc: "B.", typeName: "string"),
                ],
              )
            ]
            const p = compilePanel(PanelSpec(precedence: @["json", "default"]), groups)
            const _ = compileSurface(
              p,
              SurfaceSpec(
                name: "S",
                speaks: @["json"],
                admits: @["foo-bar"],
                forbids: @[KnobKeyMsgRule(key: "foobar", msg: "no")],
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
                  KnobMeta(name: "foo-bar", desc: "A.", typeName: "string"),
                  KnobMeta(name: "other-key", desc: "B.", typeName: "string"),
                ],
              )
            ]
            const p = compilePanel(PanelSpec(precedence: @["json", "default"]), groups)
            const _ = compileSurface(
              p,
              SurfaceSpec(
                name: "S",
                speaks: @["json"],
                admits: @["foo-bar"],
                forbids: @[KnobKeyMsgRule(key: "other-key", msg: "no")],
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
                  KnobMeta(name: "gate-q", desc: "Q.", typeName: "bool", isBool: true),
                  KnobMeta(
                    name: "child",
                    desc: "C.",
                    typeName: "bool",
                    isBool: true,
                    defaultValue: "true",
                    defaultActive: true,
                  ),
                  KnobMeta(name: "gate-p", desc: "P.", typeName: "bool", isBool: true),
                  KnobMeta(
                    name: "target",
                    desc: "T.",
                    typeName: "bool",
                    isBool: true,
                    defaultValue: "true",
                    defaultActive: true,
                  ),
                ],
              )
            ]
            const p = compilePanel(
              PanelSpec(
                precedence: @["cli", "default"],
                gates: @[("gate-q", "child"), ("gate-p", "target")],
                requires:
                  @[KnobRequiresRule(src: "child", dst: "target", msg: "need target")],
              ),
              groups,
            )
            const _ = compileSurface(
              p, SurfaceSpec(name: "S", speaks: @["cli"], admits: @["gate-q"])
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
                  KnobMeta(name: "gate-q", desc: "Q.", typeName: "bool", isBool: true),
                  KnobMeta(
                    name: "child",
                    desc: "C.",
                    typeName: "bool",
                    isBool: true,
                    defaultValue: "true",
                    defaultActive: true,
                  ),
                  KnobMeta(
                    name: "gate-p",
                    desc: "P.",
                    typeName: "bool",
                    isBool: true,
                    defaultValue: "true",
                    defaultActive: true,
                  ),
                  KnobMeta(
                    name: "target",
                    desc: "T.",
                    typeName: "bool",
                    isBool: true,
                    defaultValue: "true",
                    defaultActive: true,
                  ),
                ],
              )
            ]
            const p = compilePanel(
              PanelSpec(
                precedence: @["cli", "default"],
                gates: @[("gate-q", "child"), ("gate-p", "target")],
                requires:
                  @[KnobRequiresRule(src: "child", dst: "target", msg: "need target")],
              ),
              groups,
            )
            const _ = compileSurface(
              p, SurfaceSpec(name: "S", speaks: @["cli"], admits: @["gate-q"])
            )
        )
      )
      not compiles(
        (
          block:
            const groups =
              [("b", "B", @[KnobMeta(name: "ok-key", desc: "Ok.", typeName: "string")])]
            const p = compilePanel(PanelSpec(precedence: @["cli", "default"]), groups)
            const _ = compileSurface(
              p,
              SurfaceSpec(
                name: "BadDupRem",
                speaks: @["cli"],
                admits: @["ok-key"],
                removed: @[
                  KnobKeyMsgRule(key: "foo_bar", msg: "m1"),
                  KnobKeyMsgRule(key: "foobar", msg: "m2"),
                ],
              ),
            )
        )
      )
      compiles(
        (
          block:
            const groups =
              [("b", "B", @[KnobMeta(name: "ok-key", desc: "Ok.", typeName: "string")])]
            const p = compilePanel(PanelSpec(precedence: @["cli", "default"]), groups)
            const _ = compileSurface(
              p,
              SurfaceSpec(
                name: "OkRem",
                speaks: @["cli"],
                admits: @["ok-key"],
                removed: @[
                  KnobKeyMsgRule(key: "foo_bar", msg: "m1"),
                  KnobKeyMsgRule(key: "baz_qux", msg: "m2"),
                ],
              ),
            )
        )
      )

    const secGroups =
      [("b", "B", @[KnobMeta(name: "token", desc: "Tok.", typeName: "Secret[string]")])]
    const secPanel = compilePanel(PanelSpec(precedence: @["cli", "default"]), secGroups)
    const secSurf = compileSurface(
      secPanel,
      SurfaceSpec(
        name: "SecS",
        speaks: @["cli"],
        admits: @["token"],
        defaults: @[("token", "raw_secret")],
      ),
    )
    require secSurf.metas.len == 1
    check secSurf.metas[0].defaultValue == "<redacted>"

    check:
      parseFloatValue[float64]("1." & repeat('0', 399) & "5").valueOr(0.0) == 1.0
      parseFloatValue[float64]("1.5" & repeat('0', 398) & "1").valueOr(0.0) == 1.5
      parseFloatValue[float64]("1." & repeat('0', 1000) & "1").valueOr(0.0) == 1.0
      parseFloatValue[float64]("1" & repeat('0', 399) & "1e-400").valueOr(0.0) == 1.0
      parseFloatValue[float32]($3.4028234663852886e+38'f32).valueOr(0.0'f32) ==
        3.4028234663852886e+38'f32
      parseFloatValue[float32]($(-3.4028234663852886e+38'f32)).valueOr(0.0'f32) ==
        -3.4028234663852886e+38'f32
      parseFloatValue[float32]("3.4028236e+38").isErr()

    check:
      not compiles(
        (
          block:
            const _ = compilePanel(
              PanelSpec(precedence: @["cli", "default"]),
              [
                (
                  "b",
                  "B",
                  @[
                    KnobMeta(
                      name: "a", alias: "legacy_Token", desc: "A.", typeName: "string"
                    ),
                    KnobMeta(name: "legacy-token", desc: "B.", typeName: "string"),
                  ],
                )
              ],
            )
        )
      )
      compiles(
        (
          block:
            const _ = compilePanel(
              PanelSpec(precedence: @["cli", "default"]),
              [
                (
                  "b",
                  "B",
                  @[
                    KnobMeta(
                      name: "a", alias: "other_Token", desc: "A.", typeName: "string"
                    ),
                    KnobMeta(name: "legacy-token", desc: "B.", typeName: "string"),
                  ],
                )
              ],
            )
        )
      )

  test "Wave 6 regressions: shared gate escalation, updatePriv check, optGroup zero defaults, distinct float serialization, panel mismatch":
    # P1 #1: sibling implication under shared gate must NOT escalate parent gate rank.
    var sg = initSharedGatePanelSession()
    let escErr = sg.apply(
      [
        KnobOverlay(rank: SharedGatePanel.rank("org"), entries: @[knobEntry("a", true)]),
        KnobOverlay(
          rank: SharedGatePanel.rank("admin"), entries: @[knobEntry("x", false)]
        ),
        KnobOverlay(
          rank: SharedGatePanel.rank("tenant"), entries: @[knobEntry("p", true)]
        ),
      ]
    )
    check:
      escErr.isErr()
      "'p' implies 'x'" in escErr.errorOr("")
      "'x'=false (admin)" in escErr.errorOr("")

    check sg
      .apply(
        [
          KnobOverlay(
            rank: SharedGatePanel.rank("org"), entries: @[knobEntry("a", true)]
          ),
          KnobOverlay(
            rank: SharedGatePanel.rank("tenant"), entries: @[knobEntry("p", true)]
          ),
        ]
      )
      .isOk()
    check:
      sg.state.g.b and sg.state.g.x
      sg.provenance["b"] == SharedGatePanel.rank("org")
      sg.provenance["p"] == SharedGatePanel.rank("tenant")
      sg.provenance["x"] == SharedGatePanel.rank("tenant")

    # Diamond `a ==> c ==> b` does not forge `p` via `a`, but explicit `c` promotes `p`.
    var dg1 = initDiamondGatePanelSession()
    check dg1
      .apply(
        [
          KnobOverlay(
            rank: DiamondGatePanel.rank("org"), entries: @[knobEntry("a", true)]
          ),
          KnobOverlay(
            rank: DiamondGatePanel.rank("ops"), entries: @[knobEntry("x", false)]
          ),
          KnobOverlay(
            rank: DiamondGatePanel.rank("tenant"), entries: @[knobEntry("p", true)]
          ),
        ]
      )
      .isErr()

    var dg2 = initDiamondGatePanelSession()
    check dg2
      .apply(
        [
          KnobOverlay(
            rank: DiamondGatePanel.rank("org"), entries: @[knobEntry("a", true)]
          ),
          KnobOverlay(
            rank: DiamondGatePanel.rank("admin"), entries: @[knobEntry("c", true)]
          ),
          KnobOverlay(
            rank: DiamondGatePanel.rank("ops"), entries: @[knobEntry("x", false)]
          ),
          KnobOverlay(
            rank: DiamondGatePanel.rank("tenant"), entries: @[knobEntry("p", true)]
          ),
        ]
      )
      .isOk()
    check:
      dg2.state.g.p and dg2.state.g.b and dg2.state.g.x
      dg2.provenance["b"] == DiamondGatePanel.rank("org")
      dg2.provenance["p"] == DiamondGatePanel.rank("admin")
      dg2.provenance["x"] == DiamondGatePanel.rank("admin")

    # `updatePriv` runs `{.knobCheck.}` on required `uint16`, gated, and forbidden keys.
    var privSess = mustSess(loadReqUintPrivCli(@["--port=80"], readEnv = false))
    let badZeroLim = privSess.updatePriv(
      proc(st: var ReqUintPrivPanelState) {.raises: [].} =
        st.r.limit = 0
    )
    let badHighLim = privSess.updatePriv(
      proc(st: var ReqUintPrivPanelState) {.raises: [].} =
        st.r.limit = 100
    )
    check:
      badZeroLim.isErr()
      "limit must be >= 1" in badZeroLim.errorOr("")
      badHighLim.isErr()
      "port must be >= limit" in badHighLim.errorOr("")
      privSess.state.r.limit == 10
    check privSess
      .updatePriv(
        proc(st: var ReqUintPrivPanelState) {.raises: [].} =
          st.r.limit = 50
      )
      .isOk()
    check privSess.state.r.limit == 50

    # P2 #4: optGroup child surface defaults parsing as bool `false` (`0`, `false`)
    # stay preserved in `surfBase` when `implies` reopens the optGroup.
    var ozSess = mustSess(loadOptZeroCli(@["--trig"], readEnv = false))
    check ozSess
      .apply(
        KnobOverlay(
          rank: OptZeroPanel.rank("mode"), entries: @[knobEntry("rest", false)]
        )
      )
      .isOk()
    require ozSess.state.o.rest.isSome()
    check:
      ozSess.state.o.rest.get().port == 0'u16
      not ozSess.state.o.rest.get().strict

    # `toToml`/`toJson` handle `distinct float64` NaN/Inf and custom `toKnobScalar`.
    let serObj = DistFloatSerConf(
      r: DistRatio(NaN),
      rs: @[DistRatio(1.5), DistRatio(Inf), DistRatio(2.5)],
      ep: CustomEndpoint(host: "10.0.0.1", port: 443'u16),
      nf: NonFinObj(raw: NegInf),
      sec: secret(DistRatio(NaN)),
    )
    let tomlOut = toToml(serObj)
    let jsonOut = toJson(serObj)
    check:
      parseTomlFlat(tomlOut).isOk()
      parseJsonFlatObject(jsonOut).isOk()
      "r =" notin tomlOut
      "nf =" notin tomlOut
      "rs = [1.5, 2.5]" in tomlOut
      "ep = \"10.0.0.1:443\"" in tomlOut
      "sec = \"<redacted>\"" in tomlOut
      "\"r\": null" in jsonOut
      "\"nf\": null" in jsonOut
      "\"rs\": [1.5, 2.5]" in jsonOut
      "\"ep\": \"10.0.0.1:443\"" in jsonOut
      "\"sec\": \"<redacted>\"" in jsonOut

    # Wrong-panel `apply` and `retract` are rejected cleanly.
    var sgSess = initSharedGatePanelSession()
    let wrongApply = DiamondGatePanel.apply(
      sgSess,
      KnobOverlay(rank: DiamondGatePanel.rank("org"), entries: @[knobEntry("a", true)]),
    )
    let wrongRetract =
      DiamondGatePanel.retract(sgSess, DiamondGatePanel.rank("org"), "none")
    check:
      wrongApply.isErr()
      "panel mismatch" in wrongApply.errorOr("")
      wrongRetract.isErr()
      "panel mismatch" in wrongRetract.errorOr("")

    # `updatePriv` enforces `check` even while an unrelated required knob is unset.
    var mrp = initMissingReqPrivPanelSession()
    check mrp
      .apply(
        KnobOverlay(rank: MissingReqPrivPanel.rank("cli")),
        validate = true,
        checkRequired = false,
      )
      .isOk()
    let badPool = mrp.updatePriv(
      proc(st: var MissingReqPrivPanelState) {.raises: [].} =
        st.app.poolSize = -1
    )
    check:
      badPool.isErr()
      "poolSize must be positive" in badPool.errorOr("")
      mrp.state.app.poolSize == 4

    # `cli`-only surface rejects non-empty `seq[int]` default conflicting with bool.
    check:
      not compiles(
        (
          block:
            type CliSeqConf = object
              ports {.knob("Ports.").}: seq[int] = @[8080]
              disabled {.knob("Disable.").}: bool = false

            const g = [("n", "CliSeqConf", schemaMetas(CliSeqConf()))]
            const p = compilePanel(
              PanelSpec(
                precedence: @["cli", "default"],
                conflicts: @[KnobConflictRule(a: "ports", b: "disabled")],
              ),
              g,
            )
            const _ = compileSurface(
              p,
              SurfaceSpec(name: "BadCliSeq", speaks: @["cli"], admits: @["CliSeqConf"]),
            )
        )
      )
      compiles(
        (
          block:
            type CliSeqConf = object
              ports {.knob("Ports.").}: seq[int] = @[8080]
              disabled {.knob("Disable.").}: bool = false

            const g = [("n", "CliSeqConf", schemaMetas(CliSeqConf()))]
            const p = compilePanel(
              PanelSpec(
                precedence: @["cli", "env", "default"],
                conflicts: @[KnobConflictRule(a: "ports", b: "disabled")],
              ),
              g,
            )
            const _ = compileSurface(
              p,
              SurfaceSpec(
                name: "OkCliEnvSeq",
                speaks: @["cli", "env"],
                envPrefixes: @["NET"],
                admits: @["CliSeqConf"],
              ),
            )
        )
      )
      compiles(
        (
          block:
            type CliStrSeqConf = object
              tags {.knob("Tags.").}: seq[string] = @["a"]
              disabled {.knob("Disable.").}: bool = false

            const g = [("n", "CliStrSeqConf", schemaMetas(CliStrSeqConf()))]
            const p = compilePanel(
              PanelSpec(
                precedence: @["cli", "default"],
                conflicts: @[KnobConflictRule(a: "tags", b: "disabled")],
              ),
              g,
            )
            const _ = compileSurface(
              p,
              SurfaceSpec(
                name: "OkCliStrSeq", speaks: @["cli"], admits: @["CliStrSeqConf"]
              ),
            )
        )
      )
      compiles(
        (
          block:
            type CliEmptySeqConf = object
              ports {.knob("Ports.").}: seq[int]
              disabled {.knob("Disable.").}: bool = false

            const g = [("n", "CliEmptySeqConf", schemaMetas(CliEmptySeqConf()))]
            const p = compilePanel(
              PanelSpec(
                precedence: @["cli", "default"],
                conflicts: @[KnobConflictRule(a: "ports", b: "disabled")],
              ),
              g,
            )
            const _ = compileSurface(
              p,
              SurfaceSpec(
                name: "OkCliEmptySeq", speaks: @["cli"], admits: @["CliEmptySeqConf"]
              ),
            )
        )
      )

    # Distinct non-float `toKnobScalar` emitting `NaN` and empty `Secret[seq]`.
    let secSeqObj = EmptySecSeqConf(
      badDist: NonFloatNanDist(-1),
      badDistList: @[NonFloatNanDist(1), NonFloatNanDist(-1), NonFloatNanDist(2)],
    )
    let secToml = toToml(secSeqObj)
    let secJson = toJson(secSeqObj)
    check:
      parseTomlFlat(secToml).isOk()
      parseJsonFlatObject(secJson).isOk()
      "sec-tags = []" in secToml
      "bad-dist =" notin secToml
      "bad-dist-list = [1.0, 2.0]" in secToml
      "\"sec-tags\": []" in secJson
      "\"bad-dist\": null" in secJson
      "\"bad-dist-list\": [1.0, 2.0]" in secJson
    let parsedSecSeq = parseTomlFlat("sec-tags = []\n").valueOr:
      raiseAssert error
    require parsedSecSeq.len == 1
    check parsedSecSeq[0].isArray and parsedSecSeq[0].items.len == 0

    # `seq[Secret[T]]`, `Opt[seq[Secret[T]]]`, and `Secret[Opt[T]]` redact cleanly.
    let seqSecSome = SeqSecretConf(
      tokens: @[secret("super_tok_1"), secret("super_tok_2")],
      pins: @[secret(987654)],
      optTokens: Opt.some(@[secret("opt_tok_z")]),
      optPort: secret(Opt.some(8443'u16)),
    )
    let seqSecToml = toToml(seqSecSome)
    let seqSecJson = toJson(seqSecSome)
    check:
      parseTomlFlat(seqSecToml).isOk()
      parseJsonFlatObject(seqSecJson).isOk()
      "super_tok_1" notin seqSecToml
      "super_tok_2" notin seqSecToml
      "987654" notin seqSecToml
      "opt_tok_z" notin seqSecToml
      "8443" notin seqSecToml
      "tokens = [\"<redacted>\", \"<redacted>\"]" in seqSecToml
      "pins = [\"<redacted>\"]" in seqSecToml
      "opt-tokens = [\"<redacted>\"]" in seqSecToml
      "opt-port = \"<redacted>\"" in seqSecToml
      "super_tok_1" notin seqSecJson
      "super_tok_2" notin seqSecJson
      "987654" notin seqSecJson
      "opt_tok_z" notin seqSecJson
      "8443" notin seqSecJson
      "\"tokens\": [\"<redacted>\", \"<redacted>\"]" in seqSecJson
      "\"pins\": [\"<redacted>\"]" in seqSecJson
      "\"opt-tokens\": [\"<redacted>\"]" in seqSecJson
      "\"opt-port\": \"<redacted>\"" in seqSecJson

    let seqSecNone = SeqSecretConf(optPort: secret(Opt.none(uint16)))
    let seqSecNoneToml = toToml(seqSecNone)
    let seqSecNoneJson = toJson(seqSecNone)
    check:
      parseTomlFlat(seqSecNoneToml).isOk()
      parseJsonFlatObject(seqSecNoneJson).isOk()
      "opt-port =" notin seqSecNoneToml
      "\"opt-port\": null" in seqSecNoneJson

    # Composed `Opt[seq[...]]`, `Secret[Opt[seq[...]]]`, `Opt[Secret[...]]`, and `==`.
    let compRes = loadComposedOptSeqCli(
      @[
        "--opt-sec-seq=s1", "--opt-sec-seq=s2", "--sec-opt-seq=h1", "--opt-sec-list=l1",
        "--opt-sec-opt=nested_secret", "--opt-ports=80", "--opt-ports=443",
        "--label=ALPHA", "--qval=1.9",
      ],
      readEnv = false,
    ).valueOr:
      raiseAssert error
    require compRes.kind == KnobLoadKind.klLoaded
    var compSess = compRes.session
    require compSess.state.c.optSecSeq.isSome()
    require compSess.state.c.optSecSeq.get().len == 2
    require compSess.state.c.secOptSeq.reveal().isSome()
    require compSess.state.c.optSecList.isSome()
    require compSess.state.c.optSecOpt.isSome()
    require compSess.state.c.optSecOpt.get().reveal().isSome()
    require compSess.state.c.optPorts.isSome()
    check:
      compSess.state.c.optSecSeq.get()[0].reveal() == "s1"
      compSess.state.c.secOptSeq.reveal().get() == @["h1"]
      compSess.state.c.optSecList.get().reveal() == @["l1"]
      compSess.state.c.optSecOpt.get().reveal().get() == "nested_secret"
      compSess.state.c.optPorts.get() == @[80, 443]
      "nested_secret" notin $compSess
      "s1" notin toToml(compSess)
      "h1" notin toJson(compSess)
      $secret(Opt.some(newSeq[string]())) == "[]"
      $secret(Opt.some("")) == ""
      $secret(secret("x")) == "<redacted>"
      $secret(secret("")) == ""
      # Custom `==` on `object` and `distinct float` scalars governs `diff` and locks.
      diff(ComposedOptSeqConf(), compSess.state.c) ==
        @["opt-sec-seq", "sec-opt-seq", "opt-sec-list", "opt-sec-opt", "opt-ports"]
    check compSess
      .apply(
        KnobOverlay(
          rank: ComposedOptSeqPanel.rank("orgPolicy"),
          entries: @[
            knobEntry("label", "alpha", mandatory = true),
            knobEntry("qval", 1.2, mandatory = true),
            knobEntry("opt-ports", @[8080]),
          ],
        )
      )
      .isOk()
    require compSess.state.c.optPorts.isSome()
    check compSess.state.c.optPorts.get() == @[8080, 80, 443]
    # Wrong shape on `Opt[Secret[...]]` masks parse errors as `"invalid secret value"`.
    let badOptSec = compSess.apply(
      KnobOverlay(
        rank: ComposedOptSeqPanel.rank("orgPolicy"),
        entries: @[knobEntry("opt-sec-opt", @["leaked_arr_secret"])],
      )
    )
    check:
      badOptSec.isErr()
      "invalid secret value" in badOptSec.errorOr("")
      "leaked_arr_secret" notin badOptSec.errorOr("")
    # `cli`-only `Opt[seq[int]]` default is proved irrevocable in `compileSurface`.
    check:
      not compiles(
        (
          block:
            type OptCliSeqConf = object
              ports {.knob("Ports.").}: Opt[seq[int]] = Opt.some(@[8080])
              disabled {.knob("Disable.").}: bool = false

            const g = [("n", "OptCliSeqConf", schemaMetas(OptCliSeqConf()))]
            const p = compilePanel(
              PanelSpec(
                precedence: @["cli", "default"],
                conflicts: @[KnobConflictRule(a: "ports", b: "disabled")],
              ),
              g,
            )
            const _ = compileSurface(
              p,
              SurfaceSpec(
                name: "BadOptCliSeq", speaks: @["cli"], admits: @["OptCliSeqConf"]
              ),
            )
        )
      )
      compiles(
        (
          block:
            type OptCliSeqConf = object
              ports {.knob("Ports.").}: Opt[seq[int]] = Opt.some(@[8080])
              disabled {.knob("Disable.").}: bool = false

            const g = [("n", "OptCliSeqConf", schemaMetas(OptCliSeqConf()))]
            const p = compilePanel(
              PanelSpec(
                precedence: @["cli", "env", "default"],
                conflicts: @[KnobConflictRule(a: "ports", b: "disabled")],
              ),
              g,
            )
            const _ = compileSurface(
              p,
              SurfaceSpec(
                name: "OkOptCliEnvSeq",
                speaks: @["cli", "env"],
                envPrefixes: @["NET"],
                admits: @["OptCliSeqConf"],
              ),
            )
        )
      )

    # `distinct Secret[T]`, secret-bearing objects, `distinct bool`, and `distinct` NaN.
    var dsSess = initDeepSecretWrapPanelSession()
    check dsSess
      .apply(
        KnobOverlay(
          rank: DeepSecretWrapPanel.rank("orgPolicy"),
          name: "secrets-closed",
          entries: @[
            knobEntry("d-tok", "ds_hidden_1"),
            knobEntry("opt-d-tok", "ds_hidden_2"),
            knobEntry("seq-d-tok", @["ds_hidden_3"]),
            knobEntry("cred", "alice:cred_hidden_4"),
            knobEntry("case-sec", "case_hidden_5"),
          ],
        )
      )
      .isOk()
    let defDTok = dsSess.deferredVal("d-tok")
    let defCred = dsSess.deferredVal("cred")
    require defDTok.isSome() and defCred.isSome()
    check:
      "ds_hidden_1" notin $defDTok.get()
      "cred_hidden_4" notin $defCred.get()
      "ds_hidden_1" notin $dsSess.overlays()
      "ds_hidden_2" notin $dsSess.overlays()
      "ds_hidden_3" notin $dsSess.overlays()
      "cred_hidden_4" notin $dsSess.overlays()
      "case_hidden_5" notin $dsSess.overlays()
    check dsSess
      .apply(
        KnobOverlay(
          rank: DeepSecretWrapPanel.rank("orgPolicy"),
          name: "open-gate",
          entries: @[knobEntry("gate", true)],
        )
      )
      .isOk()
    let dsToml = toToml(dsSess)
    let dsJson = toJson(dsSess)
    check:
      parseTomlFlat(dsToml).isOk()
      parseJsonFlatObject(dsJson).isOk()
      "ds_hidden_1" notin dsToml and "ds_hidden_1" notin dsJson
      "ds_hidden_2" notin dsToml and "ds_hidden_2" notin dsJson
      "ds_hidden_3" notin dsToml and "ds_hidden_3" notin dsJson
      "cred_hidden_4" notin dsToml and "cred_hidden_4" notin dsJson
      "case_hidden_5" notin dsToml and "case_hidden_5" notin dsJson
      "d-tok = \"<redacted>\"" in dsToml
      "cred = \"<redacted>\"" in dsToml
      "case-sec = \"<redacted>\"" in dsToml
    let badDTok = dsSess.apply(
      KnobOverlay(
        rank: DeepSecretWrapPanel.rank("orgPolicy"),
        name: "bad-dtok",
        entries: @[knobEntry("d-tok", "bad_secret_echo")],
      )
    )
    let badCred = dsSess.apply(
      KnobOverlay(
        rank: DeepSecretWrapPanel.rank("orgPolicy"),
        name: "bad-cred",
        entries: @[knobEntry("cred", "no_colon_secret_echo")],
      )
    )
    check:
      badDTok.isErr()
      "invalid secret value" in badDTok.errorOr("")
      "bad_secret_echo" notin badDTok.errorOr("")
      badCred.isErr()
      "invalid secret value" in badCred.errorOr("")
      "no_colon_secret_echo" notin badCred.errorOr("")

    # `distinct bool` is provenance-active on both bare and `Opt[DistinctBoolFlag]`.
    var dFlagSess = initDeepSecretWrapPanelSession()
    check dFlagSess
      .apply(
        KnobOverlay(
          rank: DeepSecretWrapPanel.rank("orgPolicy"),
          name: "dflag-conflict",
          entries: @[knobEntry("d-flag", false), knobEntry("other", "x")],
        )
      )
      .isErr()
    check dFlagSess
      .apply(
        KnobOverlay(
          rank: DeepSecretWrapPanel.rank("orgPolicy"),
          name: "opt-dflag-conflict",
          entries: @[knobEntry("opt-d-flag", false), knobEntry("other", "x")],
        )
      )
      .isErr()

    # `distinct` over a composite with `==` keeps `NaN == NaN` parity in `diff`.
    let nanVal = DeepSecretWrapConf(dPt: DistinctNanPoint(NanPoint(x: NaN)))
    check:
      diff(nanVal, nanVal).len == 0
      diffOverlay(DeepSecretWrapPanel.rank("orgPolicy"), nanVal, nanVal).entries.len == 0

    # Fixed-size `array[4, uint8]` scalar works with `emit`, `knobEntry`, `diffOverlay`.
    var akB = initOverlayBuilder(ArrayKnobPanelState, ArrayKnobPanel, "orgPolicy", "ak")
    let q1: OctetQuad = [10'u8, 0'u8, 0'u8, 1'u8]
    let q2: OctetQuad = [192'u8, 168'u8, 1'u8, 2'u8]
    akB.emit("addr4", q1)
    akB.emit("addr-list", [q1, q2])
    akB.emit("raw-bytes", [1'u8, 2'u8, 3'u8, 4'u8])
    var akSess = initArrayKnobPanelSession()
    check akSess.apply(akB.finish()).isOk()
    check:
      akSess.state.ak.addr4 == q1
      akSess.state.ak.addrList == @[q1, q2]
      akSess.state.ak.rawBytes == @[1'u8, 2'u8, 3'u8, 4'u8]
    let akDiffOv =
      diffOverlay(ArrayKnobPanel.rank("orgPolicy"), akSess.state, ArrayKnobPanelState())
    var akReplay = initArrayKnobPanelSession()
    check akReplay.apply(akDiffOv).isOk()
    check akReplay.state == akSess.state

    # Zero-length `array[0, E]` enforces element types and `Secret[T]` isolation.
    check:
      not compiles(
        (
          block:
            var b = initOverlayBuilder(ArrayKnobPanelState, ArrayKnobPanel, "orgPolicy")
            var badInts: array[0, int]
            b.emit("addr-list", badInts)
        )
      )
      not compiles(
        (
          block:
            var b = initOverlayBuilder(ArrayKnobPanelState, ArrayKnobPanel, "orgPolicy")
            var badSec: array[0, Secret[uint8]]
            b.emit("raw-bytes", badSec)
        )
      )
      compiles(
        (
          block:
            var b = initOverlayBuilder(ArrayKnobPanelState, ArrayKnobPanel, "orgPolicy")
            var okBytes: array[0, uint8]
            b.emit("raw-bytes", okBytes)
        )
      )
