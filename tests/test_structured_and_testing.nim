## Tests for leaf JSON objects, `peekJsonScalar`, `init<Surf>Session` + `overlays`,
## JSON key styles (`flexible`/`kebab`/`camel`), `wireMetas`, `KnobNotice` ranks,
## exported `fieldsDiffer`, and `knobs/testing` automatic effect auditing.

import std/[os, strutils, tables, unittest]

import knobs
import knobs/[json, net, scalars, testing]

type
  EndpointSpec* = object
    kind*: string
    host*: string
    port*: uint16

  RuleEntry* = object
    service*: string
    limit*: uint64

  ByteSize* = distinct uint64

  HoleEnum* {.pure.} = enum
    heAlpha = 1
    heGamma = 5
    heOmega = 9

func `==`*(a, b: ByteSize): bool {.borrow.}
func `$`*(v: ByteSize): string =
  return $uint64(v) & "B"

func toKnobScalar*(v: ByteSize): KnobScalar =
  return knobInt($uint64(v))

func toKnobScalar*(e: EndpointSpec): KnobScalar =
  if e.kind == "extip":
    return knobJsonObject(
      "{\"kind\":\"extip\",\"host\":" & escapeJsonStr(e.host) & ",\"port\":" & $e.port &
        "}"
    )
  return knobStr(e.kind)

func toKnobScalar*(r: RuleEntry): KnobScalar =
  return knobJsonObject(
    "{\"service\":" & escapeJsonStr(r.service) & ",\"limit\":" & $r.limit & "}"
  )

proc parseKnobScalar*(_: typedesc[ByteSize], s: KnobScalar): Result[ByteSize, string] =
  if s.kind == KnobScalarKind.ksInt:
    return ok(ByteSize(?parseUnsignedValue[uint64](s.raw)))
  let raw = (?expectStringScalar(s)).strip()
  if raw.endsWith("KiB"):
    let n = ?parseUnsignedValue[uint64](raw[0 .. ^4].strip())
    return ok(ByteSize(n * 1024'u64))
  if raw.endsWith("B"):
    let n = ?parseUnsignedValue[uint64](raw[0 .. ^2].strip())
    return ok(ByteSize(n))
  return ok(ByteSize(?parseUnsignedValue[uint64](raw)))

proc parseKnobScalar*(
    _: typedesc[EndpointSpec], s: KnobScalar
): Result[EndpointSpec, string] =
  if s.kind == KnobScalarKind.ksJsonObject:
    let entries = ?parseJsonFlatObject(s.raw)
    var ep = EndpointSpec()
    var hasKind = false
    for e in entries:
      if e.kind != FlatJsonKind.fjkValue or e.val.isSeq or e.val.items.len != 1 or
          e.val.items[0].kind == KnobScalarKind.ksJsonObject:
        return err("endpoint field '" & e.key & "' must be a scalar")
      case e.key
      of "kind":
        ep.kind = ?expectStringScalar(e.val.items[0])
        hasKind = true
      of "host":
        ep.host = ?expectStringScalar(e.val.items[0])
      of "port":
        ep.port = ?parseKnobScalar(uint16, e.val.items[0])
      else:
        return err("unknown endpoint field: " & e.key)
    if not hasKind:
      return err("endpoint object requires 'kind'")
    if ep.kind == "extip" and ep.host.len == 0:
      return err("extip endpoint requires 'host'")
    return ok(ep)
  let raw = (?expectStringScalar(s)).strip()
  if raw == "" or raw == "none" or raw == "any":
    return ok(EndpointSpec(kind: if raw.len == 0: "none" else: raw))
  if raw.startsWith("extip:"):
    let parts = raw[6 .. ^1].split(":")
    if parts.len == 1 and parts[0].len > 0:
      return ok(EndpointSpec(kind: "extip", host: parts[0], port: 0'u16))
    if parts.len == 2 and parts[0].len > 0:
      let p = ?parseUnsignedValue[uint16](parts[1])
      return ok(EndpointSpec(kind: "extip", host: parts[0], port: p))
  return err("invalid endpoint syntax")

proc parseKnobScalar*(
    _: typedesc[RuleEntry], s: KnobScalar
): Result[RuleEntry, string] =
  if s.kind == KnobScalarKind.ksJsonObject:
    let entries = ?parseJsonFlatObject(s.raw)
    var r = RuleEntry()
    var hasSvc, hasLim = false
    for e in entries:
      if e.kind != FlatJsonKind.fjkValue or e.val.isSeq or e.val.items.len != 1 or
          e.val.items[0].kind == KnobScalarKind.ksJsonObject:
        return err("rule field '" & e.key & "' must be a scalar")
      case e.key
      of "service":
        r.service = ?expectStringScalar(e.val.items[0])
        hasSvc = true
      of "limit":
        r.limit = ?parseKnobScalar(uint64, e.val.items[0])
        hasLim = true
      else:
        return err("unknown rule field: " & e.key)
    if not hasSvc or not hasLim:
      return err("rule object requires 'service' and 'limit'")
    return ok(r)
  let raw = (?expectStringScalar(s)).strip()
  let parts = raw.split(":")
  if parts.len != 2 or parts[0].len == 0:
    return err("expected service:limit")
  return ok(RuleEntry(service: parts[0], limit: ?parseUnsignedValue[uint64](parts[1])))

# Custom `knobSamples` overloads for `knobs/testing`.
proc knobSamples*(_: typedesc[EndpointSpec]): seq[KnobVal] =
  return @[toKnobVal("extip:10.0.0.1:9000"), toKnobVal("any")]

proc knobSamples*(_: typedesc[RuleEntry]): seq[KnobVal] =
  return @[toKnobVal("relay:100"), toKnobVal("store:50")]

proc knobSamples*(_: typedesc[IpAddress]): seq[KnobVal] =
  return @[toKnobVal("10.0.0.2"), toKnobVal("192.168.1.2")]

knobs LeafControls:
  apiMode bool, "Enable API mode.", default = true
  mode Opt[string], "Operating mode (Core or Edge)."
  configFile string, "Optional TOML config file."

knobs LeafTls:
  cert string, "TLS certificate path."
  key Secret[string], "TLS private key."

knobs LeafNet:
  tcpPort Port, "TCP listen port.", default = Port(60000)
  bindAddr IpAddress, "Bind IP address.", default = static parseIpAddress("127.0.0.1")
  endpoint EndpointSpec,
    "Public endpoint.", alias = "legacy-ep", default = EndpointSpec(kind: "none")
  rules seq[RuleEntry], "Rate-limit rules."
  maxSize ByteSize, "Max payload size.", default = ByteSize(1024)
  timeout Seconds, "Request timeout.", default = Seconds(10)
  tier HoleEnum, "Service tier.", default = HoleEnum.heAlpha
  secretEp Secret[EndpointSpec],
    "Secret endpoint credential.", default = secret(EndpointSpec(kind: "none"))
  relay bool, "Enable relay.", default = true
  ephemeral bool, "Ephemeral memory-only mode."
  optGroup tls, Opt[LeafTls], "tls", "tls", "Enable TLS."
  gatedEndpoint EndpointSpec,
    "Gated TLS endpoint.", default = EndpointSpec(kind: "none")
  apiToken Secret[string], "API bearer token.", alias = "legacyToken"
  unmappedFlag bool, "Intentional unwired option for testing."

panel LeafPanel(ctrl: LeafControls, net: LeafNet):
  precedence org > cli > env > toml > json > preset > mode > default

  laws:
    tls ?> gatedEndpoint
    ephemeral >< tls do:
      "cannot combine ephemeral with tls"
    tls --> tlsCert

surface LeafCli(LeafPanel):
  prog "leafd"
  version "0.0.3"
  speaks cli, env("LEAFD"), toml(via = configFile)
  admits configFile, LeafNet
  forbids mode, apiMode
  rename tcpPort as "listen-port"
  rename tlsCert as "tls-cert-file"

surface LeafJsonFlexible(LeafPanel):
  speaks json
  admits apiMode, mode, LeafNet
  forbids configFile:
    "$key is CLI-only"
  requires mode:
    "mode is required in API mode"
  defaults tcpPort = 0

surface LeafJsonKernel(LeafPanel):
  speaks json
  admits apiMode, LeafNet
  forbids configFile:
    "$key is CLI-only"
  forbids mode:
    "kernel-only takes no mode"
  defaults apiMode = false, tcpPort = 60000

surface LeafJsonKebab(LeafPanel):
  speaks json(keys = kebab)
  admits apiMode, mode, LeafNet
  removed tcpPort:
    "use kebab-case 'tcp-port'"
  forbids configFile:
    "$key is CLI-only"
  requires apiToken

surface LeafJsonCamel(LeafPanel):
  speaks json(keys = camel)
  admits apiMode, mode, LeafNet
  removed "tcp-port":
    "use camelCase 'listenPort'"
  removed "tcpPort":
    "use camelCase 'listenPort' (old camel)"
  removed "listen-port":
    "use camelCase 'listenPort' (renamed)"
  forbids configFile:
    "$key is CLI-only"
  requires apiToken
  rename tcpPort as "listen-port"

surface DualCliCamel(LeafPanel):
  prog "duald"
  speaks cli, toml(via = configFile), json(keys = camel)
  admits configFile, tcpPort, apiToken
  requires apiToken
  rename tcpPort as "listen-port"

surface CamelRoundTrip(LeafPanel):
  speaks json(keys = camel)
  admits apiMode, tcpPort, endpoint, rules, maxSize, timeout, tier
  rename tcpPort as "listen-port"

type
  TargetVariantKind = enum
    tvNone
    tvActive

  TargetVariant = object
    case kind: TargetVariantKind
    of tvNone:
      discard
    of tvActive:
      cert: string
      key: string
      gatedEp: EndpointSpec

  LoweredTarget = object
    apiMode: bool
    mode: string
    tcpPort: uint16
    bindAddr: string
    endpoint: EndpointSpec
    rules: seq[RuleEntry]
    maxSize: uint64
    timeout: int64
    tier: HoleEnum
    secretEp: EndpointSpec
    relay: bool
    ephemeral: bool
    tls: TargetVariant
    apiToken: string

proc lowerLeaf(
    s: KnobSession[LeafPanelState], includeUnmapped = false
): Result[LoweredTarget, string] {.gcsafe, raises: [].} =
  let st = s.state
  if st.net.maxSize == ByteSize(999999):
    return err("synthetic lower failure")
  let tlsVal =
    if st.net.tls.isSome():
      TargetVariant(
        kind: tvActive,
        cert: st.net.tls.get().cert,
        key: st.net.tls.get().key.reveal(),
        gatedEp: st.net.gatedEndpoint,
      )
    else:
      TargetVariant(kind: tvNone)
  var t = LoweredTarget(
    apiMode: st.ctrl.apiMode,
    mode: st.ctrl.mode.get(""),
    tcpPort: uint16(st.net.tcpPort),
    bindAddr: $st.net.bindAddr,
    endpoint: st.net.endpoint,
    rules: st.net.rules,
    maxSize: uint64(st.net.maxSize),
    timeout: int64(st.net.timeout),
    tier: st.net.tier,
    secretEp: st.net.secretEp.reveal(),
    relay: st.net.relay,
    ephemeral: st.net.ephemeral,
    tls: tlsVal,
    apiToken: st.net.apiToken.reveal(),
  )
  if includeUnmapped and st.net.unmappedFlag:
    t.apiToken.add(":mapped")
  return ok(t)

type UnsampledType = object
  raw: string

func toKnobScalar*(v: UnsampledType): KnobScalar =
  return knobStr(v.raw)

func parseKnobScalar*(
    _: typedesc[UnsampledType], s: KnobScalar
): Result[UnsampledType, string] =
  return ok(UnsampledType(raw: ?expectStringScalar(s)))

knobs UnsampledConf:
  custom UnsampledType, "Custom knob without knobSamples."

panel UnsampledPanel(u: UnsampledConf):
  precedence json > default

type ChainConf = object
  alpha {.knob("Alpha gate.").}: Secret[bool]
  alphaChild {.knob("Alpha child.").}: string
  zeta {.knob("Zeta prerequisite gate.").}: bool

const ChainPanel = compilePanel(
  PanelSpec(
    precedence: @["json", "default"],
    gates: @[("alpha", "alpha-child")],
    requires:
      @[KnobRequiresRule(src: "alpha", dst: "zeta", srcIsBool: true, dstIsBool: true)],
  ),
  [("", "ChainConf", schemaMetas(ChainConf()))],
)

knobs ConflictSetupConf:
  alpha bool, "Alpha gate (conflicts with beta)."
  alphaChild string, "Alpha child."
  beta bool, "Beta gate (requires beta-child)."
  betaChild string, "Beta child."

panel ConflictSetupPanel(c: ConflictSetupConf):
  precedence json > default

  laws:
    alpha ?> alphaChild
    beta ?> betaChild
    alpha >< beta do:
      "alpha conflicts with beta"
    beta --> betaChild

knobs OrgTomlConf:
  configFile string, "Config file."
  port uint16, "Port.", default = 8000'u16

panel OrgTomlPanel(c: OrgTomlConf):
  precedence org > cli > toml > default

surface OrgTomlCli(OrgTomlPanel):
  prog "orgtoml"
  speaks cli, toml(via = configFile)
  admits OrgTomlConf

type
  RangePort* = range[1024 .. 65535]
  NegOffset* = range[-10 .. -1]
  PctVal* = distinct int

func `==`*(a, b: PctVal): bool {.borrow.}
func `$`*(p: PctVal): string =
  $int(p) & "%"

func toKnobScalar*(p: PctVal): KnobScalar =
  knobStr($p)

proc parseKnobScalar*(_: typedesc[PctVal], s: KnobScalar): Result[PctVal, string] =
  let raw = (?expectStringScalar(s)).strip()
  if not raw.endsWith("%"):
    return err("expected percent suffix")
  let n = ?parseSignedValue[int](raw[0 .. ^2])
  if n < 0 or n > 100:
    return err("percent out of range")
  ok(PctVal(n))

knobs RangeDistConf:
  port RangePort, "Bounded port.", default = RangePort(8080)
  offset NegOffset, "Negative offset.", default = NegOffset(-5)
  pct PctVal, "Percent.", default = PctVal(50)

panel RangeDistPanel(r: RangeDistConf):
  precedence json > default

knobs MutualConflictConf:
  a bool, "Gate A."
  b bool, "Gate B."
  aChild string, "Child of A."
  tls bool, "Enable TLS."
  tlsCert string, "TLS cert."
  acme bool, "Enable ACME."
  acmeEmail string, "ACME email."

panel MutualConflictPanel(m: MutualConflictConf):
  precedence json > default

  laws:
    a --> b
    b --> a
    a ?> aChild
    tls ?> tlsCert
    acme ?> acmeEmail
    tlsCert >< acme do:
      "tls-cert conflicts with acme"

type WrappedSecretCred* = object
  tok*: Secret[string]

func `$`*(w: WrappedSecretCred): string =
  $w.tok

proc parseKnobScalar*(
    _: typedesc[WrappedSecretCred], s: KnobScalar
): Result[WrappedSecretCred, string] =
  let raw = (?expectStringScalar(s)).strip()
  if raw.len == 0:
    return err("empty credential")
  ok(WrappedSecretCred(tok: secret(raw)))

knobs WrappedSecConf:
  cred WrappedSecretCred, "Secret-bearing custom struct."
  creds seq[WrappedSecretCred], "Sequence of secret-bearing structs."

panel WrappedSecPanel(w: WrappedSecConf):
  precedence json > default

knobs ReqOnlyConf:
  token string, "Required token.", required

panel ReqOnlyPanel(r: ReqOnlyConf):
  precedence json > default

knobs ImpliesGateConf:
  g bool, "Gate G."
  gChild string, "Child of G."
  b bool, "Implied bool B."
  c bool, "Required bool C."

panel ImpliesGatePanel(i: ImpliesGateConf):
  precedence org > json > default

  laws:
    g ?> gChild
    g ==> b
    b --> c

suite "leaf JSON objects, peekJsonScalar, surface sessions, strict JSON keys, notice ranks, and knobs/testing":
  test "typed leaf JSON objects & object arrays parse, validate behind gates, redact secrets, and round-trip toJson/toToml":
    let sess = parseLeafJsonFlexible(
      """{
        "mode": "Core",
        "endpoint": {"kind": "extip", "host": "1.2.3.4", "port": 60001},
        "rules": ["relay:50", {"service": "lightpush", "limit": 100}],
        "max-size": 153600,
        "secret-ep": {"kind": "extip", "host": "10.0.0.9", "port": 7000},
        "gated-endpoint": {"kind": "extip", "host": "8.8.8.8", "port": 443}
      }"""
    ).valueOr:
      raiseAssert error

    check:
      sess.state.net.endpoint ==
        EndpointSpec(kind: "extip", host: "1.2.3.4", port: 60001)
      sess.state.net.rules ==
        @[
          RuleEntry(service: "relay", limit: 50'u64),
          RuleEntry(service: "lightpush", limit: 100'u64),
        ]
      sess.state.net.maxSize == ByteSize(153600)
      sess.state.net.secretEp.reveal() ==
        EndpointSpec(kind: "extip", host: "10.0.0.9", port: 7000)
      # Gated leaf object stayed parked while tls=false.
      sess.state.net.gatedEndpoint == EndpointSpec(kind: "none")
      sess.deferredVal("gated-endpoint").isSome()
      "10.0.0.9" notin $sess.state
      "10.0.0.9" notin sess.explain()
      "10.0.0.9" notin toJson(sess)
      "10.0.0.9" notin toToml(sess)

    # Opening the gate replays the parked leaf JSON object cleanly.
    var replayed = sess
    let openRes = replayed.apply(
      KnobOverlay(
        rank: krCli,
        name: "open-tls",
        entries: @[knobEntry("tls", true), knobEntry("tls-cert", "/etc/cert.pem")],
      )
    )
    check:
      openRes.isOk()
      replayed.state.net.gatedEndpoint ==
        EndpointSpec(kind: "extip", host: "8.8.8.8", port: 443)

    # Malformed leaf JSON object behind a closed gate fails immediately.
    let badGated =
      parseLeafJsonFlexible("""{"mode": "Core", "gated-endpoint": {"kind": "extip"}}""")
    check:
      badGated.isErr()
      "extip endpoint requires 'host'" in badGated.error()

    # Built-in scalar types still strictly reject nested JSON objects.
    for payload in [
      """{"mode": "Core", "tcp-port": {"port": 1}}""",
      """{"mode": "Core", "bind-addr": {"ip": "1.2.3.4"}}""",
      """{"mode": "Core", "timeout": {"sec": 5}}""",
      """{"mode": "Core", "tier": {"name": "heAlpha"}}""",
      """{"mode": "Core", "relay": {"on": true}}""",
      """{"mode": "Core", "tls-cert": {"path": "/a"}}""",
    ]:
      let r = parseLeafJsonFlexible(payload)
      check:
        r.isErr()
        "nested JSON objects are not supported" in r.error()

    # Secret field masks parse error on bad JSON object (no secret leak).
    let badSecretObj = parseLeafJsonFlexible(
      """{"mode": "Core", "secret-ep": {"kind": "extip", "bad": "TOPSECRET_999"}}"""
    )
    check:
      badSecretObj.isErr()
      "invalid secret value" in badSecretObj.error()
      "TOPSECRET_999" notin badSecretObj.error()

    # Strict RFC 8259 duplicate-key rejection inside leaf object and object array.
    check:
      parseLeafJsonFlexible(
        """{"mode": "Core", "endpoint": {"kind": "any", "kind": "none"}}"""
      )
        .isErr()
      parseLeafJsonFlexible(
        """{"mode": "Core", "rules": [{"service": "a", "limit": 1, "limit": 2}]}"""
      )
        .isErr()
      parseLeafJsonFlexible("""{"mode": "Core", "rules": [null]}""").isErr()
      parseLeafJsonFlexible("""{"mode": "Core", "rules": [["nested"]]}""").isErr()

    # `toJson` emits valid `ksJsonObject` raw (not double-quoted) and redacts secrets.
    let dumpedJson = toJson(sess)
    check:
      "\"endpoint\": {\"kind\":\"extip\",\"host\":\"1.2.3.4\",\"port\":60001}" in
        dumpedJson
      "\"rules\": [{\"service\":\"relay\",\"limit\":50}, {\"service\":\"lightpush\",\"limit\":100}]" in
        dumpedJson
      "\"secret-ep\": \"<redacted>\"" in dumpedJson
      parseJsonFlatObject(dumpedJson).isOk()

    # `toToml` quotes leaf objects safely as TOML strings.
    let dumpedToml = toToml(sess)
    check:
      "endpoint = \"{" in dumpedToml
      "secret-ep = \"<redacted>\"" in dumpedToml

    # Flexible JSON matches dashless forms of kebab aliases (`legacy-ep` -> `legacyEp`).
    let flexAliasOk = parseLeafJsonFlexible("""{"mode": "Core", "legacyEp": "any"}""")
    check:
      flexAliasOk.isOk()
      flexAliasOk.get().state.net.endpoint == EndpointSpec(kind: "any")

    # Secret-bearing custom structs and sequences also reject `<redacted>` on reload.
    var wSess = initWrappedSecPanelSession()
    check wSess
      .apply(
        KnobOverlay(
          rank: krJson,
          name: "live",
          entries: @[knobEntry("cred", "real-tok"), knobEntry("creds", @["real-a"])],
        )
      )
      .isOk()
    let maskedOvs = wSess.overlays
    var wReload = initWrappedSecPanelSession()
    check:
      wReload.apply(maskedOvs).isErr()
      wReload
        .apply(
          KnobOverlay(
            rank: krJson, name: "bad-one", entries: @[knobEntry("cred", "<redacted>")]
          )
        )
        .isErr()
      wReload
        .apply(
          KnobOverlay(
            rank: krJson,
            name: "bad-seq",
            entries: @[knobEntry("creds", @["<redacted>"])],
          )
        )
        .isErr()

  test "peekJsonScalar supports multi-surface dispatch and strict validation":
    let apiJs = """{"api-mode": true, "mode": "Core", "endpoint": {"kind": "any"}}"""
    let kernJs = """{"apiMode": false, "tcp-port": 60005}"""
    let nullJs = """{"api-mode": null, "mode": "Core"}"""
    let conflictJs = """{"api-mode": true, "apiMode": false}"""
    let conflictNullJs = """{"api-mode": true, "apiMode": null}"""

    let p1 = peekJsonScalar(apiJs, ["api-mode", "apiMode"]).valueOr:
      raiseAssert error
    let p2 = peekJsonScalar(kernJs, ["api-mode", "apiMode"]).valueOr:
      raiseAssert error
    let p3 = peekJsonScalar(nullJs, ["api-mode", "apiMode"]).valueOr:
      raiseAssert error
    let pEp = peekJsonScalar(apiJs, ["endpoint"]).valueOr:
      raiseAssert error
    let pCase = peekJsonScalar(kernJs, ["api-mode"], caseInsensitive = false).valueOr:
      raiseAssert error

    check:
      p1.isSome() and p1.get().kind == KnobScalarKind.ksBool and p1.get().raw == "true"
      p2.isSome() and p2.get().kind == KnobScalarKind.ksBool and p2.get().raw == "false"
      p3.isNone()
      pEp.isSome() and pEp.get().kind == KnobScalarKind.ksJsonObject
      pCase.isNone()
      peekJsonScalar(conflictJs, ["api-mode", "apiMode"]).isErr()
      peekJsonScalar(conflictNullJs, ["api-mode", "apiMode"]).isErr()
      peekJsonScalar("""{"rules": [1, 2]}""", ["rules"]).isErr()
      peekJsonScalar("""{"x": 1, "x": 2}""", ["x"]).isErr()
      peekJsonScalar("""[1, 2]""", ["x"]).isErr()

    # Dispatch helper across two independent surfaces with zero std/json.
    proc dispatchJson(js: string): Result[KnobSession[LeafPanelState], string] =
      let peeked = ?peekJsonScalar(js, ["api-mode", "apiMode"])
      let isApi =
        if peeked.isSome():
          ?parseKnobScalar(bool, peeked.get())
        else:
          true
      if isApi:
        return parseLeafJsonFlexible(js)
      return parseLeafJsonKernel(js)

    let sApi = dispatchJson(apiJs).valueOr:
      raiseAssert error
    let sKern = dispatchJson(kernJs).valueOr:
      raiseAssert error
    check:
      sApi.state.ctrl.apiMode and sApi.state.net.tcpPort == Port(0)
      not sKern.state.ctrl.apiMode and sKern.state.net.tcpPort == Port(60005)

  test "init<Surf>Session and overlays param on load<Surf>/parse<Surf> preserve surface contracts":
    # `initLeafJsonFlexibleSession()` enforces surface `requires mode` and `defaults tcpPort = 0`.
    check initLeafJsonFlexibleSession().isErr()
    let modeOv = KnobOverlay(
      rank: LeafPanel.rank("mode"),
      name: "edge",
      entries: @[knobEntry("mode", "Edge"), knobEntry("relay", false)],
    )
    let presetOv = KnobOverlay(
      rank: LeafPanel.rank("preset"),
      name: "twn",
      entries: @[
        knobEntry("relay", true),
        knobEntry(
          "max-size",
          uint64(2048),
          mandatory = true,
          mandatoryMsg = "preset locks max-size",
        ),
      ],
    )
    let fromInit = initLeafJsonFlexibleSession(overlays = [modeOv, presetOv]).valueOr:
      raiseAssert error
    check:
      fromInit.state.ctrl.mode == Opt.some("Edge")
      fromInit.state.net.tcpPort == Port(0) # surface default preserved
      fromInit.state.net.relay # preset outranks mode
      fromInit.state.net.maxSize == ByteSize(2048)

    # `parse<Surf>(..., overlays = [...])` composes JSON + mode + preset atomically.
    let parsed = parseLeafJsonFlexible(
      """{"relay": false}""", overlays = [modeOv, presetOv]
    ).valueOr:
      raiseAssert error
    check:
      not parsed.state.net.relay # json outranks preset
      parsed.state.net.maxSize == ByteSize(2048)
      parsed.source("max-size") == "preset (twn)"

    # Empty JSON with overlays does not append a dead empty `"json"` overlay.
    let emptyJs = parseLeafJsonFlexible("{}", overlays = [modeOv]).valueOr:
      raiseAssert error
    check:
      emptyJs.overlays.len == 1
      emptyJs.overlays[0].name == "edge"

    # Mandatory lock in extra overlay rejects conflicting JSON override atomically.
    let lockFail =
      parseLeafJsonFlexible("""{"max-size": 4096}""", overlays = [modeOv, presetOv])
    check:
      lockFail.isErr()
      lockFail.error() == "preset locks max-size"

    # `load<Surf>(..., overlays = [...])` injects fallback presets and higher-rank org policy without double parsing.
    let orgOv = KnobOverlay(
      rank: LeafPanel.rank("org"), name: "corp", entries: @[knobEntry("relay", false)]
    )
    let cliLoaded = loadLeafCli(
      args = @["--listen-port=61234", "--relay=true"],
      readEnv = false,
      overlays = [presetOv, orgOv],
    ).valueOr:
      raiseAssert error
    require cliLoaded.kind == KnobLoadKind.klLoaded
    check:
      cliLoaded.session.state.net.tcpPort == Port(61234)
      not cliLoaded.session.state.net.relay # org outranks cli
      cliLoaded.session.state.net.maxSize == ByteSize(2048) # preset fallback applied

  test "JSON key styles (kebab, camel, flexible), wireMetas, and toJson(camelKeys = true)":
    # Strict kebab-case: accepts `tcp-port`, rejects `tcpPort` via `removed` tombstone, rejects wrong case.
    let kOk = parseLeafJsonKebab("""{"tcp-port": 60011, "api-token": "tok"}""").valueOr:
      raiseAssert error
    let kLegacy = parseLeafJsonKebab("""{"tcpPort": 60011, "api-token": "tok"}""")
    let kWrongCase = parseLeafJsonKebab("""{"TCP-PORT": 60011, "api-token": "tok"}""")
    let kAliasExact = parseLeafJsonKebab("""{"legacyToken": "tok"}""").valueOr:
      raiseAssert error
    let kAliasWrongCase = parseLeafJsonKebab("""{"legacytoken": "tok"}""")
    check:
      kOk.state.net.tcpPort == Port(60011)
      kLegacy.isErr() and kLegacy.error() == "use kebab-case 'tcp-port'"
      kWrongCase.isErr() and "unknown config fields" in kWrongCase.error()
      kAliasExact.state.net.apiToken.reveal() == "tok"
      kAliasWrongCase.isErr()

    # Strict camelCase with `rename tcpPort as "listen-port"`: accepts `listenPort` and `apiToken`,
    # rejects `tcp-port` and `listen-port` via `removed` (order-independently even when paired with live key).
    let cOk = parseLeafJsonCamel(
      """{"listenPort": 60022, "apiToken": "tok", "maxSize": 4096}"""
    ).valueOr:
      raiseAssert error
    let cRemoved = parseLeafJsonCamel("""{"tcp-port": 60022, "apiToken": "tok"}""")
    let cRemovedBothOrder1 = parseLeafJsonCamel(
      """{"listenPort": 60022, "tcp-port": 60022, "apiToken": "tok"}"""
    )
    let cRemovedBothOrder2 = parseLeafJsonCamel(
      """{"tcp-port": 60022, "listenPort": 60022, "apiToken": "tok"}"""
    )
    let cRemovedOldCamel =
      parseLeafJsonCamel("""{"tcpPort": 60022, "apiToken": "tok"}""")
    let cKebab = parseLeafJsonCamel("""{"listen-port": 60022, "apiToken": "tok"}""")
    let cMissingReq = parseLeafJsonCamel("""{"listenPort": 60022}""")
    check:
      cOk.state.net.tcpPort == Port(60022)
      cOk.state.net.maxSize == ByteSize(4096)
      cRemoved.isErr() and cRemoved.error() == "use camelCase 'listenPort'"
      cRemovedOldCamel.isErr() and
        cRemovedOldCamel.error() == "use camelCase 'listenPort' (old camel)"
      cRemovedBothOrder1.isErr() and
        cRemovedBothOrder1.error() == "use camelCase 'listenPort'"
      cRemovedBothOrder2.isErr() and
        cRemovedBothOrder2.error() == "use camelCase 'listenPort'"
      cKebab.isErr() and cKebab.error() == "use camelCase 'listenPort' (renamed)"
      cMissingReq.isErr() and cMissingReq.error() == "missing required knob: 'apiToken'"

    # Mixed `cli + toml + json(keys = camel)` surface projects destination-codec spelling
    # regardless of whether the session started from `init`, `load`, or `parse`.
    let dualCliMiss = loadDualCliCamel(@[], readEnv = false)
    let dualInitMiss = initDualCliCamelSession()
    let dualInitOk = initDualCliCamelSession(
      overlays = @[
        KnobOverlay(
          rank: LeafPanel.rank("preset"),
          name: "seed",
          entries: @[knobEntry("tcp-port", 60044'u16), knobEntry("api-token", "tok")],
        )
      ]
    ).valueOr:
      raiseAssert error
    let dualLoadOk = loadDualCliCamel(
      @["--listen-port=60045", "--api-token=tok"], readEnv = false
    ).valueOr:
      raiseAssert error
    require dualLoadOk.kind == KnobLoadKind.klLoaded
    let dualJsonMiss = parseDualCliCamel("{}")
    let dualJsonOk = parseDualCliCamel("""{"listenPort": 60044, "apiToken": "tok"}""").valueOr:
      raiseAssert error
    let dualJsonDump = toJson(dualJsonOk)
    let dualInitJsonDump = toJson(dualInitOk)
    let dualLoadJsonDump = toJson(dualLoadOk.session)
    let dualJsonTomlDump = toToml(dualJsonOk)
    check:
      dualCliMiss.isErr() and dualCliMiss.error() == "missing required knob: 'api-token'"
      dualInitMiss.isErr() and
        dualInitMiss.error() == "missing required knob: 'api-token'"
      "listen-port = 60044" in toToml(dualInitOk)
      "listen-port=60044" in dualInitOk.explain()
      "\"listenPort\": 60044" in dualInitJsonDump
      "\"listenPort\": 60045" in dualLoadJsonDump
      "listen-port = 60044" in dualJsonTomlDump
      "listenPort" notin dualJsonTomlDump
      dualJsonMiss.isErr() and
        dualJsonMiss.error() == "missing required knob: 'apiToken'"
      "\"listenPort\": 60044" in dualJsonDump
      "\"apiToken\": \"<redacted>\"" in dualJsonDump
      # Redacted `<redacted>` dumps and masked `session.overlays` are rejected as secrets.
      parseDualCliCamel(dualJsonDump).isErr()
      initDualCliCamelSession(overlays = dualJsonOk.overlays).isErr()

    # Programmatic overlays on unadmitted/forbidden knobs appear in `explain()` but never
    # widen serialized surface output (`toJson` / `toToml`).
    var kernelSess = parseLeafJsonKernel("""{"tcp-port": 60011}""").valueOr:
      raiseAssert error
    check kernelSess
      .apply(
        KnobOverlay(
          rank: LeafPanel.rank("preset"),
          name: "internal-mode",
          entries: @[knobEntry("mode", "Core")],
        )
      )
      .isOk()
    check:
      "mode=Core" in kernelSess.explain()
      "\"mode\"" notin toJson(kernelSess)
      "\nmode =" notin ("\n" & toToml(kernelSess))

    # Wire overlay `(rank, name)` collisions are rejected deterministically, while
    # `parse<Surf>Overlay(..., rank = ..., name = ...)` layers cleanly.
    let rawJsonOv = parseCamelRoundTripOverlay("""{"listenPort": 60031}""").valueOr:
      raiseAssert error
    let collideNonEmpty =
      parseCamelRoundTrip("""{"maxSize": 4096}""", overlays = [rawJsonOv])
    let collideEmpty = parseCamelRoundTrip("{}", overlays = [rawJsonOv])
    let presetJsonOv = parseCamelRoundTripOverlay(
      """{"listenPort": 60031, "maxSize": 4096}""",
      rank = LeafPanel.rank("preset"),
      name = "base-preset",
    ).valueOr:
      raiseAssert error
    let layeredOk = parseCamelRoundTrip(
      """{"maxSize": 8192}""", overlays = [presetJsonOv]
    ).valueOr:
      raiseAssert error
    let cliCollide = loadDualCliCamel(
      @["--api-token=tok"],
      readEnv = false,
      overlays = @[
        KnobOverlay(rank: krCli, name: "cli", entries: @[knobEntry("tcp-port", 1'u16)])
      ],
    )
    check:
      collideNonEmpty.isErr() and
        "collides with reserved wire overlay" in collideNonEmpty.error()
      collideEmpty.isErr() and
        "collides with reserved wire overlay" in collideEmpty.error()
      layeredOk.state.net.tcpPort == Port(60031)
      layeredOk.state.net.maxSize == ByteSize(8192)
      cliCollide.isErr() and "collides with reserved wire overlay" in cliCollide.error()

    # Caller `overlays` participate in rank-ordered TOML `via` file selection.
    let orgToml = getTempDir() / ("knobs_org_" & $getCurrentProcessId() & ".toml")
    let cliToml = getTempDir() / ("knobs_cli_" & $getCurrentProcessId() & ".toml")
    writeFile(orgToml, "listen-port = 61111\n")
    writeFile(cliToml, "listen-port = 62222\n")
    defer:
      if fileExists(orgToml):
        removeFile(orgToml)
      if fileExists(cliToml):
        removeFile(cliToml)
    let presetFileOv = KnobOverlay(
      rank: LeafPanel.rank("preset"),
      name: "preset-file",
      entries: @[knobEntry("config-file", orgToml)],
    )
    let fromOverlayToml = loadLeafCli(@[], readEnv = false, overlays = [presetFileOv]).valueOr:
      raiseAssert error
    require fromOverlayToml.kind == KnobLoadKind.klLoaded
    check:
      fromOverlayToml.session.state.ctrl.configFile == orgToml
      fromOverlayToml.session.state.net.tcpPort == Port(61111)
    # CLI outranks `preset`, so CLI's `--config-file` wins over `preset`.
    let cliBeatsPreset = loadLeafCli(
      @["--config-file=" & cliToml], readEnv = false, overlays = [presetFileOv]
    ).valueOr:
      raiseAssert error
    require cliBeatsPreset.kind == KnobLoadKind.klLoaded
    check:
      cliBeatsPreset.session.state.ctrl.configFile == cliToml
      cliBeatsPreset.session.state.net.tcpPort == Port(62222)
    # Higher-rank overlay (`org > cli > toml`) wins over CLI `--config-file`.
    let orgTomlPlain = getTempDir() / ("knobs_org2_" & $getCurrentProcessId() & ".toml")
    let cliTomlPlain = getTempDir() / ("knobs_cli2_" & $getCurrentProcessId() & ".toml")
    writeFile(orgTomlPlain, "port = 9111\n")
    writeFile(cliTomlPlain, "port = 9222\n")
    defer:
      if fileExists(orgTomlPlain):
        removeFile(orgTomlPlain)
      if fileExists(cliTomlPlain):
        removeFile(cliTomlPlain)
    let orgMandOv = KnobOverlay(
      rank: OrgTomlPanel.rank("org"),
      name: "corp",
      entries: @[knobEntry("config-file", orgTomlPlain, mandatory = true)],
    )
    let orgWins = loadOrgTomlCli(
      @["--config-file=" & cliTomlPlain], readEnv = false, overlays = [orgMandOv]
    ).valueOr:
      raiseAssert error
    require orgWins.kind == KnobLoadKind.klLoaded
    check:
      orgWins.session.state.c.configFile == orgTomlPlain
      orgWins.session.state.c.port == 9111'u16
    # Named-overlay replacement applies before TOML path selection: replacing `corp`
    # with an overlay that drops `config-file` does not load the replaced overlay's file.
    let orgStaleFile = KnobOverlay(
      rank: OrgTomlPanel.rank("org"),
      name: "corp",
      entries: @[knobEntry("config-file", "/nonexistent/should_not_be_opened.toml")],
    )
    let orgReplaced = KnobOverlay(
      rank: OrgTomlPanel.rank("org"),
      name: "corp",
      entries: @[knobEntry("port", 7777'u16)],
    )
    let orgReplOk = loadOrgTomlCli(
      @[], readEnv = false, overlays = [orgStaleFile, orgReplaced]
    ).valueOr:
      raiseAssert error
    require orgReplOk.kind == KnobLoadKind.klLoaded
    check:
      orgReplOk.session.state.c.configFile == ""
      orgReplOk.session.state.c.port == 7777'u16

    # `wireMetas<Surf>()` projects renames AND camelCase while `metas<Surf>()` stays canonical.
    var cliCanonNames, cliWireNames, cliWireTlsReqs: seq[string]
    for m in metasLeafCli():
      cliCanonNames.add(m.name)
    for m in wireMetasLeafCli():
      cliWireNames.add(m.name)
      if m.name == "tls":
        cliWireTlsReqs = m.requires
    check:
      "tcp-port" in cliCanonNames
      "listen-port" in cliWireNames and "tcp-port" notin cliWireNames
      "tls-cert-file" in cliWireTlsReqs

    var camelCanonNames, camelWireNames: seq[string]
    for m in metasLeafJsonCamel():
      camelCanonNames.add(m.name)
    for m in wireMetasLeafJsonCamel():
      camelWireNames.add(m.name)
    check:
      "tcp-port" in camelCanonNames
      "api-token" in camelCanonNames
      "listenPort" in camelWireNames
      "apiToken" in camelWireNames
      "gatedEndpoint" in camelWireNames

    # `toJson(session)` on a camelCase surface emits camelCase wire keys automatically,
    # and `toJson(obj, camelKeys = true)` emits camelCase keys for round-tripping.
    let camelDump = toJson(cOk)
    check:
      "\"listenPort\": 60022" in camelDump
      "\"maxSize\": 4096" in camelDump
      "\"apiToken\": \"<redacted>\"" in camelDump
      "\"secretEp\": \"<redacted>\"" in camelDump
      parseJsonFlatObject(camelDump).isOk()
      parseLeafJsonCamel(camelDump).isErr()

    let rtSrc = parseCamelRoundTrip(
      """{
        "listenPort": 60033,
        "endpoint": {"kind": "extip", "host": "2.3.4.5", "port": 7777},
        "rules": [{"service": "store", "limit": 42}],
        "maxSize": 8192
      }"""
    ).valueOr:
      raiseAssert error
    let rtJson = toJson(rtSrc)
    let rtBack = parseCamelRoundTrip(rtJson).valueOr:
      raiseAssert error
    check:
      rtBack.state.net.tcpPort == Port(60033)
      rtBack.state.net.endpoint ==
        EndpointSpec(kind: "extip", host: "2.3.4.5", port: 7777)
      rtBack.state.net.rules == @[RuleEntry(service: "store", limit: 42'u64)]
      rtBack.state.net.maxSize == ByteSize(8192)
    let rawCamel = toJson(rtSrc.state.net, camelKeys = true)
    check:
      "\"tcpPort\": 60033" in rawCamel
      "\"maxSize\": 8192" in rawCamel

    # `knobs` does not leak `JsonKeyStyle` in the root namespace.
    check:
      not compiles(JsonKeyStyle.jksCamel)

  test "KnobNotice exposes structured rank and winnerRank across nkShadowed, nkGateIgnored, and nkUnknownKey":
    putEnv("LEAFD_UNKNOWN_BOGUS_KEY", "1")
    putEnv("LEAFD_RELAY", "true")
    defer:
      delEnv("LEAFD_UNKNOWN_BOGUS_KEY")
      delEnv("LEAFD_RELAY")

    let presetOv = KnobOverlay(
      rank: LeafPanel.rank("preset"),
      name: "twn",
      entries:
        @[knobEntry("relay", false), knobEntry("gated-endpoint", "extip:9.9.9.9:100")],
    )
    let loaded = loadLeafCli(
      args = @["--relay=true", "--listen-port=60050"],
      readEnv = true,
      overlays = [presetOv],
    ).valueOr:
      raiseAssert error
    require loaded.kind == KnobLoadKind.klLoaded

    var sawUnknownEnv = false
    var sawPresetShadow = false
    var sawPresetGateIgnored = false
    for n in loaded.session.notices:
      case n.kind
      of KnobNoticeKind.nkUnknownKey:
        if n.key == "LEAFD_UNKNOWN_BOGUS_KEY":
          sawUnknownEnv = true
          check n.rank == krEnv
      of KnobNoticeKind.nkShadowed:
        if n.key == "relay" and n.rank == LeafPanel.rank("preset"):
          sawPresetShadow = true
          check n.winnerRank == krCli
      of KnobNoticeKind.nkGateIgnored:
        if n.key == "gated-endpoint":
          sawPresetGateIgnored = true
          check n.rank == LeafPanel.rank("preset")
    check:
      sawUnknownEnv
      sawPresetShadow
      sawPresetGateIgnored

  test "fieldsDiffer is structural and REFC-safe; knobs/testing catches unmapped options, bad errors, and conflicting gates":
    # Structural `fieldsDiffer` treats distinct heap allocations with equal content as equal.
    let s1 = @["alpha", "beta"]
    var s2 = newSeq[string]()
    s2.add("alpha")
    s2.add("beta")
    let t1 = LoweredTarget(
      rules: @[RuleEntry(service: "relay", limit: 10)],
      tls: TargetVariant(kind: tvActive, cert: "a", key: "b"),
    )
    let t2 = LoweredTarget(
      rules: @[RuleEntry(service: "relay", limit: 10)],
      tls: TargetVariant(kind: tvActive, cert: "a", key: "b"),
    )
    let t3 = LoweredTarget(
      rules: @[RuleEntry(service: "relay", limit: 10)],
      tls: TargetVariant(kind: tvActive, cert: "a", key: "c"),
    )
    check:
      not fieldsDiffer(s1, s2)
      not fieldsDiffer(t1, t2)
      fieldsDiffer(t1, t3)
      not fieldsDiffer(secret("x"), secret("x"))
      fieldsDiffer(secret("x"), secret("y"))

    let baseSess = initLeafJsonFlexibleSession(
      overlays = @[
        KnobOverlay(
          rank: LeafPanel.rank("mode"),
          name: "core",
          entries: @[knobEntry("mode", "Core")],
        )
      ]
    ).valueOr:
      raiseAssert error

    # Setup overlay satisfies `tls --> tlsCert` when `verifyKnobEffects` auto-opens `tls`.
    let setupOv = KnobOverlay(
      rank: krJson, name: "setup-tls", entries: @[knobEntry("tls-cert", "/etc/c.pem")]
    )

    # 1. Catch the intentionally unmapped `unmapped-flag` knob!
    let caughtUnmapped = verifyKnobEffects(
      LeafPanel,
      baseSess,
      metasLeafJsonFlexible(),
      krJson,
      proc(
          s: KnobSession[LeafPanelState]
      ): Result[LoweredTarget, string] {.gcsafe, raises: [].} =
        lowerLeaf(s, includeUnmapped = false),
      setupOverlays = [setupOv],
    )
    check:
      caughtUnmapped.isErr()
      "unmapped-flag" in caughtUnmapped.error()

    # 2. Ignoring `unmapped-flag` (or wiring it in `lower`) makes the entire panel pass —
    # including `ephemeral >< tls` conflicting gates, HoleEnum, Secret, OptGroup, and custom types!
    let wiredOk = verifyKnobEffects(
      LeafPanel,
      baseSess,
      metasLeafJsonFlexible(),
      krJson,
      proc(
          s: KnobSession[LeafPanelState]
      ): Result[LoweredTarget, string] {.gcsafe, raises: [].} =
        lowerLeaf(s, includeUnmapped = true),
      setupOverlays = [setupOv],
    )
    check wiredOk.isOk()

    let ignoredOk = verifyKnobEffects(
      LeafPanel,
      baseSess,
      metasLeafJsonFlexible(),
      krJson,
      proc(
          s: KnobSession[LeafPanelState]
      ): Result[LoweredTarget, string] {.gcsafe, raises: [].} =
        lowerLeaf(s, includeUnmapped = false),
      setupOverlays = [setupOv],
      ignoreKeys = ["unmapped-flag"],
    )
    check ignoredOk.isOk()

    # 3. Unexpected `lower` error does NOT falsely pass (must opt in via `expectErrorKeys`).
    var badOverrides = initTable[string, seq[KnobVal]]()
    badOverrides["max-size"] = @[toKnobVal(999999'u64)]
    let unexpectedErr = verifyKnobEffects(
      LeafPanel,
      baseSess,
      metasLeafJsonFlexible(),
      krJson,
      proc(
          s: KnobSession[LeafPanelState]
      ): Result[LoweredTarget, string] {.gcsafe, raises: [].} =
        lowerLeaf(s, includeUnmapped = true),
      setupOverlays = [setupOv],
      sampleOverrides = badOverrides,
    )
    check:
      unexpectedErr.isErr()
      "max-size" in unexpectedErr.error()
      "lower failed unexpectedly" in unexpectedErr.error()

    let expectedErrOk = verifyKnobEffects(
      LeafPanel,
      baseSess,
      metasLeafJsonFlexible(),
      krJson,
      proc(
          s: KnobSession[LeafPanelState]
      ): Result[LoweredTarget, string] {.gcsafe, raises: [].} =
        lowerLeaf(s, includeUnmapped = true),
      setupOverlays = [setupOv],
      sampleOverrides = badOverrides,
      expectErrorKeys = ["max-size"],
    )
    check expectedErrOk.isOk()

    # 4. Missing custom `knobSamples` is reported clearly unless `sampleOverrides` is passed.
    let unsampSess = initUnsampledPanelSession()
    let missingSamp = verifyKnobEffects(
      UnsampledPanel,
      unsampSess,
      UnsampledPanel.allMetas,
      krJson,
      proc(
          s: KnobSession[UnsampledPanelState]
      ): Result[string, string] {.gcsafe, raises: [].} =
        ok(s.state.u.custom.raw),
    )
    check:
      missingSamp.isErr()
      "knobs missing samples: custom" in missingSamp.error()

    var customOverrides = initTable[string, seq[KnobVal]]()
    customOverrides["custom"] = @[toKnobVal("hello")]
    let overrideOk = verifyKnobEffects(
      UnsampledPanel,
      unsampSess,
      UnsampledPanel.allMetas,
      krJson,
      proc(
          s: KnobSession[UnsampledPanelState]
      ): Result[string, string] {.gcsafe, raises: [].} =
        ok(s.state.u.custom.raw),
      sampleOverrides = customOverrides,
    )
    check overrideOk.isOk()

    # 5. Rejects typoed keys in ignoreKeys / expectErrorKeys / sampleOverrides and unknown probeRank
    # (passing valid `sampleOverrides` so each guard is tested non-vacuously with exact diagnostics).
    var badSampleOverrides = customOverrides
    badSampleOverrides["no-such-sample"] = @[toKnobVal("x")]
    let badIgnoreErr = verifyKnobEffects(
      UnsampledPanel,
      unsampSess,
      UnsampledPanel.allMetas,
      krJson,
      proc(
          s: KnobSession[UnsampledPanelState]
      ): Result[string, string] {.gcsafe, raises: [].} =
        ok(s.state.u.custom.raw),
      sampleOverrides = customOverrides,
      ignoreKeys = ["no-such-knob"],
    )
    let badExpectErr = verifyKnobEffects(
      UnsampledPanel,
      unsampSess,
      UnsampledPanel.allMetas,
      krJson,
      proc(
          s: KnobSession[UnsampledPanelState]
      ): Result[string, string] {.gcsafe, raises: [].} =
        ok(s.state.u.custom.raw),
      sampleOverrides = customOverrides,
      expectErrorKeys = ["no-such-expect"],
    )
    let badOverrideErr = verifyKnobEffects(
      UnsampledPanel,
      unsampSess,
      UnsampledPanel.allMetas,
      krJson,
      proc(
          s: KnobSession[UnsampledPanelState]
      ): Result[string, string] {.gcsafe, raises: [].} =
        ok(s.state.u.custom.raw),
      sampleOverrides = badSampleOverrides,
    )
    let badRankErr = verifyKnobEffects(
      UnsampledPanel,
      unsampSess,
      UnsampledPanel.allMetas,
      KnobRank("bogus"),
      proc(
          s: KnobSession[UnsampledPanelState]
      ): Result[string, string] {.gcsafe, raises: [].} =
        ok(s.state.u.custom.raw),
      sampleOverrides = customOverrides,
    )
    check:
      badIgnoreErr.isErr() and
        "ignoreKeys references unknown knob: 'no-such-knob'" in badIgnoreErr.error()
      badExpectErr.isErr() and
        "expectErrorKeys references unknown knob: 'no-such-expect'" in
        badExpectErr.error()
      badOverrideErr.isErr() and
        "sampleOverrides references unknown knob: 'no-such-sample'" in
        badOverrideErr.error()
      badRankErr.isErr() and
        "probeRank 'bogus' is not declared in panel precedence" in badRankErr.error()

    # 6. Baseline stability canary rejects fresh `ref` / pointer-compared Targets instead of false-passing.
    type RefBox = ref object
      val: int

    let refCanary = verifyKnobEffects(
      UnsampledPanel,
      unsampSess,
      UnsampledPanel.allMetas,
      krJson,
      proc(
          s: KnobSession[UnsampledPanelState]
      ): Result[RefBox, string] {.gcsafe, raises: [].} =
        # Ignores `s` completely, yet allocates a fresh `ref` every call!
        ok(RefBox(val: 1)),
      sampleOverrides = customOverrides,
    )
    check:
      refCanary.isErr()
      "non-deterministic or Target contains pointer-compared" in refCanary.error()

    # 7. Fixpoint gate opening handles gate-to-gate `alpha --> zeta` regardless of alphabet,
    # unenriched `schemaMetas`, and `Secret[bool]` gate parents.
    let chainSess = initSession(ChainPanel, ChainConf()).valueOr:
      raiseAssert error
    let chainOk = verifyKnobEffects(
      ChainPanel,
      chainSess,
      schemaMetas(ChainConf()), # intentionally unenriched `m.parent == ""`
      krJson,
      proc(
          s: KnobSession[ChainConf]
      ): Result[(bool, string, bool), string] {.gcsafe, raises: [].} =
        ok((s.state.alpha.reveal(), s.state.alphaChild, s.state.zeta)),
    )
    check chainOk.isOk()

    # 8. `setupOverlays` that only park deferred gated children are preserved even when an
    # alphabetically earlier gate (`alpha`) conflicts with `beta` (`alpha >< beta`, `beta --> betaChild`).
    let confBase = initConflictSetupPanelSession()
    let confSetup = KnobOverlay(
      rank: krJson, name: "defer-beta", entries: @[knobEntry("beta-child", "seed")]
    )
    let confOk = verifyKnobEffects(
      ConflictSetupPanel,
      confBase,
      ConflictSetupPanel.allMetas,
      krJson,
      proc(
          s: KnobSession[ConflictSetupPanelState]
      ): Result[(bool, string, bool, string), string] {.gcsafe, raises: [].} =
        ok((s.state.c.alpha, s.state.c.alphaChild, s.state.c.beta, s.state.c.betaChild)),
      setupOverlays = [confSetup],
    )
    check confOk.isOk()

    # 9. Bounded integer ranges (`range[1024..65535]`, `range[-10..-1]`) never crash with
    # `RangeDefect`, and custom-encoded `distinct` types sample through `toKnobScalar`.
    let rdSess = initRangeDistPanelSession()
    let rdOk = verifyKnobEffects(
      RangeDistPanel,
      rdSess,
      RangeDistPanel.allMetas,
      krJson,
      proc(
          s: KnobSession[RangeDistPanelState]
      ): Result[(int, int, int), string] {.gcsafe, raises: [].} =
        ok((int(s.state.r.port), int(s.state.r.offset), int(s.state.r.pct))),
    )
    check rdOk.isOk()

    # 10. Mutual bool requirements (`a --> b; b --> a; a ?> child`) open atomically, and
    # gated children conflicting with another auto-opened gate (`tlsCert >< acme`) fall back
    # to a minimal gate baseline.
    let mcSess = initMutualConflictPanelSession()
    let mcReport = auditKnobEffects(
      MutualConflictPanel,
      mcSess,
      MutualConflictPanel.allMetas,
      krJson,
      proc(
          s: KnobSession[MutualConflictPanelState]
      ): Result[(bool, bool, string, bool, string, bool, string), string] {.
          gcsafe, raises: []
      .} =
        ok(
          (
            s.state.m.a, s.state.m.b, s.state.m.aChild, s.state.m.tls,
            s.state.m.tlsCert, s.state.m.acme, s.state.m.acmeEmail,
          )
        ),
    ).valueOr:
      raiseAssert error
    check:
      # `a-child` opens atomically via `{a, b}`, and `tls-cert` recovers via minimal gate baseline.
      "a-child" in mcReport.checked
      "tls" in mcReport.checked
      "tls-cert" in mcReport.checked
      "acme" in mcReport.checked
      "acme-email" in mcReport.checked
      # Mutually locked `a <-> b` cannot toggle singly, so they honestly report applyFailed.
      mcReport.applyFailed.hasKey("a")
      mcReport.applyFailed.hasKey("b")
      mcReport.unmapped.len == 0

    # 11. Invalid `baseSession` (missing required knob) is not admitted as a valid baseline,
    # preventing a false pass when `lower` only inspects `token.len > 0`.
    let invalidReqBase = initReqOnlyPanelSession()
    let invalidReqCheck = verifyKnobEffects(
      ReqOnlyPanel,
      invalidReqBase,
      ReqOnlyPanel.allMetas,
      krJson,
      proc(
          s: KnobSession[ReqOnlyPanelState]
      ): Result[bool, string] {.gcsafe, raises: [].} =
        ok(s.state.r.token.len > 0),
    )
    check:
      invalidReqCheck.isErr()
      "baseSession is invalid or failed to lower" in invalidReqCheck.error()

    # 12. Implies-bridged prerequisites (`g ?> gChild; g ==> b; b --> c`) open atomically,
    # and a higher-ranked overlay holding `g = false` does not loop or accumulate overlays.
    let igBase = initImpliesGatePanelSession()
    let igReport = auditKnobEffects(
      ImpliesGatePanel,
      igBase,
      ImpliesGatePanel.allMetas,
      krJson,
      proc(
          s: KnobSession[ImpliesGatePanelState]
      ): Result[(bool, string, bool, bool), string] {.gcsafe, raises: [].} =
        ok((s.state.i.g, s.state.i.gChild, s.state.i.b, s.state.i.c)),
    ).valueOr:
      raiseAssert error
    check:
      "g-child" in igReport.checked
      "g" in igReport.checked
      "c" in igReport.checked
      # `b` needs `c = true` with `g = false` (`g ==> b`, `b --> c`), so without
      # `setupOverlays` it honestly reports `applyFailed`; supplying `c = true` passes all.
      igReport.applyFailed.hasKey("b")
      igReport.unmapped.len == 0
    check verifyKnobEffects(
      ImpliesGatePanel,
      igBase,
      ImpliesGatePanel.allMetas,
      krJson,
      proc(
          s: KnobSession[ImpliesGatePanelState]
      ): Result[(bool, string, bool, bool), string] {.gcsafe, raises: [].} =
        ok((s.state.i.g, s.state.i.gChild, s.state.i.b, s.state.i.c)),
      setupOverlays =
        @[KnobOverlay(rank: krJson, name: "seed-c", entries: @[knobEntry("c", true)])],
    )
      .isOk()

    var lockedGateBase = initImpliesGatePanelSession()
    check lockedGateBase
      .apply(
        KnobOverlay(
          rank: ImpliesGatePanel.rank("org"),
          name: "lock-g-off",
          entries: @[knobEntry("g", false)],
        )
      )
      .isOk()
    var maxOverlaysSeen = 0
    let lockedReport = auditKnobEffects(
      ImpliesGatePanel,
      lockedGateBase,
      ImpliesGatePanel.allMetas,
      krJson,
      proc(
          s: KnobSession[ImpliesGatePanelState]
      ): Result[(bool, string, bool, bool), string] {.gcsafe, raises: [].} =
        if s.overlays.len > maxOverlaysSeen:
          maxOverlaysSeen = s.overlays.len
        ok((s.state.i.g, s.state.i.gChild, s.state.i.b, s.state.i.c)),
    ).valueOr:
      raiseAssert error
    check:
      lockedReport.applyFailed.hasKey("g-child")
      "could not be opened" in lockedReport.applyFailed["g-child"]
      # Base has 1 org overlay; a single probe adds at most 1 anonymous overlay (no G^2 growth).
      maxOverlaysSeen <= 2
