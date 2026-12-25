## Torture-gauntlet & convergence regression suite covering every confirmed P0/P1/P2
## defect plus architectural convergence invariants (single engine, wire->overlays, Secret[T]).

import std/[net, os, strutils, tables, unittest]
when defined(posix):
  import std/posix
import knobs, knobs/net, knobs/scalars
import knobs/internal/[parsers, reflect, schema, types, wire_cli, wire_json, wire_toml]

type
  HoleyCode = enum
    hcZero = 0
    hcFive = 5
    hcTen = 10

  TortureRestSub* = object
    port* {.knob("REST port.").}: uint16 = 8645'u16
    admin* {.knob("REST admin.").}: bool = false

knobs TortureRequiredCheckConf:
  prog "treq"
  token Secret[string], "Required secret token.", required
  check token.reveal().len >= 8:
    "token must be at least 8 chars"

panel RequiredCheckPanel(req: TortureRequiredCheckConf):
  precedence orgPolicy > cli > default

  surface ReqCheckCli:
    prog "reqcheck"
    speaks cli
    admits TortureRequiredCheckConf

type
  DistinctTag = distinct string
  DistinctEndpoint = object
    tag: DistinctTag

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
    removed legacyCamelKey:
      "legacyCamelKey was removed"

  surface SymJson:
    speaks json
    admits tags
    forbids tls:
      "tls forbidden on SymJson"

knobs DottedProgConf:
  prog "my.service.app"
  port uint16, "Listen port.", default = 8080'u16

knobs TortureRenamedTomlConf:
  prog "tren"
  toml via = customCfg
  customCfg string, "Custom TOML path.", name = "conf"
  configFile string, "Unrelated config-file field."
  port uint16, "Port.", default = 8000'u16

knobs TortureWireConf:
  prog "twire"
  env "TWIRE", "TWIRE_OLD"
  toml via = configFile
  configFile string, "TOML file.", default = ""
  apiToken Secret[string], "API token.", abbr = "t", alias = "legacyToken"
  port uint32, "32-bit listen port.", default = 8080'u32
  ratio float32, "32-bit ratio.", default = 0.5'f32
  wideRatio float64, "64-bit ratio.", default = 0.5
  code HoleyCode, "Holey enum code.", default = hcZero
  timeout Seconds, "Timeout.", default = Seconds(10)
  bigNum uint64, "64-bit unsigned."
  offset int, "Signed offset."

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
    removed old_legacy_key:
      "old_legacy_key was removed"

  surface TortureCli:
    prog "torturecli"
    speaks cli, env("TORTURE", "TORTURE_LEGACY")
    admits tls, admin, relay, entryNodes, secretVal, rest, restPort, restAdmin, code,
      timeout, flags
    defaults rest = false

  surface EnvOnlySurf:
    speaks env("ENVONLY")
    admits tls, admin, secretVal

  surface TortureJson:
    speaks json
    admits tls, admin, secretVal

knobs GateAuditConf:
  tls bool, "Enable TLS."
  gatedSecret Secret[string], "Gated secret."
  secFlag Secret[bool], "Secret boolean flag."
  optSecFlag Opt[Secret[bool]], "Optional secret boolean.", default = Opt.some(secret(false))
  otherVal string, "Other conflicting value."
  forbField string, "Forbidden aliased field.", alias = "forbidCamel"

panel GateAuditPanel(ga: GateAuditConf):
  precedence orgPolicy > cli > env > default

  laws:
    tls ?> gatedSecret
    secFlag >< otherVal:
      "sec-flag conflicts with other-val"
    optSecFlag >< otherVal:
      "opt-sec-flag conflicts with other-val"

  surface GateAuditCli:
    prog "gateaudit"
    speaks cli, env("GAUDIT")
    admits tls, gatedSecret, secFlag, optSecFlag, otherVal
    forbids forbField:
      "$key is forbidden on GateAuditCli"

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
      parseFloatValue[float64]("1e-18446744073709551616").get() == 0.0
      parseFloatValue[float64]("0e18446744073709551616").get() == 0.0
      parseFloatValue[float64]("0." & repeat('0', 1000) & "5e1000").get() == 0.5
      parseFloatValue[float64]("0." & repeat('0', 1000) & "5e1001").get() == 5.0

    check:
      parseUnsignedValue[uint64]("18446744073709551615").get() == high(uint64)
      parseUnsignedValue[uint64]("18446744073709551616").isErr()
      parseUnsignedValue[uint64]("30000000000000000000").isErr()
      parseUnsignedValue[uint64]("100000000000000000000").isErr()
      parseUnsignedValue[uint64]("+42").get() == 42'u64
      parseSignedValue[int]("+42").get() == 42

    check:
      parseDurationSeconds(knobRaw("10s")).get() == 10'i64
      parseDurationSeconds(knobRaw("10 s")).isErr()
      parseDurationSeconds(knobRaw("10\tS")).isErr()

    check:
      parseEnumIgnoreCase[HoleyCode]("hcFive").get() == hcFive
      parseEnumIgnoreCase[HoleyCode]("HCTEN").get() == hcTen
      parseEnumIgnoreCase[HoleyCode]("hcBad").isErr()

  test "P0 strict RFC 8259 JSON rejects surrogate smuggling, NUL truncation, comments, leading zeros, raw ctrls":
    check:
      parseJsonFlatObject("""{"a": "hi\uD800,"b":1}""").isErr()
      parseJsonFlatObject("""{"a": "hi\u123,"b":1}""").isErr()
      parseJsonFlatObject("""{"name": "abc\uD800}""").isErr()
      parseJsonFlatObject("""{"a": "\udc00"}""").isErr()
      parseJsonFlatObject("""{"a": "\uD800\u0041"}""").isErr()
      parseJsonFlatObject("""{"a": "\uD83D\uDE00"}""").get()[0].val.items[0].raw ==
        "\xF0\x9F\x98\x80"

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

  test "Secret[T] redacts everywhere ($, member struct, field itself, AllMetas, explain, --help) and JSON/TOML syntax errors never echo keys":
    let loaded = loadTortureCli(@["--secret-val=topsecret_99"], readEnv = false).get()
    check:
      loaded.session.state.tb.secretVal.reveal() == "topsecret_99"
      "topsecret_99" notin $loaded
      "topsecret_99" notin $loaded.session
      "topsecret_99" notin $loaded.session.state
      "topsecret_99" notin $loaded.session.state.tb
      "topsecret_99" notin $loaded.session.state.tb.secretVal
      "topsecret_99" notin loaded.session.explain()
      "panel_default_secret" notin $TorturePanelAllMetas
      "panel_default_secret" notin helpTortureCli()

    let jsonErr1 = parseTortureJson("""{"secret-valSECRET99" "x"}""")
    let jsonErr2 = parseTortureJson("""{"secret-valSECRET99": [1,]}""")
    check:
      jsonErr1.isErr() and "SECRET99" notin jsonErr1.error()
      jsonErr2.isErr() and "SECRET99" notin jsonErr2.error()

    let tmpToml = getTempDir() / "knobs_torture_sec_err.toml"
    writeFile(tmpToml, "api-tokenSECRET99 = invalid_bare_word\n")
    defer:
      removeFile(tmpToml)
    let tomlSets = buildFlagSets(schemaMetas(TortureWireConf()))
    let tomlErr = readTomlFileValues(
      tmpToml, tomlSets.knownFlags, tomlSets.repeatableFlags, tomlSets.aliasToFlag
    )
    check tomlErr.isErr() and "SECRET99" notin tomlErr.error()

  test "P1 bounded TOML reader rejects non-regular files and handles UTF-8 BOM + parseToml":
    let tomlSets = buildFlagSets(schemaMetas(TortureWireConf()))
    when defined(posix):
      let devZero = readTomlFileValues(
        "/dev/zero", tomlSets.knownFlags, tomlSets.repeatableFlags, tomlSets.aliasToFlag
      )
      check devZero.isErr() and "regular file" in devZero.error()
      let fifoPath = getTempDir() / "knobs_torture_test.fifo"
      discard unlink(fifoPath.cstring)
      if mkfifo(fifoPath.cstring, 0o600) == 0:
        defer:
          discard unlink(fifoPath.cstring)
        let fifoErr = readTomlFileValues(
          fifoPath, tomlSets.knownFlags, tomlSets.repeatableFlags, tomlSets.aliasToFlag
        )
        check fifoErr.isErr() and "regular file" in fifoErr.error()
      let dirErr = readTomlFileValues(
        getTempDir(), tomlSets.knownFlags, tomlSets.repeatableFlags, tomlSets.aliasToFlag
      )
      check dirErr.isErr() and "regular file" in dirErr.error()

    let parsed = TortureWireConf.parseToml("\xEF\xBB\xBFport = 9191\noffset = +7\n")
    check:
      parsed.isOk()
      parsed.get().port == 9191'u32
      parsed.get().offset == 7

    check:
      TortureRenamedTomlConf.parseToml("conf = \"other.toml\"\n").isErr()
      TortureRenamedTomlConf.parseToml("config-file = \"allowed\"\nport = 7777\n").isOk()

  test "P1 multi-prefix unknownEnv, env alias, APP_CONFIG_FILE='', env-only surface, removed underscore":
    putEnv("TWIRE_OLD_TYPO_XYZ", "1")
    putEnv("TWIRE_LEGACY_TOKEN", "alias_tok_val")
    defer:
      delEnv("TWIRE_OLD_TYPO_XYZ")
      delEnv("TWIRE_LEGACY_TOKEN")
    let res = TortureWireConf.parse(@[], readEnv = true).get().session
    check:
      res.notices.len == 1
      res.notices[0].kind == KnobNoticeKind.nkUnknownEnv
      res.notices[0].key == "TWIRE_OLD_TYPO_XYZ"
      res.state.apiToken.reveal() == "alias_tok_val"

    # Env-only surface (without `cli`) works cleanly:
    putEnv("ENVONLY_TLS", "true")
    defer:
      delEnv("ENVONLY_TLS")
    let envOnly = loadEnvOnlySurf(args = @[], readEnv = true).get()
    check envOnly.session.state.tb.tls

    # Explicit APP_CONFIG_FILE="" suppresses default TOML file instead of silently loading it:
    delEnv("TWIRE_OLD_TYPO_XYZ")
    delEnv("TWIRE_LEGACY_TOKEN")
    let defToml = getTempDir() / "knobs_torture_def.toml"
    writeFile(defToml, "port = 9999\n")
    defer:
      removeFile(defToml)
    var metas = schemaMetas(TortureWireConf())
    for i in 0 ..< metas.len:
      if metas[i].name == "config-file":
        metas[i].defaultValue = defToml
    putEnv("TWIRE_CONFIG_FILE", "")
    defer:
      delEnv("TWIRE_CONFIG_FILE")
    let cleared = parseCliWireOverlays(
      metas, "twire", "", @["TWIRE"], args = @[], readEnv = true, supportToml = true
    ).get()
    var hasTomlOverlay = false
    var envClearedConfigFile = false
    for ov in cleared.overlays:
      if string(ov.rank) == "toml":
        hasTomlOverlay = true
      if string(ov.rank) == "env":
        for e in ov.entries:
          if e.key == "config-file" and e.val.items.len == 1 and e.val.items[0].raw == "":
            envClearedConfigFile = true
    check not hasTomlOverlay and envClearedConfigFile

    # `removed old_legacy_key` catches `TORTURE_OLD_LEGACY_KEY` env var:
    putEnv("TORTURE_OLD_LEGACY_KEY", "x")
    defer:
      delEnv("TORTURE_OLD_LEGACY_KEY")
    let remErr = loadTortureCli(@[], readEnv = true)
    check remErr.isErr() and "old_legacy_key was removed" in remErr.error()

  test "P1/P2 standalone required+check, dotted prog, empty seq -->, mandatory false behind closed gate, optGroup defaults, wire->overlays reload, retract/diff/outranks":
    check:
      TortureRequiredCheckConf.parse(@["--token=short"], readEnv = false).isErr()
      TortureRequiredCheckConf.parse(@["--token=longenough123"], readEnv = false).isOk()

    check DottedProgConf.parse(@["--port=9000"], readEnv = false).get().session.state.port ==
      9000'u16

    check loadTortureCli(@["--relay", "--entry-node="], readEnv = false).isErr()
    check loadTortureCli(@["--relay", "--entry-node=enr:ok"], readEnv = false).isOk()

    # Mandatory `false` behind a closed gate succeeds, and enforces if gate opens later:
    var s = initTorturePanelSession()
    let lockOff = KnobOverlay(
      rank: TorturePanel.rank("orgPolicy"),
      name: "no-admin",
      entries: @[
        knobEntry("admin", false, mandatory = true, mandatoryMsg = "admin forbidden")
      ],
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
    check tryAdmin.isErr() and tryAdmin.error() == "admin forbidden"

    # Surface setting `defaults rest = false` preserves schema `optGroup` port=9999 on `--rest`:
    let restReopened = loadTortureCli(@["--rest"], readEnv = false).get().session
    check:
      restReopened.state.tb.rest.isSome()
      restReopened.state.tb.rest.get().port == 9999'u16

    # Non-admitted knob applied via overlay appears in `explain()`:
    var surfLoaded = loadTortureCli(@[], readEnv = false).get()
    check surfLoaded.session
      .apply(
        KnobOverlay(
          rank: TorturePanel.rank("orgPolicy"),
          name: "extra",
          entries: @[knobEntry("extra-hidden", "visible-now")],
        )
      )
      .isOk()
    check "extra-hidden=visible-now" in surfLoaded.session.explain()

    # Named wire overlays (`parseTortureJsonOverlay`) allow live JSON reload & retraction!
    var wireSess = initTorturePanelSession()
    let jsonOv1 = parseTortureJsonOverlay("""{"tls": true, "admin": true}""").get()
    check:
      jsonOv1.rank == krJson
      jsonOv1.name == "json"
      wireSess.apply(jsonOv1).isOk()
      wireSess.state.tb.tls and wireSess.state.tb.admin
    # Reloading `"json"` with `admin` omitted cleanly reverts `admin` to default `false`!
    let jsonOv2 = parseTortureJsonOverlay("""{"tls": true}""").get()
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
        KnobOverlay(rank: TorturePanel.rank("tenant"), entries: @[knobEntry("tls", true)]),
        invariant = rejectHighTimeout,
      )
      .isErr()

    check s2.retract(TorturePanel.rank("orgPolicy"), "typed-vals").isOk()
    check:
      s2.overlays.len == 0
      s2.state.tb.code == hcZero
      s2.state.tb.timeout == Seconds(5)
      s2.retract(TorturePanel.rank("orgPolicy"), "").isErr()

    # Duplicate group type basename across distinct panel slots compiles and marks bare type ambiguous:
    const DupTypePanel = compilePanel(
      PanelSpec(precedence: @["orgPolicy", "default"]),
      [
        ("slotA", "SharedCfg", @[KnobMeta(name: "alpha", desc: "A.", typeName: "bool", isBool: true)]),
        ("slotB", "SharedCfg", @[KnobMeta(name: "beta", desc: "B.", typeName: "bool", isBool: true)]),
      ],
    )
    check DupTypePanel.precedence.len == 2
    check not compiles(
      (
        block:
          const BadAmb = compilePanel(
            PanelSpec(precedence: @["orgPolicy", "default"], hiddens: @["SharedCfg"]),
            [
              ("slotA", "SharedCfg", @[KnobMeta(name: "alpha", desc: "A.", typeName: "bool", isBool: true)]),
              ("slotB", "SharedCfg", @[KnobMeta(name: "beta", desc: "B.", typeName: "bool", isBool: true)]),
            ],
          )
      )
    )

  test "P1 JSON O(U) unknown-key scaling (5,000 distinct unknown keys completes quickly)":
    var parts = newSeqOfCap[string](5000)
    for i in 0 ..< 5000:
      parts.add("\"unk_" & $i & "\": 1")
    let payload = "{" & parts.join(",") & "}"
    let res = parseTortureJson(payload)
    check res.isErr() and "unknown config fields:" in res.error()

  test "Final cold-gate fixes: RFC 3629 UTF-8, TOML array cap, glued short-opt, deferredVal secret, Secret[bool], alias collisions":
    # P2-1: Strict RFC 3629 UTF-8 rejects overlong encodings and code points > U+10FFFF in JSON & TOML.
    for badUtf8 in [
      "\xE0\x80\xAF",       # overlong '/'
      "\xC0\xAF",           # overlong 2-byte '/'
      "\xF0\x80\x80\xAF",   # overlong 4-byte '/'
      "\xF4\x90\x80\x80",   # > U+10FFFF
      "\xED\xA0\x80",       # UTF-8 encoded lone surrogate
    ]:
      check not isValidUtf8Strict(badUtf8)
      check parseJsonFlatObject("{\"s\":\"" & badUtf8 & "\"}").isErr()
      check parseTomlFlat("s = \"" & badUtf8 & "\"\n").isErr()
    check isValidUtf8Strict("ok \xC3\xA9 \xE2\x82\xAC \xF0\x9F\x98\x80")

    # P2-7: TOML array item cap prevents memory amplification.
    check parseTomlFlat("a = [1, 2, 3]\n", maxArrayItems = 2).isErr()
    check parseTomlFlat("a = [1, 2]\n", maxArrayItems = 2).isOk()

    # P2-4: Glued short option never echoes secret value after `-t`.
    let gluedShort = TortureWireConf.parse(@["-tSUPERSECRET999"], readEnv = false)
    check:
      gluedShort.isErr()
      "SUPERSECRET999" notin gluedShort.error()
      "-t" in gluedShort.error()
    let gluedUnkShort = TortureWireConf.parse(@["-zSUPERSECRET999"], readEnv = false)
    check:
      gluedUnkShort.isErr()
      "SUPERSECRET999" notin gluedUnkShort.error()

    # P2-5: `deferredVal` redacts gated `Secret[T]` knobs so raw plaintext never leaks.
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
    check:
      dv.isSome()
      "top_secret_deferred_42" notin $dv.get()
      dv.get().items[0].raw == "<redacted>"
    # Opening the gate still replays the actual secret cleanly into `.reveal()`!
    check gs
      .apply(
        KnobOverlay(
          rank: GateAuditPanel.rank("cli"), entries: @[knobEntry("tls", true)]
        )
      )
      .isOk()
    check gs.state.ga.gatedSecret.reveal() == "top_secret_deferred_42"

    # P2-6: `Secret[bool]` set explicitly to `false` is NOT active (does not trigger `><`).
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
          rank: GateAuditPanel.rank("orgPolicy"), entries: @[knobEntry("sec-flag", true)]
        )
      )
      .isErr()

    # P2-3: Forbidden camelCase alias is rejected via env (`GAUDIT_FORBID_CAMEL`).
    putEnv("GAUDIT_FORBID_CAMEL", "x")
    defer:
      delEnv("GAUDIT_FORBID_CAMEL")
    let forbEnv = loadGateAuditCli(@[], readEnv = true)
    check forbEnv.isErr() and "is forbidden on GateAuditCli" in forbEnv.error()

    # P1-2: Compile-time proof rejects colliding normalized env keys across aliases.
    check not compiles(
      (
        block:
          const BadEnvPanel = compilePanel(
            PanelSpec(precedence: @["env", "default"]),
            [
              (
                "g",
                "G",
                @[
                  KnobMeta(
                    name: "api-token", alias: "legacyToken", desc: "A.", typeName: "string"
                  ),
                  KnobMeta(name: "legacy-token", desc: "B.", typeName: "string"),
                ],
              )
            ],
          )
          const BadEnvSurf = compileSurface(
            BadEnvPanel,
            SurfaceSpec(
              name: "BadEnv",
              speaks: @["env"],
              envPrefixes: @["APP"],
              admits: @["api-token", "legacy-token"],
            ),
            [
              (
                "g",
                "G",
                @[
                  KnobMeta(
                    name: "api-token", alias: "legacyToken", desc: "A.", typeName: "string"
                  ),
                  KnobMeta(name: "legacy-token", desc: "B.", typeName: "string"),
                ],
              )
            ],
          )
      )
    )

    # P2-2: Compile-time proof rejects `removed` colliding with live underscore/camel alias.
    check not compiles(
      (
        block:
          const BadRemPanel = compilePanel(
            PanelSpec(
              precedence: @["cli", "default"],
              removed: @[KnobKeyMsgRule(key: "old_key", msg: "gone")],
            ),
            [
              (
                "g",
                "G",
                @[KnobMeta(name: "new-key", alias: "old_key", desc: "N.", typeName: "string")],
              )
            ],
          )
      )
    )
    check not compiles(
      (
        block:
          const BadRemCamelPanel = compilePanel(
            PanelSpec(
              precedence: @["cli", "default"],
              removed: @[KnobKeyMsgRule(key: "old-key", msg: "gone")],
            ),
            [
              (
                "g",
                "G",
                @[KnobMeta(name: "new-key", alias: "oldKey", desc: "N.", typeName: "string")],
              )
            ],
          )
      )
    )

    # P2-A & P2-B: `Opt[Secret[bool]] = some(secret(false))` is NOT forced active,
    # and default-true non-admitted `Secret[bool]` is caught by surface proofs.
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

    check not compiles(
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
          const S = compileSurface(
            P,
            SurfaceSpec(name: "BadSecGate", speaks: @["cli"], admits: @["other"]),
            [("g", "SecGateObj", schemaMetas(SecGateObj()))],
          )
      )
    )
    check not compiles(
      (
        block:
          type SecImpObj = object
            sec {.knob("Secret implies src.").}: Secret[bool] = secret(true)
            target {.knob("Implied target.").}: bool

          const P = compilePanel(
            PanelSpec(precedence: @["cli", "default"], implies: @[("sec", "target")]),
            [("g", "SecImpObj", schemaMetas(SecImpObj()))],
          )
          const S = compileSurface(
            P,
            SurfaceSpec(name: "BadSecImp", speaks: @["cli"], admits: @["target"]),
            [("g", "SecImpObj", schemaMetas(SecImpObj()))],
          )
      )
    )

  test "Wave 1 soundness: overlays redaction, distinct Secret, required+check panel, prepend, JSON, float, env, diffOverlay":
    # 1. overlays() masks Secret[T] payloads.
    let secLoaded = loadTortureCli(@["--secret-val=overlay_secret_99"], readEnv = false).get()
    check:
      secLoaded.session.overlays.len == 1
      secLoaded.session.overlays[0].entries[0].val.items[0].raw == "<redacted>"
      "overlay_secret_99" notin $secLoaded.session.overlays[0].entries[0].val.items[0].raw

    # 2. $Secret[distinct string]() is "" when empty and "<redacted>" when set.
    let emptyDist = Secret[DistinctTag]()
    let setDist = secret(DistinctTag("secret_tag"))
    check:
      $emptyDist == ""
      $setDist == "<redacted>"
      "secret_tag" notin $setDist

    # 3. panel with required + check bank compiles, initializes, and validates on apply.
    var reqSess = initRequiredCheckPanelSession()
    check reqSess.apply(KnobOverlay(rank: RequiredCheckPanel.rank("cli"), entries: @[])).isErr()
    check reqSess.apply(
      KnobOverlay(rank: RequiredCheckPanel.rank("cli"), entries: @[knobEntry("token", "short")])
    ).isErr()
    check reqSess.apply(
      KnobOverlay(
        rank: RequiredCheckPanel.rank("cli"),
        entries: @[knobEntry("token", "long_enough_token")],
      )
    ).isOk()
    check loadReqCheckCli(@["--token=long_enough_token"], readEnv = false).isOk()
    check loadReqCheckCli(@["--token=short"], readEnv = false).isErr()

    # 4. mandatory prepend: same-rank dedup, lower-rank same value dedup, lower-rank extension rejected.
    var psSess = initPrependSymPanelSession()
    let orgMand1 = KnobOverlay(
      rank: PrependSymPanel.rank("orgPolicy"),
      name: "p1",
      entries: @[knobEntry("tags", @["a"], mandatory = true)],
    )
    let orgMand2 = KnobOverlay(
      rank: PrependSymPanel.rank("orgPolicy"),
      name: "p2",
      entries: @[knobEntry("tags", @["a"], mandatory = true)],
    )
    let orgMandDiff = KnobOverlay(
      rank: PrependSymPanel.rank("orgPolicy"),
      name: "p3",
      entries: @[knobEntry("tags", @["b"], mandatory = true)],
    )
    let tenSame = KnobOverlay(
      rank: PrependSymPanel.rank("tenant"),
      name: "t1",
      entries: @[knobEntry("tags", @["a"])],
    )
    let tenExtend = KnobOverlay(
      rank: PrependSymPanel.rank("tenant"),
      name: "t2",
      entries: @[knobEntry("tags", @["b"])],
    )
    check psSess.apply([orgMand1, orgMand2, tenSame]).isOk()
    check psSess.state.ps.tags == @["a"]
    check psSess.apply(orgMandDiff).isErr()
    check psSess.apply(tenExtend).isErr()

    # 5. JSON surface: camelCase removed, null removed rejected, duplicate rejected null, peekJsonBool.
    check:
      "legacyCamelKey was removed" in parseSymJson("""{"legacyCamelKey": 1}""").error()
      "legacyCamelKey was removed" in parseSymJson("""{"legacyCamelKey": null}""").error()
      "legacyCamelKey was removed" in parseSymJson("""{"legacy-camel-key": null}""").error()
      parseSymJson("""{"tls": null, "TLS": null}""").isErr()
      peekJsonBool("""{"messagingApi": false}""", "messaging-api").get() == false
      peekJsonBool("""{"messaging-api": null}""", "messaging-api", default = true).get() == true
      peekJsonBool("""{"messaging-api": true, "messagingApi": false}""", "messaging-api").isErr()
      peekJsonBool("""{"messaging-api": 123}""", "messaging-api").isErr()

    # 6. Multi-prefix empty PRIMARY_CONFIG_FILE="" clears FALLBACK_CONFIG_FILE from state.
    let tmpToml = getTempDir() / "knobs_multiprefix_fallback.toml"
    writeFile(tmpToml, "port = 7654\n")
    putEnv("TWIRE_OLD_CONFIG_FILE", tmpToml)
    putEnv("TWIRE_CONFIG_FILE", "")
    defer:
      delEnv("TWIRE_OLD_CONFIG_FILE")
      delEnv("TWIRE_CONFIG_FILE")
      removeFile(tmpToml)
    let clearedMulti = TortureWireConf.parse(@[], readEnv = true).get().session
    check:
      clearedMulti.state.port == 8080'u32
      clearedMulti.state.configFile == ""

    # 7. parseEnvSeq rejects unclosed JSON arrays while keeping IPv6 host:port tokens.
    check:
      parseEnvSeq("""["http://a", "http://b"""").isErr()
      parseEnvSeq("""[1, 2""").isErr()
      parseEnvSeq("""[true""").isErr()
      parseEnvSeq("[::1]:8080 [2001:db8::1]:9000").get().items.len == 2

    # 8. Extreme float exponents and parseBaseUInt64 radix bounds.
    check:
      parseFloatValue[float64]("5" & repeat('0', 2_000_000) & "e-1000000").isErr()
      parseFloatValue[float64]("0." & repeat('0', 2_000_000) & "5e1000001").get() == 0.0
      parseBaseUInt64("10", 0'u64).isErr()
      parseBaseUInt64("10", 1'u64).isErr()
      parseBaseUInt64("10", 17'u64).isErr()

    # 9. JSON isBad array cap and cumulative maxTotalItems cap.
    let badOver = """{"a": [{}, 1, 2, 3, 4, 5]}"""
    check parseJsonFlatObject(badOver, maxTotalItems = 3).isErr()
    let cumOver = """{"a": [1, 2], "b": [3, 4]}"""
    check parseJsonFlatObject(cumOver, maxTotalItems = 3).isErr()
    check parseJsonFlatObject(cumOver, maxTotalItems = 4).isOk()

    # 10. diffOverlay, no-op gated child notice suppression, aKebab alias, nested bool, object distinct diff.
    var cur = PrependSymPanelState()
    cur.ps.tags = @["x", "y"]
    cur.ps.tls = true
    let diffOv = diffOverlay(PrependSymPanel.rank("orgPolicy"), cur, PrependSymPanelState())
    check diffOv.entries.len == 2

    var noopSess = initPrependSymPanelSession()
    check noopSess.apply(
      KnobOverlay(
        rank: PrependSymPanel.rank("orgPolicy"),
        entries: @[knobEntry("admin", false), knobEntry("items", newSeq[string]())],
      )
    ).isOk()
    check noopSess.notices.len == 0

    let kebabAlias = TortureWireConf.parse(@["--legacy-token=tok123"], readEnv = false)
    check kebabAlias.isOk() and kebabAlias.get().session.state.apiToken.reveal() == "tok123"

    var nbSess = initNestedBoolPanelSession()
    check nbSess.apply(
      KnobOverlay(rank: NestedBoolPanel.rank("cli"), entries: @[knobEntry("nested", true)])
    ).isOk()
    check nbSess.state.nb.target

    check fieldsDiffer(
      DistinctEndpoint(tag: DistinctTag("a")), DistinctEndpoint(tag: DistinctTag("b"))
    )
    check not fieldsDiffer(
      DistinctEndpoint(tag: DistinctTag("a")), DistinctEndpoint(tag: DistinctTag("a"))
    )
    # Case objects without `==` in scope fall back safely instead of failing `fieldPairs`.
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

  test "Round 2 regressions: gcsafe updatePriv, Secret == / $ mixin, float 494-byte cliff, forbids/alias collisions, TOML total cap, IPv6 env, mandatory prepend, syntax checks":
    # 1. updatePriv is GC-safe inside {.gcsafe, raises: [].}.
    proc bumpPrivGcSafe(s: var KnobSession[PrependSymPanelState]) {.gcsafe, raises: [].} =
      s.updatePriv(proc(st: var PrependSymPanelState) {.gcsafe, raises: [].} = discard)
    var gcSess = initPrependSymPanelSession()
    bumpPrivGcSafe(gcSess)

    # 2. Secret[T].== and optionDefaultStr[T] use caller-scope `==` and `$`.
    check:
      secret(Seconds(10)) == secret(Seconds(10))
      secret(Seconds(10)) != secret(Seconds(20))
      secret(Port(443)) == secret(Port(443))
      optionDefaultStr(Seconds(12)) == "12s"
      optionDefaultStr(parseIpAddress("127.0.0.1")) == "127.0.0.1"

    # 3. parseFloatValue avoids Nim strmantle 494-byte truncation & absExponent > 999 cliff.
    check:
      parseFloatValue[float64]("1." & repeat('0', 495)).get() == 1.0
      parseFloatValue[float64]("1." & repeat('0', 1000)).get() == 1.0
      parseFloatValue[float64]("0." & repeat('0', 500) & "5e500").get() == 0.5
      parseFloatValue[float64]("5" & repeat('0', 500) & "e-500").get() == 5.0
      parseFloatValue[float64]("1." & repeat('1', 500)).get() == 1.1111111111111112
      parseFloatValue[float64]("0." & repeat('0', 1000) & "1" & repeat('0', 767) & "e1000").get() ==
        0.1

    # 4. parseTomlFlat enforces cumulative maxTotalItems across multiple arrays.
    let tomlCum = "a = [1, 2]\nb = [3, 4]\n"
    check:
      parseTomlFlat(tomlCum, maxTotalItems = 3).isErr()
      parseTomlFlat(tomlCum, maxTotalItems = 4).isOk()

    # 5. parseEnvSeq handles bare IPv6 lists ending in `]` and rejects malformed JSON-like tokens.
    check:
      parseEnvSeq("[::1]:8080 [2001:db8::1]").get().items.len == 2
      parseEnvSeq("[::1] [::2]").get().items.len == 2
      parseEnvSeq("[fe80::1%eth0]:8080").get().items.len == 1
      parseEnvSeq("[{a:b}]:1").isErr()
      parseEnvSeq("[foo:bar]:baz").isErr()

    # 6. mandatory prepend same-rank order-independence & empty higher-rank non-mandatory bucket.
    let pMand = KnobOverlay(
      rank: PrependSymPanel.rank("orgPolicy"),
      name: "m",
      entries: @[knobEntry("tags", @["a"], mandatory = true)],
    )
    let pNonMand = KnobOverlay(
      rank: PrependSymPanel.rank("orgPolicy"),
      name: "nm",
      entries: @[knobEntry("tags", @["a"], mandatory = false)],
    )
    var sOrd1 = initPrependSymPanelSession()
    var sOrd2 = initPrependSymPanelSession()
    check:
      sOrd1.apply([pNonMand, pMand]).isOk()
      sOrd2.apply([pMand, pNonMand]).isOk()
      sOrd1.state.ps.tags == @["a"]
      sOrd2.state.ps.tags == @["a"]

    var sEmptyHigh = initPrependSymPanelSession()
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
    check sEmptyHigh.apply([highEmpty, lowMand]).isErr()

    # 7. CTFE alias kebab collisions, JSON forbids collisions, reqTarget gate-ancestor check, dashless removed collisions, direct compileSurface secret default redaction.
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
                    KnobMeta(name: "api-token", alias: "legacyToken", desc: "A.", typeName: "string"),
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
                    KnobMeta(name: "api-token", alias: "oldToken", desc: "A.", typeName: "string"),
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
              groups,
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
                    name: "child", desc: "C.", typeName: "bool", isBool: true,
                    defaultValue: "true", defaultActive: true,
                  ),
                  KnobMeta(name: "gate-p", desc: "P.", typeName: "bool", isBool: true),
                  KnobMeta(
                    name: "target", desc: "T.", typeName: "bool", isBool: true,
                    defaultValue: "true", defaultActive: true,
                  ),
                ],
              )
            ]
            const p = compilePanel(
              PanelSpec(
                precedence: @["cli", "default"],
                gates: @[
                  ("gate-q", "child"),
                  ("gate-p", "target"),
                ],
                requires: @[KnobRequiresRule(src: "child", dst: "target", msg: "need target")],
              ),
              groups,
            )
            const _ = compileSurface(
              p, SurfaceSpec(name: "S", speaks: @["cli"], admits: @["gate-q"]), groups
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
                    name: "child", desc: "C.", typeName: "bool", isBool: true,
                    defaultValue: "true", defaultActive: true,
                  ),
                  KnobMeta(
                    name: "gate-p", desc: "P.", typeName: "bool", isBool: true,
                    defaultValue: "true", defaultActive: true,
                  ),
                  KnobMeta(
                    name: "target", desc: "T.", typeName: "bool", isBool: true,
                    defaultValue: "true", defaultActive: true,
                  ),
                ],
              )
            ]
            const p = compilePanel(
              PanelSpec(
                precedence: @["cli", "default"],
                gates: @[
                  ("gate-q", "child"),
                  ("gate-p", "target"),
                ],
                requires: @[KnobRequiresRule(src: "child", dst: "target", msg: "need target")],
              ),
              groups,
            )
            const _ = compileSurface(
              p, SurfaceSpec(name: "S", speaks: @["cli"], admits: @["gate-q"]), groups
            )
        )
      )
      not compiles(
        (
          block:
            const _ = compilePanel(
              PanelSpec(
                precedence: @["cli", "default"],
                removed: @[
                  KnobKeyMsgRule(key: "foo_bar", msg: "m1"),
                  KnobKeyMsgRule(key: "foobar", msg: "m2"),
                ],
              ),
              [("b", "B", @[KnobMeta(name: "ok-key", desc: "Ok.", typeName: "string")])],
            )
        )
      )
      compiles(
        (
          block:
            const _ = compilePanel(
              PanelSpec(
                precedence: @["cli", "default"],
                removed: @[
                  KnobKeyMsgRule(key: "foo_bar", msg: "m1"),
                  KnobKeyMsgRule(key: "baz_qux", msg: "m2"),
                ],
              ),
              [("b", "B", @[KnobMeta(name: "ok-key", desc: "Ok.", typeName: "string")])],
            )
        )
      )

    const secGroups =
      [("b", "B", @[KnobMeta(name: "token", desc: "Tok.", typeName: "Secret[string]")])]
    const secPanel = compilePanel(PanelSpec(precedence: @["cli", "default"]), secGroups)
    const secSurf = compileSurface(
      secPanel,
      SurfaceSpec(
        name: "SecS", speaks: @["cli"], admits: @["token"], defaults: @[("token", "raw_secret")]
      ),
      secGroups,
    )
    check secSurf.metas[0].defaultValue == "<redacted>"

    # 8. Real knobs DSL syntax checks with paired positive control.
    check:
      compiles(
        (
          block:
            parseKnobsSyntaxCheck:
              prog "ok"
              env "A", "B"
              foo int, "Foo."
        )
      )
      compiles(
        (
          block:
            const MyEnv = "PRIMARY"
            parseKnobsSyntaxCheck:
              env MyEnv, "FALLBACK"
              prog "ok"
              foo int, "Foo."
        )
      )
      not compiles(
        (
          block:
            parseKnobsSyntaxCheck:
              opt foo, int, "Foo."
        )
      )
      not compiles(
        (
          block:
            parseKnobsSyntaxCheck:
              prog "x"
              env "A", fallback = "B"
              foo int, "Foo."
        )
      )

    # 9. Wave 3 regressions: >400-digit float trailing zeros, order-independent mandatory prepend, camelToKebab underscore+Upper, exact "prog" prescan.
    check:
      parseFloatValue[float64]("1." & repeat('0', 399) & "5").get() == 1.0
      parseFloatValue[float64]("1.5" & repeat('0', 398) & "1").get() == 1.5
      parseFloatValue[float64]("1." & repeat('0', 1000) & "1").get() == 1.0
      parseFloatValue[float64]("1" & repeat('0', 399) & "1e-400").get() == 1.0
      parseFloatValue[float32]($3.4028234663852886e+38'f32).get() ==
        3.4028234663852886e+38'f32
      parseFloatValue[float32]($(-3.4028234663852886e+38'f32)).get() ==
        -3.4028234663852886e+38'f32
      parseFloatValue[float32]("3.4028236e+38").isErr()

    # Mandatory prepend order-independence across empty/multi-overlay permutations.
    let sameEmpty = KnobOverlay(
      rank: PrependSymPanel.rank("orgPolicy"),
      name: "e",
      entries: @[knobEntry("tags", newSeq[string](), mandatory = false)],
    )
    var sEm1 = initPrependSymPanelSession()
    var sEm2 = initPrependSymPanelSession()
    check:
      sEm1.apply([pMand, sameEmpty]).isErr()
      sEm2.apply([sameEmpty, pMand]).isErr()

    let tMand = KnobOverlay(
      rank: PrependSymPanel.rank("tenant"),
      name: "tm",
      entries: @[knobEntry("tags", @["a"], mandatory = true)],
    )
    let tNonMand = KnobOverlay(
      rank: PrependSymPanel.rank("tenant"),
      name: "tnm",
      entries: @[knobEntry("tags", @["a"], mandatory = false)],
    )
    var sTri1 = initPrependSymPanelSession()
    var sTri2 = initPrependSymPanelSession()
    check:
      sTri1.apply([pNonMand, tMand, tNonMand]).isOk()
      sTri2.apply([pNonMand, tNonMand, tMand]).isOk()
      sTri1.state.ps.tags == @["a"]
      sTri2.state.ps.tags == @["a"]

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

    # camelToKebab must not emit double hyphens on underscore+Upper aliases; `Prog` field allowed in data-only knobs.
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
                    KnobMeta(name: "a", alias: "legacy_Token", desc: "A.", typeName: "string"),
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
            parseKnobsSyntaxCheck:
              Prog string, "Program field."
        )
      )
