import std/[os, strutils, tables, unittest]
import knobs, knobs/scalars
import knobs/internal/[parsers, types, wire_cli, wire_json, wire_toml]

knobs CodecConf:
  configFile string, "TOML file."
  port uint16, "Port.", abbr = "p", default = 8000'u16
  altPort uint16, "Alternate port with uppercase abbr.", abbr = "P", default = 8001'u16
  bigNum uint64, "Large 64-bit integer.", alias = "bigNum"
  signedVal int, "Signed value.", default = 0
  ratio float64, "Sampling ratio.", default = 0.5
  flagA bool, "Flag A.", abbr = "a"
  flagB bool, "Flag B.", abbr = "b"
  items seq[string], "Items.", abbr = "i"
  nums seq[uint64], "Unsigned numbers."
  weights seq[float64], "Float weights."
  nodekey Secret[string],
    "Secret key.", abbr = "k", alias = "apiToken", default = secret("dev-secret")

surface CodecCli(CodecConf):
  prog "codec"
  speaks cli

knobs MultiEnvConf:
  port uint16, "Port.", default = 8000'u16
  nodePort uint16, "Node port.", default = 9000'u16
  host string, "Host.", default = "127.0.0.1"

surface MultiEnvCli(MultiEnvConf):
  prog "multienv"
  speaks cli, env("DEMO", "DEMO_NODE", "DEMO_OLD")

knobs TomlCheckedConf:
  configFile string, "Regular string field named config-file."
  lo int, "Low.", default = 1
  hi int, "High.", default = 10
  reqPort uint16, "Required port.", alias = "reqPort", required
  tok string, "Required token.", required
  state string, "Field named state."
  check lo <= hi and state != "broken":
    "lo must be <= hi and state != broken"

panel ReqScalarPanel(tc: TomlCheckedConf):
  precedence cli > json > orgPolicy > default

surface ReqScalarCli(ReqScalarPanel):
  speaks cli
  admits TomlCheckedConf

type
  CustomBadScalar = distinct int

  BadWireStruct = object
    a {.knob("Bad int.").}: CustomBadScalar = CustomBadScalar(1)
    b {.knob("Bad bool.").}: CustomBadScalar = CustomBadScalar(2)
    c {.knob("Bad float.").}: CustomBadScalar = CustomBadScalar(3)
    d {.knob("Bad json obj.").}: CustomBadScalar = CustomBadScalar(4)
    rawUtf8 {.knob("Invalid UTF-8 string.").}: string = "ok\xFF\xFEend"

  CamelCollideStruct = object
    first {.knob("First.", name = "a-1b").}: int = 1
    second {.knob("Second.", name = "a1b").}: int = 2

func `$`*(v: CustomBadScalar): string =
  $int(v)

func toKnobScalar*(v: CustomBadScalar): KnobScalar =
  case int(v)
  of 1:
    knobInt("1, \"injected\": true")
  of 2:
    KnobScalar(kind: KnobScalarKind.ksBool, raw: "true, \"injected\": 1")
  of 3:
    knobFloat("1.0, \"injected\": 2")
  else:
    knobJsonObject("{unclosed \"bad")

surface ReqScalarJson(ReqScalarPanel):
  speaks json
  admits TomlCheckedConf
  requires reqPort:
    "req-port is mandatory"

suite "wire codecs (strict RFC 8259 JSON, pure-Nim TOML, POSIX CLI/Env, floats, Secret[T], toJson/toToml)":
  test "flat JSON preserves uint64 >= 2^63, rejects duplicates/nested objects/bad caps, and parses floats":
    var pairs: seq[string]
    for idx in 0 ..< 40:
      pairs.add("\"k" & $idx & "\": \"val_" & $idx & "\"")
    pairs.add("\"bigNum\": 18446744073709551615")
    pairs.add("\"items\": [\"alpha\", \"beta\"]")
    pairs.add("\"nums\": [1, 18446744073709551615]")
    pairs.add("\"nothing\": null")
    pairs.add("\"nested\": {\"a\": [1, 2]}")
    let entries = parseJsonFlatObject("{" & pairs.join(", ") & "}").valueOr:
      raiseAssert error
    require entries.len == 45
    require entries[0].val.items.len == 1 and entries[39].val.items.len == 1 and
      entries[40].val.items.len == 1
    check:
      entries[0].key == "k0"
      entries[0].val.items[0].raw == "val_0"
      entries[39].key == "k39"
      entries[39].val.items[0].raw == "val_39"
      entries[40].val.items[0].raw == "18446744073709551615"
      entries[40].val.items[0].kind == KnobScalarKind.ksInt
      entries[43].kind == FlatJsonKind.fjkNull
      entries[44].kind == FlatJsonKind.fjkValue
      entries[44].val.items.len == 1
      entries[44].val.items[0].kind == KnobScalarKind.ksJsonObject
      entries[44].val.items[0].raw == "{\"a\": [1, 2]}"

    let floatEntries = parseJsonFlatObject("""{"ratio": 1.5, "weights": [0.25, 2.5]}""").valueOr:
      raiseAssert error
    let badArrEntries = parseJsonFlatObject(
      """{"b": [null], "c": [[1]], "d": [{"k": 1}]}"""
    ).valueOr:
      raiseAssert error
    require floatEntries.len == 2 and floatEntries[0].val.items.len == 1 and
      floatEntries[1].val.items.len == 2
    require badArrEntries.len == 3
    check:
      floatEntries[0].kind == FlatJsonKind.fjkValue
      floatEntries[0].val.items[0].kind == KnobScalarKind.ksFloat
      floatEntries[0].val.items[0].raw == "1.5"
      floatEntries[1].kind == FlatJsonKind.fjkValue
      floatEntries[1].val.items[1].kind == KnobScalarKind.ksFloat
      badArrEntries[0].kind == FlatJsonKind.fjkBadArray
      badArrEntries[1].kind == FlatJsonKind.fjkBadArray
      badArrEntries[2].kind == FlatJsonKind.fjkValue
      badArrEntries[2].val.isSeq
      badArrEntries[2].val.items.len == 1
      badArrEntries[2].val.items[0].kind == KnobScalarKind.ksJsonObject
      badArrEntries[2].val.items[0].raw == "{\"k\": 1}"

    # Strict RFC 8259 rejects duplicate keys and enforces nested item bounds.
    check:
      parseJsonFlatObject("""{"x": 1, "x": 2}""").isErr()
      parseJsonFlatObject("""{"nested": {"a": 1, "a": 2}}""").isErr()
      parseJsonFlatObject("""{"nested": [1, 2, 3, 4]}""", maxTotalItems = 3).isErr()
      parseJsonScalarArray("""[{"k": 1}]""").isErr()
      parseJsonFlatObject("""{"c": [{"k": 1,}]}""").isErr()
      parseJsonFlatObject("{\"x\": \"\xFF\xFE\"}").isErr()
      parseJsonFlatObject("""{"x": 1,}""").isErr()
      parseJsonFlatObject("""{"nested": {"a": 1,}}""").isErr()
      parseJsonFlatObject("""{"nested": [1, 2,]}""").isErr()
      parseJsonFlatObject("""[1, 2]""").isErr()
      parseJsonFlatObject("""{"x": 1} trailing""").isErr()

    check:
      parseKnobScalar(float64, knobFloat("1.5")).valueOr(0.0) == 1.5
      parseKnobScalar(float64, knobInt("2")).valueOr(0.0) == 2.0
      parseKnobScalar(float64, knobRaw(".")).isErr()
      parseKnobScalar(float64, knobRaw("-.")).isErr()
      parseKnobScalar(float64, knobRaw("nan")).isErr()
      parseKnobScalar(float64, knobRaw("inf")).isErr()
      parseKnobScalar(int, knobFloat("1.5")).isErr()
      parseKnobScalar(string, knobFloat("1.5")).isErr()
      parseKnobScalar(bool, knobFloat("1.0")).isErr()
      # Distinct error messages for range overflow vs syntax error.
      "out of range" in parseSignedValue[int8]("999").errorOr("")
      "invalid signed integer" in parseSignedValue[int8]("abc").errorOr("")

    # Defense-in-depth: malformed custom ksInt/ksFloat/ksBool/ksJsonObject and invalid
    # UTF-8 bytes escape safely instead of injecting or producing unparseable output.
    let badJson = toJson(BadWireStruct())
    let badToml = toToml(BadWireStruct())
    check:
      parseJsonFlatObject(badJson).isOk()
      parseTomlFlat(badToml).isOk()
      "\"a\": \"1, \\\"injected\\\": true\"" in badJson
      "\"b\": \"true, \\\"injected\\\": 1\"" in badJson
      "\"c\": \"1.0, \\\"injected\\\": 2\"" in badJson
      "\"d\": \"{unclosed \\\"bad\"" in badJson
      "\"raw-utf8\": \"ok\\uFFFD\\uFFFDend\"" in badJson
      "a = \"1, \\\"injected\\\": true\"" in badToml
      "b = \"true, \\\"injected\\\": 1\"" in badToml
      "raw-utf8 = \"ok\\uFFFD\\uFFFDend\"" in badToml

    # Unknown TOML keys escape control characters cleanly.
    let badTomlKey = CodecConf.parseToml("\"\\u001b[2J\\nFAKE\" = 1")
    check:
      badTomlKey.isErr()
      "\n" notin badTomlKey.error()
      "\x1b" notin badTomlKey.error()
      "\\x1B[2J\\x0AFAKE" in badTomlKey.error()

    # `camelKeys = true` avoids duplicate JSON keys when two kebab keys collapse.
    let collideJson = toJson(CamelCollideStruct(), camelKeys = true)
    let collideParsed = parseJsonFlatObject(collideJson)
    check:
      collideParsed.isOk()
      collideParsed.get().len == 2

    # `sortedUnknownKeysError` escapes control chars and bounds huge key lists.
    var manyUnknown: seq[string]
    for i in 0 ..< 25:
      manyUnknown.add("k" & align($i, 2, '0'))
    manyUnknown.add("bad\nkey\x1b[2J")
    let unkErr = sortedUnknownKeysError(manyUnknown, "unknown config fields")
    check:
      "\n" notin unkErr
      "\x1b" notin unkErr
      "bad\\x0Akey\\x1B[2J" in unkErr
      "(+6 more)" in unkErr

  test "pure-Nim flat TOML supports flat 1.0 subset, rejects non-flat/inf/nan/dates/oversized":
    const Q3 = "\"\"\""
    let doc =
      "# Comment line\n" & "port = 0x1F40 # inline comment\n" &
      "big-num = 18_446_744_073_709_551_615\n" & "signed-val = -42\n" &
      "ratio = 1_000.25\n" & "weights = [-0.5, 1e2, 2.5e-1]\n" & "flag-a = true\n" &
      "flag-b = false\n" & "items = [\n" & "  \"hello\\nworld\",\n" &
      "  'literal\\path',\n" & "  '''multiline\nliteral''',\n" & "  " & Q3 &
      "escaped \\u0041" & Q3 & ",\n" & "]\n" & "nums = [0b1010, 0o77, 0xff]\n"
    let entries = parseTomlFlat(doc).valueOr:
      raiseAssert error
    require entries.len == 9
    require entries[0].items.len == 1 and entries[1].items.len == 1 and
      entries[2].items.len == 1 and entries[3].items.len == 1 and
      entries[4].items.len == 3 and entries[5].items.len == 1 and
      entries[7].items.len == 4 and entries[8].items.len == 3
    check:
      entries[0].items[0].raw == "8000"
      entries[1].items[0].raw == "18446744073709551615"
      entries[2].items[0].raw == "-42"
      entries[3].items[0].kind == KnobScalarKind.ksFloat
      entries[3].items[0].raw == "1000.25"
      entries[4].isArray
      entries[4].items[0].raw == "-0.5"
      entries[4].items[1].raw == "1e2"
      entries[4].items[2].raw == "2.5e-1"
      entries[5].items[0].raw == "true"
      entries[7].isArray
      entries[7].items[0].raw == "hello\nworld"
      entries[7].items[1].raw == "literal\\path"
      entries[7].items[2].raw == "multiline\nliteral"
      entries[7].items[3].raw == "escaped A"
      entries[8].items[0].raw == "10"
      entries[8].items[1].raw == "63"
      entries[8].items[2].raw == "255"

    # Direct `parseTomlFlat` enforces `maxBytes`.
    check parseTomlFlat("port = 1\n", maxBytes = 4).isErr()

    for bad in [
      "[section]\nport = 1\n",
      "a.b = 1\n",
      "port = inf\n",
      "port = -inf\n",
      "port = nan\n",
      "port = 2026-12-24\n",
      "port = -0xff\n",
      "port = 007\n",
      "port = 1_2_\n",
      "port = 1.\n",
      "port = .5\n",
      "port = 1e\n",
      "port = 1 trailing\n",
      "port = { a = 1 }\n",
      "# generated\rport = 9000\r",
      "port = 1\rport = 2",
      "s = " & Q3 & "C:\\ data" & Q3 & "\n",
      "s = \"bad\x7fdel\"\n",
      "s = '\x7f'\n",
      "s = \"\xFF\xFE\"\n",
      "port = 1\nport = 2\n",
    ]:
      check parseTomlFlat(bad).isErr()

    let ctxRes = parseTomlFlat("\nnodekey = sk_live_supersecret999\n")
    let rawKeyRes = parseTomlFlat("sk_live_rawsecretfile\n")
    check:
      ctxRes.isErr()
      rawKeyRes.isErr()
      "line 2" in ctxRes.errorOr("")
      "sk_live_supersecret999" notin ctxRes.errorOr("")
      "sk_live_rawsecretfile" notin rawKeyRes.errorOr("")

    let pid = $getCurrentProcessId()
    let defToml = getTempDir() / ("knobs_default_cfg_" & pid & ".toml")
    writeFile(defToml, "port = 7777\n")
    defer:
      removeFile(defToml)
    var defMetas = schemaMetas(CodecConf())
    for i in 0 ..< defMetas.len:
      if defMetas[i].name == "config-file":
        defMetas[i].defaultValue = defToml
    let fromDefaultToml = parseCliWireOverlays(
      defMetas,
      "codec",
      "",
      @[],
      args = @[],
      readEnv = false,
      supportToml = true,
      precedence = @[krCli, krToml],
    ).valueOr:
      raiseAssert error
    require fromDefaultToml.overlays.len == 1
    require fromDefaultToml.overlays[0].entries.len == 1 and
      fromDefaultToml.overlays[0].entries[0].val.items.len == 1
    check:
      fromDefaultToml.overlays[0].rank == krToml
      fromDefaultToml.overlays[0].name == "toml"
      fromDefaultToml.overlays[0].entries[0].val.items[0].raw == "7777"

    let tmpFile = getTempDir() / ("knobs_test_toml_" & pid & ".toml")
    writeFile(tmpFile, "port = 9100\nbigNum = 18446744073709551615\nratio = 0.75\n")
    defer:
      removeFile(tmpFile)
    let sets = buildFlagSets(schemaMetas(CodecConf()))
    let loaded = readTomlFileValues(
      tmpFile,
      sets.knownFlags,
      sets.repeatableFlags,
      sets.aliasToFlag,
      tomlFlag = "config-file",
    ).valueOr:
      raiseAssert error
    require loaded.hasKey("port") and loaded.hasKey("big-num") and loaded.hasKey(
      "ratio"
    )
    require loaded["port"].val.items.len == 1 and loaded["big-num"].val.items.len == 1 and
      loaded["ratio"].val.items.len == 1
    check:
      loaded["port"].val.items[0].raw == "9100"
      loaded["big-num"].val.items[0].raw == "18446744073709551615"
      loaded["ratio"].val.items[0].raw == "0.75"

    writeFile(tmpFile, "port = 1\nport = 2\n")
    check readTomlFileValues(
      tmpFile, sets.knownFlags, sets.repeatableFlags, sets.aliasToFlag
    )
      .isErr()
    writeFile(tmpFile, "config-file = \"other.toml\"\n")
    check readTomlFileValues(
      tmpFile,
      sets.knownFlags,
      sets.repeatableFlags,
      sets.aliasToFlag,
      tomlFlag = "config-file",
    )
      .isErr()
    writeFile(tmpFile, "port = \"other.toml\"\n")
    let customTomlGuard = readTomlFileValues(
      tmpFile,
      sets.knownFlags,
      sets.repeatableFlags,
      sets.aliasToFlag,
      tomlFlag = "port",
    )
    check:
      customTomlGuard.isErr()
      "port cannot be set" in customTomlGuard.errorOr("")
    writeFile(tmpFile, "port = [1, 2]\n")
    check readTomlFileValues(
      tmpFile, sets.knownFlags, sets.repeatableFlags, sets.aliasToFlag
    )
      .isErr()

    # Standalone `parseToml`/`loadToml` leaves `tomlFlag` empty so `config-file` parses.
    let plainCfgField = TomlCheckedConf.parseToml(
      "config-file = \"ordinary.txt\"\nlo = 2\nhi = 8\nreq-port = 8080\ntok = \"ok\"\n"
    ).valueOr:
      raiseAssert error
    check plainCfgField.configFile == "ordinary.txt"

    # `T.loadToml(path)` and panel surfaces enforce `required` on scalar types too!
    writeFile(tmpFile, "lo = 2\nhi = 8\ntok = \"ok\"\n")
    check TomlCheckedConf.loadToml(tmpFile).isErr()
    writeFile(tmpFile, "lo = 2\nhi = 8\nreq-port = 8080\n")
    check TomlCheckedConf.loadToml(tmpFile).isErr()
    writeFile(tmpFile, "lo = 20\nhi = 5\nreq-port = 8080\ntok = \"ok\"\n")
    check TomlCheckedConf.loadToml(tmpFile).isErr()
    writeFile(
      tmpFile, "lo = 2\nhi = 8\nreq-port = 8080\ntok = \"ok\"\nstate = \"broken\"\n"
    )
    check TomlCheckedConf.loadToml(tmpFile).isErr()
    writeFile(tmpFile, "lo = 2\nhi = 8\nreq-port = 8080\ntok = \"ok\"\n")
    let tomlOk = TomlCheckedConf.loadToml(tmpFile).valueOr:
      raiseAssert error
    check:
      tomlOk.tok == "ok"
      tomlOk.reqPort == 8080'u16

    # JSON surfaces return `Result[KnobSession[T], string]` without `KnobLoad`.
    let jsonOk = parseReqScalarJson("""{"tok": "ok", "reqPort": 8080}""").valueOr:
      raiseAssert error
    check:
      jsonOk.state.tc.reqPort == 8080'u16
      loadReqScalarCli(@["--tok=ok"], readEnv = false).isErr()
      loadReqScalarCli(@["--tok=ok", "--req-port=8080"], readEnv = false).isOk()
      parseReqScalarJson("""{"tok": "ok"}""").errorOr("") == "req-port is mandatory"
      verifyReqScalarPanel(
        KnobOverlay(
          rank: ReqScalarPanel.rank("orgPolicy"), entries: @[knobEntry("tok", "ok")]
        )
      )
        .isErr()
      verifyReqScalarPanel(
        KnobOverlay(
          rank: ReqScalarPanel.rank("orgPolicy"),
          entries: @[knobEntry("tok", "ok"), knobEntry("req-port", 8080)],
        )
      )
        .isOk()

  test "toToml and toJson serialize flat redacted snapshots that round-trip cleanly":
    let cfg = CodecConf(
      port: 9090'u16,
      altPort: 9091'u16,
      signedVal: -7,
      ratio: 0.75,
      flagA: true,
      items: @["a", "b\"c"],
      nodekey: secret("super_secret_dump_42"),
    )
    let dumpedToml = toToml(cfg)
    let dumpedJson = toJson(cfg)
    check:
      "super_secret_dump_42" notin dumpedToml
      "super_secret_dump_42" notin dumpedJson
      "nodekey = \"<redacted>\"" in dumpedToml
      "\"nodekey\": \"<redacted>\"" in dumpedJson
      "port = 9090" in dumpedToml
      "\"port\": 9090" in dumpedJson
    # Redacted `<redacted>` dumps cannot silently reload as a valid secret.
    check CodecConf.parseToml(dumpedToml).isErr()
    let unredactedToml =
      dumpedToml.replace("nodekey = \"<redacted>\"", "nodekey = \"reloaded\"")
    let rtToml = CodecConf.parseToml(unredactedToml).valueOr:
      raiseAssert error
    check:
      rtToml.port == 9090'u16
      rtToml.altPort == 9091'u16
      rtToml.signedVal == -7
      rtToml.ratio == 0.75
      rtToml.flagA
      rtToml.items == @["a", "b\"c"]
      rtToml.nodekey.reveal() == "reloaded"
    let rtJsonEntries = parseJsonFlatObject(dumpedJson).valueOr:
      raiseAssert error
    check rtJsonEntries.len > 0

  test "CLI flags, case-distinct POSIX -p/-P, --<alias>, --no-<bool>, negative ints, and Secret[T] redaction":
    let res = loadCodecCli(
      @[
        "-p:9001", "-P", "9002", "-a", "--flag-b=false", "--signed-val", "-12",
        "-i=one", "-i", "two", "--ratio", "-.5", "--apiToken=secret_via_alias",
      ],
      readEnv = false,
    ).valueOr:
      raiseAssert error
    require res.kind == KnobLoadKind.klLoaded
    let s = res.session.state
    check:
      s.port == 9001'u16
      s.altPort == 9002'u16
      s.flagA
      not s.flagB
      s.signedVal == -12
      s.ratio == -0.5
      s.items == @["one", "two"]
      s.nodekey.reveal() == "secret_via_alias"

    # Double-dash short abbr `--p` is rejected cleanly; single-dash `-p` is canonical.
    check loadCodecCli(@["--p=9001"], readEnv = false).isErr()

    let noHint = loadCodecCli(@["--no-flag-a"], readEnv = false).errorOr("")
    check "use --flag-a=false" in noHint

    check loadCodecCli(@["--version"], readEnv = false).isErr()
    check "-v, --version" notin helpCodecCli()

    let helpTxt = helpCodecCli()
    check:
      "dev-secret" notin helpTxt
      "[default: <redacted>]" in helpTxt

    # Unknown option strips `=value` / `:value` so values never echo.
    let splitUnknown = loadCodecCli(@["--api-tokne=SUPERSECRET"], readEnv = false)
    check:
      splitUnknown.isErr()
      "SUPERSECRET" notin splitUnknown.errorOr("")
      "--api-tokne" in splitUnknown.errorOr("")

    # Constant secret error replacement eliminates any substring oracle on `Secret[T]`.
    var secNum = secret(0'u16)
    let shortErr = assignField(secNum, "secret-port", knobVal(knobRaw("e"))).errorOr("")
    let hexErr =
      assignField(secNum, "secret-port", knobVal(knobRaw("0xDEADBEEF1234"))).errorOr("")
    check:
      "invalid secret value" in shortErr
      "invalid secret value" in hexErr
      "DEADBEEF1234" notin hexErr

  test "env sequences handle JSON arrays, whitespace lists, and multi-prefix precedence":
    let wsList = parseEnvSeq("[::1]:8080 https://host:8545").valueOr:
      raiseAssert error
    require wsList.items.len == 2
    check:
      wsList.isSeq
      wsList.items[0].raw == "[::1]:8080"
      wsList.items[1].raw == "https://host:8545"

    let jsonArr = parseEnvSeq("""["[::1]", "a b", "c"]""").valueOr:
      raiseAssert error
    require jsonArr.items.len == 3
    check:
      jsonArr.isSeq
      jsonArr.items[0].raw == "[::1]"
      jsonArr.items[1].raw == "a b"

    let bigArr = parseEnvSeq("[18446744073709551615]").valueOr:
      raiseAssert error
    require bigArr.items.len == 1
    check bigArr.items[0].raw == "18446744073709551615"

    check normalizeEnvPrefix("APP_") == "APP_"
    putEnv("DEMO_NODE_PORT", "7001")
    putEnv("DEMO_OLD_PORT", "7002")
    putEnv("DEMO_OLD_HOST", "oldhost")
    defer:
      delEnv("DEMO_NODE_PORT")
      delEnv("DEMO_OLD_PORT")
      delEnv("DEMO_OLD_HOST")
    let multi = loadMultiEnvCli(@[], readEnv = true).valueOr:
      raiseAssert error
    require multi.kind == KnobLoadKind.klLoaded
    check:
      multi.session.state.nodePort == 7001'u16
      multi.session.state.port == 7002'u16
      multi.session.state.host == "oldhost"
      multi.session.notices.len == 0
