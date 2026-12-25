import std/[os, strutils, tables, unittest]
import knobs, knobs/scalars
import knobs/internal/[parsers, types, wire_cli, wire_json, wire_toml]

knobs CodecConf:
  prog "codec"
  configFile string, "TOML file."
  port uint16, "Port.", abbr = "p", default = 8000'u16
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

knobs MultiEnvConf:
  prog "multienv"
  env "DEMO", "DEMO_NODE", "DEMO_OLD"
  port uint16, "Port.", default = 8000'u16
  nodePort uint16, "Node port.", default = 9000'u16
  host string, "Host.", default = "127.0.0.1"

knobs TomlCheckedConf:
  lo int, "Low.", default = 1
  hi int, "High.", default = 10
  reqPort uint16, "Required port.", alias = "reqPort", required
  tok string, "Required token.", required
  state string, "Field named state."
  check lo <= hi and state != "broken":
    "lo must be <= hi and state != broken"

panel ReqScalarPanel(tc: TomlCheckedConf):
  precedence cli > json > orgPolicy > default
  surface ReqScalarCli:
    speaks cli
    admits TomlCheckedConf
  surface ReqScalarJson:
    speaks json
    admits TomlCheckedConf
    requires reqPort:
      "req-port is mandatory"

suite "wire codecs (strict RFC 8259 JSON, pure-Nim TOML, POSIX CLI/Env, floats, Secret[T])":
  test "flat JSON preserves uint64 >= 2^63, parses floats, and rejects malformed JSON":
    var pairs: seq[string]
    for idx in 0 ..< 40:
      pairs.add("\"k" & $idx & "\": \"val_" & $idx & "\"")
    pairs.add("\"bigNum\": 18446744073709551615")
    pairs.add("\"items\": [\"alpha\", \"beta\"]")
    pairs.add("\"nums\": [1, 18446744073709551615]")
    pairs.add("\"nothing\": null")
    pairs.add("\"nested\": {\"a\": [1, 2]}")
    let entries = parseJsonFlatObject("{" & pairs.join(", ") & "}").get()
    check:
      entries.len == 45
      entries[0].key == "k0"
      entries[0].val.items[0].raw == "val_0"
      entries[39].key == "k39"
      entries[39].val.items[0].raw == "val_39"
      entries[40].val.items[0].raw == "18446744073709551615"
      entries[40].val.items[0].kind == KnobScalarKind.ksInt
      entries[43].kind == FlatJsonKind.fjkNull
      entries[44].kind == FlatJsonKind.fjkObject

    let floatEntries =
      parseJsonFlatObject("""{"ratio": 1.5, "weights": [0.25, 2.5]}""").get()
    let badArrEntries = parseJsonFlatObject("""{"b": [null], "c": [[1]]}""").get()
    let objArrEntries = parseJsonFlatObject("""{"items": [{"k": 1}, {"k": 2}]}""").get()
    check:
      floatEntries.len == 2
      floatEntries[0].kind == FlatJsonKind.fjkValue
      floatEntries[0].val.items[0].kind == KnobScalarKind.ksFloat
      floatEntries[0].val.items[0].raw == "1.5"
      floatEntries[1].kind == FlatJsonKind.fjkValue
      floatEntries[1].val.items[1].kind == KnobScalarKind.ksFloat
      badArrEntries.len == 2
      badArrEntries[0].kind == FlatJsonKind.fjkBadArray
      badArrEntries[1].kind == FlatJsonKind.fjkBadArray
      objArrEntries.len == 1
      objArrEntries[0].kind == FlatJsonKind.fjkValue
      objArrEntries[0].val.isSeq
      objArrEntries[0].val.items.len == 2
      objArrEntries[0].val.items[0].kind == KnobScalarKind.ksJsonObject
      objArrEntries[0].val.items[0].raw == """{"k": 1}"""
      objArrEntries[0].val.items[1].raw == """{"k": 2}"""
      entries[44].val.items[0].kind == KnobScalarKind.ksJsonObject
      parseJsonScalarArray("""[{"k": 1}]""").isErr()
      parseJsonFlatObject("""{"c": [{"k": 1,}]}""").isErr()
      parseJsonFlatObject("{\"x\": \"\xFF\xFE\"}").isErr()
      parseJsonFlatObject("""{"x": 1,}""").isErr()
      parseJsonFlatObject("""{"nested": {"a": 1,}}""").isErr()
      parseJsonFlatObject("""{"nested": [1, 2,]}""").isErr()
      parseJsonFlatObject("""[1, 2]""").isErr()
      parseJsonFlatObject("""{"x": 1} trailing""").isErr()

    check:
      parseKnobScalar(float64, knobFloat("1.5")).get() == 1.5
      parseKnobScalar(float64, knobInt("2")).get() == 2.0
      parseKnobScalar(float64, knobRaw(".")).isErr()
      parseKnobScalar(float64, knobRaw("-.")).isErr()
      parseKnobScalar(float64, knobRaw("nan")).isErr()
      parseKnobScalar(float64, knobRaw("inf")).isErr()
      parseKnobScalar(int, knobFloat("1.5")).isErr()
      parseKnobScalar(string, knobFloat("1.5")).isErr()
      parseKnobScalar(bool, knobFloat("1.0")).isErr()

  test "pure-Nim flat TOML supports flat 1.0 subset, rejects non-flat/inf/nan/dates":
    const Q3 = "\"\"\""
    let doc =
      "# Comment line\n" & "port = 0x1F40 # inline comment\n" &
      "big-num = 18_446_744_073_709_551_615\n" & "signed-val = -42\n" &
      "ratio = 1_000.25\n" & "weights = [-0.5, 1e2, 2.5e-1]\n" & "flag-a = true\n" &
      "flag-b = false\n" & "items = [\n" & "  \"hello\\nworld\",\n" &
      "  'literal\\path',\n" & "  '''multiline\nliteral''',\n" & "  " & Q3 &
      "escaped \\u0041" & Q3 & ",\n" & "]\n" & "nums = [0b1010, 0o77, 0xff]\n"
    let parsed = parseTomlFlat(doc)
    check parsed.isOk()
    let entries = parsed.get()
    check:
      entries.len == 9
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

    let ctxErr = parseTomlFlat("\nnodekey = sk_live_supersecret999\n").error()
    let rawKeyErr = parseTomlFlat("sk_live_rawsecretfile\n").error()
    check:
      "line 2" in ctxErr
      "sk_live_supersecret999" notin ctxErr
      "sk_live_rawsecretfile" notin rawKeyErr

    let defToml = getTempDir() / "knobs_default_cfg.toml"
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
      )
      .get()
    check:
      fromDefaultToml.overlays.len == 1
      fromDefaultToml.overlays[0].rank == krToml
      fromDefaultToml.overlays[0].name == "toml"
      fromDefaultToml.overlays[0].entries[0].val.items[0].raw == "7777"

    let tmpFile = getTempDir() / "knobs_test_toml.toml"
    writeFile(tmpFile, "port = 9100\nbigNum = 18446744073709551615\nratio = 0.75\n")
    defer:
      removeFile(tmpFile)
    let sets = buildFlagSets(schemaMetas(CodecConf()))
    let loaded = readTomlFileValues(
      tmpFile, sets.knownFlags, sets.repeatableFlags, sets.aliasToFlag
    )
    check:
      loaded.isOk()
      loaded.get()["port"].val.items[0].raw == "9100"
      loaded.get()["big-num"].val.items[0].raw == "18446744073709551615"
      loaded.get()["ratio"].val.items[0].raw == "0.75"

    writeFile(tmpFile, "port = 1\nport = 2\n")
    check readTomlFileValues(
      tmpFile, sets.knownFlags, sets.repeatableFlags, sets.aliasToFlag
    ).isErr()
    writeFile(tmpFile, "config-file = \"other.toml\"\n")
    check readTomlFileValues(
      tmpFile, sets.knownFlags, sets.repeatableFlags, sets.aliasToFlag
    ).isErr()
    writeFile(tmpFile, "port = \"other.toml\"\n")
    let customTomlGuard = readTomlFileValues(
      tmpFile, sets.knownFlags, sets.repeatableFlags, sets.aliasToFlag, tomlFlag = "port"
    )
    check customTomlGuard.isErr() and "port cannot be set" in customTomlGuard.error()
    writeFile(tmpFile, "port = [1, 2]\n")
    check readTomlFileValues(
      tmpFile, sets.knownFlags, sets.repeatableFlags, sets.aliasToFlag
    ).isErr()

    # Generated `T.loadToml(path)` and panel surfaces enforce `required` on scalar types too!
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
    let tomlOk = TomlCheckedConf.loadToml(tmpFile)
    check tomlOk.isOk() and tomlOk.get().tok == "ok" and tomlOk.get().reqPort == 8080'u16

    check:
      loadReqScalarCli(@["--tok=ok"], readEnv = false).isErr()
      loadReqScalarCli(@["--tok=ok", "--req-port=8080"], readEnv = false).isOk()
      parseReqScalarJson("""{"tok": "ok"}""").error() == "req-port is mandatory"
      parseReqScalarJson("""{"tok": "ok", "reqPort": 8080}""").isOk()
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

  test "CLI flags, --<alias>, single-dash abbr, --no-<bool>, negative ints, and Secret[T] redaction":
    let res = CodecConf.parse(
      @[
        "-p:9001", "-a", "--flag-b=false", "--signed-val", "-12", "-i=one", "-i", "two",
        "--ratio", "-.5", "--apiToken=secret_via_alias",
      ],
      readEnv = false,
    )
    check res.isOk()
    let s = res.get().session.state
    check:
      s.port == 9001'u16
      s.flagA
      not s.flagB
      s.signedVal == -12
      s.ratio == -0.5
      s.items == @["one", "two"]
      s.nodekey.reveal() == "secret_via_alias"

    # Double-dash short abbr `--p` is rejected cleanly; single-dash `-p` is canonical.
    check CodecConf.parse(@["--p=9001"], readEnv = false).isErr()

    let noHint = CodecConf.parse(@["--no-flag-a"], readEnv = false).error()
    check "use --flag-a=false" in noHint

    check CodecConf.parse(@["--version"], readEnv = false).isErr()
    check "-v, --version" notin CodecConf.help()

    let helpTxt = CodecConf.help()
    check:
      "dev-secret" notin helpTxt
      "[default: <redacted>]" in helpTxt

    # Unknown option strips `=value` / `:value` so values never echo.
    let splitUnknown = CodecConf.parse(@["--api-tokne=SUPERSECRET"], readEnv = false)
    check:
      splitUnknown.isErr()
      "SUPERSECRET" notin splitUnknown.error()
      "--api-tokne" in splitUnknown.error()

    # Constant secret error replacement eliminates any substring oracle on `Secret[T]`.
    var secNum = secret(0'u16)
    let shortErr = assignField(secNum, "secret-port", knobVal(knobRaw("e"))).error()
    let hexErr =
      assignField(secNum, "secret-port", knobVal(knobRaw("0xDEADBEEF1234"))).error()
    check:
      "invalid secret value" in shortErr
      "invalid secret value" in hexErr
      "DEADBEEF1234" notin hexErr

  test "env sequences handle JSON arrays, whitespace lists, and multi-prefix precedence":
    let wsList = parseEnvSeq("[::1]:8080 https://host:8545").get()
    check:
      wsList.isSeq
      wsList.items.len == 2
      wsList.items[0].raw == "[::1]:8080"
      wsList.items[1].raw == "https://host:8545"

    let jsonArr = parseEnvSeq("""["[::1]", "a b", "c"]""").get()
    check:
      jsonArr.isSeq
      jsonArr.items.len == 3
      jsonArr.items[0].raw == "[::1]"
      jsonArr.items[1].raw == "a b"

    let bigArr = parseEnvSeq("[18446744073709551615]").get()
    check bigArr.items[0].raw == "18446744073709551615"

    check normalizeEnvPrefix("APP_") == "APP_"
    putEnv("DEMO_NODE_PORT", "7001")
    putEnv("DEMO_OLD_PORT", "7002")
    putEnv("DEMO_OLD_HOST", "oldhost")
    defer:
      delEnv("DEMO_NODE_PORT")
      delEnv("DEMO_OLD_PORT")
      delEnv("DEMO_OLD_HOST")
    let multi = MultiEnvConf.parse(@[], readEnv = true).get().session
    check:
      multi.state.nodePort == 7001'u16
      multi.state.port == 7002'u16
      multi.state.host == "oldhost"
      multi.notices.len == 0
