## Layer 2 standalone `knobs` macro delegating all TOML/CLI/Env loading into Layer 1 `resolver`.

{.push raises: [].}

import std/[macros, os, tables], results
import ./[prover, reflect, resolver, surface, types, wire_cli, wire_toml]

func standalonePanel(): CompiledPanel =
  CompiledPanel(precedence: @[krCli, krEnv, krToml, krDefault])

proc applyTomlOverlay*[T](
    initVal: T,
    tomlVals: Table[string, SourcedVal],
    optMetas: openArray[KnobMeta],
    invariant: KnobInvariant[T] = nil,
): Result[T, string] =
  ## Resolves parsed TOML values through Layer 1 `initSession` + `apply` (single engine).
  let panel = standalonePanel()
  var entries = newSeqOfCap[OverlayEntry](tomlVals.len)
  for k, sv in tomlVals.pairs():
    entries.add(OverlayEntry(key: k, val: sv.val, source: sv.source))
  var sess =
    ?initSession(panel, initVal, metas = optMetas, invariant = invariant, validate = false)
  let ovs =
    if entries.len > 0:
      @[KnobOverlay(rank: krToml, name: "toml", entries: entries)]
    else:
      @[]
  ?panel.apply(sess, ovs, invariant = invariant, validate = true)
  return ok(sess.state)

proc parseToml*[T](
    initVal: T,
    content: string,
    metas: openArray[KnobMeta] = @[],
    ignoreUnknown = false,
    tomlFlag = "config-file",
    invariant: KnobInvariant[T] = nil,
): Result[T, string] =
  let optMetas = if metas.len > 0: @metas else: schemaMetas(initVal)
  let sets = buildFlagSets(optMetas)
  let tomlVals = ?parseTomlToValues(
    content,
    sets.knownFlags,
    sets.repeatableFlags,
    sets.aliasToFlag,
    sourceLabel = "<toml>",
    ignoreUnknown = ignoreUnknown,
    tomlFlag = tomlFlag,
    tomlRank = krToml,
  )
  applyTomlOverlay(initVal, tomlVals, optMetas, invariant = invariant)

proc loadToml*[T](
    initVal: T,
    path: string,
    metas: openArray[KnobMeta] = @[],
    ignoreUnknown = false,
    tomlFlag = "config-file",
    invariant: KnobInvariant[T] = nil,
): Result[T, string] =
  let optMetas = if metas.len > 0: @metas else: schemaMetas(initVal)
  let sets = buildFlagSets(optMetas)
  let tomlVals = ?readTomlFileValues(
    path,
    sets.knownFlags,
    sets.repeatableFlags,
    sets.aliasToFlag,
    ignoreUnknown = ignoreUnknown,
    tomlFlag = tomlFlag,
    tomlRank = krToml,
  )
  applyTomlOverlay(initVal, tomlVals, optMetas, invariant = invariant)

proc loadStandaloneCli*[T](
    initVal: T,
    surf: CompiledSurface,
    args: openArray[string],
    readEnv = true,
    version = "",
    ignoreUnknownToml = false,
    invariant: KnobInvariant[T] = nil,
): Result[KnobLoad[T], string] =
  loadSurfaceCli(
    standalonePanel(),
    surf,
    initVal,
    args,
    readEnv = readEnv,
    version = version,
    ignoreUnknownToml = ignoreUnknownToml,
    allMetas = surf.metas,
    invariant = invariant,
  )

proc loadStandaloneOrQuit*[T](
    initVal: T,
    surf: CompiledSurface,
    args: openArray[string],
    readEnv = true,
    version = "",
    ignoreUnknownToml = false,
    invariant: KnobInvariant[T] = nil,
): T =
  let loaded = loadStandaloneCli(
    initVal,
    surf,
    args,
    readEnv = readEnv,
    version = version,
    ignoreUnknownToml = ignoreUnknownToml,
    invariant = invariant,
  ).valueOr:
    try:
      stderr.writeLine("Error: " & error)
    except IOError:
      discard
    quit(QuitFailure)
  case loaded.kind
  of KnobLoadKind.klHelp, KnobLoadKind.klVersion:
    echo loaded.text
    quit(QuitSuccess)
  of KnobLoadKind.klLoaded:
    for n in loaded.session.notices:
      try:
        stderr.writeLine("Warning: " & n.key & ": " & n.reason)
      except IOError:
        discard
    return loaded.session.state

# --- Shared `check <expr>: "msg"` AST extractor -------------------------------

proc parseCheckStmt*(stmt: NimNode): tuple[cond: NimNode, msg: string] {.compileTime.} =
  if stmt.len == 2:
    if stmt[1].kind == nnkExprColonExpr and stmt[1].len == 2:
      if stmt[1][1].kind notin {nnkStrLit, nnkRStrLit}:
        error("expected string literal message after `:` in `check`", stmt[1][1])
      return (stmt[1][0], stmt[1][1].strVal)
    return (stmt[1], "invariant failed: " & stmt[1].repr)
  if stmt.len == 3 and stmt[2].kind == nnkStmtList and stmt[2].len == 1 and
      stmt[2][0].kind in {nnkStrLit, nnkRStrLit}:
    return (stmt[1], stmt[2][0].strVal)
  error("expected `check <expr>: \"message\"`", stmt)

# --- The `knobs` macro --------------------------------------------------------

proc buildKnobFieldDef(
    fieldName, fieldType, descNode: NimNode, rest: seq[NimNode]
): NimNode {.compileTime.} =
  var pragmaCall = newCall(bindSym"knob", descNode)
  var defVal = newEmptyNode()
  for arg in rest:
    if arg.kind == nnkExprEqExpr and arg[0].kind == nnkIdent:
      let k = arg[0].strVal
      if k == "default":
        defVal = arg[1]
      elif k in ["name", "alias", "abbr", "required", "hidden"]:
        pragmaCall.add(arg)
      else:
        error("unknown knob attribute: " & k, arg)
    elif arg.kind == nnkIdent and arg.strVal in ["required", "hidden"]:
      pragmaCall.add(nnkExprEqExpr.newTree(arg, ident("true")))
    else:
      error(
        "expected knob attribute (`name = ...`, `default = ...`, `required`, `hidden`)",
        arg,
      )
  let fieldIdent = nnkPragmaExpr.newTree(
    nnkPostfix.newTree(ident("*"), fieldName), nnkPragma.newTree(pragmaCall)
  )
  return newIdentDefs(fieldIdent, fieldType, defVal)

type ParsedKnobs = object
  recList: NimNode
  fieldNames: seq[NimNode]
  checks: seq[tuple[cond: NimNode, msg: string]]
  hasProg, hasCliDirective, supportToml, explicitTomlVia, ignoreUnknownToml: bool
  progNode, verNode: NimNode
  envNodes: seq[NimNode]
  tomlViaRaw: string

proc parseKnobsBody(body: NimNode): ParsedKnobs {.compileTime.} =
  result = ParsedKnobs(
    recList: newNimNode(nnkRecList),
    progNode: newStrLitNode(""),
    verNode: newStrLitNode(""),
    tomlViaRaw: "config-file",
  )
  for stmt in body:
    if stmt.kind in {nnkCommand, nnkCall} and stmt[0].kind == nnkIdent and
        stmt[0].strVal == "prog":
      result.hasProg = true
      break
  for stmt in body:
    if stmt.kind == nnkCommentStmt:
      continue
    if stmt.kind == nnkIdent and stmt.eqIdent("toml"):
      result.hasCliDirective = true
      result.supportToml = true
      continue
    if stmt.kind notin {nnkCommand, nnkCall} or stmt[0].kind != nnkIdent:
      error(
        "expected knob line (`name Type, \"desc\"`) or directive inside `knobs`", stmt
      )
    let head = stmt[0].strVal
    let looksLikeKnobField =
      stmt.len >= 3 and stmt[1].kind in {nnkIdent, nnkBracketExpr, nnkDotExpr} and
      stmt[2].kind in {nnkStrLit, nnkRStrLit}
    if (head == "check" and looksLikeKnobField) or
        (not result.hasProg and head in ["version", "env", "toml"] and looksLikeKnobField):
      var rest: seq[NimNode]
      for i in 3 ..< stmt.len:
        rest.add(stmt[i])
      result.recList.add(buildKnobFieldDef(stmt[0], stmt[1], stmt[2], rest))
      result.fieldNames.add(stmt[0])
      continue
    case head
    of "prog":
      if stmt.len != 2:
        error("expected `prog \"name\"`", stmt)
      result.hasProg = true
      result.progNode = stmt[1]
    of "version":
      if stmt.len != 2:
        error("expected `version expr`", stmt)
      result.hasCliDirective = true
      result.verNode = stmt[1]
    of "env":
      if stmt.len < 2:
        error("expected `env \"PRIMARY\", \"FALLBACK\"`", stmt)
      result.hasCliDirective = true
      var prefixes: seq[NimNode]
      for i in 1 ..< stmt.len:
        let a = stmt[i]
        if a.kind == nnkExprEqExpr and a[0].eqIdent("fallback"):
          error(
            "pass env prefixes positionally from highest to lowest precedence: " &
              "`env \"PRIMARY\", \"FALLBACK\"`",
            a,
          )
        prefixes.add(a)
      for i in countdown(prefixes.len - 1, 0):
        result.envNodes.add(prefixes[i])
    of "toml":
      result.hasCliDirective = true
      result.supportToml = true
      for i in 1 ..< stmt.len:
        let a = stmt[i]
        if a.kind == nnkExprEqExpr and a[0].eqIdent("via"):
          result.explicitTomlVia = true
          if a[1].kind in {nnkStrLit, nnkRStrLit, nnkIdent}:
            result.tomlViaRaw = a[1].strVal
          else:
            error("expected flag name in `toml via = ...`", a[1])
        elif a.kind == nnkExprEqExpr and a[0].eqIdent("ignoreUnknown"):
          if a[1].eqIdent("true"):
            result.ignoreUnknownToml = true
          elif a[1].eqIdent("false"):
            result.ignoreUnknownToml = false
          else:
            error("expected `true` or `false` for `ignoreUnknown`", a[1])
        elif a.kind == nnkIdent and a.eqIdent("ignoreUnknown"):
          result.ignoreUnknownToml = true
        else:
          error("unknown `toml` attribute", a)
    of "check":
      result.checks.add(parseCheckStmt(stmt))
    of "priv":
      if stmt.len < 3 or stmt.len > 4:
        error("expected `priv field, Type[, default = val]`", stmt)
      var defVal = newEmptyNode()
      if stmt.len == 4:
        if stmt[3].kind != nnkExprEqExpr or not stmt[3][0].eqIdent("default"):
          error("expected `default = val` in `priv`", stmt[3])
        defVal = stmt[3][1]
      result.recList.add(
        newIdentDefs(nnkPostfix.newTree(ident("*"), stmt[1]), stmt[2], defVal)
      )
      result.fieldNames.add(stmt[1])
    of "group":
      if stmt.len < 3:
        error("expected `group field, Type[, \"prefix\"][, default = val]`", stmt)
      var pfx = newStrLitNode("")
      var defVal = newEmptyNode()
      for i in 3 ..< stmt.len:
        let a = stmt[i]
        if a.kind == nnkExprEqExpr and a[0].eqIdent("default"):
          defVal = a[1]
        elif a.kind in {nnkStrLit, nnkRStrLit}:
          pfx = a
        else:
          error("unexpected argument in `group`", a)
      let symKnobGroup = bindSym"knobGroup"
      let prg =
        if pfx.strVal.len > 0: newCall(symKnobGroup, pfx)
        else: symKnobGroup
      result.recList.add(
        newIdentDefs(
          nnkPragmaExpr.newTree(
            nnkPostfix.newTree(ident("*"), stmt[1]), nnkPragma.newTree(prg)
          ),
          stmt[2],
          defVal,
        )
      )
      result.fieldNames.add(stmt[1])
    of "optGroup":
      if stmt.len < 6:
        error(
          "expected `optGroup field, Opt[Type], \"prefix\", \"toggle\", \"desc\"[, ...]`",
          stmt,
        )
      var prg = newCall(bindSym"knobOptGroup", stmt[3], stmt[4], stmt[5])
      var defVal = newEmptyNode()
      for i in 6 ..< stmt.len:
        let a = stmt[i]
        if a.kind == nnkExprEqExpr and a[0].eqIdent("default"):
          defVal = a[1]
        elif a.kind == nnkExprEqExpr and a[0].kind == nnkIdent and
            a[0].strVal in ["alias", "abbr"]:
          prg.add(a)
        else:
          error("unexpected argument in `optGroup`", a)
      result.recList.add(
        newIdentDefs(
          nnkPragmaExpr.newTree(
            nnkPostfix.newTree(ident("*"), stmt[1]), nnkPragma.newTree(prg)
          ),
          stmt[2],
          defVal,
        )
      )
      result.fieldNames.add(stmt[1])
    of "knob":
      if stmt.len < 4:
        error("expected `knob field, Type, \"desc\"[, attrs...]`", stmt)
      var rest: seq[NimNode]
      for i in 4 ..< stmt.len:
        rest.add(stmt[i])
      result.recList.add(buildKnobFieldDef(stmt[1], stmt[2], stmt[3], rest))
      result.fieldNames.add(stmt[1])
    else:
      if stmt.len < 3:
        error("expected `fieldName Type, \"desc\"[, attrs...]`", stmt)
      var rest: seq[NimNode]
      for i in 3 ..< stmt.len:
        rest.add(stmt[i])
      result.recList.add(buildKnobFieldDef(stmt[0], stmt[1], stmt[2], rest))
      result.fieldNames.add(stmt[0])
  if result.hasCliDirective and not result.hasProg:
    error("`version`, `env`, and `toml` directives require `prog \"...\"`", body)

macro parseKnobsSyntaxCheck*(body: untyped): untyped =
  ## Compile-time syntax check helper for testing `knobs` DSL parsing in local scopes.
  discard parseKnobsBody(body)
  newStmtList()

proc emitKnobsTypeAndChecks(
    typeName, checkProcSym: NimNode, parsed: ParsedKnobs
): NimNode {.compileTime.} =
  let
    symAssertUnique = bindSym"assertSchemaUnique"
    symSchemaMetas = bindSym"schemaMetas"
    symRunInvariants = bindSym"runKnobInvariants"
    symKnobCheck = bindSym"knobCheck"
    symFormatKnobs = bindSym"formatKnobs"
    symHasEmptyRequired = bindSym"hasEmptyRequired"
    symExpectOrAssert = bindSym"expectOrAssert"
    symResult = bindSym"Result"
    symResOk = bindSym"ok"
    symResErr = bindSym"err"
    selfCheckSym = ident("check" & typeName.strVal & "Self")
    dollarSym = nnkAccQuoted.newTree(ident("$"))
    stateParam = ident("knobsCheckState")

  result = newStmtList()
  var typeHeader = nnkPostfix.newTree(ident("*"), typeName)
  if parsed.checks.len > 0:
    var selfBody = newStmtList()
    for fIdent in parsed.fieldNames:
      if not fIdent.eqIdent("knobsCheckState"):
        let fName = ident(fIdent.strVal)
        selfBody.add(
          quote do:
            template `fName`(): untyped {.used.} =
              `stateParam`.`fName`
        )
    for (condNode, msgStr) in parsed.checks:
      let msgLit = newStrLitNode(msgStr)
      selfBody.add(
        quote do:
          if not (`condNode`):
            return `symResErr`(`symResult`[void, string], `msgLit`)
      )
    selfBody.add(
      quote do:
        return `symResOk`(`symResult`[void, string])
    )
    result.add(
      quote do:
        func `selfCheckSym`*[T](`stateParam`: T): `symResult`[void, string] =
          `selfBody`
    )
    typeHeader = nnkPragmaExpr.newTree(
      typeHeader, nnkPragma.newTree(newCall(symKnobCheck, selfCheckSym))
    )
  result.add(
    nnkTypeSection.newTree(
      nnkTypeDef.newTree(
        typeHeader,
        newEmptyNode(),
        nnkObjectTy.newTree(newEmptyNode(), newEmptyNode(), parsed.recList),
      )
    )
  )
  result.add(
    quote do:
      func `checkProcSym`*(`stateParam`: `typeName`): `symResult`[void, string] =
        `symRunInvariants`(`stateParam`)

      static:
        `symAssertUnique`(`symSchemaMetas`(`typeName`()))
        if not `symHasEmptyRequired`(`typeName`()):
          `symExpectOrAssert`(
            `checkProcSym`(`typeName`()),
            astToStr(`typeName`) & " defaults violate check invariant: ",
          )

      func `dollarSym`*(c: `typeName`): string =
        `symFormatKnobs`(c)
  )

proc emitStandaloneCliProcs(
    typeName: NimNode, parsed: ParsedKnobs
): NimNode {.compileTime.} =
  let
    symSchemaMetas = bindSym"schemaMetas"
    symIsBlankStr = bindSym"isBlankStr"
    symIsValidEnvPrefix = bindSym"isValidEnvPrefix"
    symCompilePanel = bindSym"compilePanel"
    symCompileSurface = bindSym"compileSurface"
    symPanelSpec = bindSym"PanelSpec"
    symSurfaceSpec = bindSym"SurfaceSpec"
    symLoadStandaloneCli = bindSym"loadStandaloneCli"
    symLoadStandaloneOrQuit = bindSym"loadStandaloneOrQuit"
    symParseSurfCliOv = bindSym"parseSurfaceCliOverlays"
    symStandalonePanel = bindSym"standalonePanel"
    symLoadToml = bindSym"loadToml"
    symParseToml = bindSym"parseToml"
    symBuildHelpText = bindSym"buildHelpText"
    symCmdLineParams = bindSym"commandLineParams"
    symKnobLoad = bindSym"KnobLoad"
    symCliWireOut = bindSym"CliWireOutput"
    symWireCodec = bindSym"WireCodec"
    symResult = bindSym"Result"
    progNode = parsed.progNode
    verNode = parsed.verNode
    explicitEnvLit = newLit(parsed.envNodes.len > 0)
    suppTomlLit = newLit(parsed.supportToml)
    explicitTomlLit = newLit(parsed.explicitTomlVia)
    ignTomlLit = newLit(parsed.ignoreUnknownToml)
    tomlRawLit = newStrLitNode(parsed.tomlViaRaw)
    surfConst = ident(typeName.strVal & "StandaloneSurface")
    typeLit = newStrLitNode(typeName.strVal)
    loadTomlImpl = ident("knobsLoadToml" & typeName.strVal)
    parseTomlImpl = ident("knobsParseToml" & typeName.strVal)
    parseCliOvImpl = ident("knobsParseCliOverlays" & typeName.strVal)
    parseImpl = ident("knobsParse" & typeName.strVal)
    loadImpl = ident("knobsLoad" & typeName.strVal)
    helpImpl = ident("knobsHelp" & typeName.strVal)
  let envBracket = newNimNode(nnkBracket)
  for e in parsed.envNodes:
    envBracket.add(e)

  quote do:
    static:
      doAssert not `symIsBlankStr`(`progNode`), "`prog` must not be empty"
      when `explicitEnvLit`:
        for ep in `envBracket`:
          doAssert `symIsValidEnvPrefix`(ep),
            "`env` prefix must be a valid non-empty POSIX prefix"

    const `surfConst` = block:
      let metas = `symSchemaMetas`(`typeName`())
      let envPfx =
        when `explicitEnvLit`:
          @`envBracket`
        elif `symIsValidEnvPrefix`(`progNode`):
          @[`progNode`]
        else:
          newSeq[string]()
      var speaks = @["cli"]
      if envPfx.len > 0:
        speaks.add("env")
      if `suppTomlLit`:
        speaks.add("toml")
      let p = `symCompilePanel`(
        `symPanelSpec`(precedence: @["cli", "env", "toml", "default"]),
        [("root", `typeLit`, metas)],
      )
      let sSpec = `symSurfaceSpec`(
        name: `typeLit`,
        prog: `progNode`,
        speaks: speaks,
        envPrefixes: envPfx,
        admits: @[`typeLit`],
        tomlVia: (if `explicitTomlLit`: `tomlRawLit` else: ""),
      )
      `symCompileSurface`(p, sSpec, [("root", `typeLit`, metas)])

    proc `loadTomlImpl`(
        path: string, ignoreUnknown: bool
    ): `symResult`[`typeName`, string] =
      `symLoadToml`(
        `typeName`(), path, ignoreUnknown = ignoreUnknown, tomlFlag = `surfConst`.tomlVia
      )

    proc `parseTomlImpl`(
        content: string, ignoreUnknown: bool
    ): `symResult`[`typeName`, string] =
      `symParseToml`(
        `typeName`(),
        content,
        ignoreUnknown = ignoreUnknown,
        tomlFlag = `surfConst`.tomlVia,
      )

    proc `parseCliOvImpl`(
        args: openArray[string], readEnv: bool, version: string
    ): `symResult`[`symCliWireOut`, string] =
      `symParseSurfCliOv`(
        `symStandalonePanel`(),
        `surfConst`,
        `surfConst`.metas,
        args,
        readEnv = readEnv,
        version = version,
        ignoreUnknownToml = `ignTomlLit`,
      )

    proc `parseImpl`(
        args: openArray[string], readEnv: bool, version: string
    ): `symResult`[`symKnobLoad`[`typeName`], string] =
      `symLoadStandaloneCli`(
        `typeName`(),
        `surfConst`,
        args,
        readEnv = readEnv,
        version = version,
        ignoreUnknownToml = `ignTomlLit`,
      )

    proc `loadImpl`(): `typeName` =
      `symLoadStandaloneOrQuit`(
        `typeName`(),
        `surfConst`,
        `symCmdLineParams`(),
        readEnv = true,
        version = `verNode`,
        ignoreUnknownToml = `ignTomlLit`,
      )

    func `helpImpl`(version: string): string =
      `symBuildHelpText`(
        `surfConst`.metas,
        `surfConst`.prog,
        version,
        `surfConst`.envPrefixes,
        supportToml = `symWireCodec`.wcToml in `surfConst`.speaks,
        tomlFlag = `surfConst`.tomlVia,
      )

    proc loadToml*(
        T: type `typeName`, path: string, ignoreUnknown = false
    ): `symResult`[`typeName`, string] =
      `loadTomlImpl`(path, ignoreUnknown)

    proc parseToml*(
        T: type `typeName`, content: string, ignoreUnknown = false
    ): `symResult`[`typeName`, string] =
      `parseTomlImpl`(content, ignoreUnknown)

    proc parseCliOverlays*(
        T: type `typeName`,
        args: openArray[string] = `symCmdLineParams`(),
        readEnv = true,
        version = `verNode`,
    ): `symResult`[`symCliWireOut`, string] =
      `parseCliOvImpl`(args, readEnv, version)

    proc parse*(
        T: type `typeName`,
        args: openArray[string] = `symCmdLineParams`(),
        readEnv = true,
        version = `verNode`,
    ): `symResult`[`symKnobLoad`[`typeName`], string] =
      `parseImpl`(args, readEnv, version)

    proc load*(T: type `typeName`): `typeName` =
      `loadImpl`()

    func help*(T: type `typeName`, version = `verNode`): string =
      `helpImpl`(version)

macro knobs*(typeName, body: untyped): untyped =
  ## Declares an exported knob struct with CTFE proofs and optional standalone CLI procs.
  typeName.expectKind(nnkIdent)
  let parsed = parseKnobsBody(body)
  let checkProcSym = ident("check" & typeName.strVal & "Invariants")
  result = emitKnobsTypeAndChecks(typeName, checkProcSym, parsed)
  if parsed.hasProg:
    result.add(emitStandaloneCliProcs(typeName, parsed))
  else:
    let symLoadToml = bindSym"loadToml"
    let symParseToml = bindSym"parseToml"
    let symResult = bindSym"Result"
    let loadTomlImpl = ident("knobsLoadToml" & typeName.strVal)
    let parseTomlImpl = ident("knobsParseToml" & typeName.strVal)
    result.add(
      quote do:
        proc `loadTomlImpl`(
            path: string, ignoreUnknown: bool
        ): `symResult`[`typeName`, string] =
          `symLoadToml`(`typeName`(), path, ignoreUnknown = ignoreUnknown)

        proc `parseTomlImpl`(
            content: string, ignoreUnknown: bool
        ): `symResult`[`typeName`, string] =
          `symParseToml`(`typeName`(), content, ignoreUnknown = ignoreUnknown)

        proc loadToml*(
            T: type `typeName`, path: string, ignoreUnknown = false
        ): `symResult`[`typeName`, string] =
          `loadTomlImpl`(path, ignoreUnknown)

        proc parseToml*(
            T: type `typeName`, content: string, ignoreUnknown = false
        ): `symResult`[`typeName`, string] =
          `parseTomlImpl`(content, ignoreUnknown)
    )

{.pop.}
