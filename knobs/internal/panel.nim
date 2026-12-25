## Layer 2 `panel` macro: thin AST parser and codegen over Layer 1 `prover`/`resolver`
## and Layer 2 `surface`. Zero duplicate engines, zero twin `KnobLoad` verbs.

{.push raises: [].}

import std/[macros, os, strutils], results
import ./[prover, reflect, resolver, schema, surface, types, wire_cli]

proc extractItems(n: NimNode): seq[string] {.compileTime.} =
  case n.kind
  of nnkIdent, nnkStrLit, nnkRStrLit:
    return @[n.strVal]
  of nnkCurly:
    for ch in n:
      result.add(extractItems(ch))
  else:
    error("expected identifier, glob string, or `{...}` set", n)

proc extractPrecedence(n: NimNode): seq[string] {.compileTime.} =
  if n.kind == nnkInfix and n[0].eqIdent(">"):
    return extractPrecedence(n[1]) & extractPrecedence(n[2])
  if n.kind == nnkIdent:
    return @[n.strVal]
  error("expected `rank1 > rank2 > ...` precedence chain", n)

proc extractDefaultLit(n: NimNode): string {.compileTime.} =
  case n.kind
  of nnkIntLit .. nnkInt64Lit:
    $n.intVal
  of nnkUIntLit .. nnkUInt64Lit:
    $cast[uint64](n.intVal)
  of nnkFloatLit .. nnkFloat64Lit:
    $n.floatVal
  of nnkPrefix:
    if n.len == 2 and n[0].eqIdent("-") and n[1].kind in {nnkIntLit .. nnkInt64Lit}:
      "-" & $n[1].intVal
    elif n.len == 2 and n[0].eqIdent("-") and n[1].kind in {
      nnkFloatLit .. nnkFloat64Lit
    }:
      "-" & $n[1].floatVal
    else:
      error("expected scalar literal in `defaults`", n)
  of nnkStrLit, nnkRStrLit:
    n.strVal
  of nnkIdent:
    if n.strVal in ["true", "false"]: n.strVal
    else: error("expected scalar or bool literal in `defaults`", n)
  else:
    error("expected scalar literal in `defaults`", n)

proc splitMsgPair(n: NimNode): tuple[target: NimNode, msg: string] {.compileTime.} =
  if n.kind == nnkExprColonExpr and n.len == 2:
    if n[1].kind notin {nnkStrLit, nnkRStrLit}:
      error("expected string literal message after `:`", n[1])
    return (n[0], n[1].strVal)
  return (n, "")

proc parseSpeaksItem(item: NimNode, sSpec: var SurfaceSpec) {.compileTime.} =
  if item.kind == nnkIdent:
    sSpec.speaks.add(item.strVal)
  elif item.kind == nnkCall and item[0].kind == nnkIdent:
    let codec = item[0].strVal
    sSpec.speaks.add(codec)
    if codec == "env":
      var prefixes: seq[string]
      for i in 1 ..< item.len:
        let a = item[i]
        if a.kind == nnkExprEqExpr and a[0].eqIdent("fallback"):
          error(
            "pass env prefixes positionally from highest to lowest precedence: " &
              "`env(\"PRIMARY\", \"FALLBACK\")`",
            a,
          )
        elif a.kind in {nnkStrLit, nnkRStrLit}:
          prefixes.add(a.strVal)
        else:
          error("expected string prefix in `env(...)`", a)
      for i in countdown(prefixes.len - 1, 0):
        sSpec.envPrefixes.add(prefixes[i])
    elif codec == "toml":
      for i in 1 ..< item.len:
        let a = item[i]
        if a.kind == nnkExprEqExpr and a[0].eqIdent("via"):
          if a[1].kind in {nnkStrLit, nnkRStrLit, nnkIdent}:
            sSpec.tomlVia = a[1].strVal
          else:
            error("expected flag name in `toml(via = ...)`", a[1])
        else:
          error("unknown option in `toml(...)`", a)
    else:
      error("unexpected arguments on wire codec '" & codec & "'", item)
  else:
    error("expected wire codec (`cli`, `env(...)`, `toml(...)`, `json`)", item)

proc parsePanelHeader(
    header: NimNode
): tuple[panelIdent: NimNode, groups: seq[tuple[fieldName, typeName: NimNode]]] {.
    compileTime
.} =
  header.expectKind({nnkCall, nnkObjConstr})
  let panelIdent = header[0]
  panelIdent.expectKind(nnkIdent)
  if header.len < 2:
    error(
      "panel requires at least one knobs group: `panel Name(group: GroupType):`", header
    )
  var groups: seq[tuple[fieldName, typeName: NimNode]]
  for i in 1 ..< header.len:
    let arg = header[i]
    if arg.kind == nnkExprColonExpr and arg[0].kind == nnkIdent and
        arg[1].kind in {nnkIdent, nnkDotExpr}:
      groups.add((arg[0], arg[1]))
    elif arg.kind == nnkIdent:
      groups.add((ident(arg.strVal.toLowerAscii()), arg))
    else:
      error("expected `fieldName: GroupType` or `GroupType` in panel header", arg)
  return (panelIdent, groups)

proc parseMsgRuleDir(dir: NimNode, dst: var seq[KnobKeyMsgRule]) {.compileTime.} =
  if dir.len == 3 and dir[2].kind == nnkStmtList and dir[2].len == 1 and
      dir[2][0].kind in {nnkStrLit, nnkRStrLit}:
    for t in extractItems(dir[1]):
      dst.add(KnobKeyMsgRule(key: t, msg: dir[2][0].strVal))
  else:
    for i in 1 ..< dir.len:
      let (tNode, msg) = splitMsgPair(dir[i])
      for t in extractItems(tNode):
        dst.add(KnobKeyMsgRule(key: t, msg: msg))

proc parseLawsBlock(
    stmt: NimNode,
    spec: var PanelSpec,
    checks: var seq[tuple[cond: NimNode, msg: string]],
) {.compileTime.} =
  if stmt.len != 2 or stmt[1].kind != nnkStmtList:
    error("expected `laws:` block", stmt)
  for rule in stmt[1]:
    if rule.kind == nnkCommentStmt:
      continue
    if rule.kind in {nnkCommand, nnkCall} and rule[0].eqIdent("check"):
      checks.add(parseCheckStmt(rule))
    elif rule.kind in {nnkCommand, nnkCall} and rule[0].eqIdent("removed"):
      if rule.len == 3 and rule[2].kind == nnkStmtList and rule[2].len == 1 and
          rule[2][0].kind in {nnkStrLit, nnkRStrLit}:
        for k in extractItems(rule[1]):
          spec.removed.add(KnobKeyMsgRule(key: k, msg: rule[2][0].strVal))
      elif rule.len == 2 and rule[1].kind == nnkExprColonExpr and
          rule[1][1].kind in {nnkStrLit, nnkRStrLit}:
        for k in extractItems(rule[1][0]):
          spec.removed.add(KnobKeyMsgRule(key: k, msg: rule[1][1].strVal))
      else:
        error("expected `removed oldKey: \"migration message\"`", rule)
    elif rule.kind in {nnkCommand, nnkCall} and rule.len >= 2:
      var items: seq[string]
      for i in 1 ..< rule.len:
        items.add(extractItems(rule[i]))
      case rule[0].strVal
      of "prepend":
        spec.prepends.add(items)
      of "hidden":
        spec.hiddens.add(items)
      else:
        error("unknown law in `laws:`", rule)
    elif rule.kind == nnkInfix and rule[0].strVal in ["==>", "-->", "?>", "><"]:
      let op = rule[0].strVal
      var (rhsNode, customMsg) = splitMsgPair(rule[2])
      if rule.len == 4:
        if rule[3].kind == nnkStmtList and rule[3].len == 1 and
            rule[3][0].kind in {nnkStrLit, nnkRStrLit}:
          customMsg = rule[3][0].strVal
        else:
          error("expected string literal message after `:`", rule[3])
      if op notin ["-->", "><"] and customMsg.len > 0:
        error("custom message `: \"...\"` is only supported on `-->` and `><`", rule)
      for l in extractItems(rule[1]):
        for r in extractItems(rhsNode):
          case op
          of "==>":
            spec.implies.add((l, r))
          of "-->":
            spec.requires.add(KnobRequiresRule(src: l, dst: r, msg: customMsg))
          of "><":
            spec.conflicts.add(KnobConflictRule(a: l, b: r, msg: customMsg))
          else:
            spec.gates.add((l, r))
    elif rule.kind == nnkExprColonExpr and rule[0].kind == nnkInfix and
        rule[0][0].strVal in ["-->", "><"]:
      if rule[1].kind notin {nnkStrLit, nnkRStrLit}:
        error("expected string message after `:`", rule[1])
      let op = rule[0][0].strVal
      let msg = rule[1].strVal
      for l in extractItems(rule[0][1]):
        for r in extractItems(rule[0][2]):
          if op == "-->":
            spec.requires.add(KnobRequiresRule(src: l, dst: r, msg: msg))
          else:
            spec.conflicts.add(KnobConflictRule(a: l, b: r, msg: msg))
    else:
      error("unknown law in `laws:`", rule)

proc parseSurfaceBlock(
    stmt: NimNode
): tuple[spec: SurfaceSpec, verExpr: NimNode] {.compileTime.} =
  if stmt.len != 3 or stmt[1].kind != nnkIdent or stmt[2].kind != nnkStmtList:
    error("expected `surface Name:` block", stmt)
  var sSpec = SurfaceSpec(name: stmt[1].strVal)
  var verExpr = newStrLitNode("")
  for dir in stmt[2]:
    if dir.kind == nnkCommentStmt:
      continue
    if dir.kind notin {nnkCommand, nnkCall} or dir.len < 2 or dir[0].kind != nnkIdent:
      error("malformed directive in surface '" & sSpec.name & "'", dir)
    case dir[0].strVal
    of "prog":
      if dir.len != 2 or dir[1].kind notin {nnkStrLit, nnkRStrLit}:
        error("expected `prog \"name\"`", dir)
      sSpec.prog = dir[1].strVal
    of "version":
      if dir.len != 2:
        error("expected `version expr`", dir)
      verExpr = dir[1]
      if dir[1].kind in {nnkStrLit, nnkRStrLit}:
        sSpec.version = dir[1].strVal
    of "speaks":
      for i in 1 ..< dir.len:
        parseSpeaksItem(dir[i], sSpec)
    of "admits":
      for i in 1 ..< dir.len:
        sSpec.admits.add(extractItems(dir[i]))
    of "forbids":
      parseMsgRuleDir(dir, sSpec.forbids)
    of "requires":
      parseMsgRuleDir(dir, sSpec.requires)
    of "defaults":
      for i in 1 ..< dir.len:
        let pair = dir[i]
        if pair.kind notin {nnkExprEqExpr, nnkAsgn} or pair[0].kind != nnkIdent:
          error("expected `knob = literal` in `defaults`", pair)
        sSpec.defaults.add((pair[0].strVal, extractDefaultLit(pair[1])))
    of "describe":
      parseMsgRuleDir(dir, sSpec.descriptions)
    of "rename":
      for i in 1 ..< dir.len:
        let pair = dir[i]
        if pair.kind == nnkInfix and pair[0].eqIdent("as") and
            pair[1].kind in {nnkIdent, nnkStrLit, nnkRStrLit} and
            pair[2].kind in {nnkStrLit, nnkRStrLit}:
          sSpec.renames.add((pair[1].strVal, pair[2].strVal))
        elif pair.kind in {nnkExprEqExpr, nnkAsgn} and
            pair[0].kind in {nnkIdent, nnkStrLit, nnkRStrLit} and
            pair[1].kind in {nnkStrLit, nnkRStrLit}:
          sSpec.renames.add((pair[0].strVal, pair[1].strVal))
        else:
          error("expected `rename knob as \"wire-name\"`", pair)
    else:
      error("unknown surface directive: " & dir[0].strVal, dir)
  return (sSpec, verExpr)

proc emitPanelStateAndProver(
    panelIdent, stateIdent, groupsConstSym, allMetasSym: NimNode,
    groups: openArray[tuple[fieldName, typeName: NimNode]],
    spec: PanelSpec,
    checks: openArray[tuple[cond: NimNode, msg: string]],
): NimNode {.compileTime.} =
  let
    symCompilePanel = bindSym"compilePanel"
    symEnrichMetas = bindSym"enrichPanelMetas"
    symSchemaMetas = bindSym"schemaMetas"
    symRunInvariants = bindSym"runKnobInvariants"
    symKnobCheck = bindSym"knobCheck"
    symKnobGroup = bindSym"knobGroup"
    symInitSession = bindSym"initSession"
    symExpectOrAssert = bindSym"expectOrAssert"
    symResult = bindSym"Result"
    symResOk = bindSym"ok"
    symResErr = bindSym"err"
    checkProcSym = ident("check" & panelIdent.strVal & "Invariants")
    selfCheckSym = ident("check" & panelIdent.strVal & "Self")
    stateParam = ident("knobsCheckState")

  var recList = newNimNode(nnkRecList)
  let groupsBracket = newNimNode(nnkBracket)
  var selfCheckBody = newStmtList()
  for (fName, tName) in groups:
    let typeBaseName = if tName.kind == nnkDotExpr: tName[1].strVal else: tName.strVal
    recList.add(
      newIdentDefs(
        nnkPragmaExpr.newTree(
          nnkPostfix.newTree(ident("*"), fName), nnkPragma.newTree(symKnobGroup)
        ),
        tName,
        newEmptyNode(),
      )
    )
    groupsBracket.add(
      nnkTupleConstr.newTree(
        newStrLitNode(fName.strVal),
        newStrLitNode(typeBaseName),
        newCall(symSchemaMetas, newCall(tName)),
      )
    )
    if checks.len > 0 and not fName.eqIdent("knobsCheckState"):
      let bIdent = ident(fName.strVal)
      selfCheckBody.add(
        quote do:
          template `bIdent`(): untyped {.used.} =
            `stateParam`.`bIdent`
      )
  for (condNode, msgStr) in checks:
    let msgLit = newStrLitNode(msgStr)
    selfCheckBody.add(
      quote do:
        if not (`condNode`):
          return `symResErr`(`symResult`[void, string], `msgLit`)
    )
  selfCheckBody.add(
    quote do:
      return `symResOk`(`symResult`[void, string])
  )

  result = newStmtList()
  var stateTypeHeader = nnkPostfix.newTree(ident("*"), stateIdent)
  if checks.len > 0:
    result.add(
      quote do:
        func `selfCheckSym`*[T](`stateParam`: T): `symResult`[void, string] =
          `selfCheckBody`
    )
    stateTypeHeader = nnkPragmaExpr.newTree(
      stateTypeHeader, nnkPragma.newTree(newCall(symKnobCheck, selfCheckSym))
    )
  result.add(
    nnkTypeSection.newTree(
      nnkTypeDef.newTree(
        stateTypeHeader,
        newEmptyNode(),
        nnkObjectTy.newTree(newEmptyNode(), newEmptyNode(), recList),
      )
    )
  )
  let specLit = newLit(spec)
  result.add(
    quote do:
      const `groupsConstSym` = `groupsBracket`
      const `panelIdent`* = `symCompilePanel`(`specLit`, `groupsConstSym`)
      const `allMetasSym`* =
        `symEnrichMetas`(`panelIdent`, `symSchemaMetas`(`stateIdent`()))

      func `checkProcSym`*(`stateParam`: `stateIdent`): `symResult`[void, string] =
        `symRunInvariants`(`stateParam`)

      static:
        discard `symExpectOrAssert`(
          `symInitSession`(`panelIdent`, `stateIdent`(), metas = `allMetasSym`),
          astToStr(`panelIdent`) & " default state violates panel laws: ",
        )
  )

proc emitSurfaceProcs(
    panelIdent, stateIdent, groupsConstSym, allMetasSym: NimNode,
    sSpec: SurfaceSpec,
    verExpr: NimNode,
): NimNode {.compileTime.} =
  let
    symCompileSurf = bindSym"compileSurface"
    symSyncSurf = bindSym"syncSurfaceDefaults"
    symInitSurfState = bindSym"initSurfaceState"
    symApplyBaseDef = bindSym"applySurfaceBaseDefaults"
    symParseSurfCliOv = bindSym"parseSurfaceCliOverlays"
    symLoadSurfCli = bindSym"loadSurfaceCli"
    symBuildHelp = bindSym"buildHelpText"
    symFmtPrec = bindSym"formatPrecedence"
    symParseSurfJsonOv = bindSym"parseSurfaceJsonOverlay"
    symParseSurfJson = bindSym"parseSurfaceJson"
    symCmdLineParams = bindSym"commandLineParams"
    symWireCodec = bindSym"WireCodec"
    symKnobLoad = bindSym"KnobLoad"
    symCliWireOut = bindSym"CliWireOutput"
    symKnobOverlay = bindSym"KnobOverlay"
    symResult = bindSym"Result"
    symExpectOrAssert = bindSym"expectOrAssert"
    sName = sSpec.name
    surfConst = ident(sName & "Surface")
    initProc = ident("init" & sName)
    sSpecLit = newLit(sSpec)

  result = newStmtList()
  result.add(
    quote do:
      const `surfConst`* = `symSyncSurf`(
        `panelIdent`,
        `stateIdent`(),
        `symCompileSurf`(`panelIdent`, `sSpecLit`, `groupsConstSym`),
        `verExpr`,
      )

      proc `initProc`*(): `stateIdent` =
        `symExpectOrAssert`(`symInitSurfState`(`panelIdent`, `stateIdent`(), `surfConst`))
  )
  if "cli" in sSpec.speaks or "env" in sSpec.speaks or "toml" in sSpec.speaks:
    let loadProc = ident("load" & sName)
    let parseOvProc = ident("parse" & sName & "Overlays")
    result.add(
      quote do:
        proc `parseOvProc`*(
            args: openArray[string] = `symCmdLineParams`(),
            readEnv = true,
            version = `verExpr`,
        ): `symResult`[`symCliWireOut`, string] =
          `symParseSurfCliOv`(
            `panelIdent`,
            `surfConst`,
            `allMetasSym`,
            args,
            readEnv = readEnv,
            version = version,
          )

        proc `loadProc`*(
            args: openArray[string] = `symCmdLineParams`(),
            readEnv = true,
            version = `verExpr`,
            validate = true,
        ): `symResult`[`symKnobLoad`[`stateIdent`], string] =
          let base = `symExpectOrAssert`(
            `symApplyBaseDef`(`panelIdent`, `stateIdent`(), `surfConst`)
          )
          `symLoadSurfCli`(
            `panelIdent`,
            `surfConst`,
            base.state,
            args,
            readEnv = readEnv,
            version = version,
            validate = validate,
            allMetas = `allMetasSym`,
            baseDefaults = base.deferredDefaults,
          )
    )
  if "cli" in sSpec.speaks:
    let helpProc = ident("help" & sName)
    result.add(
      quote do:
        func `helpProc`*(version = `verExpr`): string =
          let effVer = if version.len > 0: version else: `surfConst`.version
          `symBuildHelp`(
            `surfConst`.metas,
            `surfConst`.prog,
            effVer,
            `surfConst`.envPrefixes,
            supportToml = `symWireCodec`.wcToml in `surfConst`.speaks,
            tomlFlag = `surfConst`.tomlVia,
            precedenceText = `symFmtPrec`(
              `panelIdent`.precedence,
              `surfConst`.speaks,
              `surfConst`.envPrefixes,
              tomlFlag = `surfConst`.tomlVia,
            ),
          )
    )
  if "json" in sSpec.speaks:
    let parseProc = ident("parse" & sName)
    let parseOvProc = ident("parse" & sName & "Overlay")
    result.add(
      quote do:
        proc `parseOvProc`*(jsonStr: string): `symResult`[`symKnobOverlay`, string] =
          `symParseSurfJsonOv`(`panelIdent`, `surfConst`, `allMetasSym`, jsonStr)

        proc `parseProc`*(
            jsonStr: string, validate = true
        ): `symResult`[`symKnobLoad`[`stateIdent`], string] =
          let base = `symExpectOrAssert`(
            `symApplyBaseDef`(`panelIdent`, `stateIdent`(), `surfConst`)
          )
          `symParseSurfJson`(
            `panelIdent`,
            `surfConst`,
            `allMetasSym`,
            base.state,
            jsonStr,
            validate = validate,
            baseDefaults = base.deferredDefaults,
          )
    )

proc emitPanelSessionProcs(
    panelIdent, stateIdent, allMetasSym: NimNode
): NimNode {.compileTime.} =
  let
    symInitSession = bindSym"initSession"
    symExpectOrAssert = bindSym"expectOrAssert"
    symResult = bindSym"Result"
    symApply = bindSym"apply"
    symRetract = bindSym"retract"
    symVerify = bindSym"verify"
    symFmtKnobs = bindSym"formatKnobs"
    symKnobSession = bindSym"KnobSession"
    symKnobOverlay = bindSym"KnobOverlay"
    symKnobRank = bindSym"KnobRank"
    symKnobInvariant = bindSym"KnobInvariant"
    dollarSym = nnkAccQuoted.newTree(ident("$"))
    initSessionSym = ident("init" & panelIdent.strVal & "Session")
    verifySym = ident("verify" & panelIdent.strVal)
  quote do:
    proc `initSessionSym`*(): `symKnobSession`[`stateIdent`] =
      `symExpectOrAssert`(
        `symInitSession`(
          `panelIdent`, `stateIdent`(), metas = `allMetasSym`, validate = true
        )
      )

    proc `initSessionSym`*(
        baseState: `stateIdent`, validate = true
    ): `symResult`[`symKnobSession`[`stateIdent`], string] =
      `symInitSession`(
        `panelIdent`, baseState, metas = `allMetasSym`, validate = validate
      )

    proc apply*(
        session: var `symKnobSession`[`stateIdent`],
        overlays: openArray[`symKnobOverlay`],
        invariant: `symKnobInvariant`[`stateIdent`] = nil,
        validate = true,
        checkRequired = true,
    ): `symResult`[void, string] =
      `symApply`(
        `panelIdent`,
        session,
        overlays,
        invariant = invariant,
        validate = validate,
        checkRequired = checkRequired,
      )

    proc apply*(
        session: var `symKnobSession`[`stateIdent`],
        overlay: `symKnobOverlay`,
        invariant: `symKnobInvariant`[`stateIdent`] = nil,
        validate = true,
        checkRequired = true,
    ): `symResult`[void, string] =
      `symApply`(
        `panelIdent`,
        session,
        overlay,
        invariant = invariant,
        validate = validate,
        checkRequired = checkRequired,
      )

    proc retract*(
        session: var `symKnobSession`[`stateIdent`],
        rank: `symKnobRank`,
        name: string,
        invariant: `symKnobInvariant`[`stateIdent`] = nil,
        validate = true,
        checkRequired = true,
    ): `symResult`[void, string] =
      `symRetract`(
        `panelIdent`,
        session,
        rank,
        name,
        invariant = invariant,
        validate = validate,
        checkRequired = checkRequired,
      )

    proc `verifySym`*(
        overlay: `symKnobOverlay`,
        baseState = `stateIdent`(),
        invariant: `symKnobInvariant`[`stateIdent`] = nil,
        validate = true,
        checkRequired = true,
    ): `symResult`[void, string] =
      `symVerify`(
        `panelIdent`,
        baseState,
        overlay,
        invariant = invariant,
        validate = validate,
        checkRequired = checkRequired,
      )

    proc `verifySym`*(
        overlays: openArray[`symKnobOverlay`],
        baseState = `stateIdent`(),
        invariant: `symKnobInvariant`[`stateIdent`] = nil,
        validate = true,
        checkRequired = true,
    ): `symResult`[void, string] =
      `symVerify`(
        `panelIdent`,
        baseState,
        overlays,
        invariant = invariant,
        validate = validate,
        checkRequired = checkRequired,
      )

    func `dollarSym`*(s: `stateIdent`): string =
      `symFmtKnobs`(s)

macro panel*(header, body: untyped): untyped =
  ## Declares a CTFE-proved `CompiledPanel`, Layer 1 session procs, and optional surfaces.
  let (panelIdent, groups) = parsePanelHeader(header)
  var spec: PanelSpec
  var surfaces: seq[tuple[spec: SurfaceSpec, verExpr: NimNode]]
  var checks: seq[tuple[cond: NimNode, msg: string]]
  var hasPrecedence = false

  for stmt in body:
    if stmt.kind == nnkCommentStmt:
      continue
    if stmt.kind in {nnkCommand, nnkCall} and stmt[0].eqIdent("precedence"):
      if hasPrecedence or stmt.len != 2:
        error("expected single `precedence r1 > r2 > ...` clause", stmt)
      hasPrecedence = true
      spec.precedence = extractPrecedence(stmt[1])
    elif stmt.kind == nnkCall and stmt[0].eqIdent("laws"):
      parseLawsBlock(stmt, spec, checks)
    elif stmt.kind == nnkCommand and stmt[0].eqIdent("surface"):
      surfaces.add(parseSurfaceBlock(stmt))
    else:
      error("unknown section in `panel`", stmt)

  let stateIdent = ident(panelIdent.strVal & "State")
  let allMetasSym = ident(panelIdent.strVal & "AllMetas")
  let groupsConstSym = ident(panelIdent.strVal & "Groups")

  result = emitPanelStateAndProver(
    panelIdent, stateIdent, groupsConstSym, allMetasSym, groups, spec, checks
  )
  var seenSurfNames: seq[string]
  for (sSpec, verExpr) in surfaces:
    if sSpec.name in seenSurfNames:
      error("duplicate surface: " & sSpec.name, body)
    seenSurfNames.add(sSpec.name)
    result.add(
      emitSurfaceProcs(
        panelIdent, stateIdent, groupsConstSym, allMetasSym, sSpec, verExpr
      )
    )
  result.add(emitPanelSessionProcs(panelIdent, stateIdent, allMetasSym))

{.pop.}
