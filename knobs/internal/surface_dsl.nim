## Layer 2 `surface` DSL macro projecting a `panel` or `knobs` struct onto wire codecs.
## Zero `quit()` in library code; zero duplicate resolution engines.

{.push raises: [].}

import std/[macros, os]

import results

import ./[core_dsl, prover, reflect, resolver, surface, types, wire_cli]

proc extractDefaultLit(n: NimNode): string {.compileTime.} =
  case n.kind
  of nnkIntLit .. nnkInt64Lit:
    return $n.intVal
  of nnkUIntLit .. nnkUInt64Lit:
    return $cast[uint64](n.intVal)
  of nnkFloatLit .. nnkFloat64Lit:
    return $n.floatVal
  of nnkPrefix:
    if n.len == 2 and n[0].eqIdent("-") and n[1].kind in {nnkIntLit .. nnkInt64Lit}:
      return "-" & $n[1].intVal
    if n.len == 2 and n[0].eqIdent("-") and n[1].kind in {nnkFloatLit .. nnkFloat64Lit}:
      return "-" & $n[1].floatVal
    error("expected scalar literal in `defaults`", n)
  of nnkStrLit, nnkRStrLit:
    return n.strVal
  of nnkIdent:
    if n.strVal in ["true", "false"]:
      return n.strVal
    error("expected scalar or bool literal in `defaults`", n)
  else:
    error("expected scalar literal in `defaults`", n)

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

proc parseSpeaksItem(
    item: NimNode, sSpec: var SurfaceSpec, sawEnv: var bool
) {.compileTime.} =
  if item.kind == nnkIdent:
    if item.strVal == "env":
      if sawEnv:
        error("duplicate `env(...)` codec in `speaks`", item)
      sawEnv = true
    sSpec.speaks.add(item.strVal)
  elif item.kind == nnkCall and item[0].kind == nnkIdent:
    let codec = item[0].strVal
    sSpec.speaks.add(codec)
    if codec == "env":
      if sawEnv:
        error("duplicate `env(...)` codec in `speaks`; pass prefixes in one call", item)
      sawEnv = true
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
          error("expected string literal prefix in `env(...)`", a)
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
        elif a.kind == nnkExprEqExpr and a[0].eqIdent("ignoreUnknown"):
          if a[1].eqIdent("true"):
            sSpec.ignoreUnknownToml = true
          elif a[1].eqIdent("false"):
            sSpec.ignoreUnknownToml = false
          else:
            error("expected `true` or `false` for `ignoreUnknown`", a[1])
        elif a.kind == nnkIdent and a.eqIdent("ignoreUnknown"):
          sSpec.ignoreUnknownToml = true
        else:
          error("unknown option in `toml(...)`", a)
    elif codec == "json":
      for i in 1 ..< item.len:
        let a = item[i]
        if a.kind == nnkExprEqExpr and a[0].eqIdent("keys"):
          if a[1].kind in {nnkIdent, nnkStrLit, nnkRStrLit}:
            case a[1].strVal
            of "flexible":
              sSpec.jsonKeys = JsonKeyStyle.jksFlexible
            of "kebab":
              sSpec.jsonKeys = JsonKeyStyle.jksKebab
            of "camel":
              sSpec.jsonKeys = JsonKeyStyle.jksCamel
            else:
              error("expected `flexible`, `kebab`, or `camel` for `keys`", a[1])
          else:
            error("expected `flexible`, `kebab`, or `camel` for `keys`", a[1])
        else:
          error(
            "unknown option in `json(...)` (expected `keys = flexible|kebab|camel`)", a
          )
    else:
      error("unexpected arguments on wire codec '" & codec & "'", item)
  else:
    error("expected wire codec (`cli`, `env(...)`, `toml(...)`, `json`)", item)

proc parseSurfaceDirectives(
    surfName: string, body: NimNode
): tuple[spec: SurfaceSpec, verExpr: NimNode] {.compileTime.} =
  var sSpec = SurfaceSpec(name: surfName)
  var verExpr = newStrLitNode("")
  var sawEnv = false
  for dir in body:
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
        parseSpeaksItem(dir[i], sSpec, sawEnv)
    of "admits":
      for i in 1 ..< dir.len:
        sSpec.admits.add(extractItems(dir[i]))
    of "forbids":
      parseMsgRuleDir(dir, sSpec.forbids)
    of "requires":
      parseMsgRuleDir(dir, sSpec.requires)
    of "removed":
      if dir.len == 3 and dir[2].kind == nnkStmtList and dir[2].len == 1 and
          dir[2][0].kind in {nnkStrLit, nnkRStrLit}:
        for k in extractItems(dir[1]):
          sSpec.removed.add(KnobKeyMsgRule(key: k, msg: dir[2][0].strVal))
      elif dir.len == 2 and dir[1].kind == nnkExprColonExpr and
          dir[1][1].kind in {nnkStrLit, nnkRStrLit}:
        for k in extractItems(dir[1][0]):
          sSpec.removed.add(KnobKeyMsgRule(key: k, msg: dir[1][1].strVal))
      else:
        error("expected `removed oldKey: \"migration message\"`", dir)
    of "hidden":
      for i in 1 ..< dir.len:
        sSpec.hiddens.add(extractItems(dir[i]))
    of "defaults":
      for i in 1 ..< dir.len:
        let pair = dir[i]
        if pair.kind notin {nnkExprEqExpr, nnkAsgn} or
            pair[0].kind notin {nnkIdent, nnkStrLit, nnkRStrLit}:
          error(
            "expected `knob = literal` or `\"kebab-knob\" = literal` in `defaults`",
            pair,
          )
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
        else:
          error("expected `rename knob as \"wire-name\"`", pair)
    else:
      error("unknown surface directive: " & dir[0].strVal, dir)
  return (sSpec, verExpr)

proc qualifySibling(targetExpr: NimNode, suffix: string): NimNode {.compileTime.} =
  if targetExpr.kind == nnkDotExpr:
    return newDotExpr(targetExpr[0].copyNimTree(), ident(targetExpr[1].strVal & suffix))
  return ident(targetExpr.strVal & suffix)

proc emitSurfaceBody(
    surfIdent, stateExpr, panelExpr, verExpr: NimNode, sSpec: SurfaceSpec
): NimNode {.compileTime.} =
  let
    symCompileSurf = bindSym"compileSurface"
    symSyncSurf = bindSym"syncSurfaceDefaults"
    symInitSurfState = bindSym"initSurfaceState"
    symInitSurfSess = bindSym"initSurfaceSessionFromSpec"
    symParseSurfCliOv = bindSym"parseSurfaceCliOverlays"
    symLoadSurfCli = bindSym"loadSurfaceCli"
    symBuildHelp = bindSym"buildHelpText"
    symFmtPrec = bindSym"formatPrecedence"
    symWireMetas = bindSym"wireMetas"
    symParseSurfJsonOv = bindSym"parseSurfaceJsonOverlay"
    symParseSurfJson = bindSym"parseSurfaceJson"
    symCmdLineParams = bindSym"commandLineParams"
    symWireCodec = bindSym"WireCodec"
    symKnobLoad = bindSym"KnobLoad"
    symKnobSession = bindSym"KnobSession"
    symCliWireOut = bindSym"CliWireOutput"
    symKnobOverlay = bindSym"KnobOverlay"
    symKnobRank = bindSym"KnobRank"
    symKrJson = bindSym"krJson"
    symKnobMeta = bindSym"KnobMeta"
    symKnobInvariant = bindSym"KnobInvariant"
    symResult = bindSym"Result"
    symExpectOrAssert = bindSym"expectOrAssert"
    sName = surfIdent.strVal
    surfConst = genSym(nskConst, sName & "Surface")
    initProc = ident("init" & sName)
    initSessProc = ident("init" & sName & "Session")
    metasProc = ident("metas" & sName)
    wireMetasProc = ident("wireMetas" & sName)
    sSpecLit = newLit(sSpec)

  var outStmts = newStmtList()
  outStmts.add(
    quote do:
      const `surfConst` = `symSyncSurf`(
        `panelExpr`, `stateExpr`(), `symCompileSurf`(`panelExpr`, `sSpecLit`), `verExpr`
      )

      proc `initProc`*(): `stateExpr` =
        return `symExpectOrAssert`(
          `symInitSurfState`(`panelExpr`, `stateExpr`(), `surfConst`)
        )

      proc `initSessProc`*(
          overlays: openArray[`symKnobOverlay`] = [],
          validate = true,
          invariant: `symKnobInvariant`[`stateExpr`] = nil,
      ): `symResult`[`symKnobSession`[`stateExpr`], string] =
        return `symInitSurfSess`(
          `panelExpr`,
          `surfConst`,
          `stateExpr`(),
          overlays = overlays,
          validate = validate,
          invariant = invariant,
        )

      func `metasProc`*(): seq[`symKnobMeta`] =
        return `surfConst`.metas

      func `wireMetasProc`*(): seq[`symKnobMeta`] =
        return `symWireMetas`(`surfConst`)
  )

  if "cli" in sSpec.speaks or "env" in sSpec.speaks or "toml" in sSpec.speaks:
    let loadProc = ident("load" & sName)
    let parseOvProc = ident("parse" & sName & "Overlays")
    outStmts.add(
      quote do:
        proc `parseOvProc`*(
            args: openArray[string] = `symCmdLineParams`(),
            readEnv = true,
            version = `verExpr`,
        ): `symResult`[`symCliWireOut`, string] =
          return `symParseSurfCliOv`(
            `panelExpr`, `surfConst`, args, readEnv = readEnv, version = version
          )

        proc `loadProc`*(
            args: openArray[string] = `symCmdLineParams`(),
            readEnv = true,
            version = `verExpr`,
            validate = true,
            invariant: `symKnobInvariant`[`stateExpr`] = nil,
            overlays: openArray[`symKnobOverlay`] = [],
        ): `symResult`[`symKnobLoad`[`stateExpr`], string] =
          return `symLoadSurfCli`(
            `panelExpr`,
            `surfConst`,
            `stateExpr`(),
            args,
            readEnv = readEnv,
            version = version,
            validate = validate,
            invariant = invariant,
            overlays = overlays,
          )

    )

  if "cli" in sSpec.speaks:
    let helpProc = ident("help" & sName)
    outStmts.add(
      quote do:
        func `helpProc`*(version = `verExpr`): string =
          let effVer = if version.len > 0: version else: `surfConst`.version
          return `symBuildHelp`(
            `symWireMetas`(`surfConst`),
            `surfConst`.prog,
            effVer,
            `surfConst`.envPrefixes,
            supportToml = `symWireCodec`.wcToml in `surfConst`.speaks,
            tomlFlag = `surfConst`.tomlVia,
            precedenceText = `symFmtPrec`(
              `panelExpr`.precedence,
              `surfConst`.speaks,
              `surfConst`.envPrefixes,
              tomlFlag = `surfConst`.tomlVia,
            ),
          )
    )

  if "json" in sSpec.speaks:
    let parseProc = ident("parse" & sName)
    let parseOvProc = ident("parse" & sName & "Overlay")
    outStmts.add(
      quote do:
        proc `parseOvProc`*(
            jsonStr: string, rank: `symKnobRank` = `symKrJson`, name = "json"
        ): `symResult`[`symKnobOverlay`, string] =
          return `symParseSurfJsonOv`(
            `panelExpr`, `surfConst`, jsonStr, rank = rank, name = name
          )

        proc `parseProc`*(
            jsonStr: string,
            validate = true,
            invariant: `symKnobInvariant`[`stateExpr`] = nil,
            overlays: openArray[`symKnobOverlay`] = [],
        ): `symResult`[`symKnobSession`[`stateExpr`], string] =
          return `symParseSurfJson`(
            `panelExpr`,
            `surfConst`,
            `stateExpr`(),
            jsonStr,
            validate = validate,
            invariant = invariant,
            overlays = overlays,
          )

    )
  return outStmts

macro surfaceDispatchImpl(
    surfIdent: untyped,
    targetSym: typed,
    targetOrig: untyped,
    explicitState: untyped,
    body: untyped,
): untyped =
  let (parsedSpec, verExpr) = parseSurfaceDirectives(surfIdent.strVal, body)
  var sSpec = parsedSpec

  if targetSym.kind == nnkSym and targetSym.symKind == nskType:
    if explicitState.kind != nnkEmpty:
      error(
        "`surface " & surfIdent.strVal &
          "(KnobsType):` takes a single argument for standalone `knobs` structs",
        explicitState,
      )
    # Synthesize a single-group panel with an empty slot name for standalone structs.
    if sSpec.admits.len == 0:
      sSpec.admits = @["*"]
    let
      symCompilePanel = bindSym"compilePanel"
      symPanelSpec = bindSym"PanelSpec"
      symSchemaMetas = bindSym"schemaMetas"
      panelConst = genSym(nskConst, surfIdent.strVal & "Panel")
      typeNameLit = newStrLitNode(
        if targetOrig.kind == nnkDotExpr:
          targetOrig[1].strVal
        else:
          targetOrig.strVal
      )
    var stmts = newStmtList()
    stmts.add(
      quote do:
        const `panelConst` = `symCompilePanel`(
          `symPanelSpec`(precedence: @["cli", "env", "toml", "json", "default"]),
          [("", `typeNameLit`, `symSchemaMetas`(`targetOrig`()))],
        )
    )
    stmts.add(emitSurfaceBody(surfIdent, targetOrig, panelConst, verExpr, sSpec))
    return stmts

  if targetSym.kind != nnkSym or targetSym.symKind != nskConst:
    error(
      "`surface " & surfIdent.strVal &
        "(Target):` expects a `panel` constant or `knobs` struct type",
      targetOrig,
    )

  let stateExpr =
    if explicitState.kind != nnkEmpty:
      explicitState
    else:
      qualifySibling(targetOrig, "State")
  return emitSurfaceBody(surfIdent, stateExpr, targetOrig, verExpr, sSpec)

macro surface*(header, body: untyped): untyped =
  ## Declares a Layer 2 wire surface over a Layer 1 `panel`, a raw `compilePanel`
  ## pair `(PanelConst, StateType)`, or a standalone `knobs` struct:
  ## `surface OperatorCli(ServicePanel): ...`
  ## `surface RawCli(RawPanel, RawState): ...`
  ## `surface ServerCli(ServerConf): ...`
  header.expectKind({nnkCall, nnkObjConstr})
  if header.len notin {2, 3} or header[0].kind != nnkIdent or
      header[1].kind notin {nnkIdent, nnkDotExpr}:
    error(
      "expected `surface SurfaceName(PanelOrKnobs):` or `surface SurfaceName(Panel, StateType):`",
      header,
    )
  var explicitState = newEmptyNode()
  if header.len == 3:
    if header[2].kind notin {nnkIdent, nnkDotExpr}:
      error("expected state type identifier as second argument to `surface`", header[2])
    explicitState = header[2]
  let surfIdent = header[0]
  let targetExpr = header[1]
  let symDispatch = bindSym"surfaceDispatchImpl"
  return newCall(symDispatch, surfIdent, targetExpr, targetExpr, explicitState, body)

{.pop.}
