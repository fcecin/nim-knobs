## Pure Layer 1 `knobs` and `panel` DSL macros.
## Zero `std/os`, zero `std/net`, zero wire codecs, zero surface types.

{.push raises: [].}

import std/[macros, strutils]

import results

import ./[prover, reflect, resolver, types]

# --- Shared AST helpers -------------------------------------------------------

proc extractFieldIdent*(n: NimNode, context: string): NimNode {.compileTime.} =
  ## Extracts a plain `ident` or backticked keyword (`nnkAccQuoted`) field name.
  if n.kind == nnkIdent:
    return n
  if n.kind == nnkAccQuoted and n.len == 1 and n[0].kind == nnkIdent:
    return n
  error("expected identifier in " & context, n)

proc identText*(n: NimNode): string {.compileTime.} =
  if n.kind == nnkIdent:
    return n.strVal
  if n.kind == nnkAccQuoted and n.len == 1 and n[0].kind == nnkIdent:
    return n[0].strVal
  error("expected identifier", n)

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

proc extractItems*(n: NimNode): seq[string] {.compileTime.} =
  case n.kind
  of nnkIdent, nnkStrLit, nnkRStrLit:
    return @[n.strVal]
  of nnkAccQuoted:
    return @[identText(n)]
  of nnkCurly:
    if n.len == 0:
      error("empty `{}` knob set is not allowed", n)
    var items: seq[string]
    for ch in n:
      items.add(extractItems(ch))
    return items
  else:
    error("expected identifier, glob string, or `{...}` set", n)

proc splitMsgPair*(n: NimNode): tuple[target: NimNode, msg: string] {.compileTime.} =
  if n.kind == nnkExprColonExpr and n.len == 2:
    if n[1].kind notin {nnkStrLit, nnkRStrLit}:
      error("expected string literal message after `:`", n[1])
    return (n[0], n[1].strVal)
  return (n, "")

# --- Pure Layer 1 `knobs` macro -----------------------------------------------

proc buildKnobFieldDef(
    fieldName, fieldType, descNode: NimNode, rest: openArray[NimNode]
): NimNode {.compileTime.} =
  let safeName = extractFieldIdent(fieldName, "`knobs` field")
  if descNode.kind notin {nnkStrLit, nnkRStrLit}:
    error("expected string literal description for knob", descNode)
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
    nnkPostfix.newTree(ident("*"), safeName), nnkPragma.newTree(pragmaCall)
  )
  return newIdentDefs(fieldIdent, fieldType, defVal)

type ParsedKnobs = object
  recList: NimNode
  fieldNames: seq[NimNode]
  checks: seq[tuple[cond: NimNode, msg: string]]
  lawsSpec: PanelSpec

proc parseLawsBlock(
  stmt: NimNode,
  spec: var PanelSpec,
  checks: var seq[tuple[cond: NimNode, msg: string]],
  allowPrepend = true,
) {.compileTime.}

proc parseKnobsBody(body: NimNode): ParsedKnobs {.compileTime.} =
  var parsed = ParsedKnobs(recList: newNimNode(nnkRecList))
  for stmt in body:
    if stmt.kind == nnkCommentStmt:
      continue
    if stmt.kind notin {nnkCommand, nnkCall} or
        stmt[0].kind notin {nnkIdent, nnkAccQuoted}:
      error(
        "expected knob field (`name Type, \"desc\"`) or directive inside `knobs`", stmt
      )
    let head = identText(stmt[0])
    let looksLikeKnobField =
      stmt.len >= 3 and stmt[1].kind in {nnkIdent, nnkBracketExpr, nnkDotExpr} and
      stmt[2].kind in {nnkStrLit, nnkRStrLit}
    if head in ["prog", "version", "env", "toml"] and not looksLikeKnobField:
      error(
        "CLI/env/TOML directive `" & head &
          "` belongs in a Layer 2 `surface Name(MyConf):` block (`import knobs`)",
        stmt,
      )
    if head == "check" and not looksLikeKnobField:
      parsed.checks.add(parseCheckStmt(stmt))
      continue
    if head == "laws" and not looksLikeKnobField and stmt.kind == nnkCall and
        stmt.len == 2 and stmt[1].kind == nnkStmtList:
      parseLawsBlock(stmt, parsed.lawsSpec, parsed.checks, allowPrepend = false)
      continue
    case head
    of "priv":
      if stmt.len < 3 or stmt.len > 4:
        error("expected `priv field, Type[, default = val]`", stmt)
      let fName = extractFieldIdent(stmt[1], "`priv`")
      var defVal = newEmptyNode()
      if stmt.len == 4:
        if stmt[3].kind != nnkExprEqExpr or not stmt[3][0].eqIdent("default"):
          error("expected `default = val` in `priv`", stmt[3])
        defVal = stmt[3][1]
      parsed.recList.add(
        newIdentDefs(nnkPostfix.newTree(ident("*"), fName), stmt[2], defVal)
      )
      parsed.fieldNames.add(fName)
    of "group":
      if stmt.len < 3:
        error("expected `group field, Type[, \"prefix\"][, default = val]`", stmt)
      let fName = extractFieldIdent(stmt[1], "`group`")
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
        if pfx.strVal.len > 0:
          newCall(symKnobGroup, pfx)
        else:
          symKnobGroup
      parsed.recList.add(
        newIdentDefs(
          nnkPragmaExpr.newTree(
            nnkPostfix.newTree(ident("*"), fName), nnkPragma.newTree(prg)
          ),
          stmt[2],
          defVal,
        )
      )
      parsed.fieldNames.add(fName)
    of "optGroup":
      if stmt.len < 6:
        error(
          "expected `optGroup field, Opt[Type], \"prefix\", \"toggle\", \"desc\"[, ...]`",
          stmt,
        )
      let fName = extractFieldIdent(stmt[1], "`optGroup`")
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
      parsed.recList.add(
        newIdentDefs(
          nnkPragmaExpr.newTree(
            nnkPostfix.newTree(ident("*"), fName), nnkPragma.newTree(prg)
          ),
          stmt[2],
          defVal,
        )
      )
      parsed.fieldNames.add(fName)
    of "knob":
      if stmt.len < 4:
        error("expected `knob field, Type, \"desc\"[, attrs...]`", stmt)
      var rest: seq[NimNode]
      for i in 4 ..< stmt.len:
        rest.add(stmt[i])
      let fName = extractFieldIdent(stmt[1], "`knob`")
      parsed.recList.add(buildKnobFieldDef(fName, stmt[2], stmt[3], rest))
      parsed.fieldNames.add(fName)
    else:
      if stmt.len < 3:
        error("expected `fieldName Type, \"desc\"[, attrs...]`", stmt)
      var rest: seq[NimNode]
      for i in 3 ..< stmt.len:
        rest.add(stmt[i])
      let fName = extractFieldIdent(stmt[0], "`knobs` field")
      parsed.recList.add(buildKnobFieldDef(fName, stmt[1], stmt[2], rest))
      parsed.fieldNames.add(fName)
  return parsed

proc emitKnobCodecPrag(
    baseName: string, outStmts: var NimNode
): NimNode {.compileTime.} =
  ## Emits defining-module read/codec hooks and returns a `knobCodec(...)` pragma node.
  let
    symKnobCodec = bindSym"knobCodec"
    symDispatchRead = bindSym"dispatchKnobReadHook"
    symDispatchCodec = bindSym"dispatchKnobCodecHook"
    symKnobReadOp = bindSym"KnobReadOp"
    symKnobCodecOp = bindSym"KnobCodecOp"
    symKnobMeta = bindSym"KnobMeta"
    symWireField = bindSym"WireField"
    symKnobVal = bindSym"KnobVal"
    symKnobProbeResult = bindSym"KnobProbeResult"
    symOverlayEntry = bindSym"OverlayEntry"
    symOpt = bindSym"Opt"
    symResult = bindSym"Result"
    readHookSym = ident("knobRead" & baseName)
    codecHookSym = ident("knobCodec" & baseName)
    readT = ident("KnobsInternalReadT")
    codecT = ident("KnobsInternalCodecT")
  outStmts.add(
    quote do:
      func `readHookSym`*[`readT`](
          op: static `symKnobReadOp`,
          obj, other: `readT`,
          key, prefix, parentGate: string,
          outMetas: var seq[`symKnobMeta`],
          outStr: var `symOpt`[string],
          outFmt: var string,
          outWire: var seq[`symWireField`],
          outDiff: var seq[string],
      ) =
        `symDispatchRead`(
          op, obj, other, key, prefix, parentGate, outMetas, outStr, outFmt, outWire,
          outDiff,
        )

      proc `codecHookSym`*[`codecT`](
          op: static `symKnobCodecOp`,
          obj: var `codecT`,
          baseObj: `codecT`,
          key, displayKey, prefix: string,
          val, curVal: `symKnobVal`,
          hasCur: bool,
          outBool: var bool,
          outProbe: var `symKnobProbeResult`,
          outEntries: var seq[`symOverlayEntry`],
      ): `symResult`[void, string] =
        return `symDispatchCodec`(
          op, obj, baseObj, key, displayKey, prefix, val, curVal, hasCur, outBool,
          outProbe, outEntries,
        )

  )
  return newCall(symKnobCodec, readHookSym, codecHookSym)

macro knobs*(typeName, body: untyped): untyped =
  ## Declares a pure Layer 1 knob struct with CTFE uniqueness, `check`, and `$`.
  typeName.expectKind(nnkIdent)
  let parsed = parseKnobsBody(body)
  let
    symAssertUnique = bindSym"assertSchemaUnique"
    symSchemaMetas = bindSym"schemaMetas"
    symSchemaMetasNoSelfLaws = bindSym"schemaMetasNoSelfLaws"
    symCompileSchemaLaws = bindSym"compileSchemaLaws"
    symCompilePanel = bindSym"compilePanel"
    symPanelSpec = bindSym"PanelSpec"
    symSchemaLawRule = bindSym"SchemaLawRule"
    symHasTypeSchemaLaws = bindSym"hasTypeSchemaLaws"
    symInitSurfaceSession = bindSym"initSurfaceSession"
    symSessionHasMissingRequired = bindSym"sessionHasMissingRequired"
    symDiff = bindSym"diff"
    symJoin = bindSym"join"
    symRunInvariants = bindSym"runKnobInvariants"
    symKnobCheck = bindSym"knobCheck"
    symKnobLaws = bindSym"knobLaws"
    symFormatKnobs = bindSym"formatKnobs"
    symHasEmptyRequired = bindSym"hasEmptyRequired"
    symExpectOrAssert = bindSym"expectOrAssert"
    symResult = bindSym"Result"
    symResOk = bindSym"ok"
    symResErr = bindSym"err"
    checkProcSym = ident("check" & typeName.strVal & "Invariants")
    selfCheckSym = ident("check" & typeName.strVal & "Self")
    selfLawsSym = ident("laws" & typeName.strVal & "Self")
    dollarSym = nnkAccQuoted.newTree(ident("$"))
    selfStateParam = genSym(nskParam, "knobsSelfState")
    checkStateParam = genSym(nskParam, "knobsCheckState")
    genericT = ident("KnobsInternalSelfT")
    genericLawsT = ident("KnobsInternalLawsT")
    hasOwnLaws =
      parsed.lawsSpec.implies.len > 0 or parsed.lawsSpec.requires.len > 0 or
      parsed.lawsSpec.gates.len > 0 or parsed.lawsSpec.conflicts.len > 0

  var outStmts = newStmtList()
  var typePragmas = nnkPragma.newTree(emitKnobCodecPrag(typeName.strVal, outStmts))
  if hasOwnLaws:
    let lawSpecLit = newLit(parsed.lawsSpec)
    let originLit = newStrLitNode(typeName.strVal)
    outStmts.add(
      quote do:
        func `selfLawsSym`*[`genericLawsT`](
            _: typedesc[`genericLawsT`]
        ): seq[`symSchemaLawRule`] =
          const compiledRules = `symCompileSchemaLaws`(
            `lawSpecLit`,
            `symSchemaMetasNoSelfLaws`(default(`genericLawsT`)),
            `originLit`,
          )
          return compiledRules
    )
    typePragmas.add(newCall(symKnobLaws, selfLawsSym))
  if parsed.checks.len > 0:
    var selfBody = newStmtList()
    for fIdent in parsed.fieldNames:
      let fNode = fIdent.copyNimTree()
      let access = newDotExpr(selfStateParam, fNode.copyNimTree())
      selfBody.add(
        nnkTemplateDef.newTree(
          fNode,
          newEmptyNode(),
          newEmptyNode(),
          nnkFormalParams.newTree(ident("untyped")),
          nnkPragma.newTree(ident("used")),
          newEmptyNode(),
          newStmtList(access),
        )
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
    outStmts.add(
      quote do:
        func `selfCheckSym`*[`genericT`](
            `selfStateParam`: `genericT`
        ): `symResult`[void, string] =
          `selfBody`
    )
    typePragmas.add(newCall(symKnobCheck, selfCheckSym))
  let typeHeader =
    nnkPragmaExpr.newTree(nnkPostfix.newTree(ident("*"), typeName), typePragmas)
  outStmts.add(
    nnkTypeSection.newTree(
      nnkTypeDef.newTree(
        typeHeader,
        newEmptyNode(),
        nnkObjectTy.newTree(newEmptyNode(), newEmptyNode(), parsed.recList),
      )
    )
  )
  outStmts.add(
    quote do:
      func `checkProcSym`*(`checkStateParam`: `typeName`): `symResult`[void, string] =
        return `symRunInvariants`(`checkStateParam`)

      static:
        let initVal = `typeName`()
        let metas = `symSchemaMetas`(initVal)
        `symAssertUnique`(metas)
        when `symHasTypeSchemaLaws`[`typeName`]():
          let schemaPanel = `symCompilePanel`(
            `symPanelSpec`(precedence: @["default"]),
            [("", astToStr(`typeName`), metas)],
          )
          let closedRes = `symInitSurfaceSession`(
            schemaPanel, initVal, validate = true, runInvariants = false
          )
          if closedRes.isErr():
            doAssert false,
              astToStr(`typeName`) & " defaults violate schema laws: " &
                closedRes.error()
          else:
            let closedSess = closedRes.get()
            if not `symSessionHasMissingRequired`(closedSess):
              `symExpectOrAssert`(
                `checkProcSym`(closedSess.state),
                astToStr(`typeName`) & " defaults violate check invariant: ",
              )
            let drifted = `symDiff`(closedSess.state, initVal)
            doAssert drifted.len == 0,
              astToStr(`typeName`) &
                " defaults are not a fixpoint of its laws (resolved values differ for: " &
                `symJoin`(drifted, ", ") & "; update default values explicitly)"
        else:
          if not `symHasEmptyRequired`(initVal):
            `symExpectOrAssert`(
              `checkProcSym`(initVal),
              astToStr(`typeName`) & " defaults violate check invariant: ",
            )

      func `dollarSym`*(c: `typeName`): string =
        return `symFormatKnobs`(c)
  )
  return outStmts

# --- Pure Layer 1 `panel` macro -----------------------------------------------

proc extractPrecedence(n: NimNode): seq[string] {.compileTime.} =
  if n.kind == nnkInfix and n[0].eqIdent(">"):
    return extractPrecedence(n[1]) & extractPrecedence(n[2])
  if n.kind == nnkIdent:
    return @[n.strVal]
  error("expected `rank1 > rank2 > ...` precedence chain", n)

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
    if arg.kind == nnkExprColonExpr and arg[0].kind in {nnkIdent, nnkAccQuoted} and
        arg[1].kind in {nnkIdent, nnkDotExpr}:
      groups.add((extractFieldIdent(arg[0], "panel group"), arg[1]))
    elif arg.kind == nnkIdent:
      groups.add((ident(arg.strVal.toLowerAscii()), arg))
    else:
      error("expected `fieldName: GroupType` or `GroupType` in panel header", arg)
  return (panelIdent, groups)

proc parseLawsBlock(
    stmt: NimNode,
    spec: var PanelSpec,
    checks: var seq[tuple[cond: NimNode, msg: string]],
    allowPrepend = true,
) {.compileTime.} =
  if stmt.len != 2 or stmt[1].kind != nnkStmtList:
    error("expected `laws:` block", stmt)
  for rule in stmt[1]:
    if rule.kind == nnkCommentStmt:
      continue
    if rule.kind in {nnkCommand, nnkCall} and rule[0].kind == nnkIdent and
        rule[0].eqIdent("check"):
      checks.add(parseCheckStmt(rule))
    elif rule.kind in {nnkCommand, nnkCall} and rule[0].kind == nnkIdent and
        rule[0].strVal in ["removed", "hidden"]:
      error(
        "`" & rule[0].strVal &
          "` is a Layer 2 wire/help rule; declare it inside a `surface Name(Panel):` block",
        rule,
      )
    elif rule.kind in {nnkCommand, nnkCall} and rule[0].kind == nnkIdent and
        rule.len >= 2:
      if rule[0].strVal == "prepend":
        if not allowPrepend:
          error(
            "`prepend` is an overlay-authority rule; declare it inside a `panel` `laws:` block",
            rule,
          )
        for i in 1 ..< rule.len:
          spec.prepends.add(extractItems(rule[i]))
      else:
        error("unknown law in `laws:`", rule)
    elif rule.kind == nnkInfix and rule[0].kind == nnkIdent and
        rule[0].strVal in ["==>", "-->", "?>", "><"]:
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
        rule[0][0].kind == nnkIdent and rule[0][0].strVal in ["-->", "><"]:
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

macro panel*(header, body: untyped): untyped =
  ## Declares a pure Layer 1 CTFE-proved `CompiledPanel` and session lifecycle procs.
  ## Attach Layer 2 wire projections externally with `surface Name(Panel):`.
  let (panelIdent, groups) = parsePanelHeader(header)
  var spec: PanelSpec
  var checks: seq[tuple[cond: NimNode, msg: string]]
  var hasPrecedence = false

  for stmt in body:
    if stmt.kind == nnkCommentStmt:
      continue
    if stmt.kind in {nnkCommand, nnkCall} and stmt[0].kind == nnkIdent and
        stmt[0].eqIdent("precedence"):
      if hasPrecedence or stmt.len != 2:
        error("expected single `precedence r1 > r2 > ...` clause", stmt)
      hasPrecedence = true
      spec.precedence = extractPrecedence(stmt[1])
    elif stmt.kind == nnkCall and stmt[0].kind == nnkIdent and stmt[0].eqIdent("laws"):
      parseLawsBlock(stmt, spec, checks)
    elif stmt.kind == nnkCommand and stmt[0].kind == nnkIdent and
        stmt[0].eqIdent("surface"):
      error(
        "declare surfaces as top-level Layer 2 blocks: `surface Name(" &
          panelIdent.strVal & "):`",
        stmt,
      )
    else:
      error("unknown section in `panel`", stmt)

  let
    stateIdent = ident(panelIdent.strVal & "State")
    checkProcSym = ident("check" & panelIdent.strVal & "Invariants")
    selfCheckSym = ident("check" & panelIdent.strVal & "Self")
    initSessionSym = ident("init" & panelIdent.strVal & "Session")
    verifySym = ident("verify" & panelIdent.strVal)
    dollarSym = nnkAccQuoted.newTree(ident("$"))
    selfStateParam = genSym(nskParam, "panelSelfState")
    checkStateParam = genSym(nskParam, "panelCheckState")
    genericT = ident("PanelInternalSelfT")
    symCompilePanel = bindSym"compilePanel"
    symSchemaMetas = bindSym"schemaMetas"
    symRunInvariants = bindSym"runKnobInvariants"
    symKnobCheck = bindSym"knobCheck"
    symKnobGroup = bindSym"knobGroup"
    symInitSession = bindSym"initSession"
    symExpectOrAssert = bindSym"expectOrAssert"
    symVerify = bindSym"verify"
    symFmtKnobs = bindSym"formatKnobs"
    symKnobSession = bindSym"KnobSession"
    symKnobOverlay = bindSym"KnobOverlay"
    symKnobInvariant = bindSym"KnobInvariant"
    symResult = bindSym"Result"
    symResOk = bindSym"ok"
    symResErr = bindSym"err"

  var recList = newNimNode(nnkRecList)
  let groupsBracket = newNimNode(nnkBracket)
  var selfCheckBody = newStmtList()
  for (fName, tName) in groups:
    let fText = identText(fName)
    let typeBaseName =
      if tName.kind == nnkDotExpr:
        tName[1].strVal
      else:
        tName.strVal
    recList.add(
      newIdentDefs(
        nnkPragmaExpr.newTree(
          nnkPostfix.newTree(ident("*"), fName.copyNimTree()),
          nnkPragma.newTree(symKnobGroup),
        ),
        tName,
        newEmptyNode(),
      )
    )
    groupsBracket.add(
      nnkTupleConstr.newTree(
        newStrLitNode(fText),
        newStrLitNode(typeBaseName),
        newCall(symSchemaMetas, newCall(tName)),
      )
    )
    if checks.len > 0:
      let fNode = fName.copyNimTree()
      let access = newDotExpr(selfStateParam, fNode.copyNimTree())
      selfCheckBody.add(
        nnkTemplateDef.newTree(
          fNode,
          newEmptyNode(),
          newEmptyNode(),
          nnkFormalParams.newTree(ident("untyped")),
          nnkPragma.newTree(ident("used")),
          newEmptyNode(),
          newStmtList(access),
        )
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

  var outStmts = newStmtList()
  var statePragmas = nnkPragma.newTree(emitKnobCodecPrag(stateIdent.strVal, outStmts))
  if checks.len > 0:
    outStmts.add(
      quote do:
        func `selfCheckSym`*[`genericT`](
            `selfStateParam`: `genericT`
        ): `symResult`[void, string] =
          `selfCheckBody`
    )
    statePragmas.add(newCall(symKnobCheck, selfCheckSym))
  let stateTypeHeader =
    nnkPragmaExpr.newTree(nnkPostfix.newTree(ident("*"), stateIdent), statePragmas)
  outStmts.add(
    nnkTypeSection.newTree(
      nnkTypeDef.newTree(
        stateTypeHeader,
        newEmptyNode(),
        nnkObjectTy.newTree(newEmptyNode(), newEmptyNode(), recList),
      )
    )
  )
  let specLit = newLit(spec)
  outStmts.add(
    quote do:
      const `panelIdent`* = `symCompilePanel`(`specLit`, `groupsBracket`)

      func `checkProcSym`*(`checkStateParam`: `stateIdent`): `symResult`[void, string] =
        return `symRunInvariants`(`checkStateParam`)

      static:
        discard `symExpectOrAssert`(
          `symInitSession`(`panelIdent`, `stateIdent`()),
          astToStr(`panelIdent`) & " default state violates panel laws: ",
        )

      proc `initSessionSym`*(): `symKnobSession`[`stateIdent`] =
        return `symExpectOrAssert`(
          `symInitSession`(`panelIdent`, `stateIdent`(), validate = true)
        )

      proc `initSessionSym`*(
          baseState: `stateIdent`, validate = true
      ): `symResult`[`symKnobSession`[`stateIdent`], string] =
        return `symInitSession`(`panelIdent`, baseState, validate = validate)

      proc `verifySym`*(
          overlay: `symKnobOverlay`,
          baseState = `stateIdent`(),
          invariant: `symKnobInvariant`[`stateIdent`] = nil,
          validate = true,
          checkRequired = true,
      ): `symResult`[void, string] =
        return `symVerify`(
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
        return `symVerify`(
          `panelIdent`,
          baseState,
          overlays,
          invariant = invariant,
          validate = validate,
          checkRequired = checkRequired,
        )

      func `dollarSym`*(s: `stateIdent`): string =
        return `symFmtKnobs`(s)
  )
  return outStmts

{.pop.}
