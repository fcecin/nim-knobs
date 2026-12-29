## Pure Layer 1 pragma reflection for `{.knob.}`, `{.knobGroup.}`, `{.knobOptGroup.}`.
## Zero `std/os`, zero `std/net`, zero wire codecs, zero CLI-reserved name assumptions.

{.push raises: [].}

import std/[macros, math, sets, strutils, tables, typetraits]

import results

import ./[parsers, types]

func combinePrefix*(outer, inner: string): string =
  if inner.len > 0 and outer.len > 0:
    return outer & "-" & inner
  if inner.len > 0:
    return inner
  return outer

template nextGroupPrefix*(fval: typed, prefix: string): string =
  combinePrefix(prefix, fval.getCustomPragmaVal(knobGroup))

template nextOptGroupPrefix*(optPrefix: static string, prefix: string): string =
  combinePrefix(prefix, optPrefix)

func hasEmptySentinel[U](): bool =
  when U is Secret:
    return hasEmptySentinel[typeof(default(U).reveal())]()
  elif U is string or U is Opt or U is seq:
    return true
  elif U is distinct:
    when compiles(distinctBase(default(U))):
      return hasEmptySentinel[typeof(distinctBase(default(U)))]()
    else:
      return false
  else:
    return false

func isTypedRequiredEmpty[U](v: U): bool =
  when U is Secret:
    return isTypedRequiredEmpty(v.reveal())
  elif U is bool:
    return false
  elif U is string:
    return v.strip().len == 0
  elif U is Opt:
    return v.isNone() or isTypedRequiredEmpty(v.get())
  elif U is seq:
    for elem in v:
      if not isTypedRequiredEmpty(elem):
        return false
    return true
  elif U is distinct:
    when compiles(distinctBase(v)):
      return isTypedRequiredEmpty(distinctBase(v))
    else:
      return optionDefaultStr(v).strip().len == 0
  else:
    return false

func isBoolKnobType[U](): bool =
  when U is Secret:
    return isBoolKnobType[typeof(default(U).reveal())]()
  elif U is Opt:
    return isBoolKnobType[typeof(default(U).get())]()
  elif U is bool:
    return true
  else:
    return false

func isTypedDefaultActive[U](v: U): bool =
  when U is Secret:
    return isTypedDefaultActive(v.reveal())
  elif U is bool:
    return v
  elif U is Opt:
    when isBoolKnobType[U]():
      return v.isSome() and isTypedDefaultActive(v.get())
    else:
      return v.isSome() and not isTypedRequiredEmpty(v.get())
  elif U is string:
    return v.strip().len > 0
  elif U is seq:
    return not isTypedRequiredEmpty(v)
  elif U is distinct:
    when hasEmptySentinel[U]() and compiles(distinctBase(v)):
      return isTypedDefaultActive(distinctBase(v))
    else:
      return false
  else:
    return false

func isTypeDefaultSetIrrevocable[U](): bool =
  when U is Secret:
    return isTypeDefaultSetIrrevocable[typeof(default(U).reveal())]()
  elif U is Opt:
    when isBoolKnobType[U]():
      return false
    else:
      return not hasEmptySentinel[typeof(default(U).get())]()
  elif U is bool:
    return false
  else:
    return not hasEmptySentinel[U]()

func isTypedDefaultIrrevocable[U](v: U): bool =
  when U is Secret:
    return isTypedDefaultIrrevocable(v.reveal())
  elif U is Opt:
    when isBoolKnobType[U]():
      return false
    else:
      return
        v.isSome() and isTypeDefaultSetIrrevocable[U]() and
        not isTypedRequiredEmpty(v.get())
  else:
    return false

func isTypedNonBoolActive[U](v: U, hasProv: bool): bool =
  when U is Secret:
    return isTypedNonBoolActive(v.reveal(), hasProv)
  elif U is bool:
    return v
  elif U is string:
    return v.strip().len > 0
  elif U is Opt:
    when isBoolKnobType[U]():
      return v.isSome() and isTypedDefaultActive(v.get())
    else:
      return v.isSome() and not isTypedRequiredEmpty(v.get())
  elif U is seq:
    return not isTypedRequiredEmpty(v)
  elif U is distinct:
    when hasEmptySentinel[U]() and compiles(distinctBase(v)):
      return isTypedNonBoolActive(distinctBase(v), hasProv)
    else:
      return hasProv
  else:
    return hasProv

func isSeqKnobType[U](): bool =
  when U is Secret:
    return isSeqKnobType[typeof(default(U).reveal())]()
  elif U is Opt:
    return isSeqKnobType[typeof(default(U).get())]()
  elif U is seq:
    return true
  else:
    return false

func isSeqElemIrrevocable[U](): bool =
  when U is Secret:
    return isSeqElemIrrevocable[typeof(default(U).reveal())]()
  elif U is Opt:
    return isSeqElemIrrevocable[typeof(default(U).get())]()
  elif U is seq:
    return not hasEmptySentinel[typeof(default(U)[0])]()
  else:
    return false

func isNonFiniteFloatScalar*(s: KnobScalar): bool =
  if s.kind != KnobScalarKind.ksFloat:
    return false
  let low = s.raw.strip().toLowerAscii()
  return
    low in
    ["nan", "+nan", "-nan", "inf", "+inf", "-inf", "infinity", "+infinity", "-infinity"]

func isNonFiniteFloat*[U](v: U): bool =
  mixin toKnobScalar
  when isSecretKnobType[U]():
    return false
  elif U is SomeFloat:
    return classify(v) in {fcNan, fcInf, fcNegInf}
  elif U is Opt:
    if v.isSome():
      return isNonFiniteFloat(v.get())
    return false
  elif U is distinct:
    when compiles(toKnobScalar(v)):
      return isNonFiniteFloatScalar(toKnobScalar(v))
    elif compiles(distinctBase(v)):
      return isNonFiniteFloat(distinctBase(v))
    else:
      return false
  elif (U is object or U is tuple or U is array) and compiles(toKnobScalar(v)):
    return isNonFiniteFloatScalar(toKnobScalar(v))
  else:
    return false

proc emitObjFieldDiffs(
    recNode, aSym, bSym, diffSym, blkSym: NimNode, stmts: NimNode
) {.compileTime.} =
  case recNode.kind
  of nnkRecList:
    for child in recNode:
      emitObjFieldDiffs(child, aSym, bSym, diffSym, blkSym, stmts)
  of nnkIdentDefs:
    for i in 0 ..< recNode.len - 2:
      var f = recNode[i]
      if f.kind == nnkPragmaExpr:
        f = f[0]
      if f.kind == nnkPostfix:
        f = f[1]
      stmts.add quote do:
        if fieldsDiffer(`aSym`.`f`, `bSym`.`f`):
          `diffSym` = true
          break `blkSym`
  of nnkRecCase:
    var disc = recNode[0][0]
    if disc.kind == nnkPragmaExpr:
      disc = disc[0]
    if disc.kind == nnkPostfix:
      disc = disc[1]
    stmts.add quote do:
      if fieldsDiffer(`aSym`.`disc`, `bSym`.`disc`):
        `diffSym` = true
        break `blkSym`
    let caseStmt = newNimNode(nnkCaseStmt)
    caseStmt.add(newDotExpr(aSym, disc))
    for i in 1 ..< recNode.len:
      let br = recNode[i]
      if br.kind == nnkOfBranch:
        let newBr = newNimNode(nnkOfBranch)
        for j in 0 ..< br.len - 1:
          newBr.add(br[j].copyNimTree())
        let body = newStmtList()
        emitObjFieldDiffs(br[^1], aSym, bSym, diffSym, blkSym, body)
        if body.len == 0:
          body.add(newNimNode(nnkDiscardStmt).add(newEmptyNode()))
        newBr.add(body)
        caseStmt.add(newBr)
      elif br.kind == nnkElse:
        let body = newStmtList()
        emitObjFieldDiffs(br[0], aSym, bSym, diffSym, blkSym, body)
        if body.len == 0:
          body.add(newNimNode(nnkDiscardStmt).add(newEmptyNode()))
        caseStmt.add(newNimNode(nnkElse).add(body))
    stmts.add(caseStmt)
  else:
    discard

proc collectObjRecLists(tyNode: NimNode, acc: var seq[NimNode]) {.compileTime.} =
  var cur = tyNode
  while cur.kind in {nnkSym, nnkBracketExpr, nnkDistinctTy, nnkRefTy, nnkPtrTy}:
    if cur.kind == nnkSym or cur.kind == nnkBracketExpr:
      cur = cur.getTypeImpl()
    else:
      break
  if cur.kind != nnkObjectTy:
    return
  if cur[1].kind == nnkOfInherit and cur[1].len > 0:
    collectObjRecLists(cur[1][0], acc)
  if cur[2].kind != nnkEmpty:
    acc.add(cur[2])

macro objectFieldsDiffer(a, b: typed): bool =
  let aSym = genSym(nskLet, "aObj")
  let bSym = genSym(nskLet, "bObj")
  let diffSym = genSym(nskVar, "diffRes")
  let blkSym = genSym(nskLabel, "diffBlk")
  var recLists: seq[NimNode]
  collectObjRecLists(a.getTypeImpl(), recLists)
  let body = newStmtList()
  for rl in recLists:
    emitObjFieldDiffs(rl, aSym, bSym, diffSym, blkSym, body)
  if body.len == 0:
    body.add(newNimNode(nnkDiscardStmt).add(newEmptyNode()))
  return quote:
    (
      block:
        let `aSym` = `a`
        let `bSym` = `b`
        var `diffSym` = false
        block `blkSym`:
          `body`
        `diffSym`
    )

func fieldsDiffer*[U](a, b: U): bool =
  ## Structural inequality with NaN == NaN parity across objects, tuples, and cases.
  mixin `==`, `$`
  when U is Secret:
    return fieldsDiffer(a.reveal(), b.reveal())
  elif U is SomeFloat:
    if classify(a) == fcNan and classify(b) == fcNan:
      return false
    return a != b
  elif U is Opt:
    if a.isSome() != b.isSome():
      return true
    if a.isSome():
      return fieldsDiffer(a.get(), b.get())
    return false
  elif U is seq:
    if a.len != b.len:
      return true
    for i in 0 ..< a.len:
      if fieldsDiffer(a[i], b[i]):
        return true
    return false
  elif U is array:
    for i in low(a) .. high(a):
      if fieldsDiffer(a[i], b[i]):
        return true
    return false
  elif U is distinct:
    when compiles(distinctBase(a)) and (typeof(distinctBase(a)) is SomeFloat):
      if classify(distinctBase(a)) == fcNan and classify(distinctBase(b)) == fcNan:
        return false
      when compiles(a != b):
        return a != b
      else:
        return distinctBase(a) != distinctBase(b)
    elif compiles(a == b):
      if a == b:
        return false
      when compiles(distinctBase(a)):
        return fieldsDiffer(distinctBase(a), distinctBase(b))
      else:
        return true
    elif compiles(distinctBase(a)):
      return fieldsDiffer(distinctBase(a), distinctBase(b))
    else:
      when compiles($a):
        return optionDefaultStr(a) != optionDefaultStr(b)
      else:
        return true
  elif (U is object or U is tuple) and
      compiles(
        (
          block:
            (;
              for _, fa, fb in fieldPairs(a, b):
                discard
            )
        )
      ):
    when compiles(a == b):
      if a == b:
        return false
    for _, fa, fb in fieldPairs(a, b):
      if fieldsDiffer(fa, fb):
        return true
    return false
  elif U is object and compiles(objectFieldsDiffer(a, b)):
    when compiles(a == b):
      if a == b:
        return false
    return objectFieldsDiffer(a, b)
  elif compiles(a != b):
    return a != b
  else:
    when isSecretKnobType[U]():
      return true
    elif compiles($a):
      return optionDefaultStr(a) != optionDefaultStr(b)
    else:
      return true

macro invokeKnobCodecPrag(
    T: typedesc, slot: static int, callArgs: varargs[typed]
): untyped =
  var typeSym = getType(T)[1]
  var steps = 0
  while steps < 16:
    steps.inc()
    let typeDef = getImpl(typeSym)
    if typeDef.kind == nnkTypeDef and typeDef[0].kind == nnkPragmaExpr:
      for p in typeDef[0][1]:
        if p.kind in {nnkExprColonExpr, nnkCall} and p[0].eqIdent("knobCodec"):
          let fnSym = p[slot]
          var callNode = newCall(fnSym)
          for a in callArgs:
            callNode.add(a)
          return callNode
    if typeDef.kind == nnkTypeDef and typeDef[2].kind == nnkSym:
      typeSym = typeDef[2]
      continue
    break
  error("failed to resolve `knobCodec` hook attached to type: " & typeSym.repr, T)

macro invokeKnobLaws(T: typedesc): untyped =
  var typeSym = getType(T)[1]
  var steps = 0
  while steps < 16:
    steps.inc()
    let typeDef = getImpl(typeSym)
    if typeDef.kind == nnkTypeDef and typeDef[0].kind == nnkPragmaExpr:
      for p in typeDef[0][1]:
        if p.kind in {nnkExprColonExpr, nnkCall} and p[0].eqIdent("knobLaws"):
          return newCall(p[1], T)
    if typeDef.kind == nnkTypeDef and typeDef[2].kind == nnkSym:
      typeSym = typeDef[2]
      continue
    break
  error("failed to resolve `knobLaws` hook attached to type: " & typeSym.repr, T)

func hasTypeSchemaLaws*[T](): bool =
  ## Compile-time-evaluable check whether `T` or any nested group carries `{.knobLaws.}`.
  when T.hasCustomPragma(knobLaws):
    return true
  else:
    when T is object:
      let sample = default(T)
      for _, fval in fieldPairs(sample):
        when fval.hasCustomPragma(knobGroup):
          if hasTypeSchemaLaws[typeof(fval)]():
            return true
        elif fval.hasCustomPragma(knobOptGroup):
          type Inner = typeof(fval.get())
          if hasTypeSchemaLaws[Inner]():
            return true
    return false

func canReachGate(adj: Table[string, seq[string]], src, dst: string): bool =
  if src == dst:
    return false
  var stack = adj.getOrDefault(src)
  var visited = initHashSet[string]()
  while stack.len > 0:
    let cur = stack.pop()
    if cur == dst:
      return true
    if cur in visited:
      continue
    visited.incl(cur)
    for nxt in adj.getOrDefault(cur):
      if nxt notin visited:
        stack.add(nxt)
  return false

func applySchemaLaws*(
    metas: var seq[KnobMeta], rules: openArray[SchemaLawRule], prefix: string
) =
  var adj = initTable[string, seq[string]](max(16, metas.len * 2))
  for m in metas:
    if m.parent.len > 0:
      adj.mgetOrPut(m.parent, @[]).add(m.name)
  for r in rules:
    if r.kind != KnobLawKind.klGate:
      continue
    if r.srcIdx < 0 or r.srcIdx >= metas.len or r.dstIdx < 0 or r.dstIdx >= metas.len:
      continue
    let pName = metas[r.srcIdx].name
    let cName = metas[r.dstIdx].name
    if cName notin adj.getOrDefault(pName):
      adj.mgetOrPut(pName, @[]).add(cName)
    var hasGateLaw = false
    for existing in metas[r.srcIdx].declaredLaws:
      if existing.kind == KnobLawKind.klGate and existing.target == cName:
        hasGateLaw = true
        break
    if not hasGateLaw:
      metas[r.srcIdx].declaredLaws.add(
        DeclaredKnobLaw(kind: KnobLawKind.klGate, target: cName, origin: r.origin)
      )
  for r in rules:
    if r.kind != KnobLawKind.klGate:
      continue
    if r.srcIdx < 0 or r.srcIdx >= metas.len or r.dstIdx < 0 or r.dstIdx >= metas.len:
      continue
    let pName = metas[r.srcIdx].name
    let curP = metas[r.dstIdx].parent
    if curP.len == 0:
      metas[r.dstIdx].parent = pName
    elif curP != pName and canReachGate(adj, curP, pName) and
        not canReachGate(adj, pName, curP):
      metas[r.dstIdx].parent = pName
  for r in rules:
    if r.kind == KnobLawKind.klGate:
      continue
    if r.srcIdx < 0 or r.srcIdx >= metas.len or r.dstIdx < 0 or r.dstIdx >= metas.len:
      continue
    let srcName = metas[r.srcIdx].name
    let dstName = metas[r.dstIdx].name
    var effMsg = r.msg
    if prefix.len > 0 and effMsg.len > 0 and srcName notin effMsg and
        dstName notin effMsg:
      effMsg = prefix & ": " & effMsg
    var coalesced = false
    template tryCoalesce(ownerIdx: int, targetName: string) =
      for i in 0 ..< metas[ownerIdx].declaredLaws.len:
        let ex = metas[ownerIdx].declaredLaws[i]
        if ex.kind == r.kind and ex.target == targetName:
          let exRaw = if ex.rawMsg.len > 0: ex.rawMsg else: ex.msg
          if r.kind == KnobLawKind.klImplies or r.msg.len == 0 or exRaw == r.msg:
            coalesced = true
            break
          if ex.msg.len == 0 and effMsg.len > 0:
            metas[ownerIdx].declaredLaws[i].msg = effMsg
            metas[ownerIdx].declaredLaws[i].rawMsg = r.msg
            coalesced = true
            break

    tryCoalesce(r.srcIdx, dstName)
    if not coalesced and r.kind == KnobLawKind.klConflict:
      tryCoalesce(r.dstIdx, srcName)
    if not coalesced:
      metas[r.srcIdx].declaredLaws.add(
        DeclaredKnobLaw(
          kind: r.kind, target: dstName, msg: effMsg, rawMsg: r.msg, origin: r.origin
        )
      )

func schemaMetas*[T](obj: T, prefix = "", parentGate = ""): seq[KnobMeta]

func schemaMetasRaw*[T](
    obj: T, prefix = "", parentGate = "", includeSelfLaws: static bool = true
): seq[KnobMeta] =
  var metas: seq[KnobMeta]
  for fname, fval in fieldPairs(obj):
    when fval.hasCustomPragma(knobGroup):
      let nextPfx = nextGroupPrefix(fval, prefix)
      metas.add(schemaMetas(fval, nextPfx, parentGate))
    elif fval.hasCustomPragma(knobOptGroup):
      const og = fval.getCustomPragmaVal(knobOptGroup)
      let toggleName = optNameFor(prefix, fname, og.toggle)
      let nextPfx = nextOptGroupPrefix(og.prefix, prefix)
      metas.add(
        KnobMeta(
          name: toggleName,
          fieldName: fname,
          alias: og.alias,
          abbr: og.abbr,
          desc: og.desc,
          typeName: "bool",
          defaultValue: (if fval.isSome(): "true" else: "false"),
          parent: parentGate,
          isBool: true,
          defaultActive: fval.isSome(),
        )
      )
      type Inner = typeof(fval.get())
      let innerVal =
        if fval.isSome():
          fval.get()
        else:
          default(Inner)
      metas.add(schemaMetas(innerVal, nextPfx, toggleName))
    elif fval.hasCustomPragma(knob):
      const info = fval.getCustomPragmaVal(knob)
      const isBoolField = isBoolKnobType[typeof(fval)]()
      metas.add(
        KnobMeta(
          name: optNameFor(prefix, fname, info.name),
          fieldName: fname,
          alias: info.alias,
          abbr: info.abbr,
          desc: info.desc,
          typeName: optionTypeName(typeof(fval)),
          defaultValue: optionDefaultStr(fval),
          parent: parentGate,
          isBool: isBoolField,
          isRepeatable: isSeqKnobType[typeof(fval)](),
          isSecret: isSecretKnobType[typeof(fval)](),
          required: info.required,
          hidden: info.hidden,
          defaultActive: isTypedDefaultActive(fval),
          defaultIrrevocable: isTypedDefaultIrrevocable(fval),
          defaultSetIrrevocable: isTypeDefaultSetIrrevocable[typeof(fval)](),
          seqElemIrrevocable: isSeqElemIrrevocable[typeof(fval)](),
        )
      )
  when includeSelfLaws and T.hasCustomPragma(knobLaws):
    applySchemaLaws(metas, invokeKnobLaws(T), prefix)
  return metas

func schemaMetasNoSelfLaws*[T](obj: T): seq[KnobMeta] =
  ## Reflects `T`'s local unprefixed metas without invoking `T`'s own `knobLaws` hook.
  return schemaMetasRaw(obj, "", "", includeSelfLaws = false)

# --- Unified single-pass read-only field dispatch template --------------------

template dispatchKnobRead(
    obj: typed,
    targetKey: string,
    curPrefix: string,
    selfCall, onToggle, onClosedOpt, onLeaf: untyped,
) =
  for fname, fval in fieldPairs(obj):
    when fval.hasCustomPragma(knobGroup):
      let nextPfx = nextGroupPrefix(fval, curPrefix)
      selfCall(fval, nextPfx)
    elif fval.hasCustomPragma(knobOptGroup):
      const og = fval.getCustomPragmaVal(knobOptGroup)
      let toggleName = optNameFor(curPrefix, fname, og.toggle)
      let nextPfx = nextOptGroupPrefix(og.prefix, curPrefix)
      if targetKey == toggleName:
        onToggle(fval)
      type Inner = typeof(fval.get())
      if fval.isSome():
        let innerVal = fval.get()
        selfCall(innerVal, nextPfx)
      else:
        onClosedOpt(Inner, nextPfx)
    elif fval.hasCustomPragma(knob):
      const info = fval.getCustomPragmaVal(knob)
      let optName = optNameFor(curPrefix, fname, info.name)
      if targetKey == optName:
        onLeaf(fval, optName)

func readKnobStr*[T](obj: T, canonicalKey: string, prefix = ""): Opt[string]

func readKnobStrRaw*[T](obj: T, canonicalKey: string, prefix = ""): Opt[string] =
  template step(sub: typed, pfx: string) =
    let r = readKnobStr(sub, canonicalKey, pfx)
    if r.isSome():
      return r

  template onTog(fv: typed) =
    return Opt.some(if fv.isSome(): "true" else: "false")

  template onClosed(Inner: typedesc, pfx: string) =
    step(default(Inner), pfx)

  template onLeaf(fv: typed, name: string) =
    return Opt.some(optionDefaultStr(fv))

  dispatchKnobRead(obj, canonicalKey, prefix, step, onTog, onClosed, onLeaf)
  return Opt.none(string)

func isDisabledOptGroupChild*[T](obj: T, canonicalKey: string, prefix = ""): bool =
  template step(sub: typed, pfx: string) =
    if isDisabledOptGroupChild(sub, canonicalKey, pfx):
      return true

  template onTog(fv: typed) =
    return false

  template onClosed(Inner: typedesc, pfx: string) =
    if readKnobStr(default(Inner), canonicalKey, pfx).isSome():
      return true

  template onLeaf(fv: typed, name: string) =
    return false

  dispatchKnobRead(obj, canonicalKey, prefix, step, onTog, onClosed, onLeaf)
  return false

func isOptGroupToggle*[T](obj: T, canonicalKey: string, prefix = ""): bool =
  template step(sub: typed, pfx: string) =
    if isOptGroupToggle(sub, canonicalKey, pfx):
      return true

  template onTog(fv: typed) =
    return true

  template onClosed(Inner: typedesc, pfx: string) =
    if isOptGroupToggle(default(Inner), canonicalKey, pfx):
      return true

  template onLeaf(fv: typed, name: string) =
    return false

  dispatchKnobRead(obj, canonicalKey, prefix, step, onTog, onClosed, onLeaf)
  return false

func readTypedBool[U](v: U): Opt[bool] =
  when U is bool:
    return Opt.some(v)
  elif U is Secret:
    return readTypedBool(v.reveal())
  elif U is Opt:
    if v.isSome():
      return readTypedBool(v.get())
    when isBoolKnobType[U]():
      return Opt.some(false)
    else:
      return Opt.none(bool)
  else:
    return Opt.none(bool)

func isTypedParsedFalse[U](v: U): bool =
  when U is bool:
    return not v
  elif U is Secret:
    return isTypedParsedFalse(v.reveal())
  elif U is Opt:
    return v.isSome() and isTypedParsedFalse(v.get())
  else:
    return false

func setTypedBool[U](v: var U, value: bool): bool =
  when U is bool:
    v = value
    return true
  elif U is Secret:
    var inner = v.reveal()
    if setTypedBool(inner, value):
      v = secret(inner)
      return true
    return false
  elif U is Opt:
    type Inner = typeof(default(U).get())
    var inner =
      if v.isSome():
        v.get()
      else:
        default(Inner)
    if setTypedBool(inner, value):
      v = Opt.some(inner)
      return true
    return false
  else:
    return false

func readBoolKnob*[T](obj: T, canonicalKey: string, prefix = ""): Opt[bool] =
  template step(sub: typed, pfx: string) =
    let r = readBoolKnob(sub, canonicalKey, pfx)
    if r.isSome():
      return r

  template onTog(fv: typed) =
    return Opt.some(fv.isSome())

  template onClosed(Inner: typedesc, pfx: string) =
    if readBoolKnob(default(Inner), canonicalKey, pfx).isSome():
      return Opt.some(false)

  template onLeaf(fv: typed, name: string) =
    let r = readTypedBool(fv)
    if r.isSome():
      return r

  dispatchKnobRead(obj, canonicalKey, prefix, step, onTog, onClosed, onLeaf)
  return Opt.none(bool)

func isSecretKnob*[T](obj: T, canonicalKey: string, prefix = ""): bool =
  template step(sub: typed, pfx: string) =
    if isSecretKnob(sub, canonicalKey, pfx):
      return true

  template onTog(fv: typed) =
    return false

  template onClosed(Inner: typedesc, pfx: string) =
    if isSecretKnob(default(Inner), canonicalKey, pfx):
      return true

  template onLeaf(fv: typed, name: string) =
    return isSecretKnobType[typeof(fv)]()

  dispatchKnobRead(obj, canonicalKey, prefix, step, onTog, onClosed, onLeaf)
  return false

func knobHasEmptySentinelOpt[T](obj: T, canonicalKey: string, prefix = ""): Opt[bool] =
  template step(sub: typed, pfx: string) =
    let r = knobHasEmptySentinelOpt(sub, canonicalKey, pfx)
    if r.isSome():
      return r

  template onTog(fv: typed) =
    return Opt.some(false)

  template onClosed(Inner: typedesc, pfx: string) =
    step(default(Inner), pfx)

  template onLeaf(fv: typed, name: string) =
    return Opt.some(hasEmptySentinel[typeof(fv)]())

  dispatchKnobRead(obj, canonicalKey, prefix, step, onTog, onClosed, onLeaf)
  return Opt.none(bool)

func knobHasEmptySentinel*[T](obj: T, canonicalKey: string, prefix = ""): bool =
  return knobHasEmptySentinelOpt(obj, canonicalKey, prefix).get(false)

func isFieldRequiredEmptyOpt[T](obj: T, canonicalKey: string, prefix = ""): Opt[bool] =
  template step(sub: typed, pfx: string) =
    let r = isFieldRequiredEmptyOpt(sub, canonicalKey, pfx)
    if r.isSome():
      return r

  template onTog(fv: typed) =
    return Opt.some(false)

  template onClosed(Inner: typedesc, pfx: string) =
    if knobHasEmptySentinelOpt(default(Inner), canonicalKey, pfx).isSome():
      return Opt.some(true)

  template onLeaf(fv: typed, name: string) =
    return Opt.some(isTypedRequiredEmpty(fv))

  dispatchKnobRead(obj, canonicalKey, prefix, step, onTog, onClosed, onLeaf)
  return Opt.none(bool)

func isFieldRequiredEmpty*[T](obj: T, canonicalKey: string, prefix = ""): bool =
  return isFieldRequiredEmptyOpt(obj, canonicalKey, prefix).get(false)

func isNonBoolKnobActiveOpt[T](
    obj: T,
    prov: KnobProvenance,
    baseDefaultKeys: HashSet[string],
    canonicalKey: string,
    prefix = "",
): Opt[bool] =
  template step(sub: typed, pfx: string) =
    let r = isNonBoolKnobActiveOpt(sub, prov, baseDefaultKeys, canonicalKey, pfx)
    if r.isSome():
      return r

  template onTog(fv: typed) =
    return Opt.some(fv.isSome())

  template onClosed(Inner: typedesc, pfx: string) =
    if knobHasEmptySentinelOpt(default(Inner), canonicalKey, pfx).isSome():
      return Opt.some(false)

  template onLeaf(fv: typed, name: string) =
    let activeProv = prov.hasKey(name) or name in baseDefaultKeys
    return Opt.some(isTypedNonBoolActive(fv, activeProv))

  dispatchKnobRead(obj, canonicalKey, prefix, step, onTog, onClosed, onLeaf)
  return Opt.none(bool)

func isNonBoolKnobActive*[T](
    obj: T,
    prov: KnobProvenance,
    baseDefaultKeys: HashSet[string],
    canonicalKey: string,
    prefix = "",
): bool =
  return
    isNonBoolKnobActiveOpt(obj, prov, baseDefaultKeys, canonicalKey, prefix).get(false)

proc validateKnobVal*[T](
  obj: T, canonicalKey: string, val: KnobVal, displayKey = "", prefix = ""
): Result[bool, string]

proc validateKnobValRaw*[T](
    obj: T, canonicalKey: string, val: KnobVal, displayKey = "", prefix = ""
): Result[bool, string] =
  let shown = if displayKey.len > 0: displayKey else: canonicalKey
  template step(sub: typed, pfx: string) =
    if ?validateKnobVal(sub, canonicalKey, val, shown, pfx):
      return ok(true)

  template onTog(fv: typed) =
    var enabled = false
    ?assignField(enabled, shown, val)
    return ok(true)

  template onClosed(Inner: typedesc, pfx: string) =
    step(default(Inner), pfx)

  template onLeaf(fv: typed, name: string) =
    var tmp = fv
    ?assignField(tmp, shown, val)
    return ok(true)

  dispatchKnobRead(obj, canonicalKey, prefix, step, onTog, onClosed, onLeaf)
  return ok(false)

type KnobProbeResult* = object
  found*: bool
  differs*: bool
  parsedFalse*: bool
  curStr*: string
  valStr*: string

func makeBoolProbe(curB, ovB: bool): KnobProbeResult =
  let d = curB != ovB
  return KnobProbeResult(
    found: true,
    differs: d,
    parsedFalse: not ovB,
    curStr: (if d: (if curB: "true" else: "false") else: ""),
    valStr: (if d: (if ovB: "true" else: "false") else: ""),
  )

func makeTypedProbe[U](curTyped, ovTyped: U): KnobProbeResult =
  let d = fieldsDiffer(curTyped, ovTyped)
  return KnobProbeResult(
    found: true,
    differs: d,
    parsedFalse: isTypedParsedFalse(ovTyped),
    curStr: (if d: optionDefaultStr(curTyped) else: ""),
    valStr: (if d: optionDefaultStr(ovTyped) else: ""),
  )

proc compareTwoKnobVals*[T](
  obj: T, canonicalKey: string, curVal, ovVal: KnobVal, displayKey = "", prefix = ""
): Result[KnobProbeResult, string]

proc compareTwoKnobValsRaw*[T](
    obj: T, canonicalKey: string, curVal, ovVal: KnobVal, displayKey = "", prefix = ""
): Result[KnobProbeResult, string] =
  let shown = if displayKey.len > 0: displayKey else: canonicalKey
  template step(sub: typed, pfx: string) =
    let r = ?compareTwoKnobVals(sub, canonicalKey, curVal, ovVal, shown, pfx)
    if r.found:
      return ok(r)

  template onTog(fv: typed) =
    var curB, ovB = false
    ?assignField(curB, canonicalKey, curVal)
    ?assignField(ovB, shown, ovVal)
    return ok(makeBoolProbe(curB, ovB))

  template onClosed(Inner: typedesc, pfx: string) =
    step(default(Inner), pfx)

  template onLeaf(fv: typed, name: string) =
    var curTyped = fv
    var ovTyped = fv
    ?assignField(curTyped, canonicalKey, curVal)
    ?assignField(ovTyped, shown, ovVal)
    return ok(makeTypedProbe(curTyped, ovTyped))

  dispatchKnobRead(obj, canonicalKey, prefix, step, onTog, onClosed, onLeaf)
  return ok(KnobProbeResult(found: false))

proc probeLiveKnobVal*[T](
  obj, baseObj: T,
  canonicalKey: string,
  ovVal: KnobVal,
  hasCurOverride: bool,
  curOverrideVal: KnobVal,
  displayKey = "",
  prefix = "",
): Result[KnobProbeResult, string]

proc probeLiveKnobValRaw*[T](
    obj, baseObj: T,
    canonicalKey: string,
    ovVal: KnobVal,
    hasCurOverride: bool,
    curOverrideVal: KnobVal,
    displayKey = "",
    prefix = "",
): Result[KnobProbeResult, string] =
  let shown = if displayKey.len > 0: displayKey else: canonicalKey
  for fname, fval, bval in fieldPairs(obj, baseObj):
    when fval.hasCustomPragma(knobGroup):
      let nextPfx = nextGroupPrefix(fval, prefix)
      let res = ?probeLiveKnobVal(
        fval, bval, canonicalKey, ovVal, hasCurOverride, curOverrideVal, shown, nextPfx
      )
      if res.found:
        return ok(res)
    elif fval.hasCustomPragma(knobOptGroup):
      const og = fval.getCustomPragmaVal(knobOptGroup)
      let toggleName = optNameFor(prefix, fname, og.toggle)
      let nextPfx = nextOptGroupPrefix(og.prefix, prefix)
      if canonicalKey == toggleName:
        var curEnabled = fval.isSome()
        var tmpCur = false
        if hasCurOverride and assignField(tmpCur, canonicalKey, curOverrideVal).isOk():
          curEnabled = tmpCur
        var ovEnabled = false
        ?assignField(ovEnabled, shown, ovVal)
        return ok(makeBoolProbe(curEnabled, ovEnabled))
      type Inner = typeof(fval.get())
      let curInner =
        if fval.isSome():
          fval.get()
        elif bval.isSome():
          bval.get()
        else:
          default(Inner)
      let res = ?probeLiveKnobVal(
        curInner,
        (if bval.isSome(): bval.get() else: default(Inner)),
        canonicalKey,
        ovVal,
        hasCurOverride,
        curOverrideVal,
        shown,
        nextPfx,
      )
      if res.found:
        return ok(res)
    elif fval.hasCustomPragma(knob):
      const info = fval.getCustomPragmaVal(knob)
      if canonicalKey == optNameFor(prefix, fname, info.name):
        var ovTyped = fval
        ?assignField(ovTyped, shown, ovVal)
        var curTyped = fval
        if hasCurOverride and assignField(curTyped, canonicalKey, curOverrideVal).isOk():
          return ok(makeTypedProbe(curTyped, ovTyped))
        return ok(makeTypedProbe(fval, ovTyped))
  return ok(KnobProbeResult(found: false))

# --- Mutating walkers, invariants, diff, formatting, and schema uniqueness ----

proc applySchemaKnob*[T](
  obj: var T, canonicalKey: string, val: KnobVal, displayKey = "", prefix = ""
): Result[bool, string]

proc applySchemaKnobRaw*[T](
    obj: var T, canonicalKey: string, val: KnobVal, displayKey = "", prefix = ""
): Result[bool, string] =
  let shown = if displayKey.len > 0: displayKey else: canonicalKey
  for fname, fval in fieldPairs(obj):
    when fval.hasCustomPragma(knobGroup):
      let nextPfx = nextGroupPrefix(fval, prefix)
      if ?applySchemaKnob(fval, canonicalKey, val, shown, nextPfx):
        return ok(true)
    elif fval.hasCustomPragma(knobOptGroup):
      const og = fval.getCustomPragmaVal(knobOptGroup)
      let toggleName = optNameFor(prefix, fname, og.toggle)
      let nextPfx = nextOptGroupPrefix(og.prefix, prefix)
      type Inner = typeof(fval.get())
      if canonicalKey == toggleName:
        var enabled = false
        ?assignField(enabled, shown, val)
        if enabled:
          if fval.isNone():
            fval = Opt.some(default(Inner))
        else:
          fval = Opt.none(Inner)
        return ok(true)
      if fval.isSome():
        var inner = fval.get()
        if ?applySchemaKnob(inner, canonicalKey, val, shown, nextPfx):
          fval = Opt.some(inner)
          return ok(true)
      else:
        if ?validateKnobVal(default(Inner), canonicalKey, val, shown, nextPfx):
          return ok(true)
    elif fval.hasCustomPragma(knob):
      const info = fval.getCustomPragmaVal(knob)
      if canonicalKey == optNameFor(prefix, fname, info.name):
        ?assignField(fval, shown, val)
        return ok(true)
  return ok(false)

func setBoolKnob*[T](obj: var T, canonicalKey: string, value: bool, prefix = ""): bool =
  for fname, fval in fieldPairs(obj):
    when fval.hasCustomPragma(knobGroup):
      let nextPfx = nextGroupPrefix(fval, prefix)
      if setBoolKnob(fval, canonicalKey, value, nextPfx):
        return true
    elif fval.hasCustomPragma(knobOptGroup):
      const og = fval.getCustomPragmaVal(knobOptGroup)
      let toggleName = optNameFor(prefix, fname, og.toggle)
      let nextPfx = nextOptGroupPrefix(og.prefix, prefix)
      type Inner = typeof(fval.get())
      if canonicalKey == toggleName:
        if value:
          if fval.isNone():
            fval = Opt.some(default(Inner))
        else:
          fval = Opt.none(Inner)
        return true
      if fval.isSome():
        var inner = fval.get()
        if setBoolKnob(inner, canonicalKey, value, nextPfx):
          fval = Opt.some(inner)
          return true
    elif fval.hasCustomPragma(knob):
      const info = fval.getCustomPragmaVal(knob)
      if canonicalKey == optNameFor(prefix, fname, info.name):
        if setTypedBool(fval, value):
          return true
  return false

func seedOptGroupFromBase*[T](
    obj: var T, base: T, canonicalKey: string, prefix = ""
): bool =
  for fname, fval, bval in fieldPairs(obj, base):
    when fval.hasCustomPragma(knobGroup):
      let nextPfx = nextGroupPrefix(fval, prefix)
      if seedOptGroupFromBase(fval, bval, canonicalKey, nextPfx):
        return true
    elif fval.hasCustomPragma(knobOptGroup):
      const og = fval.getCustomPragmaVal(knobOptGroup)
      let toggleName = optNameFor(prefix, fname, og.toggle)
      let nextPfx = nextOptGroupPrefix(og.prefix, prefix)
      if canonicalKey == toggleName:
        if fval.isNone() and bval.isSome():
          fval = bval
        return true
      if fval.isSome() and bval.isSome():
        var inner = fval.get()
        if seedOptGroupFromBase(inner, bval.get(), canonicalKey, nextPfx):
          fval = Opt.some(inner)
          return true
  return false

func copyPrivFields*[T](dst: var T, src: T) =
  for _, dVal, sVal in fieldPairs(dst, src):
    when dVal.hasCustomPragma(knobGroup):
      copyPrivFields(dVal, sVal)
    elif dVal.hasCustomPragma(knobOptGroup):
      if dVal.isSome() and sVal.isSome():
        var dInner = dVal.get()
        copyPrivFields(dInner, sVal.get())
        dVal = Opt.some(dInner)
    elif not dVal.hasCustomPragma(knob):
      dVal = sVal

func hasEmptyRequired*[T](obj: T, prefix = ""): bool =
  for fname, fval in fieldPairs(obj):
    when fval.hasCustomPragma(knobGroup):
      let nextPfx = nextGroupPrefix(fval, prefix)
      if hasEmptyRequired(fval, nextPfx):
        return true
    elif fval.hasCustomPragma(knobOptGroup):
      let nextPfx =
        nextOptGroupPrefix(fval.getCustomPragmaVal(knobOptGroup).prefix, prefix)
      if fval.isSome() and hasEmptyRequired(fval.get(), nextPfx):
        return true
    elif fval.hasCustomPragma(knob):
      const info = fval.getCustomPragmaVal(knob)
      if info.required and
          (not hasEmptySentinel[typeof(fval)]() or isTypedRequiredEmpty(fval)):
        return true
  return false

macro invokeKnobCheck(T: typedesc, x: typed): untyped =
  var typeSym = getType(T)[1]
  var steps = 0
  while steps < 16:
    steps.inc()
    let typeDef = getImpl(typeSym)
    if typeDef.kind == nnkTypeDef and typeDef[0].kind == nnkPragmaExpr:
      for p in typeDef[0][1]:
        if p.kind in {nnkExprColonExpr, nnkCall} and p[0].eqIdent("knobCheck"):
          return newCall(p[1], x)
    if typeDef.kind == nnkTypeDef and typeDef[2].kind == nnkSym:
      typeSym = typeDef[2]
      continue
    break
  error("failed to resolve `knobCheck` invariant attached to type: " & typeSym.repr, x)

func runKnobInvariants*[T](obj: T): Result[void, string] =
  for _, fval in fieldPairs(obj):
    when fval.hasCustomPragma(knobGroup):
      ?runKnobInvariants(fval)
    elif fval.hasCustomPragma(knobOptGroup):
      if fval.isSome():
        ?runKnobInvariants(fval.get())
  when T.hasCustomPragma(knobCheck):
    ?invokeKnobCheck(T, obj)
  return ok()

func diffKnobNamesImpl*[T](a, b: T, changed: var seq[string], prefix = "")

func diffKnobNamesRaw*[T](a, b: T, changed: var seq[string], prefix = "") =
  for fname, aVal, bVal in fieldPairs(a, b):
    when aVal.hasCustomPragma(knobGroup):
      let nextPfx = nextGroupPrefix(aVal, prefix)
      diffKnobNamesImpl(aVal, bVal, changed, nextPfx)
    elif aVal.hasCustomPragma(knobOptGroup):
      const og = aVal.getCustomPragmaVal(knobOptGroup)
      let toggleName = optNameFor(prefix, fname, og.toggle)
      let nextPfx = nextOptGroupPrefix(og.prefix, prefix)
      type Inner = typeof(aVal.get())
      if aVal.isSome() != bVal.isSome():
        if toggleName notin changed:
          changed.add(toggleName)
        let activeVal =
          if aVal.isSome():
            aVal.get()
          else:
            bVal.get()
        diffKnobNamesImpl(activeVal, default(Inner), changed, nextPfx)
      elif aVal.isSome() and bVal.isSome():
        diffKnobNamesImpl(aVal.get(), bVal.get(), changed, nextPfx)
    elif aVal.hasCustomPragma(knob):
      const info = aVal.getCustomPragmaVal(knob)
      if fieldsDiffer(aVal, bVal):
        let k = optNameFor(prefix, fname, info.name)
        if k notin changed:
          changed.add(k)

func diff*[T](a, b: T): seq[string] =
  ## Returns the canonical knob names whose values differ between `a` and `b`.
  var changed: seq[string]
  diffKnobNamesImpl(a, b, changed)
  return changed

func addDiffEntry[U](entries: var seq[OverlayEntry], key: string, v: U) =
  mixin toKnobScalar
  when U is Opt:
    if v.isSome():
      addDiffEntry(entries, key, v.get())
  elif U is Secret:
    addDiffEntry(entries, key, v.reveal())
  elif U is seq:
    var items = newSeqOfCap[KnobScalar](v.len)
    for item in v:
      items.add(toKnobScalar(item))
    entries.add(OverlayEntry(key: key, val: knobSeq(items)))
  else:
    entries.add(OverlayEntry(key: key, val: knobVal(toKnobScalar(v))))

proc diffOverlayEntries*[T](cur, base: T, entries: var seq[OverlayEntry], prefix = "")

proc diffOverlayEntriesRaw*[T](
    cur, base: T, entries: var seq[OverlayEntry], prefix = ""
) =
  for fname, cVal, bVal in fieldPairs(cur, base):
    when cVal.hasCustomPragma(knobGroup):
      let nextPfx = nextGroupPrefix(cVal, prefix)
      diffOverlayEntries(cVal, bVal, entries, nextPfx)
    elif cVal.hasCustomPragma(knobOptGroup):
      const og = cVal.getCustomPragmaVal(knobOptGroup)
      let toggleName = optNameFor(prefix, fname, og.toggle)
      let nextPfx = nextOptGroupPrefix(og.prefix, prefix)
      type Inner = typeof(cVal.get())
      if cVal.isSome() != bVal.isSome():
        entries.add(knobEntry(toggleName, cVal.isSome()))
        if cVal.isSome():
          diffOverlayEntries(cVal.get(), default(Inner), entries, nextPfx)
      elif cVal.isSome() and bVal.isSome():
        diffOverlayEntries(cVal.get(), bVal.get(), entries, nextPfx)
    elif cVal.hasCustomPragma(knob):
      const info = cVal.getCustomPragmaVal(knob)
      if fieldsDiffer(cVal, bVal):
        let k = optNameFor(prefix, fname, info.name)
        addDiffEntry(entries, k, cVal)

func formatKnobs*[T](obj: T, prefix = ""): string

func formatKnobsRaw*[T](obj: T, prefix = ""): string =
  var parts: seq[string]
  for fname, fval in fieldPairs(obj):
    when fval.hasCustomPragma(knobGroup):
      let nextPfx = nextGroupPrefix(fval, prefix)
      let sub = formatKnobs(fval, nextPfx)
      if sub.len > 0:
        parts.add(sub)
    elif fval.hasCustomPragma(knobOptGroup):
      const og = fval.getCustomPragmaVal(knobOptGroup)
      let toggleName = optNameFor(prefix, fname, og.toggle)
      let nextPfx = nextOptGroupPrefix(og.prefix, prefix)
      parts.add(toggleName & "=" & (if fval.isSome(): "true" else: "false"))
      if fval.isSome():
        let sub = formatKnobs(fval.get(), nextPfx)
        if sub.len > 0:
          parts.add(sub)
    elif fval.hasCustomPragma(knob):
      const info = fval.getCustomPragmaVal(knob)
      parts.add(optNameFor(prefix, fname, info.name) & "=" & optionDefaultStr(fval))
  return parts.join(", ")

func scalarToWireScalar[U](v: U): KnobScalar =
  mixin `$`, toKnobScalar
  when U is Secret:
    return knobStr($v)
  elif isSecretKnobType[U]():
    return knobStr("<redacted>")
  elif U is bool:
    return knobBool(v)
  elif U is SomeInteger:
    return knobInt($v)
  elif U is SomeFloat:
    return knobFloat($v)
  elif U is string:
    return knobStr(v)
  elif U is distinct:
    when compiles(toKnobScalar(v)):
      return toKnobScalar(v)
    elif compiles($v):
      return knobStr($v)
    elif compiles(distinctBase(v)):
      return scalarToWireScalar(distinctBase(v))
    else:
      return knobStr("")
  elif compiles(toKnobScalar(v)):
    return toKnobScalar(v)
  else:
    return knobStr(optionDefaultStr(v))

func encodeWireField[U](key: string, v: U): WireField =
  mixin `$`, toKnobScalar
  when U is Secret:
    when typeof(v.reveal()) is Secret:
      return encodeWireField(key, v.reveal())
    elif typeof(v.reveal()) is Opt:
      if v.reveal().isNone():
        return WireField(key: key, kind: WireFieldKind.wfkNone)
      return encodeWireField(key, secret(v.reveal().get()))
    elif typeof(v.reveal()) is seq:
      if v.reveal().len == 0:
        return WireField(key: key, kind: WireFieldKind.wfkSecretEmptySeq)
      return
        WireField(key: key, kind: WireFieldKind.wfkSecret, val: knobVal(knobStr($v)))
    else:
      return
        WireField(key: key, kind: WireFieldKind.wfkSecret, val: knobVal(knobStr($v)))
  elif U is Opt:
    if v.isNone():
      return WireField(key: key, kind: WireFieldKind.wfkNone)
    return encodeWireField(key, v.get())
  elif U is seq:
    var items = newSeqOfCap[KnobScalar](v.len)
    for elem in v:
      if not isNonFiniteFloat(elem):
        let sc = scalarToWireScalar(elem)
        if not isNonFiniteFloatScalar(sc):
          items.add(sc)
    return WireField(key: key, kind: WireFieldKind.wfkValue, val: knobSeq(items))
  elif isSecretKnobType[U]():
    return WireField(
      key: key, kind: WireFieldKind.wfkSecret, val: knobVal(knobStr("<redacted>"))
    )
  else:
    if isNonFiniteFloat(v):
      return WireField(key: key, kind: WireFieldKind.wfkNonFinite)
    let sc = scalarToWireScalar(v)
    if isNonFiniteFloatScalar(sc):
      return WireField(key: key, kind: WireFieldKind.wfkNonFinite)
    return WireField(key: key, kind: WireFieldKind.wfkValue, val: knobVal(sc))

func collectWireFields*[T](obj: T, fields: var seq[WireField], prefix = "")

func collectWireFieldsRaw*[T](obj: T, fields: var seq[WireField], prefix = "") =
  for fname, fval in fieldPairs(obj):
    when fval.hasCustomPragma(knobGroup):
      let nextPfx = nextGroupPrefix(fval, prefix)
      collectWireFields(fval, fields, nextPfx)
    elif fval.hasCustomPragma(knobOptGroup):
      const og = fval.getCustomPragmaVal(knobOptGroup)
      let toggleName = optNameFor(prefix, fname, og.toggle)
      let nextPfx = nextOptGroupPrefix(og.prefix, prefix)
      fields.add(
        WireField(
          key: toggleName,
          kind: WireFieldKind.wfkValue,
          val: knobVal(knobBool(fval.isSome())),
        )
      )
      if fval.isSome():
        collectWireFields(fval.get(), fields, nextPfx)
    elif fval.hasCustomPragma(knob):
      const info = fval.getCustomPragmaVal(knob)
      let key = optNameFor(prefix, fname, info.name)
      fields.add(encodeWireField(key, fval))

# --- Defining-module `{.knobCodec.}` hook dispatchers -------------------------

func dispatchKnobReadHook*[T](
    op: static KnobReadOp,
    obj, other: T,
    key, prefix, parentGate: string,
    outMetas: var seq[KnobMeta],
    outStr: var Opt[string],
    outFmt: var string,
    outWire: var seq[WireField],
    outDiff: var seq[string],
) =
  when op == KnobReadOp.kroMetas:
    outMetas = schemaMetasRaw(obj, prefix, parentGate)
  elif op == KnobReadOp.kroReadStr:
    outStr = readKnobStrRaw(obj, key, prefix)
  elif op == KnobReadOp.kroFormat:
    outFmt = formatKnobsRaw(obj, prefix)
  elif op == KnobReadOp.kroWireFields:
    collectWireFieldsRaw(obj, outWire, prefix)
  elif op == KnobReadOp.kroDiffNames:
    diffKnobNamesRaw(obj, other, outDiff, prefix)

proc dispatchKnobCodecHook*[T](
    op: static KnobCodecOp,
    obj: var T,
    baseObj: T,
    key, displayKey, prefix: string,
    val, curVal: KnobVal,
    hasCur: bool,
    outBool: var bool,
    outProbe: var KnobProbeResult,
    outEntries: var seq[OverlayEntry],
): Result[void, string] =
  when op == KnobCodecOp.kcoValidate:
    outBool = ?validateKnobValRaw(obj, key, val, displayKey, prefix)
  elif op == KnobCodecOp.kcoApply:
    outBool = ?applySchemaKnobRaw(obj, key, val, displayKey, prefix)
  elif op == KnobCodecOp.kcoCompare:
    outProbe = ?compareTwoKnobValsRaw(obj, key, curVal, val, displayKey, prefix)
  elif op == KnobCodecOp.kcoProbe:
    outProbe =
      ?probeLiveKnobValRaw(obj, baseObj, key, val, hasCur, curVal, displayKey, prefix)
  elif op == KnobCodecOp.kcoDiffOverlay:
    diffOverlayEntriesRaw(obj, baseObj, outEntries, prefix)
  return ok()

func schemaMetas*[T](obj: T, prefix = "", parentGate = ""): seq[KnobMeta] =
  ## Collects `KnobMeta` for `{.knob.}`, `{.knobGroup.}`, and `{.knobOptGroup.}`.
  when T.hasCustomPragma(knobCodec):
    var
      outMetas: seq[KnobMeta]
      outStr = Opt.none(string)
      outFmt = ""
      outWire: seq[WireField]
      outDiff: seq[string]
    invokeKnobCodecPrag(
      T, 1, KnobReadOp.kroMetas, obj, obj, "", prefix, parentGate, outMetas, outStr,
      outFmt, outWire, outDiff,
    )
    return outMetas
  else:
    return schemaMetasRaw(obj, prefix, parentGate)

func readKnobStr*[T](obj: T, canonicalKey: string, prefix = ""): Opt[string] =
  when T.hasCustomPragma(knobCodec):
    var
      outMetas: seq[KnobMeta]
      outStr = Opt.none(string)
      outFmt = ""
      outWire: seq[WireField]
      outDiff: seq[string]
    invokeKnobCodecPrag(
      T, 1, KnobReadOp.kroReadStr, obj, obj, canonicalKey, prefix, "", outMetas, outStr,
      outFmt, outWire, outDiff,
    )
    return outStr
  else:
    return readKnobStrRaw(obj, canonicalKey, prefix)

func formatKnobs*[T](obj: T, prefix = ""): string =
  ## Formats knobs for logging (`Secret[T]` fields self-redact via `$`).
  when T.hasCustomPragma(knobCodec):
    var
      outMetas: seq[KnobMeta]
      outStr = Opt.none(string)
      outFmt = ""
      outWire: seq[WireField]
      outDiff: seq[string]
    invokeKnobCodecPrag(
      T, 1, KnobReadOp.kroFormat, obj, obj, "", prefix, "", outMetas, outStr, outFmt,
      outWire, outDiff,
    )
    return outFmt
  else:
    return formatKnobsRaw(obj, prefix)

func collectWireFields*[T](obj: T, fields: var seq[WireField], prefix = "") =
  when T.hasCustomPragma(knobCodec):
    var
      outMetas: seq[KnobMeta]
      outStr = Opt.none(string)
      outFmt = ""
      outDiff: seq[string]
    invokeKnobCodecPrag(
      T, 1, KnobReadOp.kroWireFields, obj, obj, "", prefix, "", outMetas, outStr,
      outFmt, fields, outDiff,
    )
  else:
    collectWireFieldsRaw(obj, fields, prefix)

func diffKnobNamesImpl*[T](a, b: T, changed: var seq[string], prefix = "") =
  when T.hasCustomPragma(knobCodec):
    var
      outMetas: seq[KnobMeta]
      outStr = Opt.none(string)
      outFmt = ""
      outWire: seq[WireField]
    invokeKnobCodecPrag(
      T, 1, KnobReadOp.kroDiffNames, a, b, "", prefix, "", outMetas, outStr, outFmt,
      outWire, changed,
    )
  else:
    diffKnobNamesRaw(a, b, changed, prefix)

proc validateKnobVal*[T](
    obj: T, canonicalKey: string, val: KnobVal, displayKey = "", prefix = ""
): Result[bool, string] =
  when T.hasCustomPragma(knobCodec):
    var
      tmp = obj
      outBool = false
      outProbe: KnobProbeResult
      outEntries: seq[OverlayEntry]
    ?invokeKnobCodecPrag(
      T,
      2,
      KnobCodecOp.kcoValidate,
      tmp,
      obj,
      canonicalKey,
      displayKey,
      prefix,
      val,
      KnobVal(),
      false,
      outBool,
      outProbe,
      outEntries,
    )
    return ok(outBool)
  else:
    return validateKnobValRaw(obj, canonicalKey, val, displayKey, prefix)

proc applySchemaKnob*[T](
    obj: var T, canonicalKey: string, val: KnobVal, displayKey = "", prefix = ""
): Result[bool, string] =
  when T.hasCustomPragma(knobCodec):
    var
      outBool = false
      outProbe: KnobProbeResult
      outEntries: seq[OverlayEntry]
    ?invokeKnobCodecPrag(
      T,
      2,
      KnobCodecOp.kcoApply,
      obj,
      obj,
      canonicalKey,
      displayKey,
      prefix,
      val,
      KnobVal(),
      false,
      outBool,
      outProbe,
      outEntries,
    )
    return ok(outBool)
  else:
    return applySchemaKnobRaw(obj, canonicalKey, val, displayKey, prefix)

proc compareTwoKnobVals*[T](
    obj: T, canonicalKey: string, curVal, ovVal: KnobVal, displayKey = "", prefix = ""
): Result[KnobProbeResult, string] =
  when T.hasCustomPragma(knobCodec):
    var
      tmp = obj
      outBool = false
      outProbe: KnobProbeResult
      outEntries: seq[OverlayEntry]
    ?invokeKnobCodecPrag(
      T, 2, KnobCodecOp.kcoCompare, tmp, obj, canonicalKey, displayKey, prefix, ovVal,
      curVal, false, outBool, outProbe, outEntries,
    )
    return ok(outProbe)
  else:
    return compareTwoKnobValsRaw(obj, canonicalKey, curVal, ovVal, displayKey, prefix)

proc probeLiveKnobVal*[T](
    obj, baseObj: T,
    canonicalKey: string,
    ovVal: KnobVal,
    hasCurOverride: bool,
    curOverrideVal: KnobVal,
    displayKey = "",
    prefix = "",
): Result[KnobProbeResult, string] =
  when T.hasCustomPragma(knobCodec):
    var
      tmp = obj
      outBool = false
      outProbe: KnobProbeResult
      outEntries: seq[OverlayEntry]
    ?invokeKnobCodecPrag(
      T, 2, KnobCodecOp.kcoProbe, tmp, baseObj, canonicalKey, displayKey, prefix, ovVal,
      curOverrideVal, hasCurOverride, outBool, outProbe, outEntries,
    )
    return ok(outProbe)
  else:
    return probeLiveKnobValRaw(
      obj, baseObj, canonicalKey, ovVal, hasCurOverride, curOverrideVal, displayKey,
      prefix,
    )

proc diffOverlayEntries*[T](cur, base: T, entries: var seq[OverlayEntry], prefix = "") =
  when T.hasCustomPragma(knobCodec):
    var
      tmp = cur
      outBool = false
      outProbe: KnobProbeResult
    discard invokeKnobCodecPrag(
      T,
      2,
      KnobCodecOp.kcoDiffOverlay,
      tmp,
      base,
      "",
      "",
      prefix,
      KnobVal(),
      KnobVal(),
      false,
      outBool,
      outProbe,
      entries,
    )
  else:
    diffOverlayEntriesRaw(cur, base, entries, prefix)

func isValidKebab*(name: string): bool =
  if name.len == 0 or name[0] == '-' or name[^1] == '-':
    return false
  var prevDash = false
  for ch in name:
    if ch == '-':
      if prevDash:
        return false
      prevDash = true
    elif ch in {'a' .. 'z', '0' .. '9'}:
      prevDash = false
    else:
      return false
  return true

func hasControlOrSpace(s: string): bool =
  for ch in s:
    if ord(ch) <= 0x20 or ord(ch) == 0x7F:
      return true
  return false

func assertSchemaUnique*(metas: openArray[KnobMeta]) {.compileTime.} =
  ## Compile-time check forbidding duplicate names, bad kebab-case, and alias collisions.
  var seenNames, seenAbbrs = initHashSet[string]()
  var seenLookup = initTable[string, string]()
  for m in metas:
    doAssert m.name.len > 0 and m.desc.len > 0, "knob requires name and desc: " & m.name
    doAssert isValidKebab(m.name), "must be kebab-case: " & m.name
    doAssert m.name notin seenNames, "duplicate knob name: " & m.name
    seenNames.incl(m.name)
    if m.alias.len > 0:
      doAssert '=' notin m.alias and ':' notin m.alias and not hasControlOrSpace(
        m.alias
      ), "invalid alias '" & m.alias & "' on '" & m.name & "'"
    for k in [m.name, m.alias.toLowerAscii(), normalizeAliasKebab(m.alias)]:
      if k.len > 0:
        doAssert not seenLookup.hasKey(k) or seenLookup.getOrDefault(k) == m.name,
          "knob key/alias '" & k & "' for '" & m.name & "' collides with '" &
            seenLookup.getOrDefault(k) & "'"
        seenLookup[k] = m.name
    if m.abbr.len > 0:
      # POSIX short options are single ASCII alphanumerics (`-p` vs `-P`).
      doAssert m.abbr.len == 1 and m.abbr[0] in {'a' .. 'z', 'A' .. 'Z', '0' .. '9'} and
        m.abbr notin seenAbbrs,
        "invalid or duplicate short option '-" & m.abbr & "' on '" & m.name & "'"
      seenAbbrs.incl(m.abbr)
  for m in metas:
    if m.abbr.len > 0:
      let lowAbbr = m.abbr.toLowerAscii()
      doAssert not seenLookup.hasKey(lowAbbr) or
        seenLookup.getOrDefault(lowAbbr) == m.name,
        "short option '-" & m.abbr & "' on '" & m.name &
          "' collides with a knob name or alias"
    if m.parent.len > 0:
      doAssert m.parent != m.name and m.parent in seenNames,
        "invalid parent '" & m.parent & "' for '" & m.name & "'"

{.pop.}
