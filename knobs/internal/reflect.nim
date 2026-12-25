## Pure Layer 1 pragma reflection for `{.knob.}`, `{.knobGroup.}`, `{.knobOptGroup.}`.
## Zero `std/os`, zero `std/net`, zero wire codecs, zero CLI-reserved name assumptions.

{.push raises: [].}

import std/[macros, math, sets, strutils, tables, typetraits], results
import ./[parsers, types]

template nextGroupPrefix*(fval: typed, prefix: static string): string =
  const gp = fval.getCustomPragmaVal(knobGroup)
  when gp.len > 0 and prefix.len > 0:
    prefix & "-" & gp
  elif gp.len > 0:
    gp
  else:
    prefix

template nextOptGroupPrefix*(optPrefix: static string, prefix: static string): string =
  when optPrefix.len > 0 and prefix.len > 0:
    prefix & "-" & optPrefix
  elif optPrefix.len > 0:
    optPrefix
  else:
    prefix

func hasEmptySentinel[U](): bool =
  when U is Secret:
    hasEmptySentinel[typeof(default(U).reveal())]()
  elif U is string or U is Opt or U is seq:
    true
  elif U is distinct:
    when compiles(distinctBase(default(U))):
      hasEmptySentinel[typeof(distinctBase(default(U)))]()
    else:
      false
  else:
    false

func isTypedRequiredEmpty[U](v: U): bool =
  when U is Secret:
    isTypedRequiredEmpty(v.reveal())
  elif U is bool:
    false
  elif U is string:
    v.strip().len == 0
  elif U is Opt:
    v.isNone() or isTypedRequiredEmpty(v.get())
  elif U is seq:
    for elem in v:
      if not isTypedRequiredEmpty(elem):
        return false
    true
  elif U is distinct:
    when compiles(distinctBase(v)):
      isTypedRequiredEmpty(distinctBase(v))
    else:
      optionDefaultStr(v).strip().len == 0
  else:
    false

func isBoolKnobType[U](): bool =
  when U is Secret:
    isBoolKnobType[typeof(default(U).reveal())]()
  elif U is Opt:
    isBoolKnobType[typeof(default(U).get())]()
  elif U is bool:
    true
  else:
    false

func isSecretKnobType[U](): bool =
  when U is Secret:
    true
  elif U is Opt:
    isSecretKnobType[typeof(default(U).get())]()
  elif U is seq:
    isSecretKnobType[typeof(default(U)[0])]()
  else:
    false

func isTypedDefaultActive[U](v: U): bool =
  when U is Secret:
    isTypedDefaultActive(v.reveal())
  elif U is bool:
    v
  elif U is Opt:
    when isBoolKnobType[U]():
      v.isSome() and isTypedDefaultActive(v.get())
    else:
      v.isSome() and not isTypedRequiredEmpty(v.get())
  elif U is string:
    v.strip().len > 0
  elif U is seq:
    not isTypedRequiredEmpty(v)
  elif U is distinct:
    when compiles(distinctBase(v)):
      isTypedDefaultActive(distinctBase(v))
    else:
      false
  else:
    false

func isTypeOptIrrevocable[U](): bool =
  when U is Secret:
    isTypeOptIrrevocable[typeof(default(U).reveal())]()
  elif U is Opt:
    when isBoolKnobType[U]():
      false
    else:
      not hasEmptySentinel[typeof(default(U).get())]()
  else:
    false

func isTypedDefaultIrrevocable[U](v: U): bool =
  when U is Secret:
    isTypedDefaultIrrevocable(v.reveal())
  elif U is Opt:
    when isBoolKnobType[U]():
      false
    else:
      v.isSome() and isTypeOptIrrevocable[U]() and not isTypedRequiredEmpty(v.get())
  else:
    false

func isTypedNonBoolActive[U](v: U, hasProv: bool): bool =
  when U is Secret:
    isTypedNonBoolActive(v.reveal(), hasProv)
  elif U is bool:
    v
  elif U is string:
    v.strip().len > 0
  elif U is Opt:
    when isBoolKnobType[U]():
      v.isSome() and isTypedDefaultActive(v.get())
    else:
      v.isSome() and not isTypedRequiredEmpty(v.get())
  elif U is seq:
    not isTypedRequiredEmpty(v)
  elif U is distinct:
    when compiles(distinctBase(v)):
      isTypedNonBoolActive(distinctBase(v), hasProv)
    else:
      hasProv and optionDefaultStr(v).strip().len > 0
  else:
    hasProv

func isSeqKnobType[U](): bool =
  when U is Secret:
    isSeqKnobType[typeof(default(U).reveal())]()
  elif U is seq:
    true
  else:
    false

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
    if cur.kind == nnkSym:
      cur = cur.getTypeImpl()
    elif cur.kind == nnkBracketExpr:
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
  result = quote do:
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
  mixin `==`, `$`
  when U is Secret:
    fieldsDiffer(a.reveal(), b.reveal())
  elif U is SomeFloat:
    if classify(a) == fcNan and classify(b) == fcNan:
      false
    else:
      a != b
  elif U is Opt:
    if a.isSome() != b.isSome():
      true
    elif a.isSome():
      fieldsDiffer(a.get(), b.get())
    else:
      false
  elif U is seq:
    if a.len != b.len:
      true
    else:
      for i in 0 ..< a.len:
        if fieldsDiffer(a[i], b[i]):
          return true
      false
  elif U is array:
    for i in low(a) .. high(a):
      if fieldsDiffer(a[i], b[i]):
        return true
    false
  elif U is distinct:
    when compiles(distinctBase(a)) and (typeof(distinctBase(a)) is SomeFloat):
      fieldsDiffer(distinctBase(a), distinctBase(b))
    elif compiles(a != b):
      a != b
    elif compiles(distinctBase(a)):
      fieldsDiffer(distinctBase(a), distinctBase(b))
    else:
      when compiles($a):
        optionDefaultStr(a) != optionDefaultStr(b)
      else:
        true
  elif compiles(a != b):
    a != b
  elif (U is object or U is tuple) and
      compiles((block: (for _, fa, fb in fieldPairs(a, b): discard))):
    var anyDiff = false
    for _, fa, fb in fieldPairs(a, b):
      if fieldsDiffer(fa, fb):
        anyDiff = true
        break
    anyDiff
  elif U is object and compiles(objectFieldsDiffer(a, b)):
    objectFieldsDiffer(a, b)
  else:
    when compiles($a):
      optionDefaultStr(a) != optionDefaultStr(b)
    else:
      true

func schemaMetas*[T](
    obj: T, prefix: static string = "", parentGate: static string = ""
): seq[KnobMeta] =
  ## Collects `KnobMeta` for `{.knob.}`, `{.knobGroup.}`, and `{.knobOptGroup.}`.
  for fname, fval in fieldPairs(obj):
    when fval.hasCustomPragma(knobGroup):
      const nextPfx = nextGroupPrefix(fval, prefix)
      result.add(schemaMetas(fval, nextPfx, parentGate))
    elif fval.hasCustomPragma(knobOptGroup):
      const og = fval.getCustomPragmaVal(knobOptGroup)
      const toggleName = optNameFor(prefix, fname, og.toggle)
      const nextPfx = nextOptGroupPrefix(og.prefix, prefix)
      result.add(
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
      let innerVal = if fval.isSome(): fval.get() else: default(Inner)
      result.add(schemaMetas(innerVal, nextPfx, toggleName))
    elif fval.hasCustomPragma(knob):
      const info = fval.getCustomPragmaVal(knob)
      const isBoolField = isBoolKnobType[typeof(fval)]()
      result.add(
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
          required: info.required,
          hidden: info.hidden,
          defaultActive: isTypedDefaultActive(fval),
          defaultIrrevocable: isTypedDefaultIrrevocable(fval),
          optIrrevocable: isTypeOptIrrevocable[typeof(fval)](),
        )
      )

# --- Unified single-pass read-only field dispatch template --------------------

template dispatchKnobRead(
    obj: typed,
    targetKey: string,
    curPrefix: static string,
    selfCall, onToggle, onClosedOpt, onLeaf: untyped,
) =
  for fname, fval in fieldPairs(obj):
    when fval.hasCustomPragma(knobGroup):
      const nextPfx = nextGroupPrefix(fval, curPrefix)
      selfCall(fval, nextPfx)
    elif fval.hasCustomPragma(knobOptGroup):
      const og = fval.getCustomPragmaVal(knobOptGroup)
      const toggleName = optNameFor(curPrefix, fname, og.toggle)
      const nextPfx = nextOptGroupPrefix(og.prefix, curPrefix)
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

func readKnobStr*[T](
    obj: T, canonicalKey: string, prefix: static string = ""
): Opt[string] =
  template step(sub: typed, pfx: static string) =
    let r = readKnobStr(sub, canonicalKey, pfx)
    if r.isSome():
      return r
  template onTog(fv: typed) =
    return Opt.some(if fv.isSome(): "true" else: "false")
  template onClosed(Inner: typedesc, pfx: static string) =
    step(default(Inner), pfx)
  template onLeaf(fv: typed, name: string) =
    return Opt.some(optionDefaultStr(fv))
  dispatchKnobRead(obj, canonicalKey, prefix, step, onTog, onClosed, onLeaf)
  return Opt.none(string)

func isDisabledOptGroupChild*[T](
    obj: T, canonicalKey: string, prefix: static string = ""
): bool =
  template step(sub: typed, pfx: static string) =
    if isDisabledOptGroupChild(sub, canonicalKey, pfx):
      return true
  template onTog(fv: typed) =
    return false
  template onClosed(Inner: typedesc, pfx: static string) =
    if readKnobStr(default(Inner), canonicalKey, pfx).isSome():
      return true
  template onLeaf(fv: typed, name: string) =
    return false
  dispatchKnobRead(obj, canonicalKey, prefix, step, onTog, onClosed, onLeaf)
  return false

func readTypedBool[U](v: U): Opt[bool] =
  when U is bool:
    Opt.some(v)
  elif U is Secret:
    readTypedBool(v.reveal())
  elif U is Opt:
    if v.isSome():
      readTypedBool(v.get())
    else:
      when isBoolKnobType[U]():
        Opt.some(false)
      else:
        Opt.none(bool)
  else:
    Opt.none(bool)

func isTypedParsedFalse[U](v: U): bool =
  when U is bool:
    not v
  elif U is Secret:
    isTypedParsedFalse(v.reveal())
  elif U is Opt:
    v.isSome() and isTypedParsedFalse(v.get())
  else:
    false

func setTypedBool[U](v: var U, value: bool): bool =
  when U is bool:
    v = value
    true
  elif U is Secret:
    var inner = v.reveal()
    if setTypedBool(inner, value):
      v = secret(inner)
      true
    else:
      false
  elif U is Opt:
    type Inner = typeof(default(U).get())
    var inner = if v.isSome(): v.get() else: default(Inner)
    if setTypedBool(inner, value):
      v = Opt.some(inner)
      true
    else:
      false
  else:
    false

func readBoolKnob*[T](
    obj: T, canonicalKey: string, prefix: static string = ""
): Opt[bool] =
  template step(sub: typed, pfx: static string) =
    let r = readBoolKnob(sub, canonicalKey, pfx)
    if r.isSome():
      return r
  template onTog(fv: typed) =
    return Opt.some(fv.isSome())
  template onClosed(Inner: typedesc, pfx: static string) =
    if readBoolKnob(default(Inner), canonicalKey, pfx).isSome():
      return Opt.some(false)
  template onLeaf(fv: typed, name: string) =
    let r = readTypedBool(fv)
    if r.isSome():
      return r
  dispatchKnobRead(obj, canonicalKey, prefix, step, onTog, onClosed, onLeaf)
  return Opt.none(bool)

func isSecretKnob*[T](
    obj: T, canonicalKey: string, prefix: static string = ""
): bool =
  template step(sub: typed, pfx: static string) =
    if isSecretKnob(sub, canonicalKey, pfx):
      return true
  template onTog(fv: typed) =
    return false
  template onClosed(Inner: typedesc, pfx: static string) =
    if isSecretKnob(default(Inner), canonicalKey, pfx):
      return true
  template onLeaf(fv: typed, name: string) =
    return isSecretKnobType[typeof(fv)]()
  dispatchKnobRead(obj, canonicalKey, prefix, step, onTog, onClosed, onLeaf)
  return false

func knobHasEmptySentinelOpt[T](
    obj: T, canonicalKey: string, prefix: static string = ""
): Opt[bool] =
  template step(sub: typed, pfx: static string) =
    let r = knobHasEmptySentinelOpt(sub, canonicalKey, pfx)
    if r.isSome():
      return r
  template onTog(fv: typed) =
    return Opt.some(false)
  template onClosed(Inner: typedesc, pfx: static string) =
    step(default(Inner), pfx)
  template onLeaf(fv: typed, name: string) =
    return Opt.some(hasEmptySentinel[typeof(fv)]())
  dispatchKnobRead(obj, canonicalKey, prefix, step, onTog, onClosed, onLeaf)
  return Opt.none(bool)

func knobHasEmptySentinel*[T](
    obj: T, canonicalKey: string, prefix: static string = ""
): bool =
  knobHasEmptySentinelOpt(obj, canonicalKey, prefix).get(false)

func isFieldRequiredEmptyOpt[T](
    obj: T, canonicalKey: string, prefix: static string = ""
): Opt[bool] =
  template step(sub: typed, pfx: static string) =
    let r = isFieldRequiredEmptyOpt(sub, canonicalKey, pfx)
    if r.isSome():
      return r
  template onTog(fv: typed) =
    return Opt.some(false)
  template onClosed(Inner: typedesc, pfx: static string) =
    if knobHasEmptySentinelOpt(default(Inner), canonicalKey, pfx).isSome():
      return Opt.some(true)
  template onLeaf(fv: typed, name: string) =
    return Opt.some(isTypedRequiredEmpty(fv))
  dispatchKnobRead(obj, canonicalKey, prefix, step, onTog, onClosed, onLeaf)
  return Opt.none(bool)

func isFieldRequiredEmpty*[T](
    obj: T, canonicalKey: string, prefix: static string = ""
): bool =
  isFieldRequiredEmptyOpt(obj, canonicalKey, prefix).get(false)

func isNonBoolKnobActiveOpt[T](
    obj: T, prov: KnobProvenance, canonicalKey: string, prefix: static string = ""
): Opt[bool] =
  template step(sub: typed, pfx: static string) =
    let r = isNonBoolKnobActiveOpt(sub, prov, canonicalKey, pfx)
    if r.isSome():
      return r
  template onTog(fv: typed) =
    return Opt.some(fv.isSome())
  template onClosed(Inner: typedesc, pfx: static string) =
    if knobHasEmptySentinelOpt(default(Inner), canonicalKey, pfx).isSome():
      return Opt.some(false)
  template onLeaf(fv: typed, name: string) =
    return Opt.some(isTypedNonBoolActive(fv, prov.hasKey(name)))
  dispatchKnobRead(obj, canonicalKey, prefix, step, onTog, onClosed, onLeaf)
  return Opt.none(bool)

func isNonBoolKnobActive*[T](
    obj: T, prov: KnobProvenance, canonicalKey: string, prefix: static string = ""
): bool =
  isNonBoolKnobActiveOpt(obj, prov, canonicalKey, prefix).get(false)

proc validateKnobVal*[T](
    obj: T,
    canonicalKey: string,
    val: KnobVal,
    displayKey = "",
    prefix: static string = "",
): Result[bool, string] =
  let shown = if displayKey.len > 0: displayKey else: canonicalKey
  template step(sub: typed, pfx: static string) =
    if ?validateKnobVal(sub, canonicalKey, val, shown, pfx):
      return ok(true)
  template onTog(fv: typed) =
    var enabled = false
    ?assignField(enabled, shown, val)
    return ok(true)
  template onClosed(Inner: typedesc, pfx: static string) =
    step(default(Inner), pfx)
  template onLeaf(fv: typed, name: string) =
    var tmp: typeof(fv)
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
  KnobProbeResult(
    found: true,
    differs: d,
    parsedFalse: not ovB,
    curStr: (if d: (if curB: "true" else: "false") else: ""),
    valStr: (if d: (if ovB: "true" else: "false") else: ""),
  )

func makeTypedProbe[U](curTyped, ovTyped: U): KnobProbeResult =
  let d = fieldsDiffer(curTyped, ovTyped)
  KnobProbeResult(
    found: true,
    differs: d,
    parsedFalse: isTypedParsedFalse(ovTyped),
    curStr: (if d: optionDefaultStr(curTyped) else: ""),
    valStr: (if d: optionDefaultStr(ovTyped) else: ""),
  )

proc compareTwoKnobVals*[T](
    obj: T,
    canonicalKey: string,
    curVal, ovVal: KnobVal,
    displayKey = "",
    prefix: static string = "",
): Result[KnobProbeResult, string] =
  let shown = if displayKey.len > 0: displayKey else: canonicalKey
  template step(sub: typed, pfx: static string) =
    let r = ?compareTwoKnobVals(sub, canonicalKey, curVal, ovVal, shown, pfx)
    if r.found:
      return ok(r)
  template onTog(fv: typed) =
    var curB, ovB = false
    ?assignField(curB, canonicalKey, curVal)
    ?assignField(ovB, shown, ovVal)
    return ok(makeBoolProbe(curB, ovB))
  template onClosed(Inner: typedesc, pfx: static string) =
    step(default(Inner), pfx)
  template onLeaf(fv: typed, name: string) =
    var curTyped, ovTyped: typeof(fv)
    ?assignField(curTyped, canonicalKey, curVal)
    ?assignField(ovTyped, shown, ovVal)
    return ok(makeTypedProbe(curTyped, ovTyped))
  dispatchKnobRead(obj, canonicalKey, prefix, step, onTog, onClosed, onLeaf)
  return ok(KnobProbeResult(found: false))

func readOptGroupField[T, Inner](s: T, targetField: static string): Opt[Inner] =
  for sf, sv in fieldPairs(s):
    when sf == targetField and sv is Opt[Inner]:
      return sv
  return Opt.none(Inner)

func readGroupField[T, Sub](s: T, targetField: static string): Sub =
  for sf, sv in fieldPairs(s):
    when sf == targetField and sv is Sub:
      return sv
  return default(Sub)

proc probeLiveKnobVal*[T](
    obj, baseObj, schemaBase: T,
    hasSchemaBase: bool,
    canonicalKey: string,
    ovVal: KnobVal,
    hasCurOverride: bool,
    curOverrideVal: KnobVal,
    displayKey = "",
    prefix: static string = "",
): Result[KnobProbeResult, string] =
  let shown = if displayKey.len > 0: displayKey else: canonicalKey
  for fname, fval, bval in fieldPairs(obj, baseObj):
    when fval.hasCustomPragma(knobGroup):
      const nextPfx = nextGroupPrefix(fval, prefix)
      let res = ?probeLiveKnobVal(
        fval,
        bval,
        readGroupField[T, typeof(fval)](schemaBase, fname),
        hasSchemaBase,
        canonicalKey,
        ovVal,
        hasCurOverride,
        curOverrideVal,
        shown,
        nextPfx,
      )
      if res.found:
        return ok(res)
    elif fval.hasCustomPragma(knobOptGroup):
      const og = fval.getCustomPragmaVal(knobOptGroup)
      const toggleName = optNameFor(prefix, fname, og.toggle)
      const nextPfx = nextOptGroupPrefix(og.prefix, prefix)
      if canonicalKey == toggleName:
        var curEnabled = fval.isSome()
        var tmpCur = false
        if hasCurOverride and assignField(tmpCur, canonicalKey, curOverrideVal).isOk():
          curEnabled = tmpCur
        var ovEnabled = false
        ?assignField(ovEnabled, shown, ovVal)
        return ok(makeBoolProbe(curEnabled, ovEnabled))
      type Inner = typeof(fval.get())
      let sOpt =
        if hasSchemaBase: readOptGroupField[T, Inner](schemaBase, fname)
        else: Opt.none(Inner)
      let curInner =
        if fval.isSome(): fval.get()
        elif bval.isSome(): bval.get()
        elif sOpt.isSome(): sOpt.get()
        else: default(Inner)
      let res = ?probeLiveKnobVal(
        curInner,
        (if bval.isSome(): bval.get() else: default(Inner)),
        (if sOpt.isSome(): sOpt.get() else: default(Inner)),
        hasSchemaBase,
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
        var ovTyped: typeof(fval)
        ?assignField(ovTyped, shown, ovVal)
        var curTyped: typeof(fval)
        if hasCurOverride and assignField(curTyped, canonicalKey, curOverrideVal).isOk():
          return ok(makeTypedProbe(curTyped, ovTyped))
        return ok(makeTypedProbe(fval, ovTyped))
  return ok(KnobProbeResult(found: false))

# --- Mutating walkers, invariants, diff, formatting, and schema uniqueness ----

proc applySchemaKnob*[T](
    obj: var T,
    canonicalKey: string,
    val: KnobVal,
    displayKey = "",
    prefix: static string = "",
): Result[bool, string] =
  let shown = if displayKey.len > 0: displayKey else: canonicalKey
  for fname, fval in fieldPairs(obj):
    when fval.hasCustomPragma(knobGroup):
      const nextPfx = nextGroupPrefix(fval, prefix)
      if ?applySchemaKnob(fval, canonicalKey, val, shown, nextPfx):
        return ok(true)
    elif fval.hasCustomPragma(knobOptGroup):
      const og = fval.getCustomPragmaVal(knobOptGroup)
      const toggleName = optNameFor(prefix, fname, og.toggle)
      const nextPfx = nextOptGroupPrefix(og.prefix, prefix)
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

func setBoolKnob*[T](
    obj: var T, canonicalKey: string, value: bool, prefix: static string = ""
): bool =
  for fname, fval in fieldPairs(obj):
    when fval.hasCustomPragma(knobGroup):
      const nextPfx = nextGroupPrefix(fval, prefix)
      if setBoolKnob(fval, canonicalKey, value, nextPfx):
        return true
    elif fval.hasCustomPragma(knobOptGroup):
      const og = fval.getCustomPragmaVal(knobOptGroup)
      const toggleName = optNameFor(prefix, fname, og.toggle)
      const nextPfx = nextOptGroupPrefix(og.prefix, prefix)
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
      elif value:
        var inner = default(Inner)
        if setBoolKnob(inner, canonicalKey, true, nextPfx):
          fval = Opt.some(inner)
          return true
    elif fval.hasCustomPragma(knob):
      const info = fval.getCustomPragmaVal(knob)
      if canonicalKey == optNameFor(prefix, fname, info.name):
        if setTypedBool(fval, value):
          return true
  return false

func seedOptGroupFromBase*[T](
    obj: var T, base: T, canonicalKey: string, prefix: static string = ""
): bool =
  for fname, fval, bval in fieldPairs(obj, base):
    when fval.hasCustomPragma(knobGroup):
      const nextPfx = nextGroupPrefix(fval, prefix)
      if seedOptGroupFromBase(fval, bval, canonicalKey, nextPfx):
        return true
    elif fval.hasCustomPragma(knobOptGroup):
      const og = fval.getCustomPragmaVal(knobOptGroup)
      const toggleName = optNameFor(prefix, fname, og.toggle)
      const nextPfx = nextOptGroupPrefix(og.prefix, prefix)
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

func hasEmptyRequired*[T](obj: T, prefix: static string = ""): bool =
  for fname, fval in fieldPairs(obj):
    when fval.hasCustomPragma(knobGroup):
      const nextPfx = nextGroupPrefix(fval, prefix)
      if hasEmptyRequired(fval, nextPfx):
        return true
    elif fval.hasCustomPragma(knobOptGroup):
      const nextPfx = nextOptGroupPrefix(fval.getCustomPragmaVal(knobOptGroup).prefix, prefix)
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

func diffKnobNamesImpl[T](
    a, b: T, changed: var seq[string], prefix: static string = ""
) =
  for fname, aVal, bVal in fieldPairs(a, b):
    when aVal.hasCustomPragma(knobGroup):
      const nextPfx = nextGroupPrefix(aVal, prefix)
      diffKnobNamesImpl(aVal, bVal, changed, nextPfx)
    elif aVal.hasCustomPragma(knobOptGroup):
      const og = aVal.getCustomPragmaVal(knobOptGroup)
      const toggleName = optNameFor(prefix, fname, og.toggle)
      const nextPfx = nextOptGroupPrefix(og.prefix, prefix)
      type Inner = typeof(aVal.get())
      if aVal.isSome() != bVal.isSome():
        if toggleName notin changed:
          changed.add(toggleName)
        let activeVal = if aVal.isSome(): aVal.get() else: bVal.get()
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
  diffKnobNamesImpl(a, b, result)

func formatKnobs*[T](obj: T, prefix: static string = ""): string =
  ## Formats knobs for logging (`Secret[T]` fields self-redact via `$`).
  var parts: seq[string]
  for fname, fval in fieldPairs(obj):
    when fval.hasCustomPragma(knobGroup):
      const nextPfx = nextGroupPrefix(fval, prefix)
      let sub = formatKnobs(fval, nextPfx)
      if sub.len > 0:
        parts.add(sub)
    elif fval.hasCustomPragma(knobOptGroup):
      const og = fval.getCustomPragmaVal(knobOptGroup)
      const toggleName = optNameFor(prefix, fname, og.toggle)
      const nextPfx = nextOptGroupPrefix(og.prefix, prefix)
      parts.add(toggleName & "=" & (if fval.isSome(): "true" else: "false"))
      if fval.isSome():
        let sub = formatKnobs(fval.get(), nextPfx)
        if sub.len > 0:
          parts.add(sub)
    elif fval.hasCustomPragma(knob):
      const info = fval.getCustomPragmaVal(knob)
      parts.add(optNameFor(prefix, fname, info.name) & "=" & optionDefaultStr(fval))
  return parts.join(", ")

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

func assertSchemaUnique*(metas: openArray[KnobMeta]) =
  ## Compile-time check forbidding duplicate names, bad kebab-case, and alias collisions.
  var seenNames, seenAbbrs = initHashSet[string]()
  var seenLookup = initTable[string, string]()
  for m in metas:
    doAssert m.name.len > 0 and m.desc.len > 0, "knob requires name and desc: " & m.name
    doAssert isValidKebab(m.name), "must be kebab-case: " & m.name
    doAssert m.name notin seenNames, "duplicate knob name: " & m.name
    seenNames.incl(m.name)
    if m.alias.len > 0:
      doAssert '=' notin m.alias and ':' notin m.alias and m.alias.strip() == m.alias and
        ' ' notin m.alias and '\t' notin m.alias,
        "invalid alias '" & m.alias & "' on '" & m.name & "'"
    for k in [m.name, m.alias.toLowerAscii(), normalizeAliasKebab(m.alias)]:
      if k.len > 0:
        doAssert not seenLookup.hasKey(k) or seenLookup.getOrDefault(k) == m.name,
          "knob key/alias '" & k & "' for '" & m.name & "' collides with '" &
            seenLookup.getOrDefault(k) & "'"
        seenLookup[k] = m.name
    if m.abbr.len > 0:
      let lowAbbr = m.abbr.toLowerAscii()
      doAssert lowAbbr notin seenAbbrs and '=' notin m.abbr and ':' notin m.abbr and
        '-' notin m.abbr and m.abbr.strip() == m.abbr and ' ' notin m.abbr and
        '\t' notin m.abbr,
        "invalid or duplicate short option '-" & m.abbr & "' on '" & m.name & "'"
      seenAbbrs.incl(lowAbbr)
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
