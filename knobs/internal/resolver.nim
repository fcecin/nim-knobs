## Pure Layer 1 hierarchical authority, law, and constraint resolver.
## Zero `std/os`, zero `std/net`, zero wire codecs, zero CLI flag formatting.
## Every authority runs through the single unified `resolveSession` engine.

{.push raises: [].}

import std/[algorithm, sets, strutils, tables]

import results

import ./[gates, parsers, reflect, types]

type
  WireKeyMap = object
    renames: Table[string, string]
    camel: bool

  KnobSessionCore[T] = object
    data: T
    prov: KnobProvenance
    notic: seq[KnobNotice]
    baseState: T
    baseMetas: seq[KnobMeta]
    gateParentMap: Table[string, string]
    baseNotices: seq[KnobNotice]
    surfaceDefaults: seq[OverlayEntry]
    baseRequiredMsgs: Table[string, string]
    baseForbiddenKeys: seq[string]
    canonicalToWire: Table[string, string]
    jsonCamelKeys: bool
    diagCamelKeys: bool
    invariant: KnobInvariant[T]
    appliedOverlays: seq[KnobOverlay]
    deferredChildren: Table[string, SourcedVal]
    sources: Table[string, string]
    hasMissingRequired: bool

  SessionResolveFn[T] = proc(
    panel: CompiledPanel,
    core: var KnobSessionCore[T],
    candidateOverlays: seq[KnobOverlay],
    invariant: KnobInvariant[T],
    validate: bool,
    checkRequired: bool,
    isInit: bool,
    runInvariants: bool,
  ): Result[void, string] {.nimcall, gcsafe, raises: [].}

  SessionFormatFn[T] =
    proc(obj: T): string {.nimcall, noSideEffect, gcsafe, raises: [].}

  SessionReadStrFn[T] =
    proc(obj: T, key: string): Opt[string] {.nimcall, noSideEffect, gcsafe, raises: [].}

  SessionWireFieldsFn[T] = proc(obj: T, fields: var seq[WireField]) {.
    nimcall, noSideEffect, gcsafe, raises: []
  .}

  KnobSession*[T] = object
    ## Encapsulated Layer 1 state; mutate via `apply`, `retract`, or `updatePriv`.
    initialized: bool
    panel: CompiledPanel
    resolveFn: SessionResolveFn[T]
    fmtStateFn: SessionFormatFn[T]
    readStrFn: SessionReadStrFn[T]
    wireFieldsFn: SessionWireFieldsFn[T]
    core: KnobSessionCore[T]

func rank*(p: static CompiledPanel, name: static string): KnobRank =
  ## Compile-time-verified lookup of a rank declared in `p.precedence`.
  static:
    let target = KnobRank(name)
    doAssert hasRank(p.precedence, target),
      "rank '" & name & "' is not declared in panel precedence"
  return KnobRank(name)

func rankIndex*(precedence: openArray[KnobRank], rank: KnobRank): int =
  ## Lower index means higher precedence; returns `high(int)` if absent.
  for i, r in precedence:
    if r == rank:
      return i
  return high(int)

func outranks*(precedence: openArray[KnobRank], a, b: KnobRank): bool =
  ## True when rank `a` has strictly higher precedence than rank `b`.
  return rankIndex(precedence, a) < rankIndex(precedence, b)

# --- Overlay diff helper ------------------------------------------------------

proc diffOverlay*[T](rank: KnobRank, cur, base: T, name = ""): KnobOverlay =
  ## Builds a `KnobOverlay` at `rank` containing every knob in `cur` differing from `base`.
  var entries: seq[OverlayEntry]
  diffOverlayEntries(cur, base, entries)
  return KnobOverlay(rank: rank, name: name, entries: entries)

func expectOrAssert*(r: Result[void, string], prefix = "") =
  if r.isErr():
    if prefix.len > 0:
      raiseAssert(prefix & r.error())
    raiseAssert(r.error())

func expectOrAssert*[T](r: Result[T, string], prefix = ""): T =
  return r.valueOr:
    if prefix.len > 0:
      raiseAssert(prefix & error)
    raiseAssert(error)

# --- Encapsulated `KnobSession[T]` read-only accessors & inspection -----------

func maskKnobVal(rawVal: KnobVal): KnobVal =
  var masked = newSeqOfCap[KnobScalar](rawVal.items.len)
  for item in rawVal.items:
    masked.add(
      KnobScalar(kind: item.kind, raw: (if item.raw.len > 0: "<redacted>" else: ""))
    )
  return KnobVal(isSeq: rawVal.isSeq, items: masked)

func effectiveMetasWithProv[T](
    obj: T, baseMetas: openArray[KnobMeta], prov: KnobProvenance
): seq[KnobMeta] =
  var metas =
    if baseMetas.len > 0:
      @baseMetas
    else:
      schemaMetas(obj)
  if baseMetas.len > 0 and prov.len > 0:
    var seen = initHashSet[string]()
    for m in metas:
      seen.incl(m.name)
    for m in schemaMetas(obj):
      if m.name notin seen and prov.hasKey(m.name):
        seen.incl(m.name)
        metas.add(m)
  return metas

func dispKey(keyMap: WireKeyMap, key: string): string =
  let base =
    if keyMap.renames.len == 0:
      key
    else:
      keyMap.renames.getOrDefault(key, key)
  if keyMap.camel:
    return kebabToCamel(base)
  return base

func sessionJsonCamelKeys*[T](s: KnobSession[T]): bool =
  return s.core.jsonCamelKeys

func sessionGateParentMap*[T](s: KnobSession[T]): lent Table[string, string] =
  return s.core.gateParentMap

func sessionHasMissingRequired*[T](s: KnobSession[T]): bool =
  return s.core.hasMissingRequired

func state*[T](s: KnobSession[T]): lent T =
  return s.core.data

func provenance*[T](s: KnobSession[T]): lent KnobProvenance =
  return s.core.prov

func notices*[T](s: KnobSession[T]): lent seq[KnobNotice] =
  return s.core.notic

func overlays*[T](s: KnobSession[T]): seq[KnobOverlay] =
  ## Returns applied overlays with `Secret[T]` entry payloads redacted.
  var masked = newSeqOfCap[KnobOverlay](s.core.appliedOverlays.len)
  for ov in s.core.appliedOverlays:
    var maskedEntries = newSeqOfCap[OverlayEntry](ov.entries.len)
    for e in ov.entries:
      if isSecretKnob(s.core.data, e.key):
        var me = e
        me.val = maskKnobVal(e.val)
        maskedEntries.add(me)
      else:
        maskedEntries.add(e)
    masked.add(KnobOverlay(rank: ov.rank, name: ov.name, entries: maskedEntries))
  return masked

func deferredVal*[T](s: KnobSession[T], key: string): Opt[KnobVal] =
  if not s.core.deferredChildren.hasKey(key):
    return Opt.none(KnobVal)
  let rawVal = s.core.deferredChildren.getOrDefault(key).val
  if not isSecretKnob(s.core.data, key):
    return Opt.some(rawVal)
  return Opt.some(maskKnobVal(rawVal))

func source*[T](s: KnobSession[T], key: string): string =
  if s.core.sources.hasKey(key):
    return s.core.sources.getOrDefault(key)
  if s.core.prov.hasKey(key):
    return string(s.core.prov.getOrDefault(key))
  return "default"

func formatSessionState*[T](s: KnobSession[T]): string =
  if not s.fmtStateFn.isNil():
    return s.fmtStateFn(s.core.data)
  return formatKnobs(s.core.data)

func collectSessionWireFields*[T](s: KnobSession[T]): seq[WireField] =
  var rawFields: seq[WireField]
  if not s.wireFieldsFn.isNil():
    s.wireFieldsFn(s.core.data, rawFields)
  else:
    collectWireFields(s.core.data, rawFields)
  if s.core.baseMetas.len == 0 and s.core.canonicalToWire.len == 0:
    return rawFields
  var allowed = initHashSet[string]()
  for m in s.core.baseMetas:
    allowed.incl(m.name)
  let wireMap = WireKeyMap(renames: s.core.canonicalToWire, camel: false)
  var filtered = newSeqOfCap[WireField](rawFields.len)
  for f in rawFields:
    if s.core.baseMetas.len > 0 and f.key notin allowed:
      continue
    var nf = f
    nf.key = dispKey(wireMap, f.key)
    filtered.add(nf)
  return filtered

func `$`*[T](s: KnobSession[T]): string =
  return "KnobSession(state: " & formatSessionState(s) & ")"

func explain*[T](s: KnobSession[T]): string =
  ## Renders every knob's effective value (`Secret[T]` self-redacts) and winning source.
  let metas = effectiveMetasWithProv(s.core.data, s.core.baseMetas, s.core.prov)
  let keyMap = WireKeyMap(renames: s.core.canonicalToWire, camel: s.core.diagCamelKeys)
  var lines = newSeqOfCap[string](metas.len)
  for m in metas:
    let valStr =
      if not s.readStrFn.isNil():
        s.readStrFn(s.core.data, m.name).get("")
      else:
        readKnobStr(s.core.data, m.name).get("")
    let label = dispKey(keyMap, m.name)
    var line = label & "=" & valStr & " [" & s.source(m.name) & "]"
    if s.core.deferredChildren.hasKey(m.name):
      line.add(" (deferred: gate off)")
    lines.add(line)
  return lines.join("\n")

proc updatePriv*[T](
    s: var KnobSession[T], fn: proc(st: var T) {.gcsafe, raises: [].}
): Result[void, string] =
  ## Transactionally updates `priv` fields and re-validates invariants before commit.
  if not s.initialized:
    return err("uninitialized KnobSession: construct via initSession")
  var tmp = s.core.data
  fn(tmp)
  var cand = s.core.data
  copyPrivFields(cand, tmp)
  if not s.core.hasMissingRequired or runKnobInvariants(s.core.data).isOk():
    ?runKnobInvariants(cand)
  if not s.core.invariant.isNil():
    ?s.core.invariant(cand)
  s.core.data = cand
  return ok()

# --- Internal gate & law helpers ----------------------------------------------

func formatEntrySource(ov: KnobOverlay, entry: OverlayEntry): string =
  if entry.source.len > 0:
    return $ov.rank & " (" & entry.source & ")"
  if ov.name.len > 0:
    return $ov.rank & " (" & ov.name & ")"
  return $ov.rank

func isGateChainOn*[T](state: T, parentOf: Table[string, string], key: string): bool =
  for anc in gateAncestors(parentOf, key):
    if not readBoolKnob(state, anc).get(true):
      return false
  return true

func isGateChainReady[T](
    state: T,
    parentOf: Table[string, string],
    deferred: Table[string, SourcedVal],
    key: string,
): bool =
  if deferred.hasKey(key):
    return false
  for anc in gateAncestors(parentOf, key):
    if deferred.hasKey(anc) or not readBoolKnob(state, anc).get(true):
      return false
  return true

func disabledGateAncestor[T](
    obj: T, parentOf: Table[string, string], key: string
): string =
  for anc in gateAncestors(parentOf, key):
    if not readBoolKnob(obj, anc).get(true):
      return anc
  return ""

func isExplicitlyFalse[T](
    obj: T, prov: KnobProvenance, deferred: Table[string, SourcedVal], key: string
): bool =
  if not prov.hasKey(key):
    return false
  if deferred.hasKey(key):
    let sv = deferred.getOrDefault(key)
    if not sv.val.isSeq and sv.val.items.len == 1:
      let bRes = parseKnobScalar(bool, sv.val.items[0])
      if bRes.isOk():
        return not bRes.get()
    return false
  if isDisabledOptGroupChild(obj, key):
    return false
  let v = readBoolKnob(obj, key)
  return v.isSome() and not v.get()

type ImpliesClosure = object
  activeSrc: HashSet[string]
  derivedRank: Table[string, KnobRank]
  derivedCause: Table[string, string]

func isDeferredExplicitTrue(deferred: Table[string, SourcedVal], key: string): bool =
  if not deferred.hasKey(key):
    return false
  let sv = deferred.getOrDefault(key)
  if sv.source.len == 0 or sv.val.isSeq or sv.val.items.len != 1:
    return false
  let bRes = parseKnobScalar(bool, sv.val.items[0])
  return bRes.isOk() and bRes.get()

func computeImpliesClosure[T](
    p: CompiledPanel,
    obj: T,
    parentOf: Table[string, string],
    origProv: KnobProvenance,
    deferred: Table[string, SourcedVal],
    impliedTurnedOn: HashSet[string],
): ImpliesClosure =
  var cl = ImpliesClosure(activeSrc: initHashSet[string]())
  var adj: Table[string, seq[string]]
  var roots: seq[string]
  var seenRoot = initHashSet[string]()
  for (srcKey, dstKey) in p.implies:
    adj.mgetOrPut(srcKey, @[]).add(dstKey)
    if srcKey notin seenRoot:
      seenRoot.incl(srcKey)
      if srcKey notin impliedTurnedOn and
          isGateChainReady(obj, parentOf, deferred, srcKey) and
          readBoolKnob(obj, srcKey).get(false):
        roots.add(srcKey)
        cl.activeSrc.incl(srcKey)

  for root in roots:
    let r = origProv.getOrDefault(root, krDefault)
    var visited = initHashSet[string]()
    var stack = @[root]
    visited.incl(root)
    while stack.len > 0:
      let u = stack.pop()
      for dstKey in adj.getOrDefault(u):
        template visitDerived(k: string) =
          if not cl.derivedRank.hasKey(k) or
              outranks(p.precedence, r, cl.derivedRank.getOrDefault(k)):
            cl.derivedRank[k] = r
            cl.derivedCause[k] = root
          cl.activeSrc.incl(k)
          if k notin visited:
            visited.incl(k)
            stack.add(k)

        visitDerived(dstKey)
        for anc in gateAncestors(parentOf, dstKey):
          # Skip ancestors of `root` so a gated child cannot escalate its own gate rank.
          if not isGateAncestor(parentOf, root, anc):
            visitDerived(anc)
  return cl

func applyImpliesStep[T](
    p: CompiledPanel,
    obj: var T,
    baseObj: T,
    parentOf: Table[string, string],
    keyMap: WireKeyMap,
    origProv: KnobProvenance,
    prov: var KnobProvenance,
    deferred: var Table[string, SourcedVal],
    impliedTurnedOn: var HashSet[string],
    sources: var Table[string, string],
    changed: var bool,
    checkConflicts: bool,
): Result[void, string] =
  changed = false
  if p.implies.len == 0:
    return ok()
  let cl = computeImpliesClosure(p, obj, parentOf, origProv, deferred, impliedTurnedOn)

  if checkConflicts:
    for (srcKey, dstKey) in p.implies:
      if srcKey notin cl.activeSrc or not cl.derivedRank.hasKey(dstKey):
        continue
      let targetRank = cl.derivedRank.getOrDefault(dstKey)
      let cause = cl.derivedCause.getOrDefault(dstKey, srcKey)
      if isExplicitlyFalse(obj, prov, deferred, dstKey):
        let dstRank = prov.getOrDefault(dstKey, krDefault)
        if not outranks(p.precedence, targetRank, dstRank):
          let dSrc = dispKey(keyMap, srcKey)
          let dDst = dispKey(keyMap, dstKey)
          return err(
            "'" & dSrc & "' implies '" & dDst & "', which conflicts with '" & dDst &
              "'=false (" & string(dstRank) & ")"
          )
      for anc in gateAncestors(parentOf, dstKey):
        if isGateAncestor(parentOf, cause, anc) or not cl.derivedRank.hasKey(anc):
          continue
        let ancEffRank = cl.derivedRank.getOrDefault(anc)
        if isExplicitlyFalse(obj, prov, deferred, anc):
          let ancRank = prov.getOrDefault(anc, krDefault)
          if not outranks(p.precedence, ancEffRank, ancRank):
            let dSrc = dispKey(keyMap, srcKey)
            let dDst = dispKey(keyMap, dstKey)
            let dAnc = dispKey(keyMap, anc)
            return err(
              "'" & dSrc & "' implies '" & dDst & "', which conflicts with '" & dAnc &
                "'=false (" & string(ancRank) & ")"
            )

  template applyImpliedKey(k: string, r: KnobRank, cause: string) =
    if not (
      isExplicitlyFalse(obj, prov, deferred, k) and
      not outranks(p.precedence, r, prov.getOrDefault(k, krDefault))
    ):
      let hadProv = prov.hasKey(k)
      if not readBoolKnob(obj, k).get(false):
        if not isDeferredExplicitTrue(deferred, k):
          impliedTurnedOn.incl(k)
        discard seedOptGroupFromBase(obj, baseObj, k)
        if not setBoolKnob(obj, k, true):
          return err(
            "implied target '" & dispKey(keyMap, k) & "' is not a writable boolean knob"
          )
        changed = true
      if not hadProv or outranks(p.precedence, r, prov.getOrDefault(k)):
        prov[k] = r
        sources[k] = string(r) & " (implied by " & dispKey(keyMap, cause) & ")"
        changed = true
      if deferred.hasKey(k) and
          (not hadProv or outranks(p.precedence, r, deferred.getOrDefault(k).rank)):
        deferred.del(k)
        changed = true

  for (srcKey, dstKey) in p.implies:
    if srcKey notin cl.activeSrc or not cl.derivedRank.hasKey(dstKey):
      continue
    let r = cl.derivedRank.getOrDefault(dstKey)
    let cause = cl.derivedCause.getOrDefault(dstKey, srcKey)
    let ancChain = gateAncestors(parentOf, dstKey)
    for idx in countdown(ancChain.len - 1, 0):
      let ak = ancChain[idx]
      if not isGateChainOn(obj, parentOf, ak):
        break
      if not cl.derivedRank.hasKey(ak):
        if not readBoolKnob(obj, ak).get(false):
          break
        continue
      let ar = cl.derivedRank.getOrDefault(ak)
      let ac = cl.derivedCause.getOrDefault(ak, cause)
      applyImpliedKey(ak, ar, ac)
      if not readBoolKnob(obj, ak).get(false):
        break
    if isGateChainOn(obj, parentOf, dstKey):
      applyImpliedKey(dstKey, r, cause)
  return ok()

proc replayReadyDeferred[T](
    panel: CompiledPanel,
    obj: var T,
    baseObj: T,
    prov: KnobProvenance,
    deferred: var Table[string, SourcedVal],
    parentOf: Table[string, string],
    keyMap: WireKeyMap,
): Result[bool, string] =
  var anyReplayed = false
  while true:
    var ready: seq[string]
    for ck in deferred.keys():
      if isGateChainOn(obj, parentOf, ck):
        ready.add(ck)
    if ready.len == 0:
      break
    ready.sort(
      func (a, b: string): int =
        return cmp(knobGateDepth(parentOf, a), knobGateDepth(parentOf, b))
    )
    var progressed = false
    for ck in ready:
      if not isGateChainOn(obj, parentOf, ck):
        continue
      let sv = deferred.getOrDefault(ck)
      # Skip deferred surface default (empty source) if an explicit overlay already won.
      if sv.source.len == 0 and prov.hasKey(ck):
        deferred.del(ck)
        progressed = true
        continue
      if sv.source.len > 0 and prov.hasKey(ck) and
          outranks(panel.precedence, prov.getOrDefault(ck), sv.rank):
        deferred.del(ck)
        progressed = true
        continue
      if not sv.val.isSeq and sv.val.items.len == 1:
        let bRes = parseKnobScalar(bool, sv.val.items[0])
        if bRes.isOk() and bRes.get():
          discard seedOptGroupFromBase(obj, baseObj, ck)
      let shown =
        if sv.source.len > 0:
          sv.source
        else:
          dispKey(keyMap, ck)
      if not ?obj.applySchemaKnob(ck, sv.val, displayKey = shown):
        return err("unknown deferred knob: '" & ck & "'")
      deferred.del(ck)
      progressed = true
      anyReplayed = true
    if not progressed:
      break
  return ok(anyReplayed)

proc stabilizeLawsAndReplay[T](
    panel: CompiledPanel,
    obj: var T,
    baseObj: T,
    parentOf: Table[string, string],
    keyMap: WireKeyMap,
    prov: var KnobProvenance,
    deferred: var Table[string, SourcedVal],
    sources: var Table[string, string],
): Result[void, string] =
  # Deep-copy `prov` explicitly so `--mm:refc` `Table` shallow storage cannot alias.
  var origProv = initTable[string, KnobRank](prov.len)
  for k, v in prov.pairs():
    origProv[k] = v
  var impliedTurnedOn = initHashSet[string]()
  var guard =
    (deferred.len + panel.implies.len + panel.gates.len + 2) *
    max(1, panel.precedence.len)
  var converged = false
  while guard > 0:
    guard.dec()
    var impChanged = false
    ?panel.applyImpliesStep(
      obj,
      baseObj,
      parentOf,
      keyMap,
      origProv,
      prov,
      deferred,
      impliedTurnedOn,
      sources,
      impChanged,
      checkConflicts = false,
    )
    let replayed =
      ?replayReadyDeferred(panel, obj, baseObj, prov, deferred, parentOf, keyMap)
    if not impChanged and not replayed:
      converged = true
      break
  if not converged:
    return err("law resolution did not converge")
  var finalImpChanged = false
  ?panel.applyImpliesStep(
    obj,
    baseObj,
    parentOf,
    keyMap,
    origProv,
    prov,
    deferred,
    impliedTurnedOn,
    sources,
    finalImpChanged,
    checkConflicts = true,
  )
  return ok()

func isKnobActive[T](
    obj: T,
    prov: KnobProvenance,
    baseDefaultKeys: HashSet[string],
    parentOf: Table[string, string],
    deferred: Table[string, SourcedVal],
    key: string,
    isBool: bool,
): bool =
  if not isGateChainReady(obj, parentOf, deferred, key):
    return false
  if isBool:
    return readBoolKnob(obj, key).get(false)
  return isNonBoolKnobActive(obj, prov, baseDefaultKeys, key)

func checkRequires[T](
    p: CompiledPanel,
    obj: T,
    prov: KnobProvenance,
    baseDefaultKeys: HashSet[string],
    deferred: Table[string, SourcedVal],
    parentOf: Table[string, string],
    keyMap: WireKeyMap,
): Result[void, string] =
  for rule in p.requires:
    if not isKnobActive(
      obj, prov, baseDefaultKeys, parentOf, deferred, rule.src, rule.srcIsBool
    ):
      continue
    if not isKnobActive(
      obj, prov, baseDefaultKeys, parentOf, deferred, rule.dst, rule.dstIsBool
    ):
      let dSrc = dispKey(keyMap, rule.src)
      let dDst = dispKey(keyMap, rule.dst)
      return err(
        if rule.msg.len > 0:
          rule.msg
        else:
          "'" & dSrc & "' requires '" & dDst & "'"
      )
  return ok()

func checkConflicts[T](
    p: CompiledPanel,
    obj: T,
    prov: KnobProvenance,
    baseDefaultKeys: HashSet[string],
    deferred: Table[string, SourcedVal],
    parentOf: Table[string, string],
    keyMap: WireKeyMap,
): Result[void, string] =
  if p.conflicts.len == 0:
    return ok()
  for rule in p.conflicts:
    if isKnobActive(
      obj, prov, baseDefaultKeys, parentOf, deferred, rule.a, rule.aIsBool
    ) and
        isKnobActive(
          obj, prov, baseDefaultKeys, parentOf, deferred, rule.b, rule.bIsBool
        ):
      let dA = dispKey(keyMap, rule.a)
      let dB = dispKey(keyMap, rule.b)
      return err(
        if rule.msg.len > 0:
          rule.msg
        else:
          "'" & dA & "' conflicts with '" & dB & "'"
      )
  return ok()

func collectGateNotices[T](
    panel: CompiledPanel,
    metas: openArray[KnobMeta],
    parentOf: Table[string, string],
    obj: T,
    prov: KnobProvenance,
    deferred: Table[string, SourcedVal],
    keyMap: WireKeyMap,
): seq[KnobNotice] =
  var parentIdx: Table[string, int]
  for i, p in panel.gateParents:
    parentIdx[p] = i
  var byParent = newSeq[seq[KnobNotice]](panel.gateParents.len)
  var extra: seq[KnobNotice]
  for m in metas:
    if not parentOf.hasKey(m.name) or not prov.hasKey(m.name) or
        not outranks(panel.precedence, prov.getOrDefault(m.name), krDefault):
      continue
    let offParent = disabledGateAncestor(obj, parentOf, m.name)
    if offParent.len == 0:
      continue
    if m.isBool:
      if deferred.hasKey(m.name):
        let sv = deferred.getOrDefault(m.name)
        if not sv.val.isSeq and sv.val.items.len == 1:
          let bRes = parseKnobScalar(bool, sv.val.items[0])
          if bRes.isOk() and not bRes.get():
            continue
      else:
        let bv = readBoolKnob(obj, m.name)
        if bv.isSome() and not bv.get():
          continue
    elif m.isRepeatable:
      if deferred.hasKey(m.name):
        if deferred.getOrDefault(m.name).val.items.len == 0:
          continue
      elif readKnobStr(obj, m.name).get("") == "[]":
        continue
    let dKey = dispKey(keyMap, m.name)
    let dGate = dispKey(keyMap, offParent)
    let n = KnobNotice(
      kind: KnobNoticeKind.nkGateIgnored,
      key: dKey,
      reason: "ignored because gate '" & dGate & "' is not enabled",
      detail: dGate,
      rank: prov.getOrDefault(m.name),
    )
    if parentIdx.hasKey(offParent):
      byParent[parentIdx.getOrDefault(offParent)].add(n)
    else:
      extra.add(n)
  var collected: seq[KnobNotice]
  for bucket in byParent:
    collected.add(bucket)
  collected.add(extra)
  return collected

func joinBucketSources(buckets: openArray[PrependBucket]): string =
  var parts: seq[string]
  for b in buckets:
    let lbl =
      if b.source.len > 0:
        b.source
      else:
        $b.rank
    if lbl notin parts:
      parts.add(lbl)
  return parts.join(" + ")

func formatMandatoryProbeErr(
    entry: OverlayEntry, probe: KnobProbeResult, keyMap: WireKeyMap
): string =
  if entry.mandatoryMsg.len > 0:
    return entry.mandatoryMsg
  let dKey = dispKey(keyMap, entry.key)
  return
    "overlay mandates '" & dKey & "=" & probe.valStr & "' (cannot override with '" &
    probe.curStr & "')"

proc checkActiveRequired[T](
    effMetas: openArray[KnobMeta],
    parentOf: Table[string, string],
    keyMap: WireKeyMap,
    obj: T,
    prov: KnobProvenance,
    baseDefaultKeys: HashSet[string],
    requiredMsgs: Table[string, string],
    forbiddenKeys: openArray[string],
): Result[void, string] =
  var surfaceReq = initHashSet[string]()
  for m in effMetas:
    if m.required:
      surfaceReq.incl(m.name)
  for m in schemaMetas(obj):
    if m.name in forbiddenKeys or not (m.required or m.name in surfaceReq):
      continue
    if parentOf.hasKey(m.name) and not isGateChainOn(obj, parentOf, m.name):
      continue
    let missing =
      if knobHasEmptySentinel(obj, m.name):
        isFieldRequiredEmpty(obj, m.name)
      else:
        not prov.hasKey(m.name) and m.name notin baseDefaultKeys
    if missing:
      let msg = requiredMsgs.getOrDefault(m.name)
      let dKey = dispKey(keyMap, m.name)
      return err(
        if msg.len > 0:
          msg
        else:
          "missing required knob: '" & dKey & "'"
      )
  return ok()

# --- Single unified Layer 1 resolution engine ---------------------------------

type MergedOverlayState = object
  values: Table[string, SourcedVal]
  sources: Table[string, string]
  prependBuckets: Table[string, seq[PrependBucket]]

proc mergeRankedOverlays[T](
    panel: CompiledPanel,
    effBaseState: T,
    sortedOverlays: openArray[KnobOverlay],
    keyMap: WireKeyMap,
): Result[MergedOverlayState, string] =
  ## Step 1: Merge winning explicit scalar values and ranked `prepend` buckets.
  ## Step 4 enforces `mandatory` postconditions on final scalars and `prepend` lists.
  var merged: MergedOverlayState
  for rank in panel.precedence:
    for ov in sortedOverlays:
      if ov.rank != rank:
        continue
      for entry in ov.entries:
        let shownKey =
          if entry.source.len > 0:
            entry.source
          else:
            dispKey(keyMap, entry.key)
        let srcLabel = formatEntrySource(ov, entry)
        if entry.key in panel.prependKeys:
          if not entry.val.isSeq:
            return err("invalid value for '" & shownKey & "': expected array")
          if not ?validateKnobVal(
            effBaseState, entry.key, entry.val, displayKey = shownKey
          ):
            return err("unknown overlay knob: '" & entry.key & "'")
          merged.prependBuckets.mgetOrPut(entry.key, @[]).add(
            (ov.rank, srcLabel, entry.val)
          )
        elif not merged.values.hasKey(entry.key) or
            not outranks(
              panel.precedence, merged.values.getOrDefault(entry.key).rank, ov.rank
            ):
          merged.values[entry.key] =
            SourcedVal(source: shownKey, rank: ov.rank, val: entry.val)
          merged.sources[entry.key] = srcLabel

  for k, buckets in merged.prependBuckets.pairs():
    if buckets.len == 0:
      continue
    var items: seq[KnobScalar]
    for b in buckets:
      items.add(b.val.items)
    merged.values[k] =
      SourcedVal(source: dispKey(keyMap, k), rank: buckets[0].rank, val: knobSeq(items))
    merged.sources[k] = joinBucketSources(buckets)
  return ok(merged)

proc applyMergedByGateDepth[T](
    nextObj: var T,
    surfBase: var T,
    surfaceDefaults: openArray[OverlayEntry],
    merged: MergedOverlayState,
    parentOf: Table[string, string],
    keyMap: WireKeyMap,
    nextProv: var KnobProvenance,
    nextDeferred: var Table[string, SourcedVal],
    nextSources: var Table[string, string],
    baseDefaultKeys: var HashSet[string],
): Result[void, string] =
  ## Step 2: Apply surface defaults and explicit values by gate depth, parking kids.
  var defOrder = newSeqOfCap[tuple[depth, idx: int]](surfaceDefaults.len)
  for i in 0 ..< surfaceDefaults.len:
    defOrder.add((knobGateDepth(parentOf, surfaceDefaults[i].key), i))
  defOrder.sort(
    func (a, b: tuple[depth, idx: int]): int =
      let c = cmp(a.depth, b.depth)
      if c != 0:
        return c
      return cmp(a.idx, b.idx)
  )
  for item in defOrder:
    let de = surfaceDefaults[item.idx]
    let shownDef = dispKey(keyMap, de.key)
    if not isDisabledOptGroupChild(nextObj, de.key):
      var isFalseOptGroupToggle = false
      if not de.val.isSeq and de.val.items.len == 1:
        let bRes = parseKnobScalar(bool, de.val.items[0])
        if bRes.isOk():
          if bRes.get():
            discard seedOptGroupFromBase(nextObj, surfBase, de.key)
          elif isOptGroupToggle(nextObj, de.key):
            isFalseOptGroupToggle = true
      if not ?nextObj.applySchemaKnob(de.key, de.val, displayKey = shownDef):
        return err("unknown default knob: '" & de.key & "'")
      # Keep optGroup defaults in `surfBase` when a surface defaults its toggle off.
      if not isFalseOptGroupToggle:
        discard ?surfBase.applySchemaKnob(de.key, de.val, displayKey = shownDef)
      baseDefaultKeys.incl(de.key)
    else:
      if not ?validateKnobVal(nextObj, de.key, de.val, displayKey = shownDef):
        return err("unknown default knob: '" & de.key & "'")
      # Empty `source` marks a deferred surface default rather than an overlay.
      nextDeferred[de.key] = SourcedVal(source: "", rank: krDefault, val: de.val)

  var orderedKeys = newSeqOfCap[string](merged.values.len)
  for k in merged.values.keys():
    orderedKeys.add(k)
  orderedKeys.sort(
    func (a, b: string): int =
      return cmp(knobGateDepth(parentOf, a), knobGateDepth(parentOf, b))
  )

  for k in orderedKeys:
    let sv = merged.values.getOrDefault(k)
    if isGateChainOn(nextObj, parentOf, k):
      if not sv.val.isSeq and sv.val.items.len == 1:
        let bRes = parseKnobScalar(bool, sv.val.items[0])
        if bRes.isOk() and bRes.get():
          discard seedOptGroupFromBase(nextObj, surfBase, k)
      if not ?nextObj.applySchemaKnob(k, sv.val, displayKey = sv.source):
        return err("unknown overlay knob: '" & k & "'")
      nextDeferred.del(k)
    else:
      if not ?validateKnobVal(nextObj, k, sv.val, displayKey = sv.source):
        return err("unknown overlay knob: '" & k & "'")
      nextDeferred[k] = sv
    nextProv[k] = sv.rank
    nextSources[k] = merged.sources.getOrDefault(k, string(sv.rank))
  return ok()

proc verifyMandatoryAndNotices[T](
    panel: CompiledPanel,
    sortedOverlays: openArray[KnobOverlay],
    prependBuckets: Table[string, seq[PrependBucket]],
    nextObj, effBaseState: T,
    nextProv: KnobProvenance,
    nextSources: Table[string, string],
    nextDeferred: Table[string, SourcedVal],
    parentOf: Table[string, string],
    keyMap: WireKeyMap,
    nextNotices: var seq[KnobNotice],
): Result[void, string] =
  ## Step 4: Validate entries, enforce `mandatory` locks, and emit `nkShadowed` notices.
  for ov in sortedOverlays:
    for entry in ov.entries:
      let shownKey =
        if entry.source.len > 0:
          entry.source
        else:
          dispKey(keyMap, entry.key)
      if entry.key in panel.prependKeys:
        if entry.mandatory:
          let offAnc = disabledGateAncestor(nextObj, parentOf, entry.key)
          if offAnc.len > 0:
            let dKey = dispKey(keyMap, entry.key)
            let dAnc = dispKey(keyMap, offAnc)
            return err(
              if entry.mandatoryMsg.len > 0:
                entry.mandatoryMsg
              else:
                "mandatory knob '" & dKey & "' is disabled because '" & dAnc &
                  "' is not enabled"
            )
          var finalItems: seq[KnobScalar]
          for b in prependBuckets.getOrDefault(entry.key):
            finalItems.add(b.val.items)
          let cmpRes = ?compareTwoKnobVals(
            nextObj, entry.key, knobSeq(finalItems), entry.val, displayKey = shownKey
          )
          if not cmpRes.found:
            return err("unknown overlay knob: '" & entry.key & "'")
          if cmpRes.differs:
            return err(formatMandatoryProbeErr(entry, cmpRes, keyMap))
        continue

      let hasDef = nextDeferred.hasKey(entry.key)
      let defVal =
        if hasDef:
          nextDeferred.getOrDefault(entry.key).val
        else:
          KnobVal()
      let probe = ?probeLiveKnobVal(
        nextObj,
        effBaseState,
        entry.key,
        entry.val,
        hasDef,
        defVal,
        displayKey = shownKey,
      )
      if not probe.found:
        return err("unknown overlay knob: '" & entry.key & "'")
      if entry.mandatory:
        let offAnc = disabledGateAncestor(nextObj, parentOf, entry.key)
        if offAnc.len > 0:
          var liveDiffers = not probe.parsedFalse
          if not liveDiffers and not isDisabledOptGroupChild(nextObj, entry.key):
            let liveProbe = ?probeLiveKnobVal(
              nextObj,
              effBaseState,
              entry.key,
              entry.val,
              false,
              KnobVal(),
              displayKey = shownKey,
            )
            liveDiffers = liveProbe.found and liveProbe.differs
          if liveDiffers:
            let dKey = dispKey(keyMap, entry.key)
            let dAnc = dispKey(keyMap, offAnc)
            return err(
              if entry.mandatoryMsg.len > 0:
                entry.mandatoryMsg
              else:
                "mandatory knob '" & dKey & "' is disabled because '" & dAnc &
                  "' is not enabled"
            )
        elif probe.differs:
          return err(formatMandatoryProbeErr(entry, probe, keyMap))
      let hasHigher =
        nextProv.hasKey(entry.key) and
        outranks(panel.precedence, nextProv.getOrDefault(entry.key), ov.rank)
      if hasHigher and probe.differs:
        let winSource =
          nextSources.getOrDefault(entry.key, string(nextProv.getOrDefault(entry.key)))
        nextNotices.add(
          KnobNotice(
            kind: KnobNoticeKind.nkShadowed,
            key: dispKey(keyMap, entry.key),
            reason: "overridden by " & winSource,
            detail: "used=" & probe.curStr & " discarded=" & probe.valStr,
            rank: ov.rank,
            winnerRank: nextProv.getOrDefault(entry.key),
          )
        )
  return ok()

proc resolveSession[T](
    panel: CompiledPanel,
    core: var KnobSessionCore[T],
    candidateOverlays: seq[KnobOverlay],
    invariant: KnobInvariant[T] = nil,
    validate = true,
    checkRequired = true,
    isInit = false,
    runInvariants = true,
): Result[void, string] =
  for ov in candidateOverlays:
    if not hasRank(panel.precedence, ov.rank):
      return err(
        "overlay rank '" & string(ov.rank) & "' is not declared in panel precedence"
      )

  let effBaseState = core.baseState
  let effMetas =
    if core.baseMetas.len > 0:
      core.baseMetas
    else:
      schemaMetas(effBaseState)
  let parentOf = core.gateParentMap
  let keyMap = WireKeyMap(renames: core.canonicalToWire, camel: core.diagCamelKeys)

  var sortedOverlays = candidateOverlays
  sortedOverlays.sort(
    func (a, b: KnobOverlay): int =
      return
        cmp(rankIndex(panel.precedence, a.rank), rankIndex(panel.precedence, b.rank))
  )

  # Step 1: Merge winning explicit values & ranked `prepend` buckets.
  let merged = ?mergeRankedOverlays(panel, effBaseState, sortedOverlays, keyMap)

  # Step 2: Apply surface defaults and merged explicit values in gate-depth order.
  var
    nextObj = effBaseState
    surfBase = effBaseState
    nextProv = initTable[string, KnobRank]()
    nextDeferred = initTable[string, SourcedVal]()
    nextNotices = core.baseNotices
    nextSources = initTable[string, string]()
    baseDefaultKeys = initHashSet[string]()
  ?applyMergedByGateDepth(
    nextObj, surfBase, core.surfaceDefaults, merged, parentOf, keyMap, nextProv,
    nextDeferred, nextSources, baseDefaultKeys,
  )

  # Step 3: Run implications and deferred replay to full fixpoint.
  ?stabilizeLawsAndReplay(
    panel, nextObj, surfBase, parentOf, keyMap, nextProv, nextDeferred, nextSources
  )

  # Track surface defaults that replayed when a gate opened during Step 3.
  for de in core.surfaceDefaults:
    if not nextDeferred.hasKey(de.key) and isGateChainOn(nextObj, parentOf, de.key):
      baseDefaultKeys.incl(de.key)

  # Step 4: Validate entries, enforce mandatory locks, and emit shadow notices.
  ?verifyMandatoryAndNotices(
    panel, sortedOverlays, merged.prependBuckets, nextObj, effBaseState, nextProv,
    nextSources, nextDeferred, parentOf, keyMap, nextNotices,
  )

  # Step 5: Strip deferred defaults, copy priv fields, and check laws and invariants.
  var cleanDeferred = initTable[string, SourcedVal]()
  for dk, sv in nextDeferred.pairs():
    if nextProv.hasKey(dk):
      cleanDeferred[dk] = sv

  copyPrivFields(nextObj, core.data)
  let reqRes = checkActiveRequired(
    effMetas, parentOf, keyMap, nextObj, nextProv, baseDefaultKeys,
    core.baseRequiredMsgs, core.baseForbiddenKeys,
  )
  if validate:
    if checkRequired:
      ?reqRes
    ?panel.checkRequires(
      nextObj, nextProv, baseDefaultKeys, cleanDeferred, parentOf, keyMap
    )
    ?panel.checkConflicts(
      nextObj, nextProv, baseDefaultKeys, cleanDeferred, parentOf, keyMap
    )
    # Defer struct `check` only on `initSession` while a required knob is missing.
    # Every `apply`, `retract`, and `verify` with `validate = true` always runs checks.
    if runInvariants:
      if not isInit or reqRes.isOk():
        ?runKnobInvariants(nextObj)
      if not core.invariant.isNil():
        ?core.invariant(nextObj)
      if not invariant.isNil() and invariant != core.invariant:
        ?invariant(nextObj)

  let noticeMetas = effectiveMetasWithProv(nextObj, effMetas, nextProv)
  nextNotices.add(
    panel.collectGateNotices(
      noticeMetas, parentOf, nextObj, nextProv, cleanDeferred, keyMap
    )
  )

  core.data = nextObj
  core.prov = nextProv
  core.notic = nextNotices
  core.deferredChildren = cleanDeferred
  core.sources = nextSources
  core.appliedOverlays = candidateOverlays
  core.hasMissingRequired = reqRes.isErr()
  return ok()

proc resolveSessionDispatch[T](
    panel: CompiledPanel,
    core: var KnobSessionCore[T],
    candidateOverlays: seq[KnobOverlay],
    invariant: KnobInvariant[T],
    validate: bool,
    checkRequired: bool,
    isInit: bool,
    runInvariants: bool,
): Result[void, string] {.nimcall, gcsafe, raises: [].} =
  mixin parseKnobScalar, `$`
  return resolveSession(
    panel,
    core,
    candidateOverlays,
    invariant = invariant,
    validate = validate,
    checkRequired = checkRequired,
    isInit = isInit,
    runInvariants = runInvariants,
  )

func formatKnobsDispatch[T](
    obj: T
): string {.nimcall, noSideEffect, gcsafe, raises: [].} =
  mixin `$`
  return formatKnobs(obj)

func readKnobStrDispatch[T](
    obj: T, key: string
): Opt[string] {.nimcall, noSideEffect, gcsafe, raises: [].} =
  mixin `$`
  return readKnobStr(obj, key)

func collectWireFieldsDispatch[T](
    obj: T, fields: var seq[WireField]
) {.nimcall, noSideEffect, gcsafe, raises: [].} =
  mixin `$`, toKnobScalar
  collectWireFields(obj, fields)

# --- Public Layer 1 session lifecycle (`initSession`, `apply`, `retract`, `verify`) ---

proc initSurfaceSession*[T](
    panel: CompiledPanel,
    baseState: T,
    metas: openArray[KnobMeta] = @[],
    invariant: KnobInvariant[T] = nil,
    validate = true,
    baseNotices: openArray[KnobNotice] = @[],
    surfaceDefaults: openArray[OverlayEntry] = @[],
    baseRequiredMsgs: Table[string, string] = initTable[string, string](),
    baseForbiddenKeys: openArray[string] = @[],
    canonicalToWire: Table[string, string] = initTable[string, string](),
    jsonCamelKeys = false,
    diagCamelKeys = false,
    runInvariants = true,
): Result[KnobSession[T], string] =
  ## Internal Layer 2 entry point constructing a `KnobSession[T]` with surface metadata.
  let stateMetas = schemaMetas(baseState)
  if metas.len > 0:
    ?checkUniqueMetaNames(metas, "caller metadata", $T)
  when hasTypeSchemaLaws[T]():
    ?checkPanelHasSchemaLaws(panel, stateMetas, $T)
  else:
    if panel.allMetas.len > 0:
      ?checkUniqueMetaNames(panel.allMetas, "panel", $T)
  let effMetas =
    if metas.len > 0:
      @metas
    elif panel.allMetas.len > 0:
      panel.allMetas
    else:
      stateMetas
  var gateParentMap: Table[string, string]
  when hasTypeSchemaLaws[T]():
    gateParentMap = panelGateParentMap(panel, stateMetas)
  else:
    var stateByName = initTable[string, KnobMeta](max(16, stateMetas.len * 2))
    for sm in stateMetas:
      if stateByName.hasKey(sm.name):
        return err("duplicate canonical knob name on " & $T & ": '" & sm.name & "'")
      stateByName[sm.name] = sm
    var rawGates: seq[RawGateCandidate]
    for sm in stateMetas:
      if sm.parent.len > 0:
        rawGates.add((sm.parent, sm.name, "optGroup"))
    for (child, parent) in panel.gates:
      rawGates.add((parent, child, "panel"))
    for m in effMetas:
      if m.parent.len > 0:
        rawGates.add((m.parent, m.name, "caller metadata"))
    let reduced = ?reduceGateGraph(rawGates, stateByName)
    gateParentMap = reduced.parentMap
    var gateParentSet = initHashSet[string]()
    for gp in reduced.gateParents:
      gateParentSet.incl(gp)
    ?validatePanelLawGraph(
      panel, stateByName, gateParentMap, gateParentSet, reduced.edges, $T
    )
  var session = KnobSession[T](
    initialized: true,
    panel: panel,
    resolveFn: resolveSessionDispatch[T],
    fmtStateFn: formatKnobsDispatch[T],
    readStrFn: readKnobStrDispatch[T],
    wireFieldsFn: collectWireFieldsDispatch[T],
    core: KnobSessionCore[T](
      data: baseState,
      baseState: baseState,
      baseMetas: effMetas,
      gateParentMap: gateParentMap,
      baseNotices: @baseNotices,
      surfaceDefaults: @surfaceDefaults,
      baseRequiredMsgs: baseRequiredMsgs,
      baseForbiddenKeys: @baseForbiddenKeys,
      canonicalToWire: canonicalToWire,
      jsonCamelKeys: jsonCamelKeys,
      diagCamelKeys: diagCamelKeys,
      invariant: invariant,
    ),
  )
  ?session.resolveFn(
    panel, session.core, @[], invariant, validate, false, true, runInvariants
  )
  return ok(session)

proc initSession*[T](
    panel: CompiledPanel,
    baseState: T,
    metas: openArray[KnobMeta] = @[],
    invariant: KnobInvariant[T] = nil,
    validate = true,
): Result[KnobSession[T], string] =
  ## Initializes a pure Layer 1 `KnobSession[T]` with stabilized defaults.
  return initSurfaceSession(
    panel, baseState, metas = metas, invariant = invariant, validate = validate
  )

proc applyOverlaysImpl[T](
    panel: CompiledPanel,
    session: var KnobSession[T],
    overlays: openArray[KnobOverlay],
    invariant: KnobInvariant[T],
    validate: bool,
    checkRequired: bool,
): Result[void, string] =
  if not session.initialized:
    return err("uninitialized KnobSession: construct via initSession")
  if panel != session.panel:
    return err("panel mismatch: session was initialized with a different panel")
  let nextApplied = collapseNamedOverlays(session.core.appliedOverlays, overlays)
  return session.resolveFn(
    panel, session.core, nextApplied, invariant, validate, checkRequired, false, true
  )

proc apply*[T](
    session: var KnobSession[T],
    overlays: openArray[KnobOverlay],
    invariant: KnobInvariant[T] = nil,
    validate = true,
    checkRequired = true,
): Result[void, string] =
  ## Transactionally applies one or more `KnobOverlay`s onto `session`.
  if not session.initialized:
    return err("uninitialized KnobSession: construct via initSession")
  return applyOverlaysImpl(
    session.panel, session, overlays, invariant, validate, checkRequired
  )

proc apply*[T](
    session: var KnobSession[T],
    overlay: KnobOverlay,
    invariant: KnobInvariant[T] = nil,
    validate = true,
    checkRequired = true,
): Result[void, string] =
  return apply(
    session,
    [overlay],
    invariant = invariant,
    validate = validate,
    checkRequired = checkRequired,
  )

proc apply*[T](
    panel: CompiledPanel,
    session: var KnobSession[T],
    overlays: openArray[KnobOverlay],
    invariant: KnobInvariant[T] = nil,
    validate = true,
    checkRequired = true,
): Result[void, string] =
  ## Transactionally applies `overlays` after proving `panel` matches `session`.
  return applyOverlaysImpl(panel, session, overlays, invariant, validate, checkRequired)

proc apply*[T](
    panel: CompiledPanel,
    session: var KnobSession[T],
    overlay: KnobOverlay,
    invariant: KnobInvariant[T] = nil,
    validate = true,
    checkRequired = true,
): Result[void, string] =
  return apply(
    panel,
    session,
    [overlay],
    invariant = invariant,
    validate = validate,
    checkRequired = checkRequired,
  )

proc retractManyImpl[T](
    panel: CompiledPanel,
    session: var KnobSession[T],
    targets: openArray[(KnobRank, string)],
    invariant: KnobInvariant[T],
    validate: bool,
    checkRequired: bool,
): Result[void, string] =
  if not session.initialized:
    return err("uninitialized KnobSession: construct via initSession")
  if panel != session.panel:
    return err("panel mismatch: session was initialized with a different panel")
  for (rank, name) in targets:
    if name.len == 0:
      return err("cannot retract an unnamed overlay")
    if not hasRank(panel.precedence, rank):
      return
        err("overlay rank '" & string(rank) & "' is not declared in panel precedence")
  var filtered = newSeqOfCap[KnobOverlay](session.core.appliedOverlays.len)
  for ov in session.core.appliedOverlays:
    var drop = false
    for (rank, name) in targets:
      if ov.rank == rank and ov.name == name:
        drop = true
        break
    if not drop:
      filtered.add(ov)
  return session.resolveFn(
    panel, session.core, filtered, invariant, validate, checkRequired, false, true
  )

proc retractMany*[T](
    session: var KnobSession[T],
    targets: openArray[(KnobRank, string)],
    invariant: KnobInvariant[T] = nil,
    validate = true,
    checkRequired = true,
): Result[void, string] =
  ## Transactionally removes multiple named `(rank, name)` overlays in one pass.
  if not session.initialized:
    return err("uninitialized KnobSession: construct via initSession")
  return
    retractManyImpl(session.panel, session, targets, invariant, validate, checkRequired)

proc retract*[T](
    session: var KnobSession[T],
    rank: KnobRank,
    name: string,
    invariant: KnobInvariant[T] = nil,
    validate = true,
    checkRequired = true,
): Result[void, string] =
  ## Transactionally removes a named overlay `(rank, name)` and replays `session`.
  return retractMany(
    session,
    [(rank, name)],
    invariant = invariant,
    validate = validate,
    checkRequired = checkRequired,
  )

proc retractMany*[T](
    panel: CompiledPanel,
    session: var KnobSession[T],
    targets: openArray[(KnobRank, string)],
    invariant: KnobInvariant[T] = nil,
    validate = true,
    checkRequired = true,
): Result[void, string] =
  ## Removes multiple named overlays after proving `panel` matches `session`.
  return retractManyImpl(panel, session, targets, invariant, validate, checkRequired)

proc retract*[T](
    panel: CompiledPanel,
    session: var KnobSession[T],
    rank: KnobRank,
    name: string,
    invariant: KnobInvariant[T] = nil,
    validate = true,
    checkRequired = true,
): Result[void, string] =
  ## Transactionally removes a named overlay after proving `panel` matches `session`.
  return retractMany(
    panel,
    session,
    [(rank, name)],
    invariant = invariant,
    validate = validate,
    checkRequired = checkRequired,
  )

proc verify*[T](
    panel: CompiledPanel,
    baseState: T,
    overlays: openArray[KnobOverlay],
    invariant: KnobInvariant[T] = nil,
    validate = true,
    checkRequired = true,
): Result[void, string] =
  ## Pure verifier runnable at CTFE (`static:`) or runtime for `overlays`.
  var session = ?initSession(panel, baseState, invariant = invariant, validate = false)
  return apply(
    panel,
    session,
    overlays,
    invariant = invariant,
    validate = validate,
    checkRequired = checkRequired,
  )

proc verify*[T](
    panel: CompiledPanel,
    baseState: T,
    overlay: KnobOverlay,
    invariant: KnobInvariant[T] = nil,
    validate = true,
    checkRequired = true,
): Result[void, string] =
  return verify(
    panel,
    baseState,
    [overlay],
    invariant = invariant,
    validate = validate,
    checkRequired = checkRequired,
  )

{.pop.}
