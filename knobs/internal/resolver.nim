## Pure Layer 1 hierarchical authority, law, and constraint resolver.
## Zero `std/os`, zero `std/net`, zero wire codecs, zero CLI flag formatting.
## Every authority — Layer 1 overlays, panel surfaces, and standalone `knobs` —
## runs through the single unified `resolveSession` engine.

{.push raises: [].}

import std/[algorithm, macros, sets, strutils, tables], results
import ./[gates, parsers, reflect, types]

type
  KnobReplayLedger[T] = object
    initialized: bool
    baseState: T
    schemaBaseState: T
    hasSchemaBase: bool
    baseMetas: seq[KnobMeta]
    baseNotices: seq[KnobNotice]
    baseDefaults: seq[tuple[key, val: string]]
    baseRequiredMsgs: Table[string, string]
    baseForbiddenKeys: seq[string]
    invariant: KnobInvariant[T]
    appliedOverlays: seq[KnobOverlay]
    deferredChildren: Table[string, SourcedVal]
    sources: Table[string, string]

  KnobSession*[T] = object
    ## Encapsulated Layer 1 resolution state: read via getters, mutate only via `apply`/`retract`/`updatePriv`.
    data: T
    prov: KnobProvenance
    notic: seq[KnobNotice]
    replay: KnobReplayLedger[T]

func rank*(p: static CompiledPanel, name: static string): KnobRank =
  ## Compile-time-verified lookup of a rank declared in `p.precedence`.
  static:
    let target = KnobRank(name)
    doAssert hasRank(p.precedence, target),
      "rank '" & name & "' is not declared in panel precedence"
  KnobRank(name)

func rankIndex*(precedence: openArray[KnobRank], rank: KnobRank): int =
  ## Lower index means higher precedence; returns `high(int)` if absent.
  for i, r in precedence:
    if r == rank:
      return i
  return high(int)

func outranks*(precedence: openArray[KnobRank], a, b: KnobRank): bool =
  ## True when rank `a` has strictly higher precedence than rank `b`.
  rankIndex(precedence, a) < rankIndex(precedence, b)

# --- Open generic `toKnobVal` + single `knobEntry` builder --------------------

func toKnobScalar*(v: bool): KnobScalar =
  knobBool(v)

func toKnobScalar*(v: string): KnobScalar =
  knobStr(v)

func toKnobScalar*[T: SomeInteger](v: T): KnobScalar =
  knobInt($v)

func toKnobScalar*[T: SomeFloat](v: T): KnobScalar =
  knobFloat($v)

func toKnobScalar*[E: enum and not bool](v: E): KnobScalar =
  knobStr($v)

func toKnobScalar*[T](v: Secret[T]): KnobScalar =
  mixin toKnobScalar
  toKnobScalar(v.reveal())

func toKnobVal*[T](v: T): KnobVal =
  mixin toKnobScalar
  when T is KnobVal:
    v
  elif T is Secret:
    toKnobVal(v.reveal())
  elif T is seq or T is array:
    var items = newSeqOfCap[KnobScalar](v.len)
    for item in v:
      items.add(toKnobScalar(item))
    knobSeq(items)
  else:
    knobVal(toKnobScalar(v))

func knobEntry*[T](
    key: string,
    val: T,
    overrideLevel = KnobNoticeLevel.knWarn,
    overrideMsg = "",
    mandatory = false,
    mandatoryMsg = "",
    source = "",
): OverlayEntry =
  ## Constructs an overlay entry from any scalar, `Secret[U]`, `seq[U]`, `array`, or `KnobVal`.
  mixin toKnobVal
  OverlayEntry(
    key: key,
    val: toKnobVal(val),
    source: source,
    mandatory: mandatory,
    overrideLevel: overrideLevel,
    overrideMsg: overrideMsg,
    mandatoryMsg: mandatoryMsg,
  )

func addDiffEntry[U](entries: var seq[OverlayEntry], key: string, v: U) =
  mixin toKnobVal
  when U is Opt:
    if v.isSome():
      addDiffEntry(entries, key, v.get())
  elif U is Secret:
    addDiffEntry(entries, key, v.reveal())
  else:
    entries.add(knobEntry(key, v))

proc diffOverlayEntries[T](
    cur, base: T, entries: var seq[OverlayEntry], prefix: static string = ""
) =
  for fname, cVal, bVal in fieldPairs(cur, base):
    when cVal.hasCustomPragma(knobGroup):
      const nextPfx = nextGroupPrefix(cVal, prefix)
      diffOverlayEntries(cVal, bVal, entries, nextPfx)
    elif cVal.hasCustomPragma(knobOptGroup):
      const og = cVal.getCustomPragmaVal(knobOptGroup)
      const toggleName = optNameFor(prefix, fname, og.toggle)
      const nextPfx = nextOptGroupPrefix(og.prefix, prefix)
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

proc diffOverlay*[T](
    rank: KnobRank, cur, base: T, name = ""
): KnobOverlay =
  ## Builds a `KnobOverlay` at `rank` containing every knob in `cur` differing from `base`.
  var entries: seq[OverlayEntry]
  diffOverlayEntries(cur, base, entries)
  KnobOverlay(rank: rank, name: name, entries: entries)

func expectOrAssert*(r: Result[void, string], prefix = "") =
  if r.isErr():
    if prefix.len > 0:
      raiseAssert(prefix & r.error())
    else:
      raiseAssert(r.error())

func expectOrAssert*[T](r: Result[T, string], prefix = ""): T =
  r.valueOr:
    if prefix.len > 0:
      raiseAssert(prefix & error)
    else:
      raiseAssert(error)

# --- Encapsulated `KnobSession[T]` read-only accessors & inspection -----------

func maskKnobVal(rawVal: KnobVal): KnobVal =
  var masked = newSeqOfCap[KnobScalar](rawVal.items.len)
  for item in rawVal.items:
    masked.add(
      KnobScalar(kind: item.kind, raw: (if item.raw.len > 0: "<redacted>" else: ""))
    )
  KnobVal(isSeq: rawVal.isSeq, items: masked)

func effectiveMetasWithProv[T](
    obj: T, baseMetas: openArray[KnobMeta], prov: KnobProvenance
): seq[KnobMeta] =
  result = if baseMetas.len > 0: @baseMetas else: schemaMetas(obj)
  if baseMetas.len > 0 and prov.len > 0:
    var seen = initHashSet[string]()
    for m in result:
      seen.incl(m.name)
    for m in schemaMetas(obj):
      if m.name notin seen and prov.hasKey(m.name):
        seen.incl(m.name)
        result.add(m)

func state*[T](s: KnobSession[T]): lent T =
  s.data

func provenance*[T](s: KnobSession[T]): lent KnobProvenance =
  s.prov

func notices*[T](s: KnobSession[T]): lent seq[KnobNotice] =
  s.notic

func overlays*[T](s: KnobSession[T]): seq[KnobOverlay] =
  ## Returns applied overlays with `Secret[T]` entry payloads redacted.
  result = newSeqOfCap[KnobOverlay](s.replay.appliedOverlays.len)
  for ov in s.replay.appliedOverlays:
    var maskedEntries = newSeqOfCap[OverlayEntry](ov.entries.len)
    for e in ov.entries:
      if isSecretKnob(s.data, e.key):
        var me = e
        me.val = maskKnobVal(e.val)
        maskedEntries.add(me)
      else:
        maskedEntries.add(e)
    result.add(KnobOverlay(rank: ov.rank, name: ov.name, entries: maskedEntries))

func deferredVal*[T](s: KnobSession[T], key: string): Opt[KnobVal] =
  if not s.replay.deferredChildren.hasKey(key):
    return Opt.none(KnobVal)
  let rawVal = s.replay.deferredChildren.getOrDefault(key).val
  if not isSecretKnob(s.data, key):
    return Opt.some(rawVal)
  return Opt.some(maskKnobVal(rawVal))

func source*[T](s: KnobSession[T], key: string): string =
  if s.replay.sources.hasKey(key):
    return s.replay.sources.getOrDefault(key)
  if s.prov.hasKey(key):
    return string(s.prov.getOrDefault(key))
  return "default"

func `$`*[T](s: KnobSession[T]): string =
  "KnobSession(state: " & formatKnobs(s.data) & ")"

func explain*[T](s: KnobSession[T]): string =
  ## Renders every knob's effective value (`Secret[T]` self-redacts) and winning source.
  let metas = effectiveMetasWithProv(s.data, s.replay.baseMetas, s.prov)
  var lines = newSeqOfCap[string](metas.len)
  for m in metas:
    let valStr = readKnobStr(s.data, m.name).get("")
    var line = m.name & "=" & valStr & " [" & s.source(m.name) & "]"
    if s.replay.deferredChildren.hasKey(m.name):
      line.add(" (deferred: gate off)")
    lines.add(line)
  return lines.join("\n")

proc updatePriv*[T](
    s: var KnobSession[T], fn: proc(st: var T) {.gcsafe, raises: [].}
) =
  ## Safely updates caller-owned `priv` fields on `s` without touching resolved knobs.
  var tmp = s.data
  fn(tmp)
  copyPrivFields(s.data, tmp)

# --- Internal gate & law helpers ----------------------------------------------

func formatEntrySource(ov: KnobOverlay, entry: OverlayEntry): string =
  if entry.source.len > 0:
    $ov.rank & " (" & entry.source & ")"
  elif ov.name.len > 0:
    $ov.rank & " (" & ov.name & ")"
  else:
    $ov.rank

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

func seedOptGroupWithFallback[T](
    obj: var T, baseObj, schemaBase: T, hasSchemaBase: bool, key: string
) =
  discard seedOptGroupFromBase(obj, baseObj, key)
  if hasSchemaBase:
    discard seedOptGroupFromBase(obj, schemaBase, key)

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
  effRank, derivedRank: Table[string, KnobRank]
  effCause, derivedCause: Table[string, string]

func computeImpliesClosure[T](
    p: CompiledPanel,
    obj: T,
    parentOf: Table[string, string],
    prov: KnobProvenance,
    deferred: Table[string, SourcedVal],
): ImpliesClosure =
  for (srcKey, _) in p.implies:
    if not isGateChainReady(obj, parentOf, deferred, srcKey):
      continue
    if readBoolKnob(obj, srcKey).get(false):
      let r = prov.getOrDefault(srcKey, krDefault)
      if not result.effRank.hasKey(srcKey) or
          outranks(p.precedence, r, result.effRank.getOrDefault(srcKey)):
        result.effRank[srcKey] = r
        result.effCause[srcKey] = srcKey

  while true:
    var progressed = false
    for (srcKey, dstKey) in p.implies:
      if not result.effRank.hasKey(srcKey):
        continue
      let r = result.effRank.getOrDefault(srcKey)
      let cause = result.effCause.getOrDefault(srcKey, srcKey)
      template bump(k: string) =
        if not result.derivedRank.hasKey(k) or
            outranks(p.precedence, r, result.derivedRank.getOrDefault(k)):
          result.derivedRank[k] = r
          result.derivedCause[k] = cause
        if not result.effRank.hasKey(k) or
            outranks(p.precedence, r, result.effRank.getOrDefault(k)):
          result.effRank[k] = r
          result.effCause[k] = cause
          progressed = true
      bump(dstKey)
      for anc in gateAncestors(parentOf, dstKey):
        bump(anc)
    if not progressed:
      break

func applyImpliesStep[T](
    p: CompiledPanel,
    obj: var T,
    baseObj, schemaBase: T,
    hasSchemaBase: bool,
    parentOf: Table[string, string],
    prov: var KnobProvenance,
    deferred: var Table[string, SourcedVal],
    sources: var Table[string, string],
    changed: var bool,
    checkConflicts: bool,
): Result[void, string] =
  changed = false
  if p.implies.len == 0:
    return ok()
  let cl = computeImpliesClosure(p, obj, parentOf, prov, deferred)

  if checkConflicts:
    for (srcKey, dstKey) in p.implies:
      if not cl.effRank.hasKey(srcKey):
        continue
      let targetRank =
        cl.derivedRank.getOrDefault(dstKey, cl.effRank.getOrDefault(srcKey))
      if isExplicitlyFalse(obj, prov, deferred, dstKey):
        let dstRank = prov.getOrDefault(dstKey, krDefault)
        if not outranks(p.precedence, targetRank, dstRank):
          return err(
            "'" & srcKey & "' implies '" & dstKey & "', which conflicts with '" & dstKey &
              "'=false (" & string(dstRank) & ")"
          )
      for anc in gateAncestors(parentOf, dstKey):
        let ancEffRank = cl.derivedRank.getOrDefault(anc, targetRank)
        if isExplicitlyFalse(obj, prov, deferred, anc):
          let ancRank = prov.getOrDefault(anc, krDefault)
          if not outranks(p.precedence, ancEffRank, ancRank):
            return err(
              "'" & srcKey & "' implies '" & dstKey & "', which conflicts with '" & anc &
                "'=false (" & string(ancRank) & ")"
            )

  template isBlockedKey(k: string, r: KnobRank): bool =
    isExplicitlyFalse(obj, prov, deferred, k) and
      not outranks(p.precedence, r, prov.getOrDefault(k, krDefault))

  template applyImpliedKey(k: string, r: KnobRank, cause: string) =
    let hadProv = prov.hasKey(k)
    if not readBoolKnob(obj, k).get(false):
      seedOptGroupWithFallback(obj, baseObj, schemaBase, hasSchemaBase, k)
      discard setBoolKnob(obj, k, true)
      changed = true
    if not hadProv or outranks(p.precedence, r, prov.getOrDefault(k)):
      prov[k] = r
      sources[k] = string(r) & " (implied by " & cause & ")"
      changed = true
    if deferred.hasKey(k) and
        (not hadProv or outranks(p.precedence, r, deferred.getOrDefault(k).rank)):
      deferred.del(k)
      changed = true

  for (srcKey, dstKey) in p.implies:
    if not cl.derivedRank.hasKey(dstKey):
      continue
    let r = cl.derivedRank.getOrDefault(dstKey)
    let cause = cl.derivedCause.getOrDefault(dstKey, srcKey)
    let ancChain = gateAncestors(parentOf, dstKey)
    var ancBlocked = false
    for idx in countdown(ancChain.len - 1, 0):
      let ak = ancChain[idx]
      let ar = cl.derivedRank.getOrDefault(ak, r)
      let ac = cl.derivedCause.getOrDefault(ak, cause)
      if not checkConflicts and isBlockedKey(ak, ar):
        ancBlocked = true
        break
      applyImpliedKey(ak, ar, ac)
    if not ancBlocked and (checkConflicts or not isBlockedKey(dstKey, r)):
      applyImpliedKey(dstKey, r, cause)
  return ok()

proc replayReadyDeferred[T](
    panel: CompiledPanel,
    obj: var T,
    baseObj, schemaBase: T,
    hasSchemaBase: bool,
    prov: KnobProvenance,
    deferred: var Table[string, SourcedVal],
    parentOf: Table[string, string],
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
        cmp(knobGateDepth(parentOf, a), knobGateDepth(parentOf, b))
    )
    var progressed = false
    for ck in ready:
      if not isGateChainOn(obj, parentOf, ck):
        continue
      let sv = deferred.getOrDefault(ck)
      if prov.hasKey(ck) and outranks(panel.precedence, prov.getOrDefault(ck), sv.rank):
        deferred.del(ck)
        progressed = true
        continue
      if not sv.val.isSeq and sv.val.items.len == 1:
        let bRes = parseKnobScalar(bool, sv.val.items[0])
        if bRes.isOk() and bRes.get():
          seedOptGroupWithFallback(obj, baseObj, schemaBase, hasSchemaBase, ck)
      if not ?obj.applySchemaKnob(ck, sv.val, displayKey = sv.source):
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
    baseObj, schemaBase: T,
    hasSchemaBase: bool,
    prov: var KnobProvenance,
    deferred: var Table[string, SourcedVal],
    sources: var Table[string, string],
    parentOf: Table[string, string],
    checkImpliesConflicts = true,
): Result[void, string] =
  var guard =
    (deferred.len + panel.implies.len + panel.gates.len + 2) *
    max(1, panel.precedence.len)
  var converged = false
  while guard > 0:
    guard.dec()
    var impChanged = false
    ?panel.applyImpliesStep(
      obj, baseObj, schemaBase, hasSchemaBase, parentOf, prov, deferred, sources,
      impChanged, checkConflicts = false,
    )
    let replayed = ?replayReadyDeferred(
      panel, obj, baseObj, schemaBase, hasSchemaBase, prov, deferred, parentOf
    )
    if not impChanged and not replayed:
      converged = true
      break
  if not converged:
    return err("law resolution did not converge")
  if checkImpliesConflicts:
    var finalImpChanged = false
    ?panel.applyImpliesStep(
      obj, baseObj, schemaBase, hasSchemaBase, parentOf, prov, deferred, sources,
      finalImpChanged, checkConflicts = true,
    )
  return ok()

func isKnobActive[T](
    obj: T,
    prov: KnobProvenance,
    parentOf: Table[string, string],
    deferred: Table[string, SourcedVal],
    key: string,
    isBool: bool,
): bool =
  if not isGateChainReady(obj, parentOf, deferred, key):
    return false
  if isBool:
    return readBoolKnob(obj, key).get(false)
  return isNonBoolKnobActive(obj, prov, key)

func checkRequires[T](
    p: CompiledPanel,
    obj: T,
    prov: KnobProvenance,
    deferred: Table[string, SourcedVal],
    parentOf: Table[string, string],
): Result[void, string] =
  for rule in p.requires:
    if not isKnobActive(obj, prov, parentOf, deferred, rule.src, rule.srcIsBool):
      continue
    if not isKnobActive(obj, prov, parentOf, deferred, rule.dst, rule.dstIsBool):
      return err(
        if rule.msg.len > 0: rule.msg
        else: "'" & rule.src & "' requires '" & rule.dst & "'"
      )
  return ok()

func checkConflicts[T](
    p: CompiledPanel,
    obj: T,
    prov: KnobProvenance,
    deferred: Table[string, SourcedVal],
    parentOf: Table[string, string],
): Result[void, string] =
  if p.conflicts.len == 0:
    return ok()
  for rule in p.conflicts:
    if isKnobActive(obj, prov, parentOf, deferred, rule.a, rule.aIsBool) and
        isKnobActive(obj, prov, parentOf, deferred, rule.b, rule.bIsBool):
      return err(
        if rule.msg.len > 0: rule.msg
        else: "'" & rule.a & "' conflicts with '" & rule.b & "'"
      )
  return ok()

func collectGateNotices[T](
    panel: CompiledPanel,
    metas: openArray[KnobMeta],
    obj: T,
    prov: KnobProvenance,
    deferred: Table[string, SourcedVal],
): seq[KnobNotice] =
  let metaParent = panelGateParentMap(panel, metas)
  var parentIdx: Table[string, int]
  for i, p in panel.gateParents:
    parentIdx[p] = i
  var byParent = newSeq[seq[KnobNotice]](panel.gateParents.len)
  var extra: seq[KnobNotice]
  for m in metas:
    if not metaParent.hasKey(m.name) or not prov.hasKey(m.name) or
        not outranks(panel.precedence, prov.getOrDefault(m.name), krDefault):
      continue
    let offParent = disabledGateAncestor(obj, metaParent, m.name)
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
    let n = KnobNotice(
      level: KnobNoticeLevel.knWarn,
      kind: KnobNoticeKind.nkGateIgnored,
      key: m.name,
      reason: "ignored because gate '" & offParent & "' is not enabled",
      detail: offParent,
    )
    if parentIdx.hasKey(offParent):
      byParent[parentIdx.getOrDefault(offParent)].add(n)
    else:
      extra.add(n)
  for bucket in byParent:
    result.add(bucket)
  result.add(extra)

func joinBucketSources(buckets: openArray[PrependBucket]): string =
  var parts: seq[string]
  for b in buckets:
    let lbl = if b.source.len > 0: b.source else: $b.rank
    if lbl notin parts:
      parts.add(lbl)
  return parts.join(" + ")

func formatMandatoryProbeErr(entry: OverlayEntry, probe: KnobProbeResult): string =
  if entry.mandatoryMsg.len > 0:
    return entry.mandatoryMsg
  return
    "overlay mandates '" & entry.key & "=" & probe.valStr & "' (cannot override with '" &
    probe.curStr & "')"

proc checkActiveRequired[T](
    effMetas: openArray[KnobMeta],
    parentOf: Table[string, string],
    obj: T,
    prov: KnobProvenance,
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
        not prov.hasKey(m.name)
    if missing:
      let msg = requiredMsgs.getOrDefault(m.name)
      return err(if msg.len > 0: msg else: "missing required knob: '" & m.name & "'")
  return ok()

# --- Single unified Layer 1 resolution engine ---------------------------------

type MergedOverlayState = object
  values: Table[string, SourcedVal]
  sources: Table[string, string]
  prependBuckets: Table[string, seq[PrependBucket]]
  mandatoryPrependRank: Table[string, KnobRank]

proc mergeRankedOverlays[T](
    panel: CompiledPanel,
    effBaseState: T,
    sortedOverlays: openArray[KnobOverlay],
    strictMandatory = true,
): Result[MergedOverlayState, string] =
  ## Step 1: Merge winning explicit values & ranked `prepend` buckets across all ranks.
  ## Pre-scans mandatory `prepend` entries so merging is strictly order-independent.
  var merged: MergedOverlayState
  var mandPrependEntry = initTable[string, OverlayEntry]()

  for rank in panel.precedence:
    for ov in sortedOverlays:
      if not sameRank(ov.rank, rank):
        continue
      for entry in ov.entries:
        if entry.key notin panel.prependKeys:
          continue
        let shownKey = if entry.source.len > 0: entry.source else: entry.key
        if not entry.val.isSeq:
          return err("invalid value for '" & shownKey & "': expected array")
        if not ?validateKnobVal(
          effBaseState, entry.key, entry.val, displayKey = shownKey
        ):
          return err("unknown overlay knob: '" & entry.key & "'")
        if entry.mandatory:
          if not mandPrependEntry.hasKey(entry.key):
            mandPrependEntry[entry.key] = entry
            merged.mandatoryPrependRank[entry.key] = ov.rank
          elif strictMandatory:
            let existingMand = mandPrependEntry.getOrDefault(entry.key)
            let cmpRes = ?compareTwoKnobVals(
              effBaseState,
              entry.key,
              existingMand.val,
              entry.val,
              displayKey = shownKey,
            )
            if cmpRes.differs:
              return err(formatMandatoryProbeErr(entry, cmpRes))

  var mandPrependConflict = initHashSet[string]()
  if not strictMandatory and mandPrependEntry.len > 0:
    for rank in panel.precedence:
      for ov in sortedOverlays:
        if not sameRank(ov.rank, rank):
          continue
        for entry in ov.entries:
          if entry.key in mandPrependEntry and entry.key notin mandPrependConflict:
            let mandEntry = mandPrependEntry.getOrDefault(entry.key)
            let shownKey = if entry.source.len > 0: entry.source else: entry.key
            let cmpRes = ?compareTwoKnobVals(
              effBaseState,
              entry.key,
              entry.val,
              mandEntry.val,
              displayKey = shownKey,
            )
            if cmpRes.differs:
              mandPrependConflict.incl(entry.key)

  var mandBucketAdded = initHashSet[string]()
  for rank in panel.precedence:
    for ov in sortedOverlays:
      if not sameRank(ov.rank, rank):
        continue
      for entry in ov.entries:
        let shownKey = if entry.source.len > 0: entry.source else: entry.key
        let srcLabel = formatEntrySource(ov, entry)
        if entry.key in panel.prependKeys:
          if mandPrependEntry.hasKey(entry.key) and entry.key notin mandPrependConflict:
            let mandEntry = mandPrependEntry.getOrDefault(entry.key)
            if strictMandatory:
              let cmpRes = ?compareTwoKnobVals(
                effBaseState,
                entry.key,
                entry.val,
                mandEntry.val,
                displayKey = shownKey,
              )
              if cmpRes.differs:
                return err(formatMandatoryProbeErr(mandEntry, cmpRes))
            if entry.key notin mandBucketAdded:
              mandBucketAdded.incl(entry.key)
              merged.prependBuckets.mgetOrPut(entry.key, @[]).add(
                (ov.rank, srcLabel, mandEntry.val)
              )
          else:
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
    merged.values[k] = SourcedVal(source: k, rank: buckets[0].rank, val: knobSeq(items))
    merged.sources[k] = joinBucketSources(buckets)
  return ok(merged)

proc applyMergedByGateDepth[T](
    nextObj: var T,
    effBaseState, schemaBase: T,
    hasSchemaBase: bool,
    merged: MergedOverlayState,
    baseDefaults: openArray[tuple[key, val: string]],
    parentOf: Table[string, string],
    nextProv: var KnobProvenance,
    nextDeferred: var Table[string, SourcedVal],
    nextSources: var Table[string, string],
): Result[void, string] =
  ## Step 2: Apply merged explicit values in gate-depth order and queue base defaults.
  var orderedKeys = newSeqOfCap[string](merged.values.len)
  for k in merged.values.keys():
    orderedKeys.add(k)
  orderedKeys.sort(
    func (a, b: string): int =
      cmp(knobGateDepth(parentOf, a), knobGateDepth(parentOf, b))
  )

  for k in orderedKeys:
    let sv = merged.values.getOrDefault(k)
    if isGateChainOn(nextObj, parentOf, k):
      if not sv.val.isSeq and sv.val.items.len == 1:
        let bRes = parseKnobScalar(bool, sv.val.items[0])
        if bRes.isOk() and bRes.get():
          seedOptGroupWithFallback(nextObj, effBaseState, schemaBase, hasSchemaBase, k)
      if not ?nextObj.applySchemaKnob(k, sv.val, displayKey = sv.source):
        return err("unknown overlay knob: '" & k & "'")
      nextDeferred.del(k)
    else:
      if not ?validateKnobVal(nextObj, k, sv.val, displayKey = sv.source):
        return err("unknown overlay knob: '" & k & "'")
      nextDeferred[k] = sv
    nextProv[k] = sv.rank
    nextSources[k] = merged.sources.getOrDefault(k, string(sv.rank))

  for (dk, dv) in baseDefaults:
    if not merged.values.hasKey(dk) and not nextDeferred.hasKey(dk):
      nextDeferred[dk] =
        SourcedVal(source: dk, rank: krDefault, val: knobVal(knobRaw(dv)))
  return ok()

proc verifyMandatoryAndNotices[T](
    panel: CompiledPanel,
    sortedOverlays: openArray[KnobOverlay],
    prependBuckets: Table[string, seq[PrependBucket]],
    mandatoryPrependRank: Table[string, KnobRank],
    nextObj, effBaseState, schemaBase: T,
    hasSchemaBase: bool,
    nextProv: KnobProvenance,
    nextDeferred: Table[string, SourcedVal],
    parentOf: Table[string, string],
    nextNotices: var seq[KnobNotice],
    enforceMandatory = true,
): Result[void, string] =
  ## Step 4: Validate all entries (zero struct copies), enforce mandatory postconditions,
  ## and emit structured override notices.
  for ov in sortedOverlays:
    for entry in ov.entries:
      let shownKey = if entry.source.len > 0: entry.source else: entry.key
      if entry.key in panel.prependKeys:
        if entry.mandatory:
          if enforceMandatory:
            let offAnc = disabledGateAncestor(nextObj, parentOf, entry.key)
            if offAnc.len > 0:
              return err(
                if entry.mandatoryMsg.len > 0: entry.mandatoryMsg
                else:
                  "mandatory knob '" & entry.key & "' is disabled because '" & offAnc &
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
              return err(formatMandatoryProbeErr(entry, cmpRes))
        elif enforceMandatory and entry.overrideMsg.len > 0 and
            mandatoryPrependRank.hasKey(entry.key) and
            outranks(
              panel.precedence, mandatoryPrependRank.getOrDefault(entry.key), ov.rank
            ):
          var finalItems: seq[KnobScalar]
          for b in prependBuckets.getOrDefault(entry.key):
            finalItems.add(b.val.items)
          let cmpRes = ?compareTwoKnobVals(
            nextObj, entry.key, knobSeq(finalItems), entry.val, displayKey = shownKey
          )
          if cmpRes.found and cmpRes.differs:
            nextNotices.add(
              KnobNotice(
                level: entry.overrideLevel,
                kind: KnobNoticeKind.nkShadowed,
                key: entry.key,
                reason: entry.overrideMsg,
                detail: "used=" & cmpRes.curStr & " discarded=" & cmpRes.valStr,
              )
            )
        continue

      let hasDef = nextDeferred.hasKey(entry.key)
      let defVal = if hasDef: nextDeferred.getOrDefault(entry.key).val else: KnobVal()
      let probe = ?probeLiveKnobVal(
        nextObj,
        effBaseState,
        schemaBase,
        hasSchemaBase,
        entry.key,
        entry.val,
        hasDef,
        defVal,
        displayKey = shownKey,
      )
      if not probe.found:
        return err("unknown overlay knob: '" & entry.key & "'")
      if enforceMandatory and entry.mandatory:
        let offAnc = disabledGateAncestor(nextObj, parentOf, entry.key)
        if offAnc.len > 0 and not probe.parsedFalse:
          return err(
            if entry.mandatoryMsg.len > 0: entry.mandatoryMsg
            else:
              "mandatory knob '" & entry.key & "' is disabled because '" & offAnc &
                "' is not enabled"
          )
        if offAnc.len == 0 and probe.differs:
          return err(formatMandatoryProbeErr(entry, probe))
      let hasHigher =
        nextProv.hasKey(entry.key) and
        outranks(panel.precedence, nextProv.getOrDefault(entry.key), ov.rank)
      if hasHigher and probe.differs and entry.overrideMsg.len > 0:
        nextNotices.add(
          KnobNotice(
            level: entry.overrideLevel,
            kind: KnobNoticeKind.nkShadowed,
            key: entry.key,
            reason: entry.overrideMsg,
            detail: "used=" & probe.curStr & " discarded=" & probe.valStr,
          )
        )
  return ok()

proc resolveSession[T](
    panel: CompiledPanel,
    session: var KnobSession[T],
    candidateOverlays: seq[KnobOverlay],
    invariant: KnobInvariant[T] = nil,
    validate = true,
    checkRequired = true,
    strictConstraints = true,
): Result[void, string] =
  for ov in candidateOverlays:
    if not hasRank(panel.precedence, ov.rank):
      return
        err("overlay rank '" & string(ov.rank) & "' is not declared in panel precedence")

  let effBaseState = session.replay.baseState
  let effMetas =
    if session.replay.baseMetas.len > 0: session.replay.baseMetas
    else: schemaMetas(effBaseState)
  let parentOf = panelGateParentMap(panel, effMetas)

  var sortedOverlays = candidateOverlays
  sortedOverlays.sort(
    func (a, b: KnobOverlay): int =
      cmp(rankIndex(panel.precedence, a.rank), rankIndex(panel.precedence, b.rank))
  )

  # Step 1: Merge winning explicit values & ranked `prepend` buckets.
  let merged = ?mergeRankedOverlays(
    panel, effBaseState, sortedOverlays, strictMandatory = strictConstraints
  )

  # Step 2: Apply merged explicit values in gate-depth order.
  var
    nextObj = effBaseState
    nextProv = initTable[string, KnobRank]()
    nextDeferred = initTable[string, SourcedVal]()
    nextNotices = session.replay.baseNotices
    nextSources = initTable[string, string]()
  ?applyMergedByGateDepth(
    nextObj,
    effBaseState,
    session.replay.schemaBaseState,
    session.replay.hasSchemaBase,
    merged,
    session.replay.baseDefaults,
    parentOf,
    nextProv,
    nextDeferred,
    nextSources,
  )

  # Step 3: Run implications and deferred replay to full fixpoint.
  ?stabilizeLawsAndReplay(
    panel,
    nextObj,
    effBaseState,
    session.replay.schemaBaseState,
    session.replay.hasSchemaBase,
    nextProv,
    nextDeferred,
    nextSources,
    parentOf,
    checkImpliesConflicts = strictConstraints,
  )

  # Step 4: Validate all entries, check mandatory postconditions, and collect notices.
  ?verifyMandatoryAndNotices(
    panel,
    sortedOverlays,
    merged.prependBuckets,
    merged.mandatoryPrependRank,
    nextObj,
    effBaseState,
    session.replay.schemaBaseState,
    session.replay.hasSchemaBase,
    nextProv,
    nextDeferred,
    parentOf,
    nextNotices,
    enforceMandatory = strictConstraints,
  )

  # Step 5: Strip un-provenanced defaults, copy priv fields, check laws & invariants.
  var cleanDeferred = initTable[string, SourcedVal]()
  for dk, sv in nextDeferred.pairs():
    if nextProv.hasKey(dk):
      cleanDeferred[dk] = sv

  copyPrivFields(nextObj, session.data)
  if validate:
    let reqRes = checkActiveRequired(
      effMetas,
      parentOf,
      nextObj,
      nextProv,
      session.replay.baseRequiredMsgs,
      session.replay.baseForbiddenKeys,
    )
    if checkRequired:
      ?reqRes
    ?panel.checkRequires(nextObj, nextProv, cleanDeferred, parentOf)
    ?panel.checkConflicts(nextObj, nextProv, cleanDeferred, parentOf)
    if checkRequired or reqRes.isOk():
      ?runKnobInvariants(nextObj)
      if session.replay.invariant != nil:
        ?session.replay.invariant(nextObj)
      if invariant != nil and invariant != session.replay.invariant:
        ?invariant(nextObj)

  let noticeMetas = effectiveMetasWithProv(nextObj, effMetas, nextProv)
  nextNotices.add(panel.collectGateNotices(noticeMetas, nextObj, nextProv, cleanDeferred))

  session.data = nextObj
  session.prov = nextProv
  session.notic = nextNotices
  session.replay.deferredChildren = cleanDeferred
  session.replay.sources = nextSources
  session.replay.appliedOverlays = candidateOverlays
  return ok()

# --- Public Layer 1 session lifecycle (`initSession`, `apply`, `retract`, `verify`) ---

proc initSurfaceSession*[T](
    panel: CompiledPanel,
    baseState: T,
    metas: openArray[KnobMeta] = @[],
    invariant: KnobInvariant[T] = nil,
    validate = true,
    baseNotices: openArray[KnobNotice] = @[],
    baseDefaults: openArray[tuple[key, val: string]] = @[],
    baseRequiredMsgs: Table[string, string] = initTable[string, string](),
    baseForbiddenKeys: openArray[string] = @[],
    schemaBaseState: T = default(T),
    hasSchemaBase = false,
): Result[KnobSession[T], string] =
  ## Internal Layer 2 entry point constructing a `KnobSession[T]` with surface metadata.
  var session = KnobSession[T](
    data: baseState,
    replay: KnobReplayLedger[T](
      initialized: true,
      baseState: baseState,
      schemaBaseState: schemaBaseState,
      hasSchemaBase: hasSchemaBase,
      baseMetas: (if metas.len > 0: @metas else: schemaMetas(baseState)),
      baseNotices: @baseNotices,
      baseDefaults: @baseDefaults,
      baseRequiredMsgs: baseRequiredMsgs,
      baseForbiddenKeys: @baseForbiddenKeys,
      invariant: invariant,
    ),
  )
  ?resolveSession(
    panel,
    session,
    @[],
    invariant = invariant,
    validate = validate,
    checkRequired = false,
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
  initSurfaceSession(
    panel, baseState, metas = metas, invariant = invariant, validate = validate
  )

proc apply*[T](
    panel: CompiledPanel,
    session: var KnobSession[T],
    overlays: openArray[KnobOverlay],
    invariant: KnobInvariant[T] = nil,
    validate = true,
    checkRequired = true,
): Result[void, string] =
  ## Transactionally applies one or more `KnobOverlay`s onto `session`.
  if not session.replay.initialized:
    return err("uninitialized KnobSession: construct via initSession")
  var nextApplied = session.replay.appliedOverlays
  for ov in overlays:
    var replacedIdx = -1
    if ov.name.len > 0:
      for i in 0 ..< nextApplied.len:
        if sameRank(nextApplied[i].rank, ov.rank) and nextApplied[i].name == ov.name:
          replacedIdx = i
          break
    if replacedIdx >= 0:
      nextApplied[replacedIdx] = ov
    else:
      nextApplied.add(ov)
  resolveSession(
    panel,
    session,
    nextApplied,
    invariant = invariant,
    validate = validate,
    checkRequired = checkRequired,
  )

proc apply*[T](
    panel: CompiledPanel,
    session: var KnobSession[T],
    overlay: KnobOverlay,
    invariant: KnobInvariant[T] = nil,
    validate = true,
    checkRequired = true,
): Result[void, string] =
  apply(
    panel,
    session,
    [overlay],
    invariant = invariant,
    validate = validate,
    checkRequired = checkRequired,
  )

proc applyScratch*[T](
    panel: CompiledPanel,
    session: var KnobSession[T],
    overlays: openArray[KnobOverlay],
    invariant: KnobInvariant[T] = nil,
): Result[void, string] =
  ## Internal intermediate-pass overlay application for fixpoint expanders:
  ## defers mandatory & implies-conflict rejection until final strict convergence.
  if not session.replay.initialized:
    return err("uninitialized KnobSession: construct via initSession")
  var nextApplied = session.replay.appliedOverlays
  for ov in overlays:
    var replacedIdx = -1
    if ov.name.len > 0:
      for i in 0 ..< nextApplied.len:
        if sameRank(nextApplied[i].rank, ov.rank) and nextApplied[i].name == ov.name:
          replacedIdx = i
          break
    if replacedIdx >= 0:
      nextApplied[replacedIdx] = ov
    else:
      nextApplied.add(ov)
  resolveSession(
    panel,
    session,
    nextApplied,
    invariant = invariant,
    validate = false,
    checkRequired = false,
    strictConstraints = false,
  )

proc retractManyScratch*[T](
    panel: CompiledPanel,
    session: var KnobSession[T],
    targets: openArray[(KnobRank, string)],
    invariant: KnobInvariant[T] = nil,
): Result[void, string] =
  ## Internal scratch batch retract for fixpoint expanders before re-expansion.
  if not session.replay.initialized:
    return err("uninitialized KnobSession: construct via initSession")
  for (rank, name) in targets:
    if name.len == 0:
      return err("cannot retract an unnamed overlay")
    if not hasRank(panel.precedence, rank):
      return err("overlay rank '" & string(rank) & "' is not declared in panel precedence")
  var filtered = newSeqOfCap[KnobOverlay](session.replay.appliedOverlays.len)
  for ov in session.replay.appliedOverlays:
    var drop = false
    for (rank, name) in targets:
      if sameRank(ov.rank, rank) and ov.name == name:
        drop = true
        break
    if not drop:
      filtered.add(ov)
  resolveSession(
    panel,
    session,
    filtered,
    invariant = invariant,
    validate = false,
    checkRequired = false,
    strictConstraints = false,
  )

proc retractMany*[T](
    panel: CompiledPanel,
    session: var KnobSession[T],
    targets: openArray[(KnobRank, string)],
    invariant: KnobInvariant[T] = nil,
    validate = true,
    checkRequired = true,
): Result[void, string] =
  ## Transactionally removes multiple named `(rank, name)` overlays in one pass.
  if not session.replay.initialized:
    return err("uninitialized KnobSession: construct via initSession")
  for (rank, name) in targets:
    if name.len == 0:
      return err("cannot retract an unnamed overlay")
    if not hasRank(panel.precedence, rank):
      return err("overlay rank '" & string(rank) & "' is not declared in panel precedence")
  var filtered = newSeqOfCap[KnobOverlay](session.replay.appliedOverlays.len)
  for ov in session.replay.appliedOverlays:
    var drop = false
    for (rank, name) in targets:
      if sameRank(ov.rank, rank) and ov.name == name:
        drop = true
        break
    if not drop:
      filtered.add(ov)
  resolveSession(
    panel,
    session,
    filtered,
    invariant = invariant,
    validate = validate,
    checkRequired = checkRequired,
  )

proc retract*[T](
    panel: CompiledPanel,
    session: var KnobSession[T],
    rank: KnobRank,
    name: string,
    invariant: KnobInvariant[T] = nil,
    validate = true,
    checkRequired = true,
): Result[void, string] =
  ## Transactionally removes a named overlay `(rank, name)` and replays `session`.
  retractMany(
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
  apply(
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
  verify(
    panel,
    baseState,
    [overlay],
    invariant = invariant,
    validate = validate,
    checkRequired = checkRequired,
  )

{.pop.}
