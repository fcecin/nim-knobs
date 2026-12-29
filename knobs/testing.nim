## Pure Layer 1 opt-in testing helpers for structural diffing and bounded
## per-knob lowering effect probing (`auditKnobEffects` / `verifyKnobEffects`).
## Imports zero `std/os`, zero `std/net`, and zero wire codecs.

{.push raises: [].}

import std/[algorithm, enumutils, macros, sets, strutils, tables, typetraits]

import results

import ./core
import ./internal/[gates, reflect, resolver, types]

export results
export reflect.fieldsDiffer

type
  KnobEffectReport* = object
    checked*: seq[string]
    ignored*: seq[string]
    unmapped*: seq[string]
    noSample*: seq[string]
    applyFailed*: Table[string, string]
    errorEffects*: seq[string]

  AuditBaseline[State, Target] = tuple[sess: KnobSession[State], target: Target]

func knobSamples*(_: typedesc[bool]): seq[KnobVal] =
  return @[toKnobVal(true), toKnobVal(false)]

func knobSamples*(_: typedesc[string]): seq[KnobVal] =
  return @[toKnobVal("knobs-probe-a"), toKnobVal("knobs-probe-b")]

func knobSamples*[T: SomeSignedInt](_: typedesc[T]): seq[KnobVal] =
  var picked: seq[T]
  when low(T).int64 <= 1'i64 and high(T).int64 >= 1'i64:
    picked.add(T(1))
  when low(T).int64 <= 2'i64 and high(T).int64 >= 2'i64:
    picked.add(T(2))
  if picked.len < 2 and low(T) notin picked:
    picked.add(low(T))
  if picked.len < 2 and high(T) notin picked:
    picked.add(high(T))
  if picked.len < 2 and low(T) < high(T):
    let nextVal = succ(low(T))
    if nextVal notin picked:
      picked.add(nextVal)
  var res = newSeqOfCap[KnobVal](picked.len)
  for v in picked:
    res.add(toKnobVal(v))
  return res

func knobSamples*[T: SomeUnsignedInt](_: typedesc[T]): seq[KnobVal] =
  var picked: seq[T]
  when low(T).uint64 <= 1'u64 and high(T).uint64 >= 1'u64:
    picked.add(T(1))
  when low(T).uint64 <= 2'u64 and high(T).uint64 >= 2'u64:
    picked.add(T(2))
  if picked.len < 2 and low(T) notin picked:
    picked.add(low(T))
  if picked.len < 2 and high(T) notin picked:
    picked.add(high(T))
  if picked.len < 2 and low(T) < high(T):
    let nextVal = succ(low(T))
    if nextVal notin picked:
      picked.add(nextVal)
  var res = newSeqOfCap[KnobVal](picked.len)
  for v in picked:
    res.add(toKnobVal(v))
  return res

func knobSamples*[T: SomeFloat](_: typedesc[T]): seq[KnobVal] =
  var picked: seq[T]
  when low(T) <= 1.5 and high(T) >= 1.5:
    picked.add(T(1.5))
  when low(T) <= 2.5 and high(T) >= 2.5:
    picked.add(T(2.5))
  if picked.len < 2 and low(T) notin picked:
    picked.add(low(T))
  if picked.len < 2 and high(T) notin picked:
    picked.add(high(T))
  var res = newSeqOfCap[KnobVal](picked.len)
  for v in picked:
    res.add(toKnobVal(v))
  return res

func knobSamples*[E: enum and not bool](_: typedesc[E]): seq[KnobVal] =
  var allNames: seq[string]
  when E is Ordinal:
    for v in E:
      allNames.add($v)
  else:
    for v in enumutils.items(E):
      allNames.add($v)
  var res: seq[KnobVal]
  if allNames.len > 0:
    res.add(toKnobVal(allNames[0]))
  if allNames.len > 1:
    res.add(toKnobVal(allNames[^1]))
  if allNames.len > 2:
    res.add(toKnobVal(allNames[1]))
  return res

proc knobSamples*[T](_: typedesc[Secret[T]]): seq[KnobVal] =
  mixin knobSamples
  return knobSamples(T)

proc knobSamples*[T](_: typedesc[Opt[T]]): seq[KnobVal] =
  mixin knobSamples
  return knobSamples(T)

proc knobSamples*[T](_: typedesc[seq[T]]): seq[KnobVal] =
  mixin knobSamples
  let elemSamples = knobSamples(T)
  var res = newSeqOfCap[KnobVal](elemSamples.len + 1)
  for es in elemSamples:
    if not es.isSeq and es.items.len == 1:
      res.add(knobSeq([es.items[0]]))
  if elemSamples.len >= 2 and not elemSamples[0].isSeq and elemSamples[0].items.len == 1 and
      not elemSamples[1].isSeq and elemSamples[1].items.len == 1:
    res.add(knobSeq([elemSamples[0].items[0], elemSamples[1].items[0]]))
  return res

proc distinctBaseSamples[T](_: typedesc[T]): seq[T] =
  type Base = typeof(distinctBase(default(T)))
  when Base is bool:
    return @[T(true), T(false)]
  elif Base is string:
    return @[T("knobs-probe-a"), T("knobs-probe-b")]
  elif Base is SomeSignedInt:
    var picked: seq[Base]
    when low(Base).int64 <= 1'i64 and high(Base).int64 >= 1'i64:
      picked.add(Base(1))
    when low(Base).int64 <= 2'i64 and high(Base).int64 >= 2'i64:
      picked.add(Base(2))
    if picked.len < 2 and low(Base) notin picked:
      picked.add(low(Base))
    if picked.len < 2 and high(Base) notin picked:
      picked.add(high(Base))
    var res = newSeqOfCap[T](picked.len)
    for v in picked:
      res.add(T(v))
    return res
  elif Base is SomeUnsignedInt:
    var picked: seq[Base]
    when low(Base).uint64 <= 1'u64 and high(Base).uint64 >= 1'u64:
      picked.add(Base(1))
    when low(Base).uint64 <= 2'u64 and high(Base).uint64 >= 2'u64:
      picked.add(Base(2))
    if picked.len < 2 and low(Base) notin picked:
      picked.add(low(Base))
    if picked.len < 2 and high(Base) notin picked:
      picked.add(high(Base))
    var res = newSeqOfCap[T](picked.len)
    for v in picked:
      res.add(T(v))
    return res
  elif Base is SomeFloat:
    var picked: seq[Base]
    when low(Base) <= 1.5 and high(Base) >= 1.5:
      picked.add(Base(1.5))
    when low(Base) <= 2.5 and high(Base) >= 2.5:
      picked.add(Base(2.5))
    if picked.len < 2 and low(Base) notin picked:
      picked.add(low(Base))
    if picked.len < 2 and high(Base) notin picked:
      picked.add(high(Base))
    var res = newSeqOfCap[T](picked.len)
    for v in picked:
      res.add(T(v))
    return res
  else:
    return @[]

proc knobSamples*[T: distinct](_: typedesc[T]): seq[KnobVal] =
  mixin knobSamples, toKnobScalar
  when compiles(distinctBase(default(T))):
    when compiles(toKnobScalar(default(T))):
      let vals = distinctBaseSamples(T)
      if vals.len > 0:
        var res = newSeqOfCap[KnobVal](vals.len)
        for v in vals:
          res.add(knobVal(toKnobScalar(v)))
        return res
    type Base = typeof(distinctBase(default(T)))
    when compiles(knobSamples(Base)):
      return knobSamples(Base)
    else:
      return @[]
  else:
    return @[]

proc collectStateSamples[T](
    obj: T,
    wanted: HashSet[string],
    samples: var Table[string, seq[KnobVal]],
    prefix = "",
) =
  mixin knobSamples
  for fname, fval in fieldPairs(obj):
    when fval.hasCustomPragma(knobGroup):
      let nextPfx = nextGroupPrefix(fval, prefix)
      collectStateSamples(fval, wanted, samples, nextPfx)
    elif fval.hasCustomPragma(knobOptGroup):
      const og = fval.getCustomPragmaVal(knobOptGroup)
      let toggleName = optNameFor(prefix, fname, og.toggle)
      if toggleName in wanted and not samples.hasKey(toggleName):
        samples[toggleName] = knobSamples(bool)
      let nextPfx = nextOptGroupPrefix(og.prefix, prefix)
      type Inner = typeof(fval.get())
      collectStateSamples(default(Inner), wanted, samples, nextPfx)
    elif fval.hasCustomPragma(knob):
      const kp = fval.getCustomPragmaVal(knob)
      let canon = optNameFor(prefix, fname, kp.name)
      if canon in wanted and not samples.hasKey(canon):
        when compiles(knobSamples(typeof(fval))):
          samples[canon] = knobSamples(typeof(fval))

func gatePrerequisiteSet(
    panel: CompiledPanel,
    parentOf: Table[string, string],
    metaSet: HashSet[string],
    seeds: openArray[string],
): seq[string] =
  ## Computes the atomic bool gate + `-->` prerequisite closure for `seeds`.
  var needed = initHashSet[string]()
  var queue: seq[string]
  template enqueue(k: string) =
    if k.len > 0 and k in metaSet and k notin needed:
      needed.incl(k)
      queue.add(k)

  for s in seeds:
    enqueue(s)
  var qi = 0
  while qi < queue.len:
    let cur = queue[qi]
    qi.inc()
    for anc in gateAncestors(parentOf, cur):
      enqueue(anc)
    for r in panel.requires:
      if r.src == cur and r.dstIsBool:
        enqueue(r.dst)
    for (src, dst) in panel.implies:
      if src == cur:
        enqueue(dst)
  var ordered = newSeqOfCap[string](needed.len)
  for k in needed:
    ordered.add(k)
  ordered.sort(
    func (a, b: string): int =
      let c = cmp(knobGateDepth(parentOf, a), knobGateDepth(parentOf, b))
      if c != 0:
        return c
      return cmp(a, b)
  )
  return ordered

proc verifyBaselineStable[State, Target](
    sess: KnobSession[State],
    target: Target,
    lower: proc(s: KnobSession[State]): Result[Target, string] {.gcsafe, raises: [].},
): Result[void, string] =
  let second = lower(sess).valueOr:
    return err("lower(session) is non-deterministic: second call failed: " & error)
  if fieldsDiffer(second, target):
    return err(
      "lower(session) is non-deterministic or Target contains pointer-compared/incomparable fields"
    )
  return ok()

proc buildMiniGateBaseline[State, Target](
    panel: CompiledPanel,
    seedSession: KnobSession[State],
    parentOf: Table[string, string],
    metaSet: HashSet[string],
    key: string,
    probeRank: KnobRank,
    lower: proc(s: KnobSession[State]): Result[Target, string] {.gcsafe, raises: [].},
): Result[Opt[AuditBaseline[State, Target]], string] =
  var chain = gateAncestors(parentOf, key)
  if chain.len == 0:
    return ok(Opt.none(AuditBaseline[State, Target]))
  chain.reverse()
  let prereqs = gatePrerequisiteSet(panel, parentOf, metaSet, chain)
  if prereqs.len == 0:
    return ok(Opt.none(AuditBaseline[State, Target]))
  var entries = newSeqOfCap[OverlayEntry](prereqs.len)
  for g in prereqs:
    entries.add(knobEntry(g, true))
  var cand = seedSession
  if panel.apply(cand, KnobOverlay(rank: probeRank, entries: entries)).isErr():
    return ok(Opt.none(AuditBaseline[State, Target]))
  if not isGateChainOn(cand.state, parentOf, key):
    return ok(Opt.none(AuditBaseline[State, Target]))
  let lowered = lower(cand)
  if lowered.isErr():
    return ok(Opt.none(AuditBaseline[State, Target]))
  ?verifyBaselineStable(cand, lowered.get(), lower)
  return ok(Opt.some((sess: cand, target: lowered.get())))

proc buildAuditBaselines[State, Target](
    panel: CompiledPanel,
    baseSession: KnobSession[State],
    parentOf: Table[string, string],
    metaSet: HashSet[string],
    probeRank: KnobRank,
    setupOverlays: openArray[KnobOverlay],
    lower: proc(s: KnobSession[State]): Result[Target, string] {.gcsafe, raises: [].},
): Result[
    tuple[
      baselines: seq[AuditBaseline[State, Target]],
      seedForOpen: KnobSession[State],
      openSess: KnobSession[State],
      openChanged: bool,
    ],
    string,
] =
  var baselines: seq[AuditBaseline[State, Target]]
  var firstLowerErr = ""

  var baseCheck = baseSession
  let baseValid = panel.apply(baseCheck, [], validate = true, checkRequired = true)
  if baseValid.isOk():
    let baseRes = lower(baseSession)
    if baseRes.isOk():
      ?verifyBaselineStable(baseSession, baseRes.get(), lower)
      baselines.add((sess: baseSession, target: baseRes.get()))
    else:
      firstLowerErr = baseRes.error()
  else:
    firstLowerErr = baseValid.error()

  var seedForOpen = baseSession
  if setupOverlays.len > 0:
    var setupSess = baseSession
    ?panel.apply(setupSess, setupOverlays)
    let setupTarget = lower(setupSess).valueOr:
      return err("setupOverlays session failed to lower: " & error)
    ?verifyBaselineStable(setupSess, setupTarget, lower)
    seedForOpen = setupSess
    baselines.add((sess: setupSess, target: setupTarget))

  # Open non-conflicting admitted gates atomically with their bool `-->` prerequisite sets.
  var admittedGates: seq[string]
  for g in panel.gateParents:
    if g in metaSet and g notin admittedGates:
      admittedGates.add(g)
  for child, parent in parentOf.pairs():
    if child in metaSet and parent in metaSet and parent notin admittedGates:
      admittedGates.add(parent)
  admittedGates.sort(
    func (a, b: string): int =
      let c = cmp(knobGateDepth(parentOf, a), knobGateDepth(parentOf, b))
      if c != 0:
        return c
      return cmp(a, b)
  )

  var openSess = seedForOpen
  var openChanged = false
  var lastOpenTarget: Target
  var pass = 0
  while pass < max(1, admittedGates.len):
    var progressed = false
    for g in admittedGates:
      if readBoolKnob(openSess.state, g).get(false):
        continue
      let prereqs = gatePrerequisiteSet(panel, parentOf, metaSet, [g])
      var entries = newSeqOfCap[OverlayEntry](prereqs.len)
      for pk in prereqs:
        if not readBoolKnob(openSess.state, pk).get(false):
          entries.add(knobEntry(pk, true))
      if entries.len == 0:
        continue
      var cand = openSess
      if panel.apply(cand, KnobOverlay(rank: probeRank, entries: entries)).isErr():
        continue
      if not readBoolKnob(cand.state, g).get(false):
        continue
      let candTarget = lower(cand)
      if candTarget.isOk():
        openSess = cand
        lastOpenTarget = candTarget.get()
        openChanged = true
        progressed = true
    if not progressed:
      break
    pass.inc()

  if openChanged:
    ?verifyBaselineStable(openSess, lastOpenTarget, lower)
    baselines.add((sess: openSess, target: lastOpenTarget))

  if baselines.len == 0:
    return err(
      "baseSession is invalid or failed to lower (supply setupOverlays): " &
        firstLowerErr
    )
  return ok((baselines, seedForOpen, openSess, openChanged))

proc tryProbeBaselines[State, Target](
    panel: CompiledPanel,
    key: string,
    cands: openArray[KnobVal],
    baselines: openArray[AuditBaseline[State, Target]],
    probeRank: KnobRank,
    expectErr: bool,
    lower: proc(s: KnobSession[State]): Result[Target, string] {.gcsafe, raises: [].},
    anyChanged: var bool,
    lastApplyErr: var string,
    lastLowerErr: var string,
    sawErrEffect: var bool,
): bool =
  for b in baselines:
    for sv in cands:
      var probed = b.sess
      let ov = KnobOverlay(rank: probeRank, entries: @[OverlayEntry(key: key, val: sv)])
      let appRes = panel.apply(probed, ov)
      if appRes.isErr():
        lastApplyErr = appRes.error()
        continue
      if key notin diff(probed.state, b.sess.state):
        continue
      anyChanged = true
      let lowRes = lower(probed)
      if lowRes.isOk():
        if fieldsDiffer(lowRes.get(), b.target):
          return true
      else:
        if expectErr:
          sawErrEffect = true
          return true
        lastLowerErr = lowRes.error()
  return false

proc probeKnobEffect[State, Target](
    panel: CompiledPanel,
    baseSession: KnobSession[State],
    seedForOpen: KnobSession[State],
    openSess: KnobSession[State],
    openChanged: bool,
    hasSetup: bool,
    baselines: openArray[AuditBaseline[State, Target]],
    parentOf: Table[string, string],
    metaSet: HashSet[string],
    key: string,
    cands: openArray[KnobVal],
    probeRank: KnobRank,
    expectErr: bool,
    lower: proc(s: KnobSession[State]): Result[Target, string] {.gcsafe, raises: [].},
    report: var KnobEffectReport,
): Result[void, string] =
  let gateParent = parentOf.getOrDefault(key)
  var openBaselines: seq[AuditBaseline[State, Target]]
  if gateParent.len > 0:
    for b in baselines:
      if isGateChainOn(b.sess.state, parentOf, key):
        openBaselines.add(b)
  else:
    openBaselines = @baselines

  var anyChanged = false
  var sawErrEffect = false
  var lastApplyErr = ""
  var lastLowerErr = ""

  var hasEffect = tryProbeBaselines(
    panel, key, cands, openBaselines, probeRank, expectErr, lower, anyChanged,
    lastApplyErr, lastLowerErr, sawErrEffect,
  )

  # On gated knobs, if no existing open baseline succeeded (e.g. a gate was closed or
  # another auto-opened gate conflicts with this child), try a minimal gate baseline.
  if not hasEffect and gateParent.len > 0:
    var fallbacks: seq[AuditBaseline[State, Target]]
    if openBaselines.len == 0:
      let mOpen = ?buildMiniGateBaseline(
        panel, openSess, parentOf, metaSet, key, probeRank, lower
      )
      if mOpen.isSome():
        fallbacks.add(mOpen.get())
    if openChanged or openBaselines.len == 0:
      let mSeed = ?buildMiniGateBaseline(
        panel, seedForOpen, parentOf, metaSet, key, probeRank, lower
      )
      if mSeed.isSome():
        fallbacks.add(mSeed.get())
    if hasSetup:
      let mBase = ?buildMiniGateBaseline(
        panel, baseSession, parentOf, metaSet, key, probeRank, lower
      )
      if mBase.isSome():
        fallbacks.add(mBase.get())
    if fallbacks.len > 0:
      openBaselines.add(fallbacks)
      hasEffect = tryProbeBaselines(
        panel, key, cands, fallbacks, probeRank, expectErr, lower, anyChanged,
        lastApplyErr, lastLowerErr, sawErrEffect,
      )

  if hasEffect:
    report.checked.add(key)
    if sawErrEffect:
      report.errorEffects.add(key)
  elif not anyChanged:
    if gateParent.len > 0 and openBaselines.len == 0:
      report.applyFailed[key] =
        "gate '" & gateParent & "' could not be opened (supply setupOverlays)"
    elif lastApplyErr.len > 0:
      report.applyFailed[key] = lastApplyErr
    else:
      report.applyFailed[key] =
        "no sample differed from baseline state (supply sampleOverrides)"
  elif lastLowerErr.len > 0:
    report.applyFailed[key] =
      "lower failed unexpectedly (add to expectErrorKeys if intentional): " &
      lastLowerErr
  else:
    report.unmapped.add(key)
  return ok()

proc auditKnobEffects*[State, Target](
    panel: CompiledPanel,
    baseSession: KnobSession[State],
    metas: openArray[KnobMeta],
    probeRank: KnobRank,
    lower: proc(s: KnobSession[State]): Result[Target, string] {.gcsafe, raises: [].},
    setupOverlays: openArray[KnobOverlay] = [],
    sampleOverrides: Table[string, seq[KnobVal]] = initTable[string, seq[KnobVal]](),
    ignoreKeys: openArray[string] = [],
    expectErrorKeys: openArray[string] = [],
): Result[KnobEffectReport, string] =
  ## Empirically probes every non-ignored knob in canonical `metas` (pass `metas<Surf>()`,
  ## not `wireMetas<Surf>()`) through real `KnobOverlay` resolution and `fieldsDiffer`.
  mixin knobSamples
  if not hasRank(panel.precedence, probeRank):
    return
      err("probeRank '" & string(probeRank) & "' is not declared in panel precedence")

  var metaSet = initHashSet[string]()
  for m in metas:
    metaSet.incl(m.name)

  var ignoreSet = initHashSet[string]()
  for k in ignoreKeys:
    if k notin metaSet:
      return err("ignoreKeys references unknown knob: '" & k & "'")
    ignoreSet.incl(k)

  var expectErrSet = initHashSet[string]()
  for k in expectErrorKeys:
    if k notin metaSet:
      return err("expectErrorKeys references unknown knob: '" & k & "'")
    expectErrSet.incl(k)

  for k in sampleOverrides.keys():
    if k notin metaSet:
      return err("sampleOverrides references unknown knob: '" & k & "'")

  let parentOf = baseSession.sessionGateParentMap()
  let (baselines, seedForOpen, openSess, openChanged) = ?buildAuditBaselines(
    panel, baseSession, parentOf, metaSet, probeRank, setupOverlays, lower
  )

  var wantedSamples = initHashSet[string]()
  for m in metas:
    if m.name notin ignoreSet and not sampleOverrides.hasKey(m.name):
      wantedSamples.incl(m.name)
  var autoSamples = initTable[string, seq[KnobVal]]()
  collectStateSamples(baseSession.state, wantedSamples, autoSamples)

  var report = KnobEffectReport(applyFailed: initTable[string, string]())
  for m in metas:
    if m.name in ignoreSet:
      report.ignored.add(m.name)
      continue
    let cands =
      if sampleOverrides.hasKey(m.name):
        sampleOverrides.getOrDefault(m.name)
      else:
        autoSamples.getOrDefault(m.name)
    if cands.len == 0:
      report.noSample.add(m.name)
      continue
    ?probeKnobEffect(
      panel,
      baseSession,
      seedForOpen,
      openSess,
      openChanged,
      setupOverlays.len > 0,
      baselines,
      parentOf,
      metaSet,
      m.name,
      cands,
      probeRank,
      m.name in expectErrSet,
      lower,
      report,
    )

  return ok(report)

proc verifyKnobEffects*[State, Target](
    panel: CompiledPanel,
    baseSession: KnobSession[State],
    metas: openArray[KnobMeta],
    probeRank: KnobRank,
    lower: proc(s: KnobSession[State]): Result[Target, string] {.gcsafe, raises: [].},
    setupOverlays: openArray[KnobOverlay] = [],
    sampleOverrides: Table[string, seq[KnobVal]] = initTable[string, seq[KnobVal]](),
    ignoreKeys: openArray[string] = [],
    expectErrorKeys: openArray[string] = [],
): Result[void, string] =
  ## Verifies that every non-ignored knob in canonical `metas` affects `Target`.
  mixin knobSamples
  let report = ?auditKnobEffects(
    panel,
    baseSession,
    metas,
    probeRank,
    lower,
    setupOverlays = setupOverlays,
    sampleOverrides = sampleOverrides,
    ignoreKeys = ignoreKeys,
    expectErrorKeys = expectErrorKeys,
  )
  var errs: seq[string]
  if report.unmapped.len > 0:
    errs.add("unmapped knobs with no effect: " & report.unmapped.join(", "))
  if report.noSample.len > 0:
    errs.add("knobs missing samples: " & report.noSample.join(", "))
  if report.applyFailed.len > 0:
    var parts: seq[string]
    for k, msg in report.applyFailed.pairs():
      parts.add(k & " (" & msg & ")")
    parts.sort()
    errs.add("knobs failed to probe: " & parts.join("; "))
  if errs.len > 0:
    return err(errs.join(" | "))
  return ok()

{.pop.}
