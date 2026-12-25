## Layer 2 surface compiler, `KnobLoad[T]` case object, and wire-to-overlay drivers.
## Every surface and standalone load compiles into named `KnobOverlay`s and runs
## through the single Layer 1 `resolver.initSession` / `resolver.apply` engine.

{.push raises: [].}

import std/[sets, strutils, tables], results
import ./[gates, parsers, prover, reflect, resolver, types, wire_cli, wire_json]

type
  SurfaceSpec* = object
    name*, prog*, version*, tomlVia*: string
    speaks*, envPrefixes*, admits*: seq[string]
    requires*: seq[KnobKeyMsgRule]
    forbids*: seq[KnobKeyMsgRule]
    defaults*: seq[tuple[key, val: string]]
    descriptions*: seq[KnobKeyMsgRule]
    renames*: seq[tuple[key, wireName: string]]

  CompiledSurface* = object
    name*, prog*, version*, tomlVia*: string
    speaks*: set[WireCodec]
    envPrefixes*: seq[string]
    metas*: seq[KnobMeta]
    requiredKeys*, forbiddenKeys*: seq[string]
    requiredMsgs*, forbiddenMsgs*: Table[string, string]
    defaults*: seq[tuple[key, val: string]]
    wireToCanonical*, canonicalToWire*: Table[string, string]

  KnobLoad*[T] = object
    ## Type-safe Layer 2 load result: `klLoaded` carries a validated `KnobSession[T]`.
    case kind*: KnobLoadKind
    of KnobLoadKind.klLoaded:
      session*: KnobSession[T]
    of KnobLoadKind.klHelp, KnobLoadKind.klVersion:
      text*: string

func `$`*[T](loaded: KnobLoad[T]): string =
  case loaded.kind
  of KnobLoadKind.klHelp:
    "KnobLoad(kind: klHelp)"
  of KnobLoadKind.klVersion:
    "KnobLoad(kind: klVersion, text: " & loaded.text & ")"
  of KnobLoadKind.klLoaded:
    "KnobLoad(kind: klLoaded, state: " & formatKnobs(loaded.session.state) & ")"

func parseWireCodec(s: string): WireCodec =
  for v in WireCodec:
    if $v == s:
      return v
  raiseAssert("unknown wire codec: '" & s & "'")

func assertCliNamesAvailable(metas: openArray[KnobMeta], label: string) =
  for m in metas:
    doAssert m.name notin ["help", "version"],
      label & " uses CLI-reserved knob name: '" & m.name & "'"
    if m.alias.len > 0:
      doAssert m.alias.toLowerAscii() notin ["help", "version"],
        label & " uses CLI-reserved alias '" & m.alias & "' on '" & m.name & "'"
    if m.abbr.len > 0:
      doAssert m.abbr.toLowerAscii() notin ["h", "v", "help", "version"],
        label & " uses CLI-reserved short option '-" & m.abbr & "' on '" & m.name & "'"

func validateSurfaceCodecs(
    panel: CompiledPanel, sSpec: SurfaceSpec
): set[WireCodec] =
  for cName in sSpec.speaks:
    let codec = parseWireCodec(cName)
    result.incl(codec)
    let needed =
      case codec
      of WireCodec.wcCli: krCli
      of WireCodec.wcEnv: krEnv
      of WireCodec.wcToml: krToml
      of WireCodec.wcJson: krJson
    doAssert needed in panel.precedence,
      "surface '" & sSpec.name & "' speaks " & cName & " but panel precedence omits " &
        cName
  doAssert result.len > 0, "surface '" & sSpec.name & "' must declare at least one codec"
  if WireCodec.wcEnv in result:
    doAssert sSpec.envPrefixes.len > 0,
      "surface '" & sSpec.name & "' speaks env without any prefix"
    for ep in sSpec.envPrefixes:
      doAssert isValidEnvPrefix(ep),
        "surface '" & sSpec.name & "' has an invalid env prefix: '" & ep & "'"
  if sSpec.prog.len > 0:
    doAssert sSpec.prog.strip().len > 0,
      "surface '" & sSpec.name & "' prog must not be whitespace-only"

func proveSurfaceConflicts(
    panel: CompiledPanel,
    surfName: string,
    idx: PanelNameIndex,
    enriched: Table[string, KnobMeta],
    admittedOrder: openArray[string],
    admittedSet: HashSet[string],
    requiredKeys: openArray[string],
    defaultsMap: Table[string, string],
) =
  if panel.conflicts.len == 0:
    return
  var impliesMap, requiresMap: Table[string, seq[string]]
  for (s, d) in panel.implies:
    impliesMap.mgetOrPut(s, @[]).add(d)
  for r in panel.requires:
    requiresMap.mgetOrPut(r.src, @[]).add(r.dst)
  let gateParentMap = panelGateParentMap(panel)

  var reqSeeds: seq[string]
  var surfReqByGate = initTable[string, seq[string]]()
  for k in requiredKeys:
    let m = enriched.getOrDefault(k)
    if m.isBool:
      continue
    if m.parent.len == 0:
      reqSeeds.add(k)
    else:
      surfReqByGate.mgetOrPut(m.parent, @[]).add(k)
  for k in idx.allNames:
    let m = enriched.getOrDefault(k)
    let forcedDefault =
      m.defaultIrrevocable or (m.optIrrevocable and defaultsMap.hasKey(k)) or (
        k notin admittedSet and (
          m.defaultActive or (m.isBool and m.defaultValue.toLowerAscii() == "true") or
          (m.isRepeatable and m.defaultValue.len > 0 and m.defaultValue != "[]") or
          (m.typeName == "string" and m.defaultValue.strip().len > 0)
        )
      )
    if not forcedDefault:
      continue
    if m.parent.len == 0:
      if k notin reqSeeds:
        reqSeeds.add(k)
    elif k notin surfReqByGate.getOrDefault(m.parent):
      surfReqByGate.mgetOrPut(m.parent, @[]).add(k)
  if reqSeeds.len > 0:
    let forced = forcedClosure(
      reqSeeds, impliesMap, requiresMap, gateParentMap, surfReqByGate
    )
    for c in panel.conflicts:
      doAssert not (c.a in forced and c.b in forced),
        "unsatisfiable surface '" & surfName &
          "': required knobs force mutually exclusive '" & c.a & "' and '" & c.b & "'"
  for u in admittedOrder:
    let forced = forcedClosure(
      @[u] & reqSeeds, impliesMap, requiresMap, gateParentMap, surfReqByGate
    )
    for c in panel.conflicts:
      doAssert not (c.a in forced and c.b in forced),
        "unsatisfiable surface '" & surfName & "': activating '" & u &
          "' forces mutually exclusive '" & c.a & "' and '" & c.b & "'"

func compileSurface*(
    panel: CompiledPanel,
    sSpec: SurfaceSpec,
    groups: openArray[(string, string, seq[KnobMeta])],
): CompiledSurface =
  ## Compiles and proves a Layer 2 `SurfaceSpec` against a compiled Layer 1 panel at CTFE.
  let idx = collectGroups(groups)
  var enriched = initTable[string, KnobMeta]()
  for em in enrichPanelMetas(panel, idx.allMetas):
    enriched[em.name] = em
  let codecs = validateSurfaceCodecs(panel, sSpec)

  var admittedOrder, forbiddenKeys, requiredKeys: seq[string]
  var admittedSet, forbiddenSet = initHashSet[string]()
  var forbiddenMsgs, requiredMsgs = initTable[string, string]()

  for target in sSpec.admits:
    for k in expandTarget(target, idx):
      if k notin admittedSet:
        admittedSet.incl(k)
        admittedOrder.add(k)
  for rule in sSpec.forbids:
    for k in expandTarget(rule.key, idx):
      doAssert k notin admittedSet,
        "surface '" & sSpec.name & "' admits and forbids '" & k & "'"
      if k notin forbiddenSet:
        forbiddenSet.incl(k)
        forbiddenKeys.add(k)
      if rule.msg.len > 0:
        forbiddenMsgs[k] = rule.msg
  for rule in sSpec.requires:
    for k in expandTarget(rule.key, idx):
      doAssert k in admittedSet and k notin forbiddenSet,
        "surface '" & sSpec.name & "' requires non-admitted/forbidden '" & k & "'"
      if k notin requiredKeys:
        requiredKeys.add(k)
      if rule.msg.len > 0:
        requiredMsgs[k] = rule.msg

  var resolvedDefaults: seq[tuple[key, val: string]]
  var defaultsMap: Table[string, string]
  for (rawK, v) in sSpec.defaults:
    let expanded = expandTarget(rawK, idx)
    doAssert expanded.len == 1 and expanded[0] in admittedSet,
      "surface '" & sSpec.name & "' sets default on non-admitted '" & rawK & "'"
    let k = expanded[0]
    doAssert not defaultsMap.hasKey(k),
      "surface '" & sSpec.name & "' sets duplicate default on '" & k & "'"
    defaultsMap[k] = v
    resolvedDefaults.add((k, v))

  var reachableGates = initHashSet[string]()
  for k in admittedSet:
    if enriched.getOrDefault(k).isBool:
      reachableGates.incl(k)
  while true:
    var progressed = false
    for k in idx.allNames:
      let m = enriched.getOrDefault(k)
      if k in reachableGates or not m.isBool:
        continue
      let effTrue = m.defaultActive or m.defaultValue.toLowerAscii() == "true"
      if effTrue and (m.parent.len == 0 or m.parent in reachableGates):
        reachableGates.incl(k)
        progressed = true
    if not progressed:
      break

  for k in idx.allNames:
    let m = enriched.getOrDefault(k)
    if m.required and k notin forbiddenSet and
        (m.parent.len == 0 or m.parent in reachableGates):
      doAssert k in admittedSet,
        "surface '" & sSpec.name & "' omits required knob '" & k &
          "' (admit it or explicitly forbid it)"
  for k in admittedOrder:
    if enriched.getOrDefault(k).required and k notin requiredKeys:
      requiredKeys.add(k)

  proveSurfaceConflicts(
    panel, sSpec.name, idx, enriched, admittedOrder, admittedSet, requiredKeys, defaultsMap
  )

  for k in idx.allNames:
    let m = enriched.getOrDefault(k)
    if k in admittedSet:
      continue
    let gateReachable = m.parent.len == 0 or m.parent in reachableGates
    if not gateReachable:
      continue
    let defActive = m.defaultActive or (m.isBool and m.defaultValue.toLowerAscii() == "true")
    if m.implies.len > 0 and m.isBool and defActive:
      doAssert false,
        "surface '" & sSpec.name & "' can activate default-true implies source '" & k &
          "' without admitting it"
    if m.requires.len > 0 and defActive:
      for reqTarget in m.requires:
        let tm = enriched.getOrDefault(reqTarget)
        var targetAlwaysOn =
          tm.defaultActive or (tm.isBool and tm.defaultValue.toLowerAscii() == "true")
        var anc = tm.parent
        var hops = 0
        while targetAlwaysOn and anc.len > 0 and hops <= enriched.len:
          let am = enriched.getOrDefault(anc)
          if not (
            am.defaultActive or (am.isBool and am.defaultValue.toLowerAscii() == "true")
          ):
            targetAlwaysOn = false
            break
          anc = am.parent
          hops.inc()
        if reqTarget notin admittedSet and not targetAlwaysOn:
          doAssert false,
            "surface '" & sSpec.name & "' can activate default-active requires source '" &
              k & "' without admitting target '" & reqTarget & "'"

  var resolvedTomlVia = ""
  if sSpec.tomlVia.len > 0:
    let expanded = expandTarget(sSpec.tomlVia, idx)
    doAssert expanded.len == 1, "surface toml via must name one knob"
    resolvedTomlVia = expanded[0]
  let effectiveTomlVia = if resolvedTomlVia.len > 0: resolvedTomlVia else: "config-file"
  if WireCodec.wcToml in codecs:
    doAssert effectiveTomlVia in admittedSet,
      "surface '" & sSpec.name & "' speaks toml but '" & effectiveTomlVia &
        "' is not admitted"
    let tm = enriched.getOrDefault(effectiveTomlVia)
    doAssert tm.parent.len == 0,
      "surface '" & sSpec.name & "' toml via '" & effectiveTomlVia &
        "' cannot be inside a gated group"
    doAssert tm.typeName in ["string", "Opt[string]"],
      "surface '" & sSpec.name & "' toml via '" & effectiveTomlVia &
        "' must be a string or Opt[string] knob"

  var descMap = initTable[string, string]()
  for rule in sSpec.descriptions:
    let expanded = expandTarget(rule.key, idx)
    doAssert expanded.len == 1 and expanded[0] in admittedSet,
      "surface '" & sSpec.name & "' describes non-admitted '" & rule.key & "'"
    let k = expanded[0]
    doAssert rule.msg.strip().len > 0,
      "surface '" & sSpec.name & "' description for '" & k & "' must not be empty"
    doAssert not descMap.hasKey(k),
      "surface '" & sSpec.name & "' sets duplicate description on '" & k & "'"
    descMap[k] = rule.msg

  var removedCollision = initHashSet[string]()
  for rem in panel.removed:
    let kebab = normalizeAliasKebab(rem.key)
    removedCollision.incl(rem.key.toLowerAscii())
    removedCollision.incl(kebab)
    removedCollision.incl(kebab.replace("-", ""))

  var forbiddenCollision = initHashSet[string]()
  for fk in forbiddenKeys:
    if enriched.hasKey(fk):
      let fm = enriched.getOrDefault(fk)
      forbiddenCollision.incl(fm.name)
      forbiddenCollision.incl(fm.name.replace("-", ""))
      if fm.alias.len > 0:
        let ak = normalizeAliasKebab(fm.alias)
        forbiddenCollision.incl(fm.alias.toLowerAscii())
        forbiddenCollision.incl(ak)
        forbiddenCollision.incl(ak.replace("-", ""))
      if fm.abbr.len > 0:
        forbiddenCollision.incl(fm.abbr.toLowerAscii())

  var canonicalToWire = initTable[string, string]()
  var wireToCanonical = initTable[string, string]()
  for (rawK, rawWire) in sSpec.renames:
    let expanded = expandTarget(rawK, idx)
    doAssert expanded.len == 1 and expanded[0] in admittedSet,
      "surface '" & sSpec.name & "' renames non-admitted '" & rawK & "'"
    let k = expanded[0]
    let w = rawWire.strip()
    doAssert isValidKebab(w),
      "surface '" & sSpec.name & "' rename target '" & rawWire & "' must be kebab-case"
    doAssert not canonicalToWire.hasKey(k),
      "surface '" & sSpec.name & "' sets duplicate rename on '" & k & "'"
    doAssert not wireToCanonical.hasKey(w),
      "surface '" & sSpec.name & "' renames two knobs to '" & w & "'"
    doAssert w notin removedCollision and w.replace("-", "") notin removedCollision,
      "surface '" & sSpec.name & "' rename target '" & w &
        "' collides with a removed key"
    doAssert w notin forbiddenCollision and w.replace("-", "") notin forbiddenCollision,
      "surface '" & sSpec.name & "' rename target '" & w &
        "' collides with a forbidden knob"
    canonicalToWire[k] = w
    wireToCanonical[w] = k

  var sMetas = newSeqOfCap[KnobMeta](admittedOrder.len)
  var sCanonIds = newSeqOfCap[string](admittedOrder.len)
  for k in admittedOrder:
    var em = enriched.getOrDefault(k)
    if k in requiredKeys:
      em.required = true
    if em.required and canonicalToWire.hasKey(k) and not requiredMsgs.hasKey(k):
      requiredMsgs[k] =
        "missing required knob: '" & canonicalToWire.getOrDefault(k) & "'"
    if descMap.hasKey(k):
      em.desc = descMap.getOrDefault(k)
    if defaultsMap.hasKey(k):
      let dv = defaultsMap.getOrDefault(k)
      em.defaultValue =
        if "Secret[" in em.typeName:
          if dv.len > 0: "<redacted>" else: ""
        else:
          dv
    if em.parent.len > 0:
      doAssert em.parent in admittedSet,
        "surface '" & sSpec.name & "' admits '" & em.name & "' without gate parent '" &
          em.parent & "'"
    for target in em.implies:
      doAssert target in admittedSet,
        "surface '" & sSpec.name & "' admits '" & em.name & "' without implied target '" &
          target & "'"
    for target in em.requires:
      doAssert target in admittedSet,
        "surface '" & sSpec.name & "' admits '" & em.name & "' without required target '" &
          target & "'"
    var liveConflicts: seq[string]
    for target in em.conflicts:
      if target in admittedSet:
        liveConflicts.add(target)
    em.conflicts = liveConflicts
    if canonicalToWire.len > 0:
      if canonicalToWire.hasKey(em.name):
        em.name = canonicalToWire.getOrDefault(em.name)
      if em.parent.len > 0 and canonicalToWire.hasKey(em.parent):
        em.parent = canonicalToWire.getOrDefault(em.parent)
      for i in 0 ..< em.implies.len:
        if canonicalToWire.hasKey(em.implies[i]):
          em.implies[i] = canonicalToWire.getOrDefault(em.implies[i])
      for i in 0 ..< em.requires.len:
        if canonicalToWire.hasKey(em.requires[i]):
          em.requires[i] = canonicalToWire.getOrDefault(em.requires[i])
      for i in 0 ..< em.conflicts.len:
        if canonicalToWire.hasKey(em.conflicts[i]):
          em.conflicts[i] = canonicalToWire.getOrDefault(em.conflicts[i])
    sMetas.add(em)
    sCanonIds.add("admitted:" & k)
  assertSchemaUnique(sMetas)
  if WireCodec.wcEnv in codecs:
    var seenEnv = initTable[string, tuple[ownerId, label: string]]()
    var envEntries = newSeqOfCap[tuple[ownerId: string, meta: KnobMeta]](
      sMetas.len + forbiddenKeys.len
    )
    for i, m in sMetas:
      envEntries.add((sCanonIds[i], m))
    for fk in forbiddenKeys:
      if enriched.hasKey(fk):
        envEntries.add(("forbidden:" & fk, enriched.getOrDefault(fk)))
    for item in envEntries:
      let m = item.meta
      let mainEnv = m.name.toUpperAscii().replace("-", "_")
      doAssert not seenEnv.hasKey(mainEnv) or
          seenEnv.getOrDefault(mainEnv).ownerId == item.ownerId,
        "surface '" & sSpec.name & "' has colliding env key '" & mainEnv & "' for '" &
          m.name & "' and '" & seenEnv.getOrDefault(mainEnv).label & "'"
      seenEnv[mainEnv] = (item.ownerId, m.name)
      if m.alias.len > 0:
        let aliasEnv = normalizeAliasKebab(m.alias).toUpperAscii().replace("-", "_")
        doAssert not seenEnv.hasKey(aliasEnv) or
            seenEnv.getOrDefault(aliasEnv).ownerId == item.ownerId,
          "surface '" & sSpec.name & "' has colliding env key '" & aliasEnv &
            "' for '" & m.name & "' and '" & seenEnv.getOrDefault(aliasEnv).label & "'"
        seenEnv[aliasEnv] = (item.ownerId, m.name)
  if WireCodec.wcJson in codecs:
    var seenJson = initTable[string, tuple[ownerId, label: string]]()
    var jsonEntries = newSeqOfCap[tuple[ownerId: string, meta: KnobMeta]](
      sMetas.len + forbiddenKeys.len
    )
    for i, m in sMetas:
      jsonEntries.add((sCanonIds[i], m))
    for fk in forbiddenKeys:
      if enriched.hasKey(fk):
        jsonEntries.add(("forbidden:" & fk, enriched.getOrDefault(fk)))
    for item in jsonEntries:
      let m = item.meta
      var jsonKeys = @[m.name, m.name.replace("-", "")]
      if m.alias.len > 0:
        jsonKeys.add(m.alias.toLowerAscii())
        jsonKeys.add(normalizeAliasKebab(m.alias))
      for jk in jsonKeys:
        if jk.len == 0:
          continue
        doAssert not seenJson.hasKey(jk) or
            seenJson.getOrDefault(jk).ownerId == item.ownerId,
          "surface '" & sSpec.name & "' has colliding JSON key '" & jk & "' for '" &
            m.name & "' and '" & seenJson.getOrDefault(jk).label & "'"
        seenJson[jk] = (item.ownerId, m.name)
  if WireCodec.wcCli in codecs:
    assertCliNamesAvailable(sMetas, "surface '" & sSpec.name & "'")
  let wireTomlVia = canonicalToWire.getOrDefault(effectiveTomlVia, effectiveTomlVia)
  return CompiledSurface(
    name: sSpec.name,
    prog: (if sSpec.prog.len > 0: sSpec.prog else: sSpec.name.toLowerAscii()),
    version: sSpec.version,
    tomlVia: wireTomlVia,
    speaks: codecs,
    envPrefixes: sSpec.envPrefixes,
    metas: sMetas,
    requiredKeys: requiredKeys,
    forbiddenKeys: forbiddenKeys,
    requiredMsgs: requiredMsgs,
    forbiddenMsgs: forbiddenMsgs,
    defaults: resolvedDefaults,
    wireToCanonical: wireToCanonical,
    canonicalToWire: canonicalToWire,
  )

# --- Surface defaults & unified rejection table -------------------------------

func canonicalSurfaceMetas*(surf: CompiledSurface): seq[KnobMeta] =
  if surf.wireToCanonical.len == 0:
    return surf.metas
  result = newSeqOfCap[KnobMeta](surf.metas.len)
  for m in surf.metas:
    var cm = m
    cm.name = surf.wireToCanonical.getOrDefault(cm.name, cm.name)
    if cm.parent.len > 0:
      cm.parent = surf.wireToCanonical.getOrDefault(cm.parent, cm.parent)
    for i in 0 ..< cm.implies.len:
      cm.implies[i] = surf.wireToCanonical.getOrDefault(cm.implies[i], cm.implies[i])
    for i in 0 ..< cm.requires.len:
      cm.requires[i] = surf.wireToCanonical.getOrDefault(cm.requires[i], cm.requires[i])
    for i in 0 ..< cm.conflicts.len:
      cm.conflicts[i] =
        surf.wireToCanonical.getOrDefault(cm.conflicts[i], cm.conflicts[i])
    result.add(cm)

proc applySurfaceBaseDefaults*[T](
    panel: CompiledPanel, initVal: T, surf: CompiledSurface
): Result[tuple[state: T, deferredDefaults: seq[tuple[key, val: string]]], string] =
  ## Applies explicit surface defaults in gate-depth order without running `implies`,
  ## returning defaults inside disabled `knobOptGroup`s to replay once opened.
  var state = initVal
  var deferredDefaults: seq[tuple[key, val: string]]
  let canonMetas = canonicalSurfaceMetas(surf)
  let parentOf = panelGateParentMap(panel, canonMetas)
  var maxDepth = 0
  for (k, _) in surf.defaults:
    maxDepth = max(maxDepth, knobGateDepth(parentOf, k))
  for d in 0 .. maxDepth:
    for (k, v) in surf.defaults:
      if knobGateDepth(parentOf, k) != d:
        continue
      let val = knobVal(knobRaw(v))
      if not isDisabledOptGroupChild(state, k):
        if not ?state.applySchemaKnob(k, val, displayKey = k):
          return err("unknown default knob '" & k & "' on surface '" & surf.name & "'")
      else:
        if not ?validateKnobVal(state, k, val, displayKey = k):
          return err("unknown default knob '" & k & "' on surface '" & surf.name & "'")
        deferredDefaults.add((k, v))
  return ok((state, deferredDefaults))

proc initSurfaceState*[T](
    panel: CompiledPanel,
    initVal: T,
    surf: CompiledSurface,
    invariant: KnobInvariant[T] = nil,
): Result[T, string] =
  ## Computes and proves stabilized surface defaults via Layer 1 `initSurfaceSession`.
  let base = ?applySurfaceBaseDefaults(panel, initVal, surf)
  let canonMetas = canonicalSurfaceMetas(surf)
  var sess = ?initSurfaceSession(
    panel,
    base.state,
    metas = canonMetas,
    invariant = invariant,
    validate = false,
    baseDefaults = base.deferredDefaults,
    baseRequiredMsgs = surf.requiredMsgs,
    baseForbiddenKeys = surf.forbiddenKeys,
    schemaBaseState = initVal,
    hasSchemaBase = true,
  )
  let parentOf = panelGateParentMap(panel, canonMetas)
  for (dk, _) in base.deferredDefaults:
    if isDisabledOptGroupChild(sess.state, dk) or
        not isGateChainOn(sess.state, parentOf, dk):
      return err(
        "surface default on '" & dk &
          "' cannot be applied while its knobOptGroup '" & parentOf.getOrDefault(dk) &
          "' is disabled"
      )
  ?panel.apply(
    sess, newSeq[KnobOverlay](), invariant = invariant, validate = true, checkRequired = false
  )
  for (k, v) in surf.defaults:
    let probe = ?probeLiveKnobVal(
      sess.state,
      base.state,
      initVal,
      true,
      k,
      knobVal(knobRaw(v)),
      false,
      KnobVal(),
      displayKey = k,
    )
    if probe.found and probe.differs:
      return err(
        "surface '" & surf.name & "' default '" & k & "=" & probe.valStr &
          "' is contradicted by panel laws (resolved to '" & probe.curStr & "')"
      )
  return ok(sess.state)

proc syncSurfaceDefaults*[T](
    panel: CompiledPanel,
    initVal: T,
    rawSurf: CompiledSurface,
    versionStr = "",
    invariant: KnobInvariant[T] = nil,
): CompiledSurface =
  ## Proves surface defaults via Layer 1 at CTFE and syncs displayed default strings.
  let st = initSurfaceState(panel, initVal, rawSurf, invariant = invariant).valueOr:
    raiseAssert(error)
  var synced = rawSurf
  if versionStr.len > 0 and synced.version.len == 0:
    synced.version = versionStr
  for i in 0 ..< synced.metas.len:
    let canon = synced.wireToCanonical.getOrDefault(synced.metas[i].name, synced.metas[i].name)
    let actual = readKnobStr(st, canon)
    if actual.isSome():
      synced.metas[i].defaultValue = actual.get()
  return synced

func buildRejectedFlags*(
    panel: CompiledPanel, surf: CompiledSurface, allMetas: openArray[KnobMeta]
): tuple[flags: Table[string, string], abbrs: Table[string, string]] =
  ## Unified rejection table for both `removed` and `forbids` across all codecs.
  var rejected = initTable[string, string]()
  var rejectedAbbrs = initTable[string, string]()
  for rem in panel.removed:
    let low = rem.key.toLowerAscii()
    let kebab = normalizeAliasKebab(rem.key)
    rejected[low] = rem.msg
    rejected[low.replace("_", "-")] = rem.msg
    rejected[kebab] = rem.msg
    rejected[kebab.replace("-", "")] = rem.msg
  for m in allMetas:
    if m.name notin surf.forbiddenKeys:
      continue
    let custom = surf.forbiddenMsgs.getOrDefault(m.name)
    let msg =
      if custom.len > 0: custom
      else: "option not allowed on " & surf.name & ": '$key'"
    rejected[m.name.toLowerAscii()] = msg
    rejected[m.name.toLowerAscii().replace("-", "")] = msg
    if m.alias.len > 0:
      rejected[m.alias.toLowerAscii()] = msg
      let normAlias = normalizeAliasKebab(m.alias)
      if normAlias.len > 0:
        rejected[normAlias] = msg
    if m.abbr.len > 0:
      rejectedAbbrs[m.abbr] = msg
  return (rejected, rejectedAbbrs)

func buildJsonRejected(
    panel: CompiledPanel, surf: CompiledSurface, allMetas: openArray[KnobMeta]
): Table[string, tuple[canonical, msg: string, isRemoved: bool]] =
  result = initTable[string, tuple[canonical, msg: string, isRemoved: bool]]()
  for rem in panel.removed:
    let low = rem.key.toLowerAscii()
    let kebab = normalizeAliasKebab(rem.key)
    let rec = (kebab, rem.msg, true)
    result[low] = rec
    result[low.replace("_", "-")] = rec
    result[kebab] = rec
    result[kebab.replace("-", "")] = rec
  for m in allMetas:
    if m.name notin surf.forbiddenKeys:
      continue
    let custom = surf.forbiddenMsgs.getOrDefault(m.name)
    let msg =
      if custom.len > 0: custom
      else: "option not allowed on " & surf.name & ": '$key'"
    let rec = (m.name, msg, false)
    let lowName = m.name.toLowerAscii()
    result[lowName] = rec
    result[lowName.replace("-", "")] = rec
    if m.alias.len > 0:
      result[m.alias.toLowerAscii()] = rec
      let normAlias = normalizeAliasKebab(m.alias)
      if normAlias.len > 0:
        result[normAlias] = rec

# --- Wire -> Named Overlays & Surface Loaders (ALL via Layer 1 `initSession` + `apply`) ---

proc parseSurfaceCliOverlays*(
    panel: CompiledPanel,
    surf: CompiledSurface,
    allMetas: openArray[KnobMeta],
    args: openArray[string],
    readEnv = true,
    version = "",
    ignoreUnknownToml = false,
): Result[CliWireOutput, string] =
  let effVersion = if version.len > 0: version else: surf.version
  let precText = formatPrecedence(
    panel.precedence, surf.speaks, surf.envPrefixes, tomlFlag = surf.tomlVia
  )
  let (rejected, rejectedAbbrs) = buildRejectedFlags(panel, surf, allMetas)
  var wire = ?parseCliWireOverlays(
    surf.metas,
    surf.prog,
    effVersion,
    surf.envPrefixes,
    args,
    readCli = WireCodec.wcCli in surf.speaks,
    readEnv = readEnv and (WireCodec.wcEnv in surf.speaks),
    supportToml = WireCodec.wcToml in surf.speaks,
    tomlFlag = surf.tomlVia,
    ignoreUnknownToml = ignoreUnknownToml,
    precedenceText = precText,
    precedence = panel.precedence,
    rejectedFlags = rejected,
    rejectedAbbrs = rejectedAbbrs,
  )
  if surf.wireToCanonical.len > 0 and wire.kind == KnobLoadKind.klLoaded:
    for i in 0 ..< wire.overlays.len:
      for j in 0 ..< wire.overlays[i].entries.len:
        let wk = wire.overlays[i].entries[j].key
        if surf.wireToCanonical.hasKey(wk):
          wire.overlays[i].entries[j].key = surf.wireToCanonical.getOrDefault(wk)
  return ok(wire)

proc loadSurfaceCli*[T](
    panel: CompiledPanel,
    surf: CompiledSurface,
    initState: T,
    args: openArray[string],
    readEnv = true,
    version = "",
    validate = true,
    ignoreUnknownToml = false,
    allMetas: openArray[KnobMeta] = @[],
    baseDefaults: openArray[tuple[key, val: string]] = @[],
    invariant: KnobInvariant[T] = nil,
): Result[KnobLoad[T], string] =
  let effAllMetas = if allMetas.len > 0: @allMetas else: schemaMetas(initState)
  let wire = ?parseSurfaceCliOverlays(
    panel,
    surf,
    effAllMetas,
    args,
    readEnv = readEnv,
    version = version,
    ignoreUnknownToml = ignoreUnknownToml,
  )
  case wire.kind
  of KnobLoadKind.klHelp:
    return ok(KnobLoad[T](kind: KnobLoadKind.klHelp, text: wire.text))
  of KnobLoadKind.klVersion:
    return ok(KnobLoad[T](kind: KnobLoadKind.klVersion, text: wire.text))
  of KnobLoadKind.klLoaded:
    var sess = ?initSurfaceSession(
      panel,
      initState,
      metas = canonicalSurfaceMetas(surf),
      invariant = invariant,
      validate = false,
      baseNotices = wire.notices,
      baseDefaults = baseDefaults,
      baseRequiredMsgs = surf.requiredMsgs,
      baseForbiddenKeys = surf.forbiddenKeys,
      schemaBaseState = T(),
      hasSchemaBase = true,
    )
    ?panel.apply(sess, wire.overlays, invariant = invariant, validate = validate)
    return ok(KnobLoad[T](kind: KnobLoadKind.klLoaded, session: sess))

func buildJsonKeyLookup(
    metas: openArray[KnobMeta], wireToCanonical: Table[string, string]
): Table[string, string] =
  result = initTable[string, string](max(16, metas.len * 3))
  for m in metas:
    let canon = wireToCanonical.getOrDefault(m.name, m.name)
    result[m.name] = canon
    let dashless = m.name.replace("-", "")
    if not result.hasKey(dashless):
      result[dashless] = canon
    if m.alias.len > 0:
      let lowA = m.alias.toLowerAscii()
      if not result.hasKey(lowA):
        result[lowA] = canon
      let normA = normalizeAliasKebab(m.alias)
      if normA.len > 0 and not result.hasKey(normA):
        result[normA] = canon

proc peekJsonBool*(
    jsonStr, canonicalKey: string, default = true
): Result[bool, string] =
  ## Peeks a top-level boolean switch (kebab or mechanical camelCase) from flat JSON.
  let entries = ?parseJsonFlatObject(jsonStr)
  let targetKebab = canonicalKey.toLowerAscii()
  let targetDashless = targetKebab.replace("-", "")
  var val = default
  var seenKey = ""
  for entry in entries:
    let lk = entry.key.toLowerAscii()
    if lk == targetKebab or lk == targetDashless:
      if seenKey.len > 0:
        return err(
          "config option '" & canonicalKey & "' was set twice, via '" & seenKey &
            "' and '" & entry.key & "'"
        )
      seenKey = entry.key
      if entry.kind == FlatJsonKind.fjkNull:
        val = default
      elif entry.kind != FlatJsonKind.fjkValue or entry.val.isSeq or
          entry.val.items.len != 1:
        return err("invalid value for '" & entry.key & "': expected boolean")
      else:
        val = parseKnobScalar(bool, entry.val.items[0]).valueOr:
          return err("invalid value for '" & entry.key & "': " & error)
  return ok(val)

proc parseSurfaceJsonOverlay*(
    panel: CompiledPanel,
    surf: CompiledSurface,
    allMetas: openArray[KnobMeta],
    jsonStr: string,
): Result[KnobOverlay, string] =
  ## Parses a flat RFC 8259 JSON object into a single named `KnobOverlay(rank: krJson, name: "json")`.
  let entries = ?parseJsonFlatObject(jsonStr)
  let rejected = buildJsonRejected(panel, surf, allMetas)
  let surfLookup = buildJsonKeyLookup(surf.metas, surf.wireToCanonical)
  var
    seen = initTable[string, string]()
    jsonEntries: seq[OverlayEntry]
    unknownKeys: seq[string]
    unknownSeen = initHashSet[string]()
    firstValueErr = ""

  for entry in entries:
    let lowerKey = entry.key.toLowerAscii()
    if surfLookup.hasKey(lowerKey):
      let cKey = surfLookup.getOrDefault(lowerKey)
      if seen.hasKey(cKey):
        let shownOpt = surf.canonicalToWire.getOrDefault(cKey, cKey)
        return err(
          "config option '" & shownOpt & "' was set twice, via '" &
            seen.getOrDefault(cKey) & "' and '" & entry.key & "'"
        )
      seen[cKey] = entry.key
      if entry.kind == FlatJsonKind.fjkNull:
        continue
      if entry.kind == FlatJsonKind.fjkBadArray:
        if firstValueErr.len == 0:
          firstValueErr =
            "invalid value for '" & entry.key &
            "': expected flat array of scalars or objects (no nested arrays or null)"
        continue
      if entry.kind notin {FlatJsonKind.fjkValue, FlatJsonKind.fjkObject}:
        if firstValueErr.len == 0:
          firstValueErr =
            "invalid value for '" & entry.key & "': expected scalar, object, or array"
        continue
      jsonEntries.add(OverlayEntry(key: cKey, val: entry.val, source: entry.key))
      continue

    if rejected.hasKey(lowerKey):
      let (cKey, msg, isRemoved) = rejected.getOrDefault(lowerKey)
      if seen.hasKey(cKey):
        let shownOpt = surf.canonicalToWire.getOrDefault(cKey, cKey)
        return err(
          "config option '" & shownOpt & "' was set twice, via '" &
            seen.getOrDefault(cKey) & "' and '" & entry.key & "'"
        )
      seen[cKey] = entry.key
      if not isRemoved and entry.kind == FlatJsonKind.fjkNull:
        continue
      return err(msg.replace("$key", entry.key))
    if entry.key notin unknownSeen:
      unknownSeen.incl(entry.key)
      unknownKeys.add(entry.key)

  if unknownKeys.len > 0:
    return err(sortedUnknownKeysError(unknownKeys, "unknown config fields"))
  if firstValueErr.len > 0:
    return err(firstValueErr)
  return ok(KnobOverlay(rank: krJson, name: "json", entries: jsonEntries))

proc parseSurfaceJson*[T](
    panel: CompiledPanel,
    surf: CompiledSurface,
    allMetas: openArray[KnobMeta],
    initState: T,
    jsonStr: string,
    validate = true,
    baseDefaults: openArray[tuple[key, val: string]] = @[],
    invariant: KnobInvariant[T] = nil,
): Result[KnobLoad[T], string] =
  let ov = ?parseSurfaceJsonOverlay(panel, surf, allMetas, jsonStr)
  var sess = ?initSurfaceSession(
    panel,
    initState,
    metas = canonicalSurfaceMetas(surf),
    invariant = invariant,
    validate = false,
    baseDefaults = baseDefaults,
    baseRequiredMsgs = surf.requiredMsgs,
    baseForbiddenKeys = surf.forbiddenKeys,
    schemaBaseState = T(),
    hasSchemaBase = true,
  )
  if ov.entries.len > 0:
    ?panel.apply(sess, ov, invariant = invariant, validate = validate)
  else:
    ?panel.apply(sess, newSeq[KnobOverlay](), invariant = invariant, validate = validate)
  return ok(KnobLoad[T](kind: KnobLoadKind.klLoaded, session: sess))

{.pop.}
