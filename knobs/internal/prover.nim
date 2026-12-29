## Pure Layer 1 CTFE panel constitution compiler and law prover.
## Zero `std/os`, zero `std/net`, zero wire codecs, zero surface compilation, zero macros.

{.push raises: [].}

import std/[sets, strutils, tables]

import ./[gates, reflect, types]

func matchesGlob*(pattern, text: string): bool =
  if '*' notin pattern:
    return pattern == text
  let parts = pattern.split('*')
  var pos = 0
  if parts[0].len > 0:
    if not text.startsWith(parts[0]):
      return false
    pos = parts[0].len
  for i in 1 ..< parts.len - 1:
    if parts[i].len > 0:
      let idx = text.find(parts[i], pos)
      if idx < 0:
        return false
      pos = idx + parts[i].len
  let tail = parts[^1]
  return tail.len == 0 or (text.len - pos >= tail.len and text.endsWith(tail))

type PanelNameIndex* = object
  allMetas*: seq[KnobMeta]
  allNames*: seq[string]
  byName*: Table[string, KnobMeta]
  groupNames*: Table[string, seq[string]]
  refToName*: Table[string, string]
  ambiguousRefs*: HashSet[string]

func expandTarget*(
    raw: string, idx: PanelNameIndex, skipSelf = ""
): seq[string] {.compileTime.} =
  ## Resolves an exact canonical knob name, group name, field/alias ref, or glob.
  if idx.byName.hasKey(raw):
    return @[raw]
  if idx.groupNames.hasKey(raw):
    return idx.groupNames.getOrDefault(raw)
  if idx.refToName.hasKey(raw):
    return @[idx.refToName.getOrDefault(raw)]
  let pat =
    if '*' in raw:
      raw
    else:
      camelToKebab(raw)
  if '*' notin pat:
    if idx.byName.hasKey(pat):
      return @[pat]
    if idx.refToName.hasKey(pat):
      return @[idx.refToName.getOrDefault(pat)]
    doAssert raw notin idx.ambiguousRefs and pat notin idx.ambiguousRefs,
      "panel reference is ambiguous: '" & raw & "' (use canonical knob name)"
    doAssert false, "panel references unknown knob: '" & pat & "'"
  var matched: seq[string]
  for name in idx.allNames:
    if name != skipSelf and matchesGlob(pat, name):
      matched.add(name)
  doAssert matched.len > 0, "panel glob matches zero knobs: '" & pat & "'"
  return matched

func assertAcyclic(
    edges: openArray[KnobEdge],
    label: string,
    origins: Table[KnobEdge, string] = initTable[KnobEdge, string](),
) {.compileTime.} =
  let res = checkEdgesAcyclic(edges, label, origins)
  doAssert res.isOk(), res.error()

func collectGroups*(
    groups: openArray[(string, string, seq[KnobMeta])]
): PanelNameIndex {.compileTime.} =
  var idx = PanelNameIndex(ambiguousRefs: initHashSet[string]())
  var groupNamesBySlot = newSeq[seq[string]](groups.len)
  var fieldNameSet = initHashSet[string]()

  # Pass 1: register knob names and explicit group field names before type names.
  for i, (fieldName, _, metas) in groups:
    var names = newSeqOfCap[string](metas.len)
    for m in metas:
      doAssert not idx.byName.hasKey(m.name),
        "duplicate knob across panel groups: '" & m.name & "'"
      idx.byName[m.name] = m
      idx.allMetas.add(m)
      idx.allNames.add(m.name)
      names.add(m.name)
    groupNamesBySlot[i] = names
    if fieldName.len > 0:
      doAssert not idx.groupNames.hasKey(fieldName),
        "duplicate panel group name: '" & fieldName & "'"
      idx.groupNames[fieldName] = names
      fieldNameSet.incl(fieldName)

  # Pass 2: register distinct type names (unless shadowing an explicit field name).
  var ambiguousTypeNames = initHashSet[string]()
  for i, (fieldName, typeName, _) in groups:
    if typeName.len == 0 or typeName == fieldName or typeName in fieldNameSet:
      continue
    if typeName in ambiguousTypeNames:
      continue
    if idx.groupNames.hasKey(typeName):
      idx.groupNames.del(typeName)
      ambiguousTypeNames.incl(typeName)
      idx.ambiguousRefs.incl(typeName)
    else:
      idx.groupNames[typeName] = groupNamesBySlot[i]

  for (fieldName, typeName, _) in groups:
    if fieldName.len > 0:
      doAssert not idx.byName.hasKey(fieldName) and
        not idx.byName.hasKey(camelToKebab(fieldName)),
        "panel group name collides with knob: '" & fieldName & "'"
    if typeName.len > 0 and typeName notin ambiguousTypeNames and
        typeName notin fieldNameSet and fieldName.len > 0:
      doAssert not idx.byName.hasKey(typeName) and
        not idx.byName.hasKey(camelToKebab(typeName)),
        "panel group type name collides with knob: '" & typeName & "'"

  for m in idx.allMetas:
    for refKey in [m.fieldName, m.alias]:
      if refKey.len == 0 or refKey == m.name:
        continue
      if idx.byName.hasKey(refKey) or idx.byName.hasKey(camelToKebab(refKey)) or
          idx.groupNames.hasKey(refKey):
        continue
      if idx.refToName.hasKey(refKey) and idx.refToName.getOrDefault(refKey) != m.name:
        idx.ambiguousRefs.incl(refKey)
      else:
        idx.refToName[refKey] = m.name
  for amb in idx.ambiguousRefs:
    idx.refToName.del(amb)
  assertSchemaUnique(idx.allMetas)
  return idx

func forcedClosure*(
    seeds: openArray[string],
    impliesMap, requiresMap: Table[string, seq[string]],
    gateParentMap: Table[string, string],
    reqChildrenByGate: Table[string, seq[string]],
): HashSet[string] =
  var forced = initHashSet[string]()
  var stack = @seeds
  while stack.len > 0:
    let cur = stack.pop()
    if cur in forced:
      continue
    forced.incl(cur)
    for nxt in impliesMap.getOrDefault(cur):
      if nxt notin forced:
        stack.add(nxt)
    for nxt in requiresMap.getOrDefault(cur):
      if nxt notin forced:
        stack.add(nxt)
    for kid in reqChildrenByGate.getOrDefault(cur):
      if kid notin forced:
        stack.add(kid)
    let gp = gateParentMap.getOrDefault(cur)
    if gp.len > 0 and gp notin forced:
      stack.add(gp)
  return forced

func enrichPanelMetas*(
    panel: CompiledPanel, metas: openArray[KnobMeta]
): seq[KnobMeta] =
  ## Annotates `KnobMeta` entries with compiled graph laws.
  let parentOf = panelGateParentMap(panel)
  var impliesMap, requiresMap, conflictsMap: Table[string, seq[string]]
  for (src, dst) in panel.implies:
    if dst notin impliesMap.getOrDefault(src):
      impliesMap.mgetOrPut(src, @[]).add(dst)
  for r in panel.requires:
    if r.dst notin requiresMap.getOrDefault(r.src):
      requiresMap.mgetOrPut(r.src, @[]).add(r.dst)
  for c in panel.conflicts:
    if c.b notin conflictsMap.getOrDefault(c.a):
      conflictsMap.mgetOrPut(c.a, @[]).add(c.b)
    if c.a notin conflictsMap.getOrDefault(c.b):
      conflictsMap.mgetOrPut(c.b, @[]).add(c.a)
  var enriched = newSeqOfCap[KnobMeta](metas.len)
  for m in metas:
    var em = m
    if parentOf.hasKey(m.name):
      em.parent = parentOf.getOrDefault(m.name)
    em.isPrepend = m.name in panel.prependKeys
    em.implies = impliesMap.getOrDefault(m.name)
    em.requires = requiresMap.getOrDefault(m.name)
    em.conflicts = conflictsMap.getOrDefault(m.name)
    enriched.add(em)
  return enriched

func validatePrecedence(rawRanks: openArray[string]): seq[KnobRank] {.compileTime.} =
  doAssert rawRanks.len > 0, "panel must declare precedence"
  var seenRanks = initHashSet[string]()
  var ranks = newSeqOfCap[KnobRank](rawRanks.len)
  for rStr in rawRanks:
    doAssert isValidRankName(rStr), "invalid precedence rank name: '" & rStr & "'"
    let low = rStr.toLowerAscii()
    doAssert low notin seenRanks, "duplicate precedence rank: '" & rStr & "'"
    seenRanks.incl(low)
    ranks.add(KnobRank(rStr))
  if "default" in seenRanks:
    doAssert string(ranks[^1]).toLowerAscii() == "default",
      "panel precedence must place 'default' last"
    doAssert ranks[^1] == krDefault, "panel default rank must be lowercase 'default'"
  return ranks

func proveNoTransitiveGateCycles(
    gateParents: openArray[string],
    gateParentMap: Table[string, string],
    impliesMap: Table[string, seq[string]],
) {.compileTime.} =
  var gateParentSet = initHashSet[string]()
  for gp in gateParents:
    gateParentSet.incl(gp)
  let res = checkNoTransitiveGateCycles(gateParentSet, gateParentMap, impliesMap)
  doAssert res.isOk(), res.error()

func proveConflictFreedom(
    idx: PanelNameIndex,
    impliesMap, requiresMap: Table[string, seq[string]],
    gateParentMap: Table[string, string],
    conflictRules: openArray[KnobConflictRule],
) {.compileTime.} =
  if conflictRules.len == 0:
    return
  var panelReqSeeds: seq[string]
  var panelReqByGate = initTable[string, seq[string]]()
  for m in idx.allMetas:
    if not ((m.required and not m.isBool) or m.defaultIrrevocable):
      continue
    let gp = gateParentMap.getOrDefault(m.name)
    if gp.len == 0:
      if m.name notin panelReqSeeds:
        panelReqSeeds.add(m.name)
    elif m.name notin panelReqByGate.getOrDefault(gp):
      panelReqByGate.mgetOrPut(gp, @[]).add(m.name)
  for u in idx.allNames:
    let forced = forcedClosure(
      @[u] & panelReqSeeds, impliesMap, requiresMap, gateParentMap, panelReqByGate
    )
    for c in conflictRules:
      doAssert not (c.a in forced and c.b in forced),
        "impossible laws: activating '" & u & "' forces conflicting knobs '" & c.a &
          "' and '" & c.b & "'"

func compileSchemaLaws*(
    spec: PanelSpec, localMetas: openArray[KnobMeta], origin: string
): seq[SchemaLawRule] {.compileTime.} =
  ## Resolves schema-local laws early against `localMetas` into immutable ordinals.
  doAssert spec.prepends.len == 0,
    "schema '" & origin &
      "': prepend is an overlay-authority rule; declare it inside a panel laws: block"
  let idx = collectGroups([("", "", @localMetas)])
  var nameToIdx = initTable[string, int](max(16, localMetas.len * 2))
  for i, m in localMetas:
    nameToIdx[m.name] = i

  var rules: seq[SchemaLawRule]
  for (l, r) in spec.implies:
    let lhs = expandTarget(l, idx)
    let rhs = expandTarget(r, idx)
    doAssert lhs.len > 0 and rhs.len > 0,
      "schema '" & origin & "' implies rule matches zero knobs"
    for f in lhs:
      doAssert idx.byName.getOrDefault(f).isBool,
        "schema '" & origin & "' implies source must be bool: '" & f & "'"
      for t in rhs:
        doAssert idx.byName.getOrDefault(t).isBool,
          "schema '" & origin & "' implies target must be bool: '" & t & "'"
        doAssert f != t,
          "schema '" & origin & "' implies cannot self-target: '" & f & "'"
        rules.add(
          SchemaLawRule(
            kind: KnobLawKind.klImplies,
            srcIdx: nameToIdx.getOrDefault(f),
            dstIdx: nameToIdx.getOrDefault(t),
            origin: origin,
          )
        )
  for rule in spec.requires:
    let lhs = expandTarget(rule.src, idx)
    let rhs = expandTarget(rule.dst, idx)
    doAssert lhs.len > 0 and rhs.len > 0,
      "schema '" & origin & "' requires rule matches zero knobs"
    for f in lhs:
      for t in rhs:
        doAssert f != t,
          "schema '" & origin & "' requires cannot self-target: '" & f & "'"
        rules.add(
          SchemaLawRule(
            kind: KnobLawKind.klRequires,
            srcIdx: nameToIdx.getOrDefault(f),
            dstIdx: nameToIdx.getOrDefault(t),
            msg: rule.msg,
            origin: origin,
          )
        )
  for (pPat, cPat) in spec.gates:
    let parents = expandTarget(pPat, idx)
    doAssert parents.len > 0, "schema '" & origin & "' gate parent matches zero knobs"
    for parent in parents:
      doAssert idx.byName.getOrDefault(parent).isBool,
        "schema '" & origin & "' gate parent must be bool: '" & parent & "'"
      let children = expandTarget(cPat, idx, skipSelf = parent)
      doAssert children.len > 0,
        "schema '" & origin & "' gate children match zero knobs"
      for child in children:
        doAssert child != parent,
          "schema '" & origin & "' gate cannot self-target: '" & child & "'"
        rules.add(
          SchemaLawRule(
            kind: KnobLawKind.klGate,
            srcIdx: nameToIdx.getOrDefault(parent),
            dstIdx: nameToIdx.getOrDefault(child),
            origin: origin,
          )
        )
  for rule in spec.conflicts:
    let lhs = expandTarget(rule.a, idx)
    let rhs = expandTarget(rule.b, idx)
    doAssert lhs.len > 0 and rhs.len > 0,
      "schema '" & origin & "' conflict rule matches zero knobs"
    for a in lhs:
      for b in rhs:
        doAssert a != b,
          "schema '" & origin & "' conflict cannot self-target: '" & a & "'"
        rules.add(
          SchemaLawRule(
            kind: KnobLawKind.klConflict,
            srcIdx: nameToIdx.getOrDefault(a),
            dstIdx: nameToIdx.getOrDefault(b),
            msg: rule.msg,
            origin: origin,
          )
        )
  return rules

func compilePanel*(
    spec: PanelSpec, groups: openArray[(string, string, seq[KnobMeta])]
): CompiledPanel {.compileTime.} =
  ## Compiles and proves a pure Layer 1 `PanelSpec` against group schemas at CTFE.
  let idx = collectGroups(groups)
  let precedence = validatePrecedence(spec.precedence)

  var prependKeys: seq[string]
  for p in spec.prepends:
    for k in expandTarget(p, idx):
      doAssert idx.byName.getOrDefault(k).isRepeatable,
        "prepend requires seq knob: '" & k & "'"
      if k notin prependKeys:
        prependKeys.add(k)

  var impliesEdges: seq[KnobEdge]
  var requiresRules: seq[KnobRequiresRule]
  var requiresRawMsgs: seq[string]
  var conflictRules: seq[KnobConflictRule]
  var conflictRawMsgs: seq[string]
  var impliesMap, requiresMap: Table[string, seq[string]]
  var seenImplies = initHashSet[KnobEdge]()
  var seenRequires = initTable[KnobEdge, int]()
  var seenConflicts = initTable[string, int]()
  var rawGates: seq[RawGateCandidate]

  for m in idx.allMetas:
    if m.parent.len > 0:
      rawGates.add((m.parent, m.name, ""))
  for m in idx.allMetas:
    for law in m.declaredLaws:
      if law.kind == KnobLawKind.klGate:
        rawGates.add((m.name, law.target, "schema '" & law.origin & "'"))
  for (pPat, cPat) in spec.gates:
    let parents = expandTarget(pPat, idx)
    doAssert parents.len > 0, "gate parent matches zero knobs"
    for parent in parents:
      doAssert idx.byName.getOrDefault(parent).isBool,
        "gate parent must be bool: '" & parent & "'"
      let children = expandTarget(cPat, idx, skipSelf = parent)
      doAssert children.len > 0, "gate children match zero knobs"
      for child in children:
        rawGates.add((parent, child, "panel"))

  # Prove raw gate graph acyclic and perform order-independent single-parent reduction.
  let reducedRes = reduceGateGraph(rawGates, idx.byName)
  doAssert reducedRes.isOk(), reducedRes.error()
  let reduced = reducedRes.get()
  let gateParentMap = reduced.parentMap
  let gateParents = reduced.gateParents
  let gateEdges = reduced.edges
  var edgeOrigins = reduced.edgeOrigins

  template addImpliesEdge(f, t, origin: string) =
    doAssert idx.byName.hasKey(f) and idx.byName.hasKey(t),
      "implies references unknown knob: '" & f & " ==> " & t & "'"
    doAssert idx.byName.getOrDefault(f).isBool,
      "implies source must be bool: '" & f & "'"
    doAssert idx.byName.getOrDefault(t).isBool,
      "implies target must be bool: '" & t & "'"
    doAssert f != t, "implies cannot self-target: '" & f & "'"
    doAssert not isGateAncestor(gateParentMap, f, t),
      "gated child '" & f & "' cannot imply its own gate ancestor '" & t & "'"
    let edge: KnobEdge = (f, t)
    if edge notin seenImplies:
      seenImplies.incl(edge)
      impliesEdges.add(edge)
      if origin.len > 0:
        edgeOrigins[edge] = origin
    if t notin impliesMap.getOrDefault(f):
      impliesMap.mgetOrPut(f, @[]).add(t)

  template addRequiresRule(srcKey, dstKey, ruleMsg, ruleRawMsg: string) =
    doAssert idx.byName.hasKey(srcKey) and idx.byName.hasKey(dstKey),
      "requires references unknown knob: '" & srcKey & " --> " & dstKey & "'"
    let fm = idx.byName.getOrDefault(srcKey)
    let tm = idx.byName.getOrDefault(dstKey)
    doAssert srcKey != dstKey, "requires cannot self-target: '" & srcKey & "'"
    doAssert not isGateAncestor(gateParentMap, srcKey, dstKey),
      "conflicting gate and requires rule between '" & srcKey & "' and '" & dstKey & "'"
    let edge: KnobEdge = (srcKey, dstKey)
    if seenRequires.hasKey(edge):
      let prevIdx = seenRequires.getOrDefault(edge)
      let prevMsg = requiresRules[prevIdx].msg
      let prevRaw = requiresRawMsgs[prevIdx]
      if prevMsg.len == 0:
        requiresRules[prevIdx].msg = ruleMsg
        requiresRawMsgs[prevIdx] = ruleRawMsg
      elif ruleMsg.len > 0:
        let useRaw = prevRaw.len > 0 and ruleRawMsg.len > 0
        let conflict =
          if useRaw:
            prevRaw != ruleRawMsg
          else:
            prevMsg != ruleMsg
        if conflict:
          let shownPrev = if useRaw: prevRaw else: prevMsg
          let shownNew = if useRaw: ruleRawMsg else: ruleMsg
          doAssert false,
            "conflicting custom messages for requires '" & srcKey & " --> " & dstKey &
              "': '" & shownPrev & "' vs '" & shownNew & "'"
    else:
      seenRequires[edge] = requiresRules.len
      requiresRules.add(
        KnobRequiresRule(
          src: srcKey,
          dst: dstKey,
          msg: ruleMsg,
          srcIsBool: fm.isBool,
          dstIsBool: tm.isBool,
        )
      )
      requiresRawMsgs.add(ruleRawMsg)
      if dstKey notin requiresMap.getOrDefault(srcKey):
        requiresMap.mgetOrPut(srcKey, @[]).add(dstKey)

  template addConflictRule(lhsKey, rhsKey, ruleMsg, ruleRawMsg: string) =
    doAssert idx.byName.hasKey(lhsKey) and idx.byName.hasKey(rhsKey),
      "conflict references unknown knob: '" & lhsKey & " >< " & rhsKey & "'"
    let am = idx.byName.getOrDefault(lhsKey)
    let bm = idx.byName.getOrDefault(rhsKey)
    doAssert lhsKey != rhsKey, "conflict cannot self-target: '" & lhsKey & "'"
    let pairKey =
      if lhsKey < rhsKey:
        lhsKey & "\0" & rhsKey
      else:
        rhsKey & "\0" & lhsKey
    if seenConflicts.hasKey(pairKey):
      let prevIdx = seenConflicts.getOrDefault(pairKey)
      let prevMsg = conflictRules[prevIdx].msg
      let prevRaw = conflictRawMsgs[prevIdx]
      if prevMsg.len == 0:
        conflictRules[prevIdx].msg = ruleMsg
        conflictRawMsgs[prevIdx] = ruleRawMsg
      elif ruleMsg.len > 0:
        let useRaw = prevRaw.len > 0 and ruleRawMsg.len > 0
        let conflict =
          if useRaw:
            prevRaw != ruleRawMsg
          else:
            prevMsg != ruleMsg
        if conflict:
          let shownPrev = if useRaw: prevRaw else: prevMsg
          let shownNew = if useRaw: ruleRawMsg else: ruleMsg
          doAssert false,
            "conflicting custom messages for conflict '" & lhsKey & " >< " & rhsKey &
              "': '" & shownPrev & "' vs '" & shownNew & "'"
    else:
      seenConflicts[pairKey] = conflictRules.len
      conflictRules.add(
        KnobConflictRule(
          a: lhsKey, b: rhsKey, msg: ruleMsg, aIsBool: am.isBool, bIsBool: bm.isBool
        )
      )
      conflictRawMsgs.add(ruleRawMsg)

  # 1. Merge non-gate schema-bound domain laws carried on `KnobMeta.declaredLaws`.
  for m in idx.allMetas:
    for law in m.declaredLaws:
      let srcTag = "schema '" & law.origin & "'"
      let effRaw = if law.rawMsg.len > 0: law.rawMsg else: law.msg
      case law.kind
      of KnobLawKind.klGate:
        discard
      of KnobLawKind.klImplies:
        addImpliesEdge(m.name, law.target, srcTag)
      of KnobLawKind.klRequires:
        addRequiresRule(m.name, law.target, law.msg, effRaw)
      of KnobLawKind.klConflict:
        addConflictRule(m.name, law.target, law.msg, effRaw)

  # 2. Merge non-gate panel-local laws from `PanelSpec`.
  for (l, r) in spec.implies:
    let lhs = expandTarget(l, idx)
    let rhs = expandTarget(r, idx)
    doAssert lhs.len > 0 and rhs.len > 0, "implies rule matches zero knobs"
    for f in lhs:
      for t in rhs:
        addImpliesEdge(f, t, "panel")

  for rule in spec.requires:
    let lhs = expandTarget(rule.src, idx)
    let rhs = expandTarget(rule.dst, idx)
    doAssert lhs.len > 0 and rhs.len > 0, "requires rule matches zero knobs"
    for f in lhs:
      for t in rhs:
        addRequiresRule(f, t, rule.msg, rule.msg)

  for rule in spec.conflicts:
    let lhs = expandTarget(rule.a, idx)
    let rhs = expandTarget(rule.b, idx)
    doAssert lhs.len > 0 and rhs.len > 0, "conflict rule matches zero knobs"
    for a in lhs:
      for b in rhs:
        addConflictRule(a, b, rule.msg, rule.msg)

  # `implies` (`==>`) and `gates` (`?>`) drive fixpoint loops, so both must be acyclic.
  # Mutual `requires` (`a --> b` and `b --> a`) is checked without loops.
  proveNoTransitiveGateCycles(gateParents, gateParentMap, impliesMap)
  assertAcyclic(impliesEdges, "implies (==>)", edgeOrigins)
  assertAcyclic(impliesEdges & gateEdges, "implies + gates", edgeOrigins)
  proveConflictFreedom(idx, impliesMap, requiresMap, gateParentMap, conflictRules)

  var compiled = CompiledPanel(
    precedence: precedence,
    prependKeys: prependKeys,
    gateParents: gateParents,
    implies: impliesEdges,
    requires: requiresRules,
    gates: gateEdges,
    conflicts: conflictRules,
    groups: @groups,
  )
  compiled.allMetas = enrichPanelMetas(compiled, idx.allMetas)
  return compiled

func assertPanelMatchesState*[TargetState](
    panel: static CompiledPanel
) {.compileTime.} =
  ## Proves `TargetState` matches `panel.allMetas` by schema, defaults, gates, and schema laws.
  let stateMetas = schemaMetas(default(TargetState))
  assertSchemaUnique(stateMetas)
  var stateByName = initTable[string, KnobMeta]()
  for sm in stateMetas:
    stateByName[sm.name] = sm
  var panelNames = initHashSet[string]()
  for pm in panel.allMetas:
    doAssert pm.name notin panelNames,
      "panel contains duplicate knob metadata '" & pm.name & "' on " & $TargetState
    panelNames.incl(pm.name)
    doAssert stateByName.hasKey(pm.name),
      "panel knob '" & pm.name & "' does not exist on target state " & $TargetState
    let sm = stateByName.getOrDefault(pm.name)
    doAssert sm.typeName == pm.typeName and sm.isBool == pm.isBool and
      sm.isRepeatable == pm.isRepeatable and sm.isSecret == pm.isSecret,
      "panel knob '" & pm.name & "' type '" & pm.typeName & "' does not match " &
        $TargetState & " field type '" & sm.typeName & "'"
    doAssert sm.required == pm.required and sm.defaultActive == pm.defaultActive and
      sm.defaultIrrevocable == pm.defaultIrrevocable and
      sm.defaultSetIrrevocable == pm.defaultSetIrrevocable and
      sm.seqElemIrrevocable == pm.seqElemIrrevocable and
      sm.defaultValue == pm.defaultValue,
      "panel knob '" & pm.name & "' required/default metadata does not match " &
        $TargetState
  for name in stateByName.keys():
    doAssert name in panelNames,
      "target state " & $TargetState & " has knob '" & name &
        "' not declared in panel groups"
  let lawRes = checkPanelHasSchemaLaws(panel, stateMetas, $TargetState)
  doAssert lawRes.isOk(), lawRes.error()

{.pop.}
