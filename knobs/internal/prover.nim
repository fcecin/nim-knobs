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

func assertAcyclic(edges: openArray[KnobEdge], label: string) {.compileTime.} =
  var adj: Table[string, seq[string]]
  var state: Table[string, int]
  for (u, v) in edges:
    adj.mgetOrPut(u, @[]).add(v)
  proc dfs(u: string) =
    state[u] = 1
    for v in adj.getOrDefault(u):
      doAssert state.getOrDefault(v) != 1, "panel " & label & " cycle at '" & v & "'"
      if state.getOrDefault(v) == 0:
        dfs(v)
    state[u] = 2

  for u in adj.keys():
    if state.getOrDefault(u) == 0:
      dfs(u)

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
  var gateUnlockEdges: seq[KnobEdge]
  var seenUnlock = initHashSet[KnobEdge]()
  for child in gateParentMap.keys():
    let childAncs = gateAncestors(gateParentMap, child)
    var stack = impliesMap.getOrDefault(child)
    var visited = initHashSet[string]()
    while stack.len > 0:
      let cur = stack.pop()
      if cur in visited:
        continue
      visited.incl(cur)
      doAssert not isGateAncestor(gateParentMap, child, cur),
        "gated child '" & child & "' cannot transitively imply its own gate ancestor '" &
          cur & "'"
      if cur in gateParentSet:
        for anc in childAncs:
          let edge = (anc, cur)
          if edge notin seenUnlock:
            seenUnlock.incl(edge)
            gateUnlockEdges.add(edge)
      for nxt in impliesMap.getOrDefault(cur):
        if nxt notin visited:
          stack.add(nxt)
      let gp = gateParentMap.getOrDefault(cur)
      if gp.len > 0 and gp notin visited and not isGateAncestor(
        gateParentMap, child, gp
      ):
        stack.add(gp)
  assertAcyclic(gateUnlockEdges, "gate-unlock (?> + ==>)")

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
  if panelReqSeeds.len > 0:
    let reqForced = forcedClosure(
      panelReqSeeds, impliesMap, requiresMap, gateParentMap, panelReqByGate
    )
    for c in conflictRules:
      doAssert not (c.a in reqForced and c.b in reqForced),
        "impossible panel: ungated required knobs force conflicting '" & c.a & "' and '" &
          c.b & "'"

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

  var impliesEdges, gateEdges: seq[KnobEdge]
  var requiresRules: seq[KnobRequiresRule]
  var conflictRules: seq[KnobConflictRule]
  var impliesMap, requiresMap: Table[string, seq[string]]
  var gateParentMap: Table[string, string]
  var gateParents: seq[string]

  for m in idx.allMetas:
    if m.parent.len > 0:
      if m.parent notin gateParents:
        gateParents.add(m.parent)
      gateParentMap[m.name] = m.parent
      gateEdges.add((m.name, m.parent))

  for (l, r) in spec.implies:
    let lhs = expandTarget(l, idx)
    let rhs = expandTarget(r, idx)
    doAssert lhs.len > 0 and rhs.len > 0, "implies rule matches zero knobs"
    for f in lhs:
      doAssert idx.byName.getOrDefault(f).isBool,
        "implies source must be bool: '" & f & "'"
      for t in rhs:
        doAssert idx.byName.getOrDefault(t).isBool,
          "implies target must be bool: '" & t & "'"
        doAssert f != t, "implies cannot self-target: '" & f & "'"
        doAssert not isGateAncestor(gateParentMap, f, t),
          "gated child '" & f & "' cannot imply its own gate ancestor '" & t & "'"
        impliesEdges.add((f, t))
        if t notin impliesMap.getOrDefault(f):
          impliesMap.mgetOrPut(f, @[]).add(t)

  for rule in spec.requires:
    let lhs = expandTarget(rule.src, idx)
    let rhs = expandTarget(rule.dst, idx)
    doAssert lhs.len > 0 and rhs.len > 0, "requires rule matches zero knobs"
    for f in lhs:
      let fm = idx.byName.getOrDefault(f)
      for t in rhs:
        let tm = idx.byName.getOrDefault(t)
        doAssert f != t, "requires cannot self-target: '" & f & "'"
        doAssert not isGateAncestor(gateParentMap, f, t),
          "conflicting gate and requires rule between '" & f & "' and '" & t & "'"
        requiresRules.add(
          KnobRequiresRule(
            src: f, dst: t, msg: rule.msg, srcIsBool: fm.isBool, dstIsBool: tm.isBool
          )
        )
        if t notin requiresMap.getOrDefault(f):
          requiresMap.mgetOrPut(f, @[]).add(t)

  for (pPat, cPat) in spec.gates:
    let parents = expandTarget(pPat, idx)
    doAssert parents.len > 0, "gate parent matches zero knobs"
    for parent in parents:
      doAssert idx.byName.getOrDefault(parent).isBool,
        "gate parent must be bool: '" & parent & "'"
      if parent notin gateParents:
        gateParents.add(parent)
      let children = expandTarget(cPat, idx, skipSelf = parent)
      doAssert children.len > 0, "gate children match zero knobs"
      for child in children:
        doAssert child != parent and (
          not gateParentMap.hasKey(child) or gateParentMap.getOrDefault(child) == parent
        ), "invalid/conflicting gate rule for '" & child & "'"
        if not gateParentMap.hasKey(child):
          gateParentMap[child] = parent
          gateEdges.add((child, parent))

  for rule in requiresRules:
    doAssert not isGateAncestor(gateParentMap, rule.src, rule.dst),
      "conflicting gate and requires rule between '" & rule.src & "' and '" & rule.dst &
        "'"

  var seenConflicts = initHashSet[string]()
  for rule in spec.conflicts:
    let lhs = expandTarget(rule.a, idx)
    let rhs = expandTarget(rule.b, idx)
    doAssert lhs.len > 0 and rhs.len > 0, "conflict rule matches zero knobs"
    for a in lhs:
      let am = idx.byName.getOrDefault(a)
      for b in rhs:
        let bm = idx.byName.getOrDefault(b)
        doAssert a != b, "conflict cannot self-target: '" & a & "'"
        let pairKey =
          if a < b:
            a & "\0" & b
          else:
            b & "\0" & a
        if pairKey notin seenConflicts:
          seenConflicts.incl(pairKey)
          conflictRules.add(
            KnobConflictRule(
              a: a, b: b, msg: rule.msg, aIsBool: am.isBool, bIsBool: bm.isBool
            )
          )

  # `implies` (`==>`) and `gates` (`?>`) drive fixpoint loops, so both must be acyclic.
  # Mutual `requires` (`a --> b` and `b --> a`) is checked without loops.
  proveNoTransitiveGateCycles(gateParents, gateParentMap, impliesMap)
  assertAcyclic(impliesEdges, "implies (==>)")
  assertAcyclic(gateEdges, "gates (?>)")
  assertAcyclic(impliesEdges & gateEdges, "implies + gates")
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
  ## Proves `TargetState` matches `panel.allMetas` by schema, defaults, and gates.
  let stateMetas = schemaMetas(default(TargetState))
  assertSchemaUnique(stateMetas)
  var stateByName = initTable[string, KnobMeta]()
  for sm in stateMetas:
    stateByName[sm.name] = sm
  var panelNames = initHashSet[string]()
  for pm in panel.allMetas:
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
    if sm.parent.len > 0:
      doAssert pm.parent == sm.parent,
        "panel knob '" & pm.name & "' gate parent '" & pm.parent & "' does not match " &
          $TargetState & " structural optGroup gate '" & sm.parent & "'"
  for name in stateByName.keys():
    doAssert name in panelNames,
      "target state " & $TargetState & " has knob '" & name &
        "' not declared in panel groups"

{.pop.}
