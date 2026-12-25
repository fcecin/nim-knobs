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
): seq[string] =
  ## Resolves an exact canonical knob name, group name, field/alias ref, or glob.
  if idx.byName.hasKey(raw):
    return @[raw]
  if idx.groupNames.hasKey(raw):
    return idx.groupNames.getOrDefault(raw)
  if idx.refToName.hasKey(raw):
    return @[idx.refToName.getOrDefault(raw)]
  let pat = if '*' in raw: raw else: camelToKebab(raw)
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

func assertAcyclic(edges: openArray[KnobEdge], label: string) =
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
): PanelNameIndex =
  var
    idx = PanelNameIndex(ambiguousRefs: initHashSet[string]())
    ambiguousTypeNames = initHashSet[string]()
  for (fieldName, typeName, metas) in groups:
    var names: seq[string]
    for m in metas:
      doAssert not idx.byName.hasKey(m.name),
        "duplicate knob across panel groups: '" & m.name & "'"
      idx.byName[m.name] = m
      idx.allMetas.add(m)
      idx.allNames.add(m.name)
      names.add(m.name)
    doAssert not idx.groupNames.hasKey(fieldName),
      "duplicate panel group name: '" & fieldName & "'"
    idx.groupNames[fieldName] = names
    if typeName.len > 0 and typeName != fieldName:
      if typeName in ambiguousTypeNames:
        discard
      elif idx.groupNames.hasKey(typeName):
        var isField = false
        for (fn, _, _) in groups:
          if fn == typeName:
            isField = true
            break
        if not isField:
          idx.groupNames.del(typeName)
          ambiguousTypeNames.incl(typeName)
          idx.ambiguousRefs.incl(typeName)
      else:
        idx.groupNames[typeName] = names

  for (fieldName, typeName, _) in groups:
    doAssert not idx.byName.hasKey(fieldName) and
      not idx.byName.hasKey(camelToKebab(fieldName)),
      "panel group name collides with knob: '" & fieldName & "'"
    if typeName.len > 0 and typeName notin ambiguousTypeNames:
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
  ## Annotates `KnobMeta` entries with panel-level hidden flags and compiled graph laws.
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
  result = newSeqOfCap[KnobMeta](metas.len)
  for m in metas:
    var em = m
    em.hidden = m.hidden or (m.name in panel.hiddenKeys)
    if parentOf.hasKey(m.name):
      em.parent = parentOf.getOrDefault(m.name)
    em.implies = impliesMap.getOrDefault(m.name)
    em.requires = requiresMap.getOrDefault(m.name)
    em.conflicts = conflictsMap.getOrDefault(m.name)
    result.add(em)

func validatePrecedence(rawRanks: openArray[string]): seq[KnobRank] =
  doAssert rawRanks.len > 0, "panel must declare precedence"
  var seenRanks = initHashSet[string]()
  for rStr in rawRanks:
    doAssert isValidRankName(rStr), "invalid precedence rank name: '" & rStr & "'"
    let low = rStr.toLowerAscii()
    doAssert low notin seenRanks, "duplicate precedence rank: '" & rStr & "'"
    seenRanks.incl(low)
    result.add(KnobRank(rStr))
  if "default" in seenRanks:
    doAssert string(result[^1]).toLowerAscii() == "default",
      "panel precedence must place 'default' last"
    doAssert result[^1] == krDefault, "panel default rank must be lowercase 'default'"

func validateRemovedKeys(
    removed: openArray[KnobKeyMsgRule], allMetas: openArray[KnobMeta]
) =
  var liveKeys = initHashSet[string]()
  for m in allMetas:
    let lowName = m.name.toLowerAscii()
    liveKeys.incl(lowName)
    liveKeys.incl(lowName.replace("-", ""))
    if m.alias.len > 0:
      liveKeys.incl(m.alias.toLowerAscii())
      let normA = normalizeAliasKebab(m.alias)
      liveKeys.incl(normA)
      liveKeys.incl(normA.replace("-", ""))
    if m.abbr.len > 0:
      liveKeys.incl(m.abbr.toLowerAscii())
  var seenRemoved = initHashSet[string]()
  for rem in removed:
    doAssert rem.key.strip().len > 0, "panel removed key must not be empty"
    let low = rem.key.toLowerAscii()
    let kebab = normalizeAliasKebab(rem.key)
    for variant in [low, low.replace("_", "-"), kebab, kebab.replace("-", "")]:
      doAssert variant notin liveKeys,
        "panel removed key collides with live knob: '" & rem.key & "'"
    let dashless = kebab.replace("-", "")
    doAssert kebab notin seenRemoved and dashless notin seenRemoved,
      "duplicate panel removed key: '" & rem.key & "'"
    seenRemoved.incl(kebab)
    seenRemoved.incl(dashless)

func proveNoTransitiveGateCycles(
    gateParentMap: Table[string, string], impliesMap: Table[string, seq[string]]
) =
  for child in gateParentMap.keys():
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
      for nxt in impliesMap.getOrDefault(cur):
        if nxt notin visited:
          stack.add(nxt)
      let gp = gateParentMap.getOrDefault(cur)
      if gp.len > 0 and gp notin visited and not isGateAncestor(gateParentMap, child, gp):
        stack.add(gp)

func proveConflictFreedom(
    idx: PanelNameIndex,
    impliesMap, requiresMap: Table[string, seq[string]],
    gateParentMap: Table[string, string],
    conflictRules: openArray[KnobConflictRule],
) =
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
): CompiledPanel =
  ## Compiles and proves a pure Layer 1 `PanelSpec` against group schemas at CTFE.
  let idx = collectGroups(groups)
  let precedence = validatePrecedence(spec.precedence)
  validateRemovedKeys(spec.removed, idx.allMetas)

  template expandSet(pats: seq[string], requireSeq = false): seq[string] =
    var dst: seq[string]
    for p in pats:
      for k in expandTarget(p, idx):
        if requireSeq:
          doAssert idx.byName.getOrDefault(k).isRepeatable,
            "prepend requires seq knob: '" & k & "'"
        if k notin dst:
          dst.add(k)
    dst

  let prependKeys = expandSet(spec.prepends, requireSeq = true)
  var hiddenKeys = expandSet(spec.hiddens)
  for m in idx.allMetas:
    if m.hidden and m.name notin hiddenKeys:
      hiddenKeys.add(m.name)

  var impliesEdges, reqEdges, gateEdges: seq[KnobEdge]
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
      doAssert idx.byName.getOrDefault(f).isBool, "implies source must be bool: '" & f & "'"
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
        reqEdges.add((f, t))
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
        let pairKey = if a < b: a & "\0" & b else: b & "\0" & a
        if pairKey notin seenConflicts:
          seenConflicts.incl(pairKey)
          conflictRules.add(
            KnobConflictRule(
              a: a, b: b, msg: rule.msg, aIsBool: am.isBool, bIsBool: bm.isBool
            )
          )

  proveNoTransitiveGateCycles(gateParentMap, impliesMap)
  assertAcyclic(impliesEdges, "implies (==>)")
  assertAcyclic(reqEdges, "requires (-->)")
  assertAcyclic(gateEdges, "gates (?>)")
  assertAcyclic(impliesEdges & gateEdges, "implies + gates")
  assertAcyclic(impliesEdges & reqEdges, "implies + requires")
  proveConflictFreedom(idx, impliesMap, requiresMap, gateParentMap, conflictRules)

  return CompiledPanel(
    precedence: precedence,
    prependKeys: prependKeys,
    hiddenKeys: hiddenKeys,
    gateParents: gateParents,
    removed: spec.removed,
    implies: impliesEdges,
    requires: requiresRules,
    gates: gateEdges,
    conflicts: conflictRules,
  )

{.pop.}
