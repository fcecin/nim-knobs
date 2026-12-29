## Pure Layer 1 gate-parent hierarchy helpers (shared by prover and resolver).

{.push raises: [].}

import std/[sets, tables]

import results

import ./types

func panelGateParentMap*(
    panel: CompiledPanel, metas: openArray[KnobMeta] = @[]
): Table[string, string] =
  ## Builds child -> parent gate map from `panel.gates` plus any extra `metas`.
  var parentOf = initTable[string, string]()
  for (child, parent) in panel.gates:
    parentOf[child] = parent
  for m in metas:
    if m.parent.len > 0 and not parentOf.hasKey(m.name):
      parentOf[m.name] = m.parent
  return parentOf

func knobGateDepth*(parentOf: Table[string, string], key: string): int =
  var depth = 0
  var cur = parentOf.getOrDefault(key)
  while cur.len > 0 and depth <= parentOf.len:
    depth.inc()
    cur = parentOf.getOrDefault(cur)
  return depth

func isGateAncestor*(gMap: Table[string, string], node, candAnc: string): bool =
  var cur = gMap.getOrDefault(node)
  var steps = 0
  while cur.len > 0 and steps <= gMap.len:
    if cur == candAnc:
      return true
    cur = gMap.getOrDefault(cur)
    steps.inc()
  return false

func gateAncestors*(parentOf: Table[string, string], key: string): seq[string] =
  ## Returns gate ancestors from immediate parent upward.
  var ancestors: seq[string]
  var cur = parentOf.getOrDefault(key)
  while cur.len > 0 and ancestors.len <= parentOf.len:
    ancestors.add(cur)
    cur = parentOf.getOrDefault(cur)
  return ancestors

func hasGateCycle*(parentOf: Table[string, string], node: string): bool =
  var cur = node
  var steps = 0
  while cur.len > 0:
    if steps > parentOf.len:
      return true
    cur = parentOf.getOrDefault(cur)
    steps.inc()
  return false

type
  RawGateCandidate* = tuple[parent, child, origin: string]

  ReducedGateGraph* = object
    parentMap*: Table[string, string]
    gateParents*: seq[string]
    edges*: seq[KnobEdge]
    edgeOrigins*: Table[KnobEdge, string]

func checkEdgesAcyclic*(
    edges: openArray[KnobEdge],
    label: string,
    origins: Table[KnobEdge, string] = initTable[KnobEdge, string](),
): Result[void, string] =
  var adj: Table[string, seq[string]]
  var state: Table[string, int]
  for (u, v) in edges:
    adj.mgetOrPut(u, @[]).add(v)
  proc dfs(u: string): Result[void, string] =
    state[u] = 1
    for v in adj.getOrDefault(u):
      if state.getOrDefault(v) == 1:
        let orig = origins.getOrDefault((u, v))
        if orig.len > 0:
          return err(
            "panel " & label & " cycle at '" & v & "' (via '" & u & "' from " & orig &
              ")"
          )
        return err("panel " & label & " cycle at '" & v & "'")
      if state.getOrDefault(v) == 0:
        ?dfs(v)
    state[u] = 2
    return ok()

  for u in adj.keys():
    if state.getOrDefault(u) == 0:
      ?dfs(u)
  return ok()

func canReachGateDag(adj: Table[string, seq[string]], src, dst: string): bool =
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

func reduceGateGraph*(
    candidates: openArray[RawGateCandidate], metaByName: Table[string, KnobMeta]
): Result[ReducedGateGraph, string] =
  ## Validates candidate gates, proves acyclicity, and performs order-independent single-parent reduction.
  var res: ReducedGateGraph
  var rawChildToParent: seq[KnobEdge]
  var rawGateOrigins = initTable[KnobEdge, string]()
  var rawGateAdj: Table[string, seq[string]]
  var rawGateIn: Table[string, seq[tuple[parent, origin: string]]]
  var rawGateSeen = initHashSet[KnobEdge]()
  var rawGateChildOrder: seq[string]

  for cand in candidates:
    let (parentKey, childKey, originTag) = cand
    if not metaByName.hasKey(parentKey) or not metaByName.hasKey(childKey):
      return
        err("gate references unknown knob: '" & parentKey & " ?> " & childKey & "'")
    if not metaByName.getOrDefault(parentKey).isBool:
      return err("gate parent must be bool: '" & parentKey & "'")
    if childKey == parentKey:
      return err("invalid/conflicting gate rule for '" & childKey & "'")
    if parentKey notin res.gateParents:
      res.gateParents.add(parentKey)
    let edge: KnobEdge = (childKey, parentKey)
    if edge notin rawGateSeen:
      rawGateSeen.incl(edge)
      rawChildToParent.add(edge)
      if originTag.len > 0:
        rawGateOrigins[edge] = originTag
      rawGateAdj.mgetOrPut(parentKey, @[]).add(childKey)
      if not rawGateIn.hasKey(childKey):
        rawGateChildOrder.add(childKey)
      rawGateIn.mgetOrPut(childKey, @[]).add((parentKey, originTag))
    elif originTag.len > 0:
      if not rawGateOrigins.hasKey(edge):
        rawGateOrigins[edge] = originTag
      var list = rawGateIn.getOrDefault(childKey)
      for i in 0 ..< list.len:
        if list[i].parent == parentKey and list[i].origin.len == 0:
          list[i].origin = originTag
          break
      rawGateIn[childKey] = list

  ?checkEdgesAcyclic(rawChildToParent, "gates (?>)", rawGateOrigins)

  for child in rawGateChildOrder:
    let ps = rawGateIn.getOrDefault(child)
    var bestIdx = -1
    if ps.len == 1:
      bestIdx = 0
    else:
      for i in 0 ..< ps.len:
        var allReach = true
        for j in 0 ..< ps.len:
          if i != j and not canReachGateDag(rawGateAdj, ps[j].parent, ps[i].parent):
            allReach = false
            break
        if allReach:
          bestIdx = i
          break
    if bestIdx < 0:
      var firstIdx = 0
      var secondIdx = 1
      var foundPair = false
      for aIdx in 0 ..< ps.len:
        for bIdx in aIdx + 1 ..< ps.len:
          if not canReachGateDag(rawGateAdj, ps[aIdx].parent, ps[bIdx].parent) and
              not canReachGateDag(rawGateAdj, ps[bIdx].parent, ps[aIdx].parent):
            firstIdx = aIdx
            secondIdx = bIdx
            foundPair = true
            break
        if foundPair:
          break
      let origTag =
        if ps[secondIdx].origin.len > 0:
          " (from " & ps[secondIdx].origin & ")"
        else:
          ""
      return err(
        "invalid/conflicting gate rule for '" & child & "': already gated by '" &
          ps[firstIdx].parent & "', cannot also gate by '" & ps[secondIdx].parent & "'" &
          origTag
      )
    let best = ps[bestIdx]
    res.parentMap[child] = best.parent
    res.edges.add((child, best.parent))
    if best.origin.len > 0:
      res.edgeOrigins[(child, best.parent)] = best.origin
  return ok(res)

func checkNoTransitiveGateCycles*(
    gateParentSet: HashSet[string],
    gateParentMap: Table[string, string],
    impliesMap: Table[string, seq[string]],
): Result[void, string] =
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
      if isGateAncestor(gateParentMap, child, cur):
        return err(
          "gated child '" & child & "' cannot transitively imply its own gate ancestor '" &
            cur & "'"
        )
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
  return checkEdgesAcyclic(gateUnlockEdges, "gate-unlock (?> + ==>)")

func validatePanelLawGraph*(
    panel: CompiledPanel,
    metaByName: Table[string, KnobMeta],
    parentOf: Table[string, string],
    gateParentSet: HashSet[string],
    gateEdges: openArray[KnobEdge],
    typeName: string,
): Result[void, string] =
  ## Validates every compiled `implies`, `requires`, and `conflicts` rule against `metaByName` and `parentOf`.
  var impAdj = initTable[string, seq[string]](max(16, panel.implies.len * 2))
  for (s, d) in panel.implies:
    if s.len == 0 or d.len == 0 or s == d:
      return err(
        "panel has invalid implies edge on " & typeName & ": '" & s & " ==> " & d & "'"
      )
    if not metaByName.hasKey(s) or not metaByName.hasKey(d):
      return err(
        "panel implies references unknown knob on " & typeName & ": '" & s & " ==> " & d &
          "'"
      )
    if not metaByName.getOrDefault(s).isBool or not metaByName.getOrDefault(d).isBool:
      return err(
        "panel implies endpoints must be bool on " & typeName & ": '" & s & " ==> " & d &
          "'"
      )
    impAdj.mgetOrPut(s, @[]).add(d)
  ?checkEdgesAcyclic(panel.implies, "implies (==>)")
  ?checkEdgesAcyclic(panel.implies & @gateEdges, "implies + gates")
  ?checkNoTransitiveGateCycles(gateParentSet, parentOf, impAdj)

  var seenReqMsg = initTable[KnobEdge, string]()
  for r in panel.requires:
    if r.src.len == 0 or r.dst.len == 0 or r.src == r.dst:
      return err(
        "panel has invalid requires rule on " & typeName & ": '" & r.src & " --> " &
          r.dst & "'"
      )
    if not metaByName.hasKey(r.src) or not metaByName.hasKey(r.dst):
      return err(
        "panel requires references unknown knob on " & typeName & ": '" & r.src & " --> " &
          r.dst & "'"
      )
    let sm = metaByName.getOrDefault(r.src)
    let dm = metaByName.getOrDefault(r.dst)
    if r.srcIsBool != sm.isBool or r.dstIsBool != dm.isBool:
      return err(
        "panel has inconsistent requires rule on " & typeName & ": '" & r.src & " --> " &
          r.dst & "'"
      )
    if isGateAncestor(parentOf, r.src, r.dst):
      return err(
        "panel gate conflicts with requires rule on " & typeName & ": '" & r.src &
          " --> " & r.dst & "'"
      )
    let edge: KnobEdge = (r.src, r.dst)
    if seenReqMsg.hasKey(edge) and seenReqMsg.getOrDefault(edge) != r.msg:
      return err(
        "panel has inconsistent requires rule on " & typeName & ": '" & r.src & " --> " &
          r.dst & "'"
      )
    seenReqMsg[edge] = r.msg

  var seenConfMsg = initTable[string, string]()
  for c in panel.conflicts:
    if c.a.len == 0 or c.b.len == 0 or c.a == c.b:
      return err(
        "panel has invalid conflict rule on " & typeName & ": '" & c.a & " >< " & c.b &
          "'"
      )
    if not metaByName.hasKey(c.a) or not metaByName.hasKey(c.b):
      return err(
        "panel conflict references unknown knob on " & typeName & ": '" & c.a & " >< " &
          c.b & "'"
      )
    let am = metaByName.getOrDefault(c.a)
    let bm = metaByName.getOrDefault(c.b)
    if c.aIsBool != am.isBool or c.bIsBool != bm.isBool:
      return err(
        "panel has inconsistent conflict rule on " & typeName & ": '" & c.a & " >< " &
          c.b & "'"
      )
    let pairKey =
      if c.a < c.b:
        c.a & "\0" & c.b
      else:
        c.b & "\0" & c.a
    if seenConfMsg.hasKey(pairKey) and seenConfMsg.getOrDefault(pairKey) != c.msg:
      return err(
        "panel has inconsistent conflict rule on " & typeName & ": '" & c.a & " >< " &
          c.b & "'"
      )
    seenConfMsg[pairKey] = c.msg
  return ok()

func checkUniqueMetaNames*(
    metas: openArray[KnobMeta], label, typeName: string
): Result[void, string] =
  var seen = initHashSet[string]()
  for m in metas:
    if m.name in seen:
      return
        err(label & " contains duplicate knob metadata '" & m.name & "' on " & typeName)
    seen.incl(m.name)
  return ok()

func checkPanelHasSchemaLaws*(
    panel: CompiledPanel, stateMetas: openArray[KnobMeta], typeName: string
): Result[void, string] =
  ## Verifies `panel` enforces every schema law, gate invariant, and structural parent on `stateMetas`.
  var metaByName = initTable[string, KnobMeta](max(16, stateMetas.len * 2))
  for sm in stateMetas:
    if metaByName.hasKey(sm.name):
      return err("duplicate canonical knob name on " & typeName & ": '" & sm.name & "'")
    metaByName[sm.name] = sm

  if panel.allMetas.len > 0:
    ?checkUniqueMetaNames(panel.allMetas, "panel", typeName)

  var parentOf = initTable[string, string](max(16, panel.gates.len * 2))
  var gateParentSet = initHashSet[string]()
  for (child, parent) in panel.gates:
    if child.len == 0 or parent.len == 0 or child == parent:
      return err(
        "panel has invalid gate edge on " & typeName & ": '" & parent & " ?> " & child &
          "'"
      )
    if not metaByName.hasKey(child) or not metaByName.hasKey(parent):
      return err(
        "panel gate references unknown knob on " & typeName & ": '" & parent & " ?> " &
          child & "'"
      )
    if not metaByName.getOrDefault(parent).isBool:
      return err("panel gate parent must be bool on " & typeName & ": '" & parent & "'")
    if parentOf.hasKey(child) and parentOf.getOrDefault(child) != parent:
      return err("panel has conflicting gate rules for '" & child & "' on " & typeName)
    parentOf[child] = parent
    gateParentSet.incl(parent)
  for child in parentOf.keys():
    if hasGateCycle(parentOf, child):
      return err("panel gates contain a cycle involving '" & child & "' on " & typeName)

  ?validatePanelLawGraph(
    panel, metaByName, parentOf, gateParentSet, panel.gates, typeName
  )

  for sm in stateMetas:
    for law in sm.declaredLaws:
      if not metaByName.hasKey(law.target):
        return err(
          "schema law from '" & law.origin & "' on " & typeName &
            " references unknown knob '" & law.target & "'"
        )
      case law.kind
      of KnobLawKind.klImplies:
        var found = false
        for (s, d) in panel.implies:
          if s == sm.name and d == law.target:
            found = true
            break
        if not found:
          return err(
            "panel is missing schema law from '" & law.origin & "' on " & typeName &
              ": '" & sm.name & " ==> " & law.target & "'"
          )
      of KnobLawKind.klRequires:
        var found = false
        for r in panel.requires:
          if r.src == sm.name and r.dst == law.target:
            if law.msg.len > 0 and r.msg != law.msg:
              return err(
                "panel has inconsistent requires rule for schema law from '" & law.origin &
                  "' on " & typeName & ": '" & sm.name & " --> " & law.target & "'"
              )
            found = true
        if not found:
          return err(
            "panel is missing schema law from '" & law.origin & "' on " & typeName &
              ": '" & sm.name & " --> " & law.target & "'"
          )
      of KnobLawKind.klGate:
        let direct = parentOf.getOrDefault(law.target) == sm.name
        if not direct and not isGateAncestor(parentOf, law.target, sm.name):
          return err(
            "panel is missing schema law from '" & law.origin & "' on " & typeName &
              ": '" & sm.name & " ?> " & law.target & "'"
          )
      of KnobLawKind.klConflict:
        var found = false
        for c in panel.conflicts:
          if (c.a == sm.name and c.b == law.target) or
              (c.a == law.target and c.b == sm.name):
            if law.msg.len > 0 and c.msg != law.msg:
              return err(
                "panel has inconsistent conflict rule for schema law from '" & law.origin &
                  "' on " & typeName & ": '" & sm.name & " >< " & law.target & "'"
              )
            found = true
        if not found:
          return err(
            "panel is missing schema law from '" & law.origin & "' on " & typeName &
              ": '" & sm.name & " >< " & law.target & "'"
          )

  for sm in stateMetas:
    if sm.parent.len > 0:
      if parentOf.getOrDefault(sm.name) != sm.parent and
          not isGateAncestor(parentOf, sm.name, sm.parent):
        return err(
          "panel is missing structural gate '" & sm.parent & " ?> " & sm.name & "' on " &
            typeName
        )
  return ok()

{.pop.}
