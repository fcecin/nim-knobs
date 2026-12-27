## Pure Layer 1 gate-parent hierarchy helpers (shared by prover and resolver).

{.push raises: [].}

import std/tables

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

{.pop.}
