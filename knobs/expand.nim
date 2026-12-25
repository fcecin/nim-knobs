## Optional Layer 3 derived-overlay expanders over Layer 1 `KnobSession[T]`.
## Imports zero `std/os`, zero `std/net`, and zero wire codecs.

{.push raises: [].}

import std/[algorithm, sets], results
import ./core
import ./internal/resolver

type
  KnobExpanderFn*[T] = proc(
    session: KnobSession[T]
  ): Result[Opt[KnobOverlay], string] {.gcsafe, raises: [].}

  KnobExpander*[T] = object
    rank*: KnobRank
    name*: string
    expand*: KnobExpanderFn[T]

  ExpandSession*[T] = object
    panel*: CompiledPanel
    baseSession: KnobSession[T]
    session*: KnobSession[T]
    expanders*: seq[KnobExpander[T]]
    invariant*: KnobInvariant[T]

func expander*[T](
    rank: KnobRank, name: string, fn: KnobExpanderFn[T]
): KnobExpander[T] =
  KnobExpander[T](rank: rank, name: name, expand: fn)

func rankIdx(precedence: openArray[KnobRank], r: KnobRank): int =
  for i, item in precedence:
    if string(item) == string(r):
      return i
  -1

func entryEqual(a, b: OverlayEntry): bool =
  if a.key != b.key or a.mandatory != b.mandatory or a.source != b.source or
      a.overrideLevel != b.overrideLevel or a.overrideMsg != b.overrideMsg or
      a.mandatoryMsg != b.mandatoryMsg or a.val.isSeq != b.val.isSeq or
      a.val.items.len != b.val.items.len:
    return false
  for i in 0 ..< a.val.items.len:
    if a.val.items[i].kind != b.val.items[i].kind or
        a.val.items[i].raw != b.val.items[i].raw:
      return false
  true

func overlaysEqual(a, b: openArray[KnobOverlay]): bool =
  if a.len != b.len:
    return false
  for i in 0 ..< a.len:
    if string(a[i].rank) != string(b[i].rank) or a[i].name != b[i].name or
        a[i].entries.len != b[i].entries.len:
      return false
    for j in 0 ..< a[i].entries.len:
      if not entryEqual(a[i].entries[j], b[i].entries[j]):
        return false
  true

proc validateExpanders[T](
    panel: CompiledPanel, expanders: openArray[KnobExpander[T]]
): Result[seq[int], string] =
  var seen = initHashSet[(string, string)]()
  var pairs = newSeqOfCap[(int, int)](expanders.len)
  for i, exp in expanders:
    if exp.name.len == 0:
      return err("derived overlay expander requires a non-empty name")
    if exp.expand.isNil():
      return err("derived overlay expander '" & exp.name & "' has nil expand proc")
    let rIdx = rankIdx(panel.precedence, exp.rank)
    if rIdx < 0:
      return err(
        "expander '" & exp.name & "' rank '" & $exp.rank &
          "' is not declared in panel precedence"
      )
    let key = ($exp.rank, exp.name)
    if key in seen:
      return err(
        "duplicate derived overlay expander for rank '" & $exp.rank & "' and name '" &
          exp.name & "'"
      )
    seen.incl(key)
    pairs.add((rIdx, i))
  pairs.sort(
    func(a, b: (int, int)): int =
      let c = cmp(a[0], b[0])
      if c != 0: c else: cmp(a[1], b[1])
  )
  var order = newSeqOfCap[int](pairs.len)
  for (_, idx) in pairs:
    order.add(idx)
  return ok(order)

func expanderTargets[T](
    expanders: openArray[KnobExpander[T]], order: openArray[int]
): seq[(KnobRank, string)] =
  result = newSeqOfCap[(KnobRank, string)](order.len)
  for idx in order:
    result.add((expanders[idx].rank, expanders[idx].name))

func matchesExpander[T](
    expanders: openArray[KnobExpander[T]], rank: KnobRank, name: string
): bool =
  for exp in expanders:
    if string(exp.rank) == string(rank) and exp.name == name:
      return true
  false

proc resolveExpandedFromCleanBase[T](
    panel: CompiledPanel,
    baseUser: KnobSession[T],
    expanders: openArray[KnobExpander[T]],
    order: openArray[int],
    invariant: KnobInvariant[T],
    validate: bool,
    checkRequired: bool,
    maxPasses: int,
): Result[KnobSession[T], string] =
  if order.len == 0:
    var finalSess = baseUser
    ?panel.apply(
      finalSess,
      newSeq[KnobOverlay](),
      invariant = invariant,
      validate = validate,
      checkRequired = checkRequired,
    )
    return ok(finalSess)

  var cur = baseUser
  var active = newSeq[Opt[KnobOverlay]](order.len)
  var prevEmitted: seq[KnobOverlay]
  var hasPrev = false
  var converged = false
  var finalEmitted: seq[KnobOverlay]

  for pass in 0 ..< maxPasses:
    for pos, idx in order:
      let exp = expanders[idx]
      let maybeOv = ?exp.expand(cur)
      if maybeOv.isSome():
        var ov = maybeOv.get()
        if string(ov.rank).len > 0 and string(ov.rank) != string(exp.rank):
          return err(
            "expander '" & exp.name & "' returned overlay with rank '" & $ov.rank &
              "', expected '" & $exp.rank & "'"
          )
        if ov.name.len > 0 and ov.name != exp.name:
          return err(
            "expander '" & exp.name & "' returned overlay named '" & ov.name &
              "', expected '" & exp.name & "'"
          )
        ov.rank = exp.rank
        ov.name = exp.name
        active[pos] = Opt.some(ov)
      else:
        active[pos] = Opt.none(KnobOverlay)

      # Rebuild scratch session in canonical order so `cur` matches final commit order,
      # deferring mandatory and implies-conflict rejection until convergence.
      var snap = newSeqOfCap[KnobOverlay](order.len)
      for item in active:
        if item.isSome():
          snap.add(item.get())
      var nextCur = baseUser
      if snap.len > 0:
        ?panel.applyScratch(nextCur, snap, invariant = invariant)
      cur = nextCur

    var emitted = newSeqOfCap[KnobOverlay](order.len)
    for item in active:
      if item.isSome():
        emitted.add(item.get())
    if (not hasPrev and emitted.len == 0) or
        (hasPrev and overlaysEqual(prevEmitted, emitted)):
      finalEmitted = emitted
      converged = true
      break
    prevEmitted = emitted
    hasPrev = true

  if not converged:
    return err(
      "derived overlay expanders did not converge within " & $maxPasses & " passes"
    )

  var finalSess = baseUser
  ?panel.apply(
    finalSess,
    finalEmitted,
    invariant = invariant,
    validate = validate,
    checkRequired = checkRequired,
  )
  return ok(finalSess)

proc resolveExpanded*[T](
    panel: CompiledPanel,
    session: var KnobSession[T],
    expanders: openArray[KnobExpander[T]],
    invariant: KnobInvariant[T] = nil,
    validate = true,
    checkRequired = true,
    maxPasses = 8,
): Result[void, string] =
  ## Evaluates derived-overlay expanders in panel precedence order until a fixed
  ## point, retracting stale expander overlays in one batch and committing atomically.
  if maxPasses < 1:
    return err("resolveExpanded requires maxPasses >= 1")
  let order = ?validateExpanders(panel, expanders)
  var baseUser = session
  if order.len > 0:
    ?panel.retractManyScratch(
      baseUser,
      expanderTargets(expanders, order),
      invariant = invariant,
    )
  let resolved = ?resolveExpandedFromCleanBase(
    panel, baseUser, expanders, order, invariant, validate, checkRequired, maxPasses
  )
  session = resolved
  return ok()

proc initExpandSession*[T](
    panel: CompiledPanel,
    session: KnobSession[T],
    expanders: openArray[KnobExpander[T]],
    invariant: KnobInvariant[T] = nil,
    validate = true,
    checkRequired = true,
    maxPasses = 8,
): Result[ExpandSession[T], string] =
  if maxPasses < 1:
    return err("initExpandSession requires maxPasses >= 1")
  let order = ?validateExpanders(panel, expanders)
  var baseUser = session
  if order.len > 0:
    ?panel.retractManyScratch(
      baseUser,
      expanderTargets(expanders, order),
      invariant = invariant,
    )
  let resolved = ?resolveExpandedFromCleanBase(
    panel, baseUser, expanders, order, invariant, validate, checkRequired, maxPasses
  )
  return ok(
    ExpandSession[T](
      panel: panel,
      baseSession: baseUser,
      session: resolved,
      expanders: @expanders,
      invariant: invariant,
    )
  )

proc apply*[T](
    es: var ExpandSession[T],
    overlays: openArray[KnobOverlay],
    validate = true,
    checkRequired = true,
    maxPasses = 8,
): Result[void, string] =
  if maxPasses < 1:
    return err("apply requires maxPasses >= 1")
  for ov in overlays:
    if ov.name.len > 0 and matchesExpander(es.expanders, ov.rank, ov.name):
      return err(
        "cannot manually apply overlay (" & $ov.rank & ", '" & ov.name &
          "'): owned by a derived overlay expander"
      )
  let order = ?validateExpanders(es.panel, es.expanders)
  var nextBase = es.baseSession
  ?es.panel.applyScratch(
    nextBase,
    overlays,
    invariant = es.invariant,
  )
  let resolved = ?resolveExpandedFromCleanBase(
    es.panel,
    nextBase,
    es.expanders,
    order,
    es.invariant,
    validate,
    checkRequired,
    maxPasses,
  )
  es.baseSession = nextBase
  es.session = resolved
  return ok()

proc apply*[T](
    es: var ExpandSession[T],
    overlay: KnobOverlay,
    validate = true,
    checkRequired = true,
    maxPasses = 8,
): Result[void, string] =
  es.apply(
    [overlay], validate = validate, checkRequired = checkRequired, maxPasses = maxPasses
  )

proc retract*[T](
    es: var ExpandSession[T],
    rank: KnobRank,
    name: string,
    validate = true,
    checkRequired = true,
    maxPasses = 8,
): Result[void, string] =
  if maxPasses < 1:
    return err("retract requires maxPasses >= 1")
  if matchesExpander(es.expanders, rank, name):
    return err(
      "cannot manually retract overlay (" & $rank & ", '" & name &
        "'): owned by a derived overlay expander"
    )
  let order = ?validateExpanders(es.panel, es.expanders)
  var nextBase = es.baseSession
  ?es.panel.retractManyScratch(
    nextBase,
    [(rank, name)],
    invariant = es.invariant,
  )
  let resolved = ?resolveExpandedFromCleanBase(
    es.panel,
    nextBase,
    es.expanders,
    order,
    es.invariant,
    validate,
    checkRequired,
    maxPasses,
  )
  es.baseSession = nextBase
  es.session = resolved
  return ok()

func state*[T](es: ExpandSession[T]): lent T =
  es.session.state

func provenance*[T](es: ExpandSession[T]): lent KnobProvenance =
  es.session.provenance

func notices*[T](es: ExpandSession[T]): lent seq[KnobNotice] =
  es.session.notices

func overlays*[T](es: ExpandSession[T]): seq[KnobOverlay] =
  es.session.overlays

func source*[T](es: ExpandSession[T], key: string): string =
  es.session.source(key)

func explain*[T](es: ExpandSession[T]): string =
  es.session.explain()

func deferredVal*[T](es: ExpandSession[T], key: string): Opt[KnobVal] =
  es.session.deferredVal(key)

proc updatePriv*[T](
    es: var ExpandSession[T], fn: proc(st: var T) {.gcsafe, raises: [].}
) =
  es.session.updatePriv(fn)
  let updated = es.session.state
  es.baseSession.updatePriv(
    proc(st: var T) {.gcsafe, raises: [].} =
      st = updated
  )

func `$`*[T](es: ExpandSession[T]): string =
  $es.session

{.pop.}
