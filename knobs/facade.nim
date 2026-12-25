## Optional Layer 3 compile-time-checked facade lowering & effect verification.
## Lets independent frontends lower high-level UX knobs onto a target panel
## with static key/type checks and automatic per-knob effect coverage.
## Imports zero `std/os`, zero `std/net`, and zero wire codecs.

{.push raises: [].}

import std/[macros, sets, strutils, tables], results
import ./core
import ./internal/[reflect, types]

type
  TargetOverlayBuilder*[TargetState] = object
    rank*: KnobRank
    name*: string
    entries*: seq[OverlayEntry]

  FacadeProbe* = object
    key*: string
    overlays*: seq[KnobOverlay]
    setup*: seq[KnobOverlay]

func initTargetOverlay*(
    TargetState: typedesc, rank: KnobRank, name = ""
): TargetOverlayBuilder[TargetState] =
  TargetOverlayBuilder[TargetState](rank: rank, name: name)

func initTargetOverlay*(
    TargetState: typedesc, panel: static CompiledPanel, rankName: static string, name = ""
): TargetOverlayBuilder[TargetState] =
  ## Compile-time-checked overlay builder constructor verifying `rankName` on `panel`.
  static:
    doAssert hasRank(panel.precedence, KnobRank(rankName)),
      "target overlay rank '" & rankName & "' is not declared in target panel precedence"
  TargetOverlayBuilder[TargetState](rank: KnobRank(rankName), name: name)

func finish*[TargetState](b: TargetOverlayBuilder[TargetState]): KnobOverlay =
  KnobOverlay(rank: b.rank, name: b.name, entries: b.entries)

func valMatchesTargetField[FieldT, ValT](): bool {.compileTime.} =
  when FieldT is Opt:
    valMatchesTargetField[typeof(default(FieldT).get()), ValT]()
  elif FieldT is Secret:
    valMatchesTargetField[typeof(default(FieldT).reveal()), ValT]()
  elif ValT is Opt:
    false
  elif ValT is Secret:
    valMatchesTargetField[FieldT, typeof(default(ValT).reveal())]()
  elif FieldT is seq:
    when ValT is seq:
      valMatchesTargetField[typeof(default(FieldT)[0]), typeof(default(ValT)[0])]()
    elif ValT is array:
      valMatchesTargetField[typeof(default(FieldT)[0]), typeof(default(ValT)[low(ValT)])]()
    else:
      false
  elif ValT is seq or ValT is array:
    false
  elif FieldT is ValT:
    true
  elif FieldT is SomeSignedInt and ValT is SomeSignedInt:
    true
  elif FieldT is SomeUnsignedInt and ValT is SomeUnsignedInt:
    true
  elif FieldT is SomeFloat and (ValT is SomeFloat or ValT is SomeInteger):
    true
  else:
    false

func checkTargetFieldType*[T, ValT](
    obj: T, key: static string, prefix: static string = ""
): tuple[found: bool, compatible: bool, expectedType: string] {.compileTime.} =
  for fname, fval in fieldPairs(obj):
    when fval.hasCustomPragma(knobGroup):
      const nextPfx = nextGroupPrefix(fval, prefix)
      let sub = checkTargetFieldType[typeof(fval), ValT](fval, key, nextPfx)
      if sub.found:
        return sub
    elif fval.hasCustomPragma(knobOptGroup):
      const og = fval.getCustomPragmaVal(knobOptGroup)
      const toggleName = optNameFor(prefix, fname, og.toggle)
      if toggleName == key:
        return (true, valMatchesTargetField[bool, ValT](), "bool")
      const nextPfx = nextOptGroupPrefix(og.prefix, prefix)
      type Inner = typeof(fval.get())
      let sub = checkTargetFieldType[Inner, ValT](default(Inner), key, nextPfx)
      if sub.found:
        return sub
    elif fval.hasCustomPragma(knob):
      const info = fval.getCustomPragmaVal(knob)
      const k = optNameFor(prefix, fname, info.name)
      if k == key:
        return (
          true,
          valMatchesTargetField[typeof(fval), ValT](),
          optionTypeName(typeof(fval)),
        )
  return (false, false, "")

func appendCheckedEntry*[TargetState](
    b: var TargetOverlayBuilder[TargetState],
    panel: CompiledPanel,
    entry: OverlayEntry,
) =
  doAssert hasRank(panel.precedence, b.rank),
    "facade emit rank '" & $b.rank & "' is not declared in target panel precedence"
  b.entries.add(entry)

template emit*[TargetState](
    b: var TargetOverlayBuilder[TargetState],
    panel: static CompiledPanel,
    key: static string,
    val: untyped,
    overrideLevel: KnobNoticeLevel = KnobNoticeLevel.knWarn,
    overrideMsg: string = "",
    mandatory: bool = false,
    mandatoryMsg: string = "",
    source: string = "",
) =
  ## Compile-time-checked target entry emission: verifies `key` exists on
  ## `TargetState` and that `val` is type-compatible with the target knob.
  static:
    const chk = checkTargetFieldType[TargetState, typeof(val)](default(TargetState), key)
    doAssert chk.found,
      "facade emit target knob '" & key & "' does not exist on " & $TargetState
    doAssert chk.compatible,
      "facade emit type mismatch on target knob '" & key & "': expected " &
        chk.expectedType & ", got " & $typeof(val)
  appendCheckedEntry(
    b,
    panel,
    knobEntry(key, val, overrideLevel, overrideMsg, mandatory, mandatoryMsg, source),
  )

func facadeProbe*(
    key: string, overlay: KnobOverlay, setup: openArray[KnobOverlay] = @[]
): FacadeProbe =
  FacadeProbe(key: key, overlays: @[overlay], setup: @setup)

func facadeProbe*(
    key: string, overlays: openArray[KnobOverlay], setup: openArray[KnobOverlay] = @[]
): FacadeProbe =
  FacadeProbe(key: key, overlays: @overlays, setup: @setup)

proc verifyFacadeEffects*[FrontendState, TargetState](
    frontendPanel: CompiledPanel,
    baseFrontend: FrontendState,
    lower: proc(
      session: KnobSession[FrontendState]
    ): Result[TargetState, string] {.gcsafe, raises: [].},
    probes: openArray[FacadeProbe],
    ignoreKeys: openArray[string] = @[],
    probeMetas: openArray[KnobMeta] = @[],
    validateFrontend = false,
    checkRequired = false,
): Result[void, string] =
  ## Verifies that every non-ignored canonical frontend knob is covered by `probes`,
  ## that each probe targets and modifies its own knob (using `setup` for prerequisites),
  ## and that lowering produces an observable change via structural `fieldsDiffer`.
  let canonicalMetas = schemaMetas(baseFrontend)
  var canonicalSet = initHashSet[string]()
  for m in canonicalMetas:
    canonicalSet.incl(m.name)

  let metas =
    if probeMetas.len > 0:
      for m in probeMetas:
        if m.name notin canonicalSet:
          return err(
            "probeMetas contains non-canonical or unknown knob '" & m.name &
              "' (pass canonicalSurfaceMetas for renamed surfaces)"
          )
      @probeMetas
    else:
      canonicalMetas

  var metaSet = initHashSet[string]()
  for m in metas:
    metaSet.incl(m.name)

  var ignored = initHashSet[string]()
  for k in ignoreKeys:
    if k notin metaSet:
      return err("unknown knob '" & k & "' in ignoreKeys")
    ignored.incl(k)

  var probeByKey = initTable[string, int]()
  for i, p in probes:
    if p.key notin metaSet:
      return err("facade effect probe targets unknown knob '" & p.key & "'")
    if probeByKey.hasKey(p.key):
      return err("duplicate facade effect probe for knob '" & p.key & "'")
    probeByKey[p.key] = i

  var missing: seq[string]
  for m in metas:
    if m.name notin ignored and not probeByKey.hasKey(m.name):
      missing.add(m.name)
  if missing.len > 0:
    return err("missing facade effect probes for: " & missing.join(", "))

  let baseSess = ?initSession(
    frontendPanel,
    baseFrontend,
    metas = metas,
    validate = validateFrontend,
  )
  var hasBaseTarget = false
  var baseTarget: TargetState

  for p in probes:
    if p.key in ignored:
      continue
    var touchesOwnKey = false
    for ov in p.overlays:
      if ov.name.len > 0:
        for sOv in p.setup:
          if sOv.name.len > 0 and string(sOv.rank) == string(ov.rank) and
              sOv.name == ov.name:
            return err(
              "facade effect probe for '" & p.key & "' reuses setup overlay (" &
                $ov.rank & ", '" & ov.name &
                "') — use distinct overlay names or unnamed overlays"
            )
      for entry in ov.entries:
        if entry.key == p.key:
          touchesOwnKey = true
        else:
          return err(
            "facade effect probe for '" & p.key & "' mutates unrelated knob '" &
              entry.key & "' (put gate parents or companions in `setup`)"
          )
    if not touchesOwnKey:
      return err("facade effect probe for '" & p.key & "' does not set '" & p.key & "'")

    var baselineSess = baseSess
    var baselineTarget: TargetState
    if p.setup.len > 0:
      ?frontendPanel.apply(
        baselineSess,
        p.setup,
        validate = validateFrontend,
        checkRequired = checkRequired,
      )
      baselineTarget = ?lower(baselineSess)
    else:
      if not hasBaseTarget:
        baseTarget = ?lower(baseSess)
        hasBaseTarget = true
      baselineTarget = baseTarget

    var probedSess = baselineSess
    ?frontendPanel.apply(
      probedSess,
      p.overlays,
      validate = validateFrontend,
      checkRequired = checkRequired,
    )
    let probedTarget = ?lower(probedSess)
    if not fieldsDiffer(probedTarget, baselineTarget):
      var changedOwnValue = false
      for k in diff(probedSess.state, baselineSess.state):
        if k == p.key:
          changedOwnValue = true
          break
      if not changedOwnValue:
        return err(
          "facade effect probe for '" & p.key &
            "' left frontend knob unchanged (still matches baseline) and had no observable effect on lowered target state"
        )
      return err(
        "frontend knob '" & p.key & "' had no observable effect on lowered target state"
      )
  return ok()

{.pop.}
