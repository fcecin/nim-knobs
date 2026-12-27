## Pure Layer 1 compile-time-checked overlay builder (`OverlayBuilder[T]` + `emit`).
## Verifies target rank, knob key, and field type (preserving `Secret[T]` isolation)
## before runtime with zero leaked internal helpers and zero runtime `doAssert`.

{.push raises: [].}

import std/macros

import ./[prover, reflect, types]

type OverlayBuilder*[TargetState] = object
  rank: KnobRank
  name: string
  entries: seq[OverlayEntry]

func initOverlayBuilder*(
    TargetState: typedesc,
    panel: static CompiledPanel,
    rankName: static string,
    name = "",
): OverlayBuilder[TargetState] =
  ## Builds an overlay builder after proving `rankName` and knobs match `TargetState`.
  static:
    doAssert hasRank(panel.precedence, KnobRank(rankName)),
      "overlay rank '" & rankName & "' is not declared in panel precedence"
    assertPanelMatchesState[TargetState](panel)
  return OverlayBuilder[TargetState](rank: KnobRank(rankName), name: name)

func finish*[TargetState](b: OverlayBuilder[TargetState]): KnobOverlay =
  return KnobOverlay(rank: b.rank, name: b.name, entries: b.entries)

func arrayElemProbe[I, E](_: array[I, E]): E {.compileTime.} =
  discard

func valMatchesTargetField[FieldT, ValT](): bool {.compileTime.} =
  # Emit `Secret[U]` only into `Secret` targets so secrets cannot be stripped.
  when FieldT is Opt:
    return valMatchesTargetField[typeof(default(FieldT).get()), ValT]()
  elif FieldT is Secret:
    when ValT is Secret:
      return valMatchesTargetField[
        typeof(default(FieldT).reveal()), typeof(default(ValT).reveal())
      ]()
    else:
      return valMatchesTargetField[typeof(default(FieldT).reveal()), ValT]()
  elif ValT is Opt or ValT is Secret:
    return false
  elif FieldT is seq:
    when ValT is seq:
      return
        valMatchesTargetField[typeof(default(FieldT)[0]), typeof(default(ValT)[0])]()
    elif ValT is array:
      return valMatchesTargetField[
        typeof(default(FieldT)[0]), typeof(arrayElemProbe(default(ValT)))
      ]()
    else:
      return false
  elif FieldT is ValT and ValT is FieldT:
    return true
  elif ValT is seq or ValT is array:
    return false
  elif FieldT is SomeSignedInt and ValT is SomeSignedInt:
    return true
  elif FieldT is SomeUnsignedInt and ValT is SomeInteger:
    return true
  elif FieldT is SomeFloat and (ValT is SomeFloat or ValT is SomeInteger):
    return true
  else:
    return false

func isSeqTargetField[F](): bool {.compileTime.} =
  when F is Opt:
    return isSeqTargetField[typeof(default(F).get())]()
  elif F is Secret:
    return isSeqTargetField[typeof(default(F).reveal())]()
  elif F is seq:
    return true
  else:
    return false

func emitValForScalar[ValT](val: ValT): KnobVal =
  mixin toKnobScalar
  when ValT is Secret:
    return emitValForScalar(val.reveal())
  else:
    return knobVal(toKnobScalar(val))

func emitValForSeq[ValT](val: ValT): KnobVal =
  mixin toKnobScalar, toKnobVal
  when ValT is Secret:
    return emitValForSeq(val.reveal())
  elif ValT is array:
    var items = newSeqOfCap[KnobScalar](val.len)
    for item in val:
      items.add(toKnobScalar(item))
    return knobSeq(items)
  else:
    return toKnobVal(val)

func checkTargetFieldType[T, ValT](
    obj: T, key: static string, prefix = ""
): tuple[found: bool, compatible: bool, isSeq: bool, expectedType: string] {.
    compileTime
.} =
  for fname, fval in fieldPairs(obj):
    when fval.hasCustomPragma(knobGroup):
      let nextPfx = nextGroupPrefix(fval, prefix)
      let sub = checkTargetFieldType[typeof(fval), ValT](fval, key, nextPfx)
      if sub.found:
        return sub
    elif fval.hasCustomPragma(knobOptGroup):
      const og = fval.getCustomPragmaVal(knobOptGroup)
      let toggleName = optNameFor(prefix, fname, og.toggle)
      if toggleName == key:
        return (true, valMatchesTargetField[bool, ValT](), false, "bool")
      let nextPfx = nextOptGroupPrefix(og.prefix, prefix)
      type Inner = typeof(fval.get())
      let sub = checkTargetFieldType[Inner, ValT](default(Inner), key, nextPfx)
      if sub.found:
        return sub
    elif fval.hasCustomPragma(knob):
      const info = fval.getCustomPragmaVal(knob)
      let k = optNameFor(prefix, fname, info.name)
      if k == key:
        return (
          true,
          valMatchesTargetField[typeof(fval), ValT](),
          isSeqTargetField[typeof(fval)](),
          optionTypeName(typeof(fval)),
        )
  return (false, false, false, "")

func emit*[TargetState, ValT](
    b: var OverlayBuilder[TargetState],
    key: static string,
    val: ValT,
    mandatory: bool = false,
    mandatoryMsg: string = "",
    source: string = "",
) =
  ## Emits an entry after proving `key`, type, and `Secret[T]` isolation at CTFE.
  mixin toKnobScalar
  const chk = checkTargetFieldType[TargetState, ValT](default(TargetState), key)
  static:
    doAssert chk.found,
      "overlay emit target knob '" & key & "' does not exist on " & $TargetState
    doAssert chk.compatible,
      "overlay emit type mismatch on target knob '" & key & "': expected " &
        chk.expectedType & ", got " & $ValT
  when chk.isSeq:
    b.entries.add(
      knobEntry(
        key,
        emitValForSeq(val),
        mandatory = mandatory,
        mandatoryMsg = mandatoryMsg,
        source = source,
      )
    )
  else:
    b.entries.add(
      knobEntry(
        key,
        emitValForScalar(val),
        mandatory = mandatory,
        mandatoryMsg = mandatoryMsg,
        source = source,
      )
    )

{.pop.}
