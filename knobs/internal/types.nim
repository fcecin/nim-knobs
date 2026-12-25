## Pure Layer 1 core types, pragmas, open precedence ranks, and CTFE metadata.
## Zero `std/os`, zero `std/net`, zero wire codecs, zero surface/CLI types.

{.push raises: [].}

import std/[hashes, strutils, tables, typetraits], results

export results

template knob*(
  desc: string,
  name = "",
  alias = "",
  abbr = "",
  required = false,
  hidden = false,
) {.pragma.}

template knobGroup*(prefix = "") {.pragma.}

template knobOptGroup*(
  prefix: string, toggle: string, desc: string, alias = "", abbr = ""
) {.pragma.}

template knobCheck*(fn: typed) {.pragma.}

type
  Secret*[T] = object
    ## Type-level redacted wrapper: `$` always masks non-empty values as `<redacted>`.
    raw: T

  KnobScalarKind* {.pure.} = enum
    ksRaw
    ksString
    ksBool
    ksInt
    ksFloat
    ksJsonObject

  KnobScalar* = object
    kind*: KnobScalarKind
    raw*: string

  KnobVal* = object
    isSeq*: bool
    items*: seq[KnobScalar]

  KnobRank* = distinct string

  KnobNoticeLevel* {.pure.} = enum
    knInfo
    knNotice
    knWarn

  KnobNoticeKind* {.pure.} = enum
    nkShadowed
    nkGateIgnored
    nkUnknownEnv

  KnobNotice* = object
    level*: KnobNoticeLevel
    kind*: KnobNoticeKind
    key*: string
    reason*: string
    detail*: string

  OverlayEntry* = object
    key*: string
    val*: KnobVal
    source*: string
    mandatory*: bool
    overrideLevel*: KnobNoticeLevel
    overrideMsg*: string
    mandatoryMsg*: string

  KnobOverlay* = object
    rank*: KnobRank
    name*: string
    entries*: seq[OverlayEntry]

  KnobEdge* = tuple[src, dst: string]

  KnobRequiresRule* = object
    src*, dst*, msg*: string
    srcIsBool*, dstIsBool*: bool

  KnobConflictRule* = object
    a*, b*, msg*: string
    aIsBool*, bIsBool*: bool

  KnobKeyMsgRule* = object
    key*, msg*: string

  KnobInvariant*[T] = proc(state: T): Result[void, string] {.noSideEffect, raises: [].}

  PrependBucket* = tuple[rank: KnobRank, source: string, val: KnobVal]

  KnobMeta* = object
    name*, fieldName*, alias*, abbr*, desc*, typeName*, defaultValue*, parent*: string
    isBool*, isRepeatable*, required*, hidden*: bool
    defaultActive*, defaultIrrevocable*, optIrrevocable*: bool
    implies*, requires*, conflicts*: seq[string]

  SourcedVal* = object
    source*: string
    rank*: KnobRank
    val*: KnobVal

  KnobProvenance* = Table[string, KnobRank]

  PanelSpec* = object
    precedence*, prepends*, hiddens*: seq[string]
    removed*: seq[KnobKeyMsgRule]
    implies*: seq[KnobEdge]
    requires*: seq[KnobRequiresRule]
    gates*: seq[KnobEdge]
    conflicts*: seq[KnobConflictRule]

  CompiledPanel* = object
    precedence*: seq[KnobRank]
    prependKeys*, hiddenKeys*, gateParents*: seq[string]
    removed*: seq[KnobKeyMsgRule]
    implies*: seq[KnobEdge]
    requires*: seq[KnobRequiresRule]
    gates*: seq[KnobEdge]
    conflicts*: seq[KnobConflictRule]

const krDefault* = KnobRank("default")

func secret*[T](v: T): Secret[T] =
  Secret[T](raw: v)

func initSecret*[T](v: T): Secret[T] =
  Secret[T](raw: v)

func reveal*[T](s: Secret[T]): lent T =
  s.raw

func `==`*[T](a, b: Secret[T]): bool =
  mixin `==`
  a.raw == b.raw

func `$`*[T](s: Secret[T]): string =
  when T is string:
    if s.raw.len == 0: "" else: "<redacted>"
  elif T is seq:
    if s.raw.len == 0: "[]" else: "<redacted>"
  elif T is Opt:
    if s.raw.isNone(): "" else: "<redacted>"
  elif T is distinct:
    when compiles(distinctBase(s.raw)):
      $Secret[typeof(distinctBase(s.raw))](raw: distinctBase(s.raw))
    else:
      "<redacted>"
  else:
    "<redacted>"

func `$`*(r: KnobRank): string =
  string(r)

func `==`*(a, b: KnobRank): bool =
  string(a) == string(b)

func sameRank*(a, b: KnobRank): bool =
  string(a) == string(b)

func hasRank*(ranks: openArray[KnobRank], r: KnobRank): bool =
  for item in ranks:
    if string(item) == string(r):
      return true
  return false
func hash*(r: KnobRank): Hash =
  hash(string(r))

func isValidRankName*(name: string): bool =
  if name.len == 0 or name[0] notin {'a' .. 'z', 'A' .. 'Z', '_'}:
    return false
  for ch in name:
    if ch notin {'a' .. 'z', 'A' .. 'Z', '0' .. '9', '_', '-'}:
      return false
  return true

func isBlankStr*(s: string): bool =
  s.strip().len == 0

func `$`*(e: OverlayEntry): string =
  if e.mandatory:
    "OverlayEntry(key: " & e.key & ", mandatory: true)"
  else:
    "OverlayEntry(key: " & e.key & ")"

func `$`*(ov: KnobOverlay): string =
  var keys = newSeqOfCap[string](ov.entries.len)
  for e in ov.entries:
    keys.add(e.key)
  if ov.name.len > 0:
    "KnobOverlay(rank: " & $ov.rank & ", name: " & ov.name & ", keys: [" &
      keys.join(", ") & "])"
  else:
    "KnobOverlay(rank: " & $ov.rank & ", keys: [" & keys.join(", ") & "])"

func knobRaw*(s: string): KnobScalar =
  KnobScalar(kind: KnobScalarKind.ksRaw, raw: s)

func knobStr*(s: string): KnobScalar =
  KnobScalar(kind: KnobScalarKind.ksString, raw: s)

func knobBool*(b: bool): KnobScalar =
  KnobScalar(kind: KnobScalarKind.ksBool, raw: (if b: "true" else: "false"))

func knobInt*(rawDigits: string): KnobScalar =
  KnobScalar(kind: KnobScalarKind.ksInt, raw: rawDigits)

func knobFloat*(rawFloat: string): KnobScalar =
  KnobScalar(kind: KnobScalarKind.ksFloat, raw: rawFloat)

func knobJsonObject*(rawJson: string): KnobScalar =
  KnobScalar(kind: KnobScalarKind.ksJsonObject, raw: rawJson)

func knobVal*(s: KnobScalar): KnobVal =
  KnobVal(isSeq: false, items: @[s])

func knobSeq*(items: openArray[KnobScalar]): KnobVal =
  KnobVal(isSeq: true, items: @items)

func camelToKebab*(s: string): string =
  var res = newStringOfCap(s.len + 4)
  for i, ch in s:
    if ch in {'A' .. 'Z'}:
      if i > 0 and s[i - 1] notin {'-', '_'} and (
        s[i - 1] in {'a' .. 'z', '0' .. '9'} or
        (i + 1 < s.len and s[i + 1] in {'a' .. 'z'})
      ):
        res.add('-')
      res.add(toLowerAscii(ch))
    else:
      res.add(ch)
  return res

func normalizeAliasKebab*(s: string): string =
  ## Canonical normalized kebab key for alias collision, env, and rejection tables.
  camelToKebab(s).toLowerAscii().replace("_", "-")

func optNameFor*(prefix, fieldName, explicitName: string): string =
  let base =
    if explicitName.len > 0:
      explicitName
    else:
      camelToKebab(fieldName)
  if prefix.len > 0 and not base.startsWith(prefix & "-"):
    return prefix & "-" & base
  return base

func optionTypeName*[T](_: typedesc[T]): string =
  ## Explicit primitive branches prevent Nim's generic `$T` alias cache leaks.
  when T is Secret:
    "Secret[" & optionTypeName(typeof(default(T).reveal())) & "]"
  elif T is Opt:
    "Opt[" & optionTypeName(typeof(default(T).get())) & "]"
  elif T is seq:
    "seq[" & optionTypeName(typeof(default(T)[0])) & "]"
  elif T is bool:
    "bool"
  elif T is string:
    "string"
  elif T is int:
    "int"
  elif T is int8:
    "int8"
  elif T is int16:
    "int16"
  elif T is int32:
    "int32"
  elif T is int64:
    "int64"
  elif T is uint:
    "uint"
  elif T is uint8:
    "uint8"
  elif T is uint16:
    "uint16"
  elif T is uint32:
    "uint32"
  elif T is uint64:
    "uint64"
  elif T is float:
    "float"
  elif T is float32:
    "float32"
  elif T is float64:
    "float64"
  else:
    $T

func optionDefaultStr*[T](v: T): string =
  mixin `$`
  when T is Secret:
    $v
  elif T is Opt:
    if v.isSome():
      optionDefaultStr(v.get())
    else:
      ""
  elif T is seq:
    if v.len == 0:
      "[]"
    else:
      var parts = newSeqOfCap[string](v.len)
      for elem in v:
        parts.add(optionDefaultStr(elem))
      "[" & parts.join(", ") & "]"
  elif T is bool:
    if v: "true" else: "false"
  elif T is string:
    v
  elif T is distinct:
    when compiles($v):
      $v
    elif compiles(distinctBase(v)):
      optionDefaultStr(distinctBase(v))
    else:
      ""
  elif compiles($v):
    $v
  else:
    ""

{.pop.}
