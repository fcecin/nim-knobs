## Pure Layer 1 core types, pragmas, open precedence ranks, and CTFE metadata.
## Zero `std/os`, zero `std/net`, zero wire codecs, zero surface/CLI types.

{.push raises: [].}

import std/[hashes, macros, sets, strutils, tables, typetraits]

import results

export results

template knob*(
  desc: string, name = "", alias = "", abbr = "", required = false, hidden = false
) {.pragma.}

template knobGroup*(prefix = "") {.pragma.}

template knobOptGroup*(
  prefix: string, toggle: string, desc: string, alias = "", abbr = ""
) {.pragma.}

template knobCheck*(fn: typed) {.pragma.}

template knobLaws*(fn: typed) {.pragma.}

template knobCodec*(readFn, codecFn: typed) {.pragma.}

type
  Secret*[T] = object
    ## Type-level redacted wrapper: `$` masks non-empty values as `<redacted>`.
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

  KnobNoticeKind* {.pure.} = enum
    nkShadowed
    nkGateIgnored
    nkUnknownKey

  KnobNotice* = object
    kind*: KnobNoticeKind
    key*: string
    reason*: string
    detail*: string
    rank*: KnobRank
    winnerRank*: KnobRank

  OverlayEntry* = object
    key*: string
    val*: KnobVal
    source*: string
    mandatory*: bool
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

  KnobInvariant*[T] = proc(state: T): Result[void, string] {.noSideEffect, raises: [].}

  PrependBucket* = tuple[rank: KnobRank, source: string, val: KnobVal]

  KnobLawKind* {.pure.} = enum
    klImplies
    klRequires
    klGate
    klConflict

  SchemaLawRule* = object
    kind*: KnobLawKind
    srcIdx*, dstIdx*: int
    msg*, origin*: string

  DeclaredKnobLaw* = object
    kind*: KnobLawKind
    target*, msg*, rawMsg*, origin*: string

  KnobMeta* = object
    name*, fieldName*, alias*, abbr*, desc*, typeName*, defaultValue*, parent*: string
    isBool*, isRepeatable*, isSecret*, isPrepend*, required*, hidden*: bool
    defaultActive*, defaultIrrevocable*, defaultSetIrrevocable*, seqElemIrrevocable*:
      bool
    implies*, requires*, conflicts*: seq[string]
    declaredLaws*: seq[DeclaredKnobLaw]

  WireFieldKind* {.pure.} = enum
    wfkValue
    wfkNone
    wfkNonFinite
    wfkSecret
    wfkSecretEmptySeq

  WireField* = object
    key*: string
    kind*: WireFieldKind
    val*: KnobVal

  KnobReadOp* {.pure.} = enum
    kroMetas
    kroReadStr
    kroFormat
    kroWireFields
    kroDiffNames

  KnobCodecOp* {.pure.} = enum
    kcoValidate
    kcoApply
    kcoCompare
    kcoProbe
    kcoDiffOverlay

  KnobGroupEntry* = tuple[fieldName, typeName: string, metas: seq[KnobMeta]]

  SourcedVal* = object
    source*: string
    rank*: KnobRank
    val*: KnobVal

  KnobProvenance* = Table[string, KnobRank]

  PanelSpec* = object
    precedence*, prepends*: seq[string]
    implies*: seq[KnobEdge]
    requires*: seq[KnobRequiresRule]
    gates*: seq[KnobEdge]
    conflicts*: seq[KnobConflictRule]

  CompiledPanel* = object
    precedence*: seq[KnobRank]
    prependKeys*, gateParents*: seq[string]
    implies*: seq[KnobEdge]
    requires*: seq[KnobRequiresRule]
    gates*: seq[KnobEdge]
    conflicts*: seq[KnobConflictRule]
    groups*: seq[KnobGroupEntry]
    allMetas*: seq[KnobMeta]

const
  krDefault* = KnobRank("default")
  MaxDiagKeyBytes* = 128

func utf8SeqLen*(s: string, i: int): int =
  ## Strict RFC 3629 UTF-8 sequence length at `s[i]`, or `0` if invalid.
  if i < 0 or i >= s.len:
    return 0
  let b0 = byte(s[i])
  if b0 <= 0x7F'u8:
    return 1
  if b0 in 0xC2'u8 .. 0xDF'u8:
    if i + 1 < s.len and byte(s[i + 1]) in 0x80'u8 .. 0xBF'u8:
      return 2
    return 0
  if b0 == 0xE0'u8:
    if i + 2 < s.len and byte(s[i + 1]) in 0xA0'u8 .. 0xBF'u8 and
        byte(s[i + 2]) in 0x80'u8 .. 0xBF'u8:
      return 3
    return 0
  if b0 in 0xE1'u8 .. 0xEC'u8 or b0 in 0xEE'u8 .. 0xEF'u8:
    if i + 2 < s.len and byte(s[i + 1]) in 0x80'u8 .. 0xBF'u8 and
        byte(s[i + 2]) in 0x80'u8 .. 0xBF'u8:
      return 3
    return 0
  if b0 == 0xED'u8:
    if i + 2 < s.len and byte(s[i + 1]) in 0x80'u8 .. 0x9F'u8 and
        byte(s[i + 2]) in 0x80'u8 .. 0xBF'u8:
      return 3
    return 0
  if b0 == 0xF0'u8:
    if i + 3 < s.len and byte(s[i + 1]) in 0x90'u8 .. 0xBF'u8 and
        byte(s[i + 2]) in 0x80'u8 .. 0xBF'u8 and byte(s[i + 3]) in 0x80'u8 .. 0xBF'u8:
      return 4
    return 0
  if b0 in 0xF1'u8 .. 0xF3'u8:
    if i + 3 < s.len and byte(s[i + 1]) in 0x80'u8 .. 0xBF'u8 and
        byte(s[i + 2]) in 0x80'u8 .. 0xBF'u8 and byte(s[i + 3]) in 0x80'u8 .. 0xBF'u8:
      return 4
    return 0
  if b0 == 0xF4'u8:
    if i + 3 < s.len and byte(s[i + 1]) in 0x80'u8 .. 0x8F'u8 and
        byte(s[i + 2]) in 0x80'u8 .. 0xBF'u8 and byte(s[i + 3]) in 0x80'u8 .. 0xBF'u8:
      return 4
    return 0
  return 0

func sanitizeDiagKey*(key: string): string =
  ## Escapes ASCII control characters and bounds length for diagnostic key echoes.
  let limit = min(key.len, MaxDiagKeyBytes)
  var res = newStringOfCap(limit)
  for i in 0 ..< limit:
    let ch = key[i]
    if ord(ch) < 0x20 or ord(ch) == 0x7F:
      res.add("\\x" & toHex(ord(ch), 2))
    else:
      res.add(ch)
  if key.len > MaxDiagKeyBytes:
    res.add("...")
  return res

func collapseNamedOverlays*(base, additions: openArray[KnobOverlay]): seq[KnobOverlay] =
  ## Appends `additions` onto `base`, replacing any prior overlay matching `(rank, name)`.
  var res = @base
  for ov in additions:
    var replacedIdx = -1
    if ov.name.len > 0:
      for i in 0 ..< res.len:
        if string(res[i].rank) == string(ov.rank) and res[i].name == ov.name:
          replacedIdx = i
          break
    if replacedIdx >= 0:
      res[replacedIdx] = ov
    else:
      res.add(ov)
  return res

func secret*[T](v: T): Secret[T] =
  return Secret[T](raw: v)

func reveal*[T](s: Secret[T]): lent T =
  return s.raw

macro isSecretTypeMacro(T: typedesc): bool =
  let secretSym = bindSym"Secret"
  var seen = initHashSet[string]()
  proc walk(n: NimNode, depth: int): bool =
    if depth > 64:
      return false
    case n.kind
    of nnkBracketExpr:
      if n.len > 0 and n[0].kind == nnkSym:
        if n[0] == secretSym:
          return true
        if n[0].eqIdent("typeDesc") and n.len >= 2:
          return walk(n[1], depth + 1)
      let key = "B:" & n.repr
      if key in seen:
        return false
      seen.incl(key)
      for i in 1 ..< n.len:
        if walk(n[i], depth + 1):
          return true
      if n.len > 0 and n[0].kind == nnkSym and
          n[0].strVal notin
          ["seq", "array", "openArray", "set", "range", "Opt", "Result"]:
        let impl = n.getTypeImpl()
        if impl.kind != nnkEmpty and impl != n:
          return walk(impl, depth + 1)
      return false
    of nnkSym:
      if n == secretSym:
        return true
      let key = "S:" & n.signatureHash()
      if key in seen:
        return false
      seen.incl(key)
      let impl = n.getTypeImpl()
      if impl.kind != nnkEmpty and impl != n:
        return walk(impl, depth + 1)
      return false
    of nnkDistinctTy:
      if n.len > 0:
        return walk(n[0], depth + 1)
      return false
    of nnkObjectTy:
      if n[1].kind == nnkOfInherit and n[1].len > 0 and walk(n[1][0], depth + 1):
        return true
      if n[2].kind != nnkEmpty:
        return walk(n[2], depth + 1)
      return false
    of nnkRecList, nnkTupleTy, nnkTupleConstr, nnkRefTy, nnkPtrTy:
      for c in n:
        if walk(c, depth + 1):
          return true
      return false
    of nnkIdentDefs:
      if n.len >= 2 and n[^2].kind != nnkEmpty:
        return walk(n[^2], depth + 1)
      return false
    of nnkRecCase:
      if n.len > 0 and walk(n[0], depth + 1):
        return true
      for i in 1 ..< n.len:
        let br = n[i]
        if br.kind in {nnkOfBranch, nnkElse} and br.len > 0 and walk(br[^1], depth + 1):
          return true
      return false
    else:
      return false

  let ti = T.getTypeImpl()
  return newLit(walk(ti, 0))

template isSecretKnobType*[U](): bool =
  ## Compile-time check whether `U` is or contains any `Secret[T]` value.
  isSecretTypeMacro(U)

func `==`*[T](a, b: Secret[T]): bool =
  mixin `==`
  return a.raw == b.raw

func `$`*[T](s: Secret[T]): string =
  when T is string:
    return if s.raw.len == 0: "" else: "<redacted>"
  elif T is seq:
    return if s.raw.len == 0: "[]" else: "<redacted>"
  elif T is Secret:
    return $s.raw
  elif T is Opt:
    return
      if s.raw.isNone():
        ""
      else:
        $Secret[typeof(s.raw.get())](raw: s.raw.get())
  elif T is distinct:
    when compiles(distinctBase(s.raw)):
      return $Secret[typeof(distinctBase(s.raw))](raw: distinctBase(s.raw))
    else:
      return "<redacted>"
  else:
    return "<redacted>"

func `$`*(r: KnobRank): string =
  return string(r)

func `==`*(a, b: KnobRank): bool =
  return string(a) == string(b)

func hasRank*(ranks: openArray[KnobRank], r: KnobRank): bool =
  for item in ranks:
    if string(item) == string(r):
      return true
  return false

func hash*(r: KnobRank): Hash =
  return hash(string(r))

func isValidRankName*(name: string): bool =
  if name.len == 0 or name[0] notin {'a' .. 'z', 'A' .. 'Z', '_'}:
    return false
  for ch in name:
    if ch notin {'a' .. 'z', 'A' .. 'Z', '0' .. '9', '_', '-'}:
      return false
  return true

func `$`*(e: OverlayEntry): string =
  if e.mandatory:
    return "OverlayEntry(key: " & e.key & ", mandatory: true)"
  return "OverlayEntry(key: " & e.key & ")"

func `$`*(ov: KnobOverlay): string =
  var keys = newSeqOfCap[string](ov.entries.len)
  for e in ov.entries:
    keys.add(e.key)
  if ov.name.len > 0:
    return
      "KnobOverlay(rank: " & $ov.rank & ", name: " & ov.name & ", keys: [" &
      keys.join(", ") & "])"
  return "KnobOverlay(rank: " & $ov.rank & ", keys: [" & keys.join(", ") & "])"

func knobRaw*(s: string): KnobScalar =
  return KnobScalar(kind: KnobScalarKind.ksRaw, raw: s)

func knobStr*(s: string): KnobScalar =
  return KnobScalar(kind: KnobScalarKind.ksString, raw: s)

func knobBool*(b: bool): KnobScalar =
  return KnobScalar(kind: KnobScalarKind.ksBool, raw: (if b: "true" else: "false"))

func knobInt*(rawDigits: string): KnobScalar =
  return KnobScalar(kind: KnobScalarKind.ksInt, raw: rawDigits)

func knobFloat*(rawFloat: string): KnobScalar =
  return KnobScalar(kind: KnobScalarKind.ksFloat, raw: rawFloat)

func knobJsonObject*(rawJson: string): KnobScalar =
  return KnobScalar(kind: KnobScalarKind.ksJsonObject, raw: rawJson)

func knobVal*(s: KnobScalar): KnobVal =
  return KnobVal(isSeq: false, items: @[s])

func knobSeq*(items: openArray[KnobScalar]): KnobVal =
  return KnobVal(isSeq: true, items: @items)

func toKnobScalar*(v: bool): KnobScalar =
  return knobBool(v)

func toKnobScalar*(v: string): KnobScalar =
  return knobStr(v)

func toKnobScalar*[T: SomeInteger](v: T): KnobScalar =
  return knobInt($v)

func toKnobScalar*[T: SomeFloat](v: T): KnobScalar =
  return knobFloat($v)

func toKnobScalar*[E: enum and not bool](v: E): KnobScalar =
  return knobStr($v)

func toKnobScalar*[T](v: Secret[T]): KnobScalar =
  mixin toKnobScalar
  return toKnobScalar(v.reveal())

func toKnobVal*[T](v: T): KnobVal =
  mixin toKnobScalar
  when T is KnobVal:
    return v
  elif T is Secret:
    return toKnobVal(v.reveal())
  elif T is array and compiles(toKnobScalar(v)):
    return knobVal(toKnobScalar(v))
  elif T is seq or T is array:
    var items = newSeqOfCap[KnobScalar](v.len)
    for item in v:
      items.add(toKnobScalar(item))
    return knobSeq(items)
  else:
    return knobVal(toKnobScalar(v))

func knobEntry*[T](
    key: string, val: T, mandatory = false, mandatoryMsg = "", source = ""
): OverlayEntry =
  ## Builds an overlay entry from any scalar, `Secret[U]`, `seq[U]`, or `KnobVal`.
  mixin toKnobVal
  return OverlayEntry(
    key: key,
    val: toKnobVal(val),
    source: source,
    mandatory: mandatory,
    mandatoryMsg: mandatoryMsg,
  )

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

func kebabToCamel*(s: string): string =
  var res = newStringOfCap(s.len)
  var upperNext = false
  for ch in s:
    if ch == '-' or ch == '_':
      upperNext = res.len > 0
    elif upperNext:
      res.add(toUpperAscii(ch))
      upperNext = false
    else:
      res.add(ch)
  return res

func normalizeAliasKebab*(s: string): string =
  ## Canonical normalized kebab key for alias collision, env, and rejection tables.
  return camelToKebab(s).toLowerAscii().replace("_", "-")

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
    return "Secret[" & optionTypeName(typeof(default(T).reveal())) & "]"
  elif T is Opt:
    return "Opt[" & optionTypeName(typeof(default(T).get())) & "]"
  elif T is seq:
    return "seq[" & optionTypeName(typeof(default(T)[0])) & "]"
  elif T is bool:
    return "bool"
  elif T is string:
    return "string"
  elif T is int:
    return "int"
  elif T is int8:
    return "int8"
  elif T is int16:
    return "int16"
  elif T is int32:
    return "int32"
  elif T is int64:
    return "int64"
  elif T is uint:
    return "uint"
  elif T is uint8:
    return "uint8"
  elif T is uint16:
    return "uint16"
  elif T is uint32:
    return "uint32"
  elif T is uint64:
    return "uint64"
  elif T is float:
    return "float"
  elif T is float32:
    return "float32"
  elif T is float64:
    return "float64"
  else:
    return $T

func optionDefaultStr*[T](v: T): string =
  mixin `$`
  when T is Secret:
    return $v
  elif T is Opt:
    if v.isSome():
      return optionDefaultStr(v.get())
    return ""
  elif T is seq:
    if v.len == 0:
      return "[]"
    var parts = newSeqOfCap[string](v.len)
    for elem in v:
      parts.add(optionDefaultStr(elem))
    return "[" & parts.join(", ") & "]"
  elif isSecretKnobType[T]():
    return "<redacted>"
  elif T is bool:
    return if v: "true" else: "false"
  elif T is string:
    return v
  elif T is distinct:
    when compiles($v):
      return $v
    elif compiles(distinctBase(v)):
      return optionDefaultStr(distinctBase(v))
    else:
      return ""
  elif compiles($v):
    return $v
  else:
    return ""

{.pop.}
