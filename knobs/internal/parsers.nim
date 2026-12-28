## Pure Layer 1 strict scalar parsing and generic field assignment.

{.push raises: [].}

import std/[enumutils, math, parseutils, strutils]

import results

import ./types

func parseBaseUInt64*(digits: string, radix: uint64): Result[uint64, string] =
  if radix < 2'u64 or radix > 16'u64:
    return err("invalid integer radix")
  if digits.len == 0:
    return err("empty integer literal")
  var acc = 0'u64
  for ch in digits:
    let d =
      case ch
      of '0' .. '9':
        uint64(ord(ch) - ord('0'))
      of 'a' .. 'f':
        uint64(ord(ch) - ord('a') + 10)
      of 'A' .. 'F':
        uint64(ord(ch) - ord('A') + 10)
      else:
        return err("invalid digit in integer literal")
    if d >= radix or acc > (high(uint64) - d) div radix:
      return err("integer literal out of range")
    acc = acc * radix + d
  return ok(acc)

func parseBoolValue*(s: string): Result[bool, string] =
  ## Parses true/false, yes/no, y/n, on/off, 1/0 (case-insensitive).
  case s.strip().toLowerAscii()
  of "true", "yes", "y", "on", "1":
    return ok(true)
  of "false", "no", "n", "off", "0":
    return ok(false)
  else:
    return
      err("invalid boolean value (expected true/false, yes/no, y/n, on/off, or 1/0)")

func parseSignedValue*[T: SomeSignedInt](s: string): Result[T, string] =
  let t = s.strip()
  let digits =
    if t.len > 0 and t[0] in {'-', '+'}:
      t[1 .. ^1]
    else:
      t
  if digits.len == 0 or not digits.allCharsInSet({'0' .. '9'}):
    return err("invalid signed integer syntax")
  let clean = if t[0] == '+': digits else: t
  var v: BiggestInt
  try:
    if parseBiggestInt(clean, v) != clean.len:
      return err("invalid signed integer syntax")
  except ValueError:
    return err("integer out of range (" & $low(T) & ".." & $high(T) & ")")
  if v < BiggestInt(low(T)) or v > BiggestInt(high(T)):
    return err("integer out of range (" & $low(T) & ".." & $high(T) & ")")
  return ok(T(v))

func parseUnsignedValue*[T: SomeUnsignedInt](s: string): Result[T, string] =
  let t = s.strip()
  if t.len > 0 and t[0] == '-':
    return err("expected a non-negative integer")
  let digits =
    if t.len > 0 and t[0] == '+':
      t[1 .. ^1]
    else:
      t
  if digits.len == 0 or not digits.allCharsInSet({'0' .. '9'}):
    return err("invalid unsigned integer syntax")
  let v = parseBaseUInt64(digits, 10'u64).valueOr:
    return err("unsigned integer out of range (max " & $high(T) & ")")
  if v > uint64(high(T)):
    return err("unsigned integer exceeds max value of " & $high(T))
  return ok(T(v))

func parseFloatValue*[T: SomeFloat](s: string): Result[T, string] =
  ## Strictly parses a finite decimal float with exponent-overflow and cast-UB guards.
  let t = s.strip()
  if t.len == 0:
    return err("empty float value")
  if '_' in t:
    return err("underscores are not allowed in float values")
  let lowT = t.toLowerAscii()
  if "nan" in lowT or "inf" in lowT:
    return err("non-finite float values are not supported")

  var idx = 0
  var isNeg = false
  if t[idx] in {'+', '-'}:
    isNeg = t[idx] == '-'
    idx.inc()

  var hasMantissaDigit = false
  var sawDot = false
  var sawSig = false
  var firstSigOffset = 0'i64
  var fracLeadingZeros = 0'i64
  var sigDigits = newStringOfCap(32)
  var hasTruncatedNonZero = false
  const MaxKeptSigDigits = 400

  while idx < t.len:
    let ch = t[idx]
    if ch in {'0' .. '9'}:
      hasMantissaDigit = true
      if not sawSig:
        if ch != '0':
          sawSig = true
          firstSigOffset =
            if sawDot:
              -(fracLeadingZeros + 1'i64)
            else:
              0'i64
          sigDigits.add(ch)
        elif sawDot:
          fracLeadingZeros.inc()
      else:
        if not sawDot:
          firstSigOffset.inc()
        if sigDigits.len < MaxKeptSigDigits:
          sigDigits.add(ch)
        elif ch != '0':
          hasTruncatedNonZero = true
      idx.inc()
    elif ch == '.' and not sawDot:
      sawDot = true
      idx.inc()
    else:
      break

  if not hasMantissaDigit:
    return err("float value missing mantissa digits")

  var rawExp = 0'i64
  var expNeg = false
  if idx < t.len and t[idx] in {'e', 'E'}:
    idx.inc()
    if idx < t.len and t[idx] in {'+', '-'}:
      expNeg = t[idx] == '-'
      idx.inc()
    let expStart = idx
    while idx < t.len and t[idx] in {'0' .. '9'}:
      let d = int64(ord(t[idx]) - ord('0'))
      if rawExp < 1_000_000_000_000'i64:
        rawExp = rawExp * 10'i64 + d
      idx.inc()
    if idx == expStart:
      return err("float value missing exponent digits")

  if idx != t.len:
    return err("unexpected characters in float value")

  if not sawSig:
    return ok(
      if isNeg:
        T(-0.0)
      else:
        T(0.0)
    )

  let signedExp =
    if expNeg:
      -rawExp
    else:
      rawExp
  let effExp = signedExp + firstSigOffset

  when T is float32:
    const MaxFinExp = 40'i64
    const MinSubExp = -50'i64
  else:
    const MaxFinExp = 310'i64
    const MinSubExp = -330'i64

  if effExp > MaxFinExp:
    return err("float value out of finite range")
  if effExp < MinSubExp:
    return ok(
      if isNeg:
        T(-0.0)
      else:
        T(0.0)
    )

  var keptLen = sigDigits.len
  if not hasTruncatedNonZero:
    while keptLen > 1 and sigDigits[keptLen - 1] == '0':
      keptLen.dec()
  var parseStr = newStringOfCap(keptLen + 20)
  if isNeg:
    parseStr.add('-')
  parseStr.add(sigDigits[0])
  if keptLen > 1 or hasTruncatedNonZero:
    parseStr.add('.')
    if keptLen > 1:
      parseStr.add(sigDigits[1 ..< keptLen])
    if hasTruncatedNonZero:
      # Sticky non-zero digit at MaxKeptSigDigits+1 preserves midpoint rounding
      # for all float32 values and all float64 values with |x| >= 2^-496.
      parseStr.add('1')
  parseStr.add('e')
  parseStr.add($effExp)

  var v: BiggestFloat
  try:
    if parseBiggestFloat(parseStr, v) != parseStr.len:
      return err("failed to parse normalized float value")
  except ValueError:
    return err("float value out of parseable range")

  if classify(v) in {fcNan, fcInf, fcNegInf}:
    return err("float value out of finite range")
  when T is float32:
    # Exact IEEE-754 binary32 overflow threshold: (2 - 2^-24) * 2^127.
    const Float32OverflowLimit = 3.4028235677973366e+38
    if v <= -Float32OverflowLimit or v >= Float32OverflowLimit:
      return err("float value out of finite range")
  let castVal = T(v)
  if classify(castVal) in {fcNan, fcInf, fcNegInf}:
    return err("float value out of finite range")
  return ok(castVal)

func parseEnumIgnoreCase*[E: enum](s: string): Result[E, string] =
  let t = s.strip()
  var allowed: seq[string]
  when E is Ordinal:
    for v in E:
      if cmpIgnoreCase($v, t) == 0:
        return ok(v)
      allowed.add($v)
  else:
    for v in enumutils.items(E):
      if cmpIgnoreCase($v, t) == 0:
        return ok(v)
      allowed.add($v)
  return err("invalid value (expected " & allowed.join(", ") & ")")

func expectStringScalar*(s: KnobScalar): Result[string, string] =
  if s.kind == KnobScalarKind.ksJsonObject:
    return err("nested JSON objects are not supported")
  if s.kind in {KnobScalarKind.ksRaw, KnobScalarKind.ksString}:
    return ok(s.raw)
  return err("expected string")

func parseKnobScalar*(_: typedesc[string], s: KnobScalar): Result[string, string] =
  return expectStringScalar(s)

func parseKnobScalar*(_: typedesc[bool], s: KnobScalar): Result[bool, string] =
  case s.kind
  of KnobScalarKind.ksBool:
    return ok(s.raw == "true")
  of KnobScalarKind.ksRaw:
    return parseBoolValue(s.raw)
  of KnobScalarKind.ksJsonObject:
    return err("nested JSON objects are not supported")
  else:
    return err("expected boolean")

func parseKnobScalar*[T: SomeSignedInt](
    _: typedesc[T], s: KnobScalar
): Result[T, string] =
  if s.kind == KnobScalarKind.ksJsonObject:
    return err("nested JSON objects are not supported")
  if s.kind notin {KnobScalarKind.ksRaw, KnobScalarKind.ksInt}:
    return err("expected integer")
  return parseSignedValue[T](s.raw)

func parseKnobScalar*[T: SomeUnsignedInt](
    _: typedesc[T], s: KnobScalar
): Result[T, string] =
  if s.kind == KnobScalarKind.ksJsonObject:
    return err("nested JSON objects are not supported")
  if s.kind notin {KnobScalarKind.ksRaw, KnobScalarKind.ksInt}:
    return err("expected non-negative integer")
  return parseUnsignedValue[T](s.raw)

func parseKnobScalar*[T: SomeFloat](_: typedesc[T], s: KnobScalar): Result[T, string] =
  if s.kind == KnobScalarKind.ksJsonObject:
    return err("nested JSON objects are not supported")
  if s.kind notin {KnobScalarKind.ksRaw, KnobScalarKind.ksInt, KnobScalarKind.ksFloat}:
    return err("expected float")
  return parseFloatValue[T](s.raw)

func parseKnobScalar*[E: enum](_: typedesc[E], s: KnobScalar): Result[E, string] =
  return parseEnumIgnoreCase[E](?expectStringScalar(s))

proc parseKnobScalar*[T](
    _: typedesc[Secret[T]], s: KnobScalar
): Result[Secret[T], string] =
  mixin parseKnobScalar
  if s.raw == "<redacted>":
    return err("invalid secret value")
  let inner = parseKnobScalar(T, s).valueOr:
    return err("invalid secret value")
  return ok(secret(inner))

proc assignField*[T](dst: var T, key: string, val: KnobVal): Result[void, string] =
  ## Strictly parses and assigns a scalar, `Secret[U]`, `Opt[U]`, or `seq[U]` field.
  mixin parseKnobScalar
  template fail(reason: string): Result[void, string] =
    err("invalid value for '" & key & "': " & reason)

  when isSecretKnobType[T]():
    for item in val.items:
      if item.raw == "<redacted>":
        return fail("invalid secret value")

  when T is Secret:
    type Inner = typeof(dst.reveal())
    var inner: Inner
    let r = assignField(inner, key, val)
    if r.isErr():
      return fail("invalid secret value")
    dst = secret(inner)
  elif T is Opt:
    type Inner = typeof(dst.get())
    var inner: Inner
    ?assignField(inner, key, val)
    dst = Opt.some(inner)
  elif T is seq:
    type Elem = typeof(dst[0])
    if not val.isSeq:
      when isSecretKnobType[Elem]():
        return fail("invalid secret value")
      else:
        return fail("expected array")
    var parsed = newSeqOfCap[Elem](val.items.len)
    for item in val.items:
      let elem = parseKnobScalar(Elem, item).valueOr:
        when isSecretKnobType[Elem]():
          return fail("invalid secret value")
        else:
          return fail(error)
      parsed.add(elem)
    dst = parsed
  else:
    when isSecretKnobType[T]():
      if val.isSeq or val.items.len != 1:
        return fail("invalid secret value")
      let parsed = parseKnobScalar(T, val.items[0]).valueOr:
        return fail("invalid secret value")
      dst = parsed
    else:
      if val.isSeq or val.items.len != 1:
        return fail("expected scalar value")
      let parsed = parseKnobScalar(T, val.items[0]).valueOr:
        return fail(error)
      dst = parsed
  return ok()

{.pop.}
