## Pure Layer 1 custom scalar parser toolkit and opt-in `Seconds` duration type.
## Imports zero `std/os`, zero `std/net`, and zero wire codecs.

{.push raises: [].}

import std/strutils

import results

import ./internal/[parsers, types]

type Seconds* = distinct int64

const MaxDurationSeconds* = high(int64) div 1_000_000_000'i64

func `==`*(a, b: Seconds): bool =
  return int64(a) == int64(b)

func `<`*(a, b: Seconds): bool =
  return int64(a) < int64(b)

func `<=`*(a, b: Seconds): bool =
  return int64(a) <= int64(b)

func `$`*(s: Seconds): string =
  return $int64(s) & "s"

func toKnobScalar*(v: Seconds): KnobScalar =
  return knobInt($int64(v))

func parseDurationSeconds*(s: KnobScalar): Result[int64, string] =
  ## Parses non-negative seconds (`10` or `10s`) bounded against ns overflow.
  if s.kind == KnobScalarKind.ksJsonObject:
    return err("nested JSON objects are not supported")
  if s.kind notin {KnobScalarKind.ksRaw, KnobScalarKind.ksInt, KnobScalarKind.ksString}:
    return err("expected non-negative duration in seconds")
  var raw = s.raw.strip()
  if raw.len > 1 and raw[^1] in {'s', 'S'}:
    raw = raw[0 .. ^2]
    if raw.len == 0 or raw[^1] in {' ', '\t', '\r', '\n'}:
      return err("invalid duration value: unexpected whitespace before unit")
  let secs = parseUnsignedValue[uint64](raw).valueOr:
    return err("invalid duration value: " & error)
  if secs > uint64(MaxDurationSeconds):
    return err("duration exceeds maximum supported seconds")
  return ok(int64(secs))

func parseKnobScalar*(_: typedesc[Seconds], s: KnobScalar): Result[Seconds, string] =
  return ok(Seconds(?parseDurationSeconds(s)))

export results

export
  types.Secret, types.secret, types.reveal, types.KnobScalarKind, types.KnobScalar,
  types.KnobVal, types.`==`, types.`$`, types.knobRaw, types.knobStr, types.knobBool,
  types.knobInt, types.knobFloat, types.knobJsonObject, types.knobVal, types.knobSeq,
  parsers.parseBaseUInt64, parsers.parseBoolValue, parsers.parseSignedValue,
  parsers.parseUnsignedValue, parsers.parseFloatValue, parsers.parseEnumIgnoreCase,
  parsers.expectStringScalar, parsers.parseKnobScalar, types.toKnobScalar,
  types.toKnobVal

{.pop.}
