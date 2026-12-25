## Custom scalar parser toolkit and opt-in `Seconds` / `Secret[T]` value types.

{.push raises: [].}

import std/strutils, results
import ./internal/[parsers, resolver, types, wire_json]

type Seconds* = distinct int64

const MaxDurationSeconds* = high(int64) div 1_000_000_000'i64

func `==`*(a, b: Seconds): bool =
  int64(a) == int64(b)

func `<`*(a, b: Seconds): bool =
  int64(a) < int64(b)

func `<=`*(a, b: Seconds): bool =
  int64(a) <= int64(b)
func `$`*(s: Seconds): string =
  $int64(s) & "s"

func toKnobScalar*(v: Seconds): KnobScalar =
  knobInt($int64(v))

func parseDurationSeconds*(s: KnobScalar): Result[int64, string] =
  ## Parses non-negative seconds (`10` or `10s`) bounded against ns overflow.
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

func parseKnobScalar*(T: type Seconds, s: KnobScalar): Result[Seconds, string] =
  ok(Seconds(?parseDurationSeconds(s)))

export
  types.Secret, types.secret, types.initSecret, types.reveal, types.KnobScalarKind,
  types.KnobScalar, types.KnobVal, types.`==`, types.`$`, types.knobRaw, types.knobStr,
  types.knobBool, types.knobInt, types.knobFloat, types.knobJsonObject, types.knobVal,
  types.knobSeq, parsers.parseBaseUInt64, parsers.parseBoolValue,
  parsers.parseSignedValue, parsers.parseUnsignedValue, parsers.parseFloatValue,
  parsers.parseEnumIgnoreCase, parsers.expectStringScalar, parsers.parseKnobScalar,
  resolver.toKnobScalar, resolver.toKnobVal, wire_json.FlatJsonKind,
  wire_json.FlatJsonEntry, wire_json.parseJsonFlatObject

{.pop.}
