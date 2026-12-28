## Optional stdlib network knob parsers (`IpAddress`, `Port`).

{.push raises: [].}

import std/[net, strutils]

import results

import ./internal/[parsers, types]

export net.IpAddress, net.Port, net.parseIpAddress, net.`==`, net.`$`

func toKnobScalar*(v: IpAddress): KnobScalar =
  return knobStr($v)

func toKnobScalar*(v: Port): KnobScalar =
  return knobInt($uint16(v))

func parseIpAddressScalar(s: KnobScalar): Result[IpAddress, string] =
  let raw = (?expectStringScalar(s)).strip()
  try:
    return ok(parseIpAddress(raw))
  except ValueError:
    return err("invalid IP address")

func parsePortScalar(s: KnobScalar): Result[Port, string] =
  if s.kind == KnobScalarKind.ksJsonObject:
    return err("nested JSON objects are not supported")
  if s.kind notin {KnobScalarKind.ksRaw, KnobScalarKind.ksInt}:
    return err("expected port number (0-65535)")
  let p = parseUnsignedValue[uint16](s.raw).valueOr:
    return err("invalid port number: " & error)
  return ok(Port(p))

func parseKnobScalar*(
    _: typedesc[IpAddress], s: KnobScalar
): Result[IpAddress, string] =
  return parseIpAddressScalar(s)

func parseKnobScalar*(_: typedesc[Port], s: KnobScalar): Result[Port, string] =
  return parsePortScalar(s)

{.pop.}
