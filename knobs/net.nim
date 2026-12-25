## Optional stdlib network knob parsers (`IpAddress`, `Port`).

{.push raises: [].}

import std/[net, strutils], results
import ./internal/[parsers, types]

export net.IpAddress, net.Port, net.parseIpAddress, net.`==`, net.`$`

func toKnobScalar*(v: IpAddress): KnobScalar =
  knobStr($v)

func toKnobScalar*(v: Port): KnobScalar =
  knobInt($uint16(v))

func parseKnobScalar*(T: type IpAddress, s: KnobScalar): Result[IpAddress, string] =
  let raw = (?expectStringScalar(s)).strip()
  try:
    ok(parseIpAddress(raw))
  except ValueError:
    err("invalid IP address")

func parseKnobScalar*(T: type Port, s: KnobScalar): Result[Port, string] =
  if s.kind notin {KnobScalarKind.ksRaw, KnobScalarKind.ksInt}:
    return err("expected port number (0-65535)")
  let p = parseUnsignedValue[uint16](s.raw).valueOr:
    return err("invalid port number: " & error)
  return ok(Port(p))

{.pop.}
