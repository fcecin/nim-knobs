## Helper config module defining a custom type parser not imported by callers.

{.push raises: [].}

import std/strutils
import knobs, knobs/[net, scalars]

type CustomToken* = distinct string

func `==`*(a, b: CustomToken): bool {.borrow.}

func parseKnobScalar*(T: type CustomToken, s: KnobScalar): Result[CustomToken, string] =
  let raw = (?expectStringScalar(s)).strip()
  if not raw.startsWith("tok_"):
    return err("token must start with tok_")
  return ok(CustomToken(raw))

knobs CheckedRemoteBank:
  lo int, "Low bound.", default = 1
  hi int, "High bound.", default = 10
  check lo <= hi:
    "remote lo must be <= hi"

knobs RemoteAppConf:
  prog "remoteapp"
  host IpAddress, "Bind host.", default = static parseIpAddress("127.0.0.1")
  port Port, "Bind port.", default = Port(9000)
  token Secret[CustomToken], "Auth token."

panel RemotePanel(app: RemoteAppConf):
  precedence cli > orgPolicy > default

  laws:
    check uint16(app.port) == 0'u16 or uint16(app.port) >= 80'u16:
      "port must be 0 or >= 80"

  surface RemoteCli:
    speaks cli
    admits RemoteAppConf

{.pop.}
