## Helper config module defining a custom type parser not imported by callers.

{.push raises: [].}

import std/strutils
import knobs, knobs/[net, scalars]

type
  CustomToken* = distinct string
  RemoteTag* = object
    raw*: string

func `==`*(a, b: CustomToken): bool {.borrow.}

func `==`*(a, b: RemoteTag): bool =
  return a.raw.toLowerAscii() == b.raw.toLowerAscii()

func `$`*(v: RemoteTag): string =
  return v.raw

func parseKnobScalar*(T: type RemoteTag, s: KnobScalar): Result[RemoteTag, string] =
  return ok(RemoteTag(raw: (?expectStringScalar(s)).strip()))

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
  host IpAddress, "Bind host.", default = static parseIpAddress("127.0.0.1")
  port Port, "Bind port.", default = Port(9000)
  timeout Seconds, "Timeout.", default = Seconds(30)
  token Secret[CustomToken], "Auth token."
  tag RemoteTag, "Case-insensitive tag.", default = RemoteTag(raw: "Prod")

surface RemoteAppCli(RemoteAppConf):
  prog "remoteapp"
  speaks cli

panel RemotePanel(app: RemoteAppConf):
  precedence cli > orgPolicy > default

  laws:
    check uint16(app.port) == 0'u16 or uint16(app.port) >= 80'u16:
      "port must be 0 or >= 80"

surface RemoteCli(RemotePanel):
  speaks cli
  admits RemoteAppConf

type PlainNetConf* = object
  host* {.knob("Plain bind host.").}: IpAddress = static parseIpAddress("127.0.0.1")
  port* {.knob("Plain bind port.").}: Port = Port(9100)
  timeout* {.knob("Plain timeout.").}: Seconds = Seconds(10)
  token* {.knob("Plain auth token.").}: Secret[CustomToken]

panel PlainNetPanel(n: PlainNetConf):
  precedence cli > orgPolicy > default

{.pop.}
