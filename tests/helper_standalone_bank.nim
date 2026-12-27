## Standalone `knobs` module verifying custom parsers resolve in the defining module.

{.push raises: [].}

import std/strutils
import knobs, knobs/[net, scalars]

type StandaloneToken* = distinct string

func `==`*(a, b: StandaloneToken): bool {.borrow.}

func parseKnobScalar*(
    T: type StandaloneToken, s: KnobScalar
): Result[StandaloneToken, string] =
  let raw = (?expectStringScalar(s)).strip()
  if not raw.startsWith("stok_"):
    return err("token must start with stok_")
  return ok(StandaloneToken(raw))

knobs StandaloneRemoteConf:
  configFile string, "Config file."
  host IpAddress, "Bind host.", default = static parseIpAddress("127.0.0.1")
  port Port, "Bind port.", default = Port(9001)
  timeout Seconds, "Timeout.", default = Seconds(12)
  token Secret[StandaloneToken], "Auth token."

surface StandaloneRemoteCli(StandaloneRemoteConf):
  prog "standaloneremote"
  speaks cli, toml(via = configFile)

proc parseStandaloneToml*(text: string): Result[StandaloneRemoteConf, string] =
  return StandaloneRemoteConf.parseToml(text, tomlFlag = "config-file")

proc loadStandaloneToml*(path: string): Result[StandaloneRemoteConf, string] =
  return StandaloneRemoteConf.loadToml(path, tomlFlag = "config-file")

knobs SelectiveMacroBank:
  val int, "Value.", default = 7

panel RankOnlyPanel(b: SelectiveMacroBank):
  precedence policy > default

{.pop.}
