## Standalone-only `knobs` module (NO `panel` in this file!) to prove `parse`,
## `parseToml`, `loadToml`, and `load` resolve custom `parseKnobScalar` in the
## defining module without callers importing `knobs/net` or custom parsers.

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
  prog "standaloneremote"
  toml via = configFile
  configFile string, "Config file."
  host IpAddress, "Bind host.", default = static parseIpAddress("127.0.0.1")
  port Port, "Bind port.", default = Port(9001)
  timeout Seconds, "Timeout.", default = Seconds(12)
  token Secret[StandaloneToken], "Auth token."

knobs SelectiveMacroBank:
  val int, "Value.", default = 7

panel RankOnlyPanel(b: SelectiveMacroBank):
  precedence policy > default

{.pop.}
