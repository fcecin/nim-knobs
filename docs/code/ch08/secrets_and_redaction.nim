# ch08/secrets_and_redaction.nim
import std/strutils
import knobs

knobs SecretConf:
  apiToken Secret[string], "API bearer token.", abbr = "t"
  host     string,         "Bind host.",        default = "127.0.0.1"

surface SecretCli(SecretConf):
  prog "vault"
  version "1.0.0"
  speaks cli

let loaded = loadSecretCli(
  args = @["--api-token=1", "--host=127.0.0.1"],
  readEnv = false,
).valueOr:
  quit(error)

let sess = loaded.session

# Type-level `Secret[T]` masks itself everywhere without touching "1" in "127.0.0.1".
echo "field:   ", $sess.state.apiToken
echo "struct:  ", $sess.state
echo sess.explain()
echo "reveal:  ", sess.state.apiToken.reveal()

# Unknown option values are stripped before formatting diagnostics.
let splitUnknown = loadSecretCli(args = @["--api-tokne=SUPERSECRET"], readEnv = false)
echo "split typo: ", splitUnknown.error()

# `overlays()`, `toToml()`, and `toJson()` inherit Secret[T] redaction too.
let rotated = SecretConf(apiToken: secret("sk_live_probe_999"), host: "127.0.0.1")
doAssert "sk_live_probe_999" notin toToml(rotated)
doAssert "sk_live_probe_999" notin toJson(rotated)
echo "diff keys: ", diff(sess.state, rotated)
