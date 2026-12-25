# ch08/secrets_and_redaction.nim
import knobs

knobs SecretConf:
  prog "vault"
  version "1.0.0"

  apiToken Secret[string], "API bearer token.", abbr = "t"
  host     string,         "Bind host.",        default = "127.0.0.1"

let loaded = SecretConf.parse(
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
let splitUnknown = SecretConf.parse(args = @["--api-tokne=SUPERSECRET"], readEnv = false)
echo "split typo: ", splitUnknown.error()

# `diff` also inherits Secret[T] redaction automatically.
let rotated = SecretConf(apiToken: secret("sk_live_probe_999"), host: "127.0.0.1")
doAssert "sk_live_probe_999" notin diff(sess.state, rotated)
echo "diff:    ", diff(sess.state, rotated)
