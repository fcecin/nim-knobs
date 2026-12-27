# ch06/surfaces_and_overlays.nim
import knobs

knobs ControlConf:
  configFile string, "Path to flat TOML config."
  relayMode  bool,   "Run in full relay mode.", default = true

knobs NodeConf:
  port     uint16,         "Listen port.", default = 8080'u16
  maxPeers int,            "Maximum peers.", default = 50
  apiToken Secret[string], "API bearer token."

panel NodePanel(ctrl: ControlConf, node: NodeConf):
  precedence cli > env > toml > json > default

  laws:
    check node.port == 0 or node.port >= 1024: "port must be 0 or >= 1024"

surface OperatorCli(NodePanel):
  prog "mynode"
  version "2.0.0"
  speaks cli, env("MYNODE"), toml(via = configFile)
  admits ControlConf, NodeConf
  removed legacyKey: "legacy-key was removed; use api-token"
  rename port as "listen-port"
  describe port: "Static TCP listen port for node operators."

surface RelayJson(NodePanel):
  speaks json
  admits relayMode, NodeConf
  removed legacyKey: "legacy-key was removed; use api-token"
  forbids configFile: "$key is CLI-only"
  defaults relayMode = true, port = 9000

surface LightJson(NodePanel):
  speaks json
  admits relayMode, port, apiToken
  removed legacyKey: "legacy-key was removed; use api-token"
  forbids maxPeers: "light mode manages peer count automatically"
  defaults relayMode = false, port = 0

let cliRes = loadOperatorCli(args = @["--listen-port=9090"], readEnv = false).valueOr:
  quit(error)
echo "CLI port:        ", cliRes.session.state.node.port, " [", cliRes.session.source("port"), "]"

let relaySess = parseRelayJson("""{"relay-mode": true}""").valueOr:
  quit(error)
echo "RelayJson port:  ", relaySess.state.node.port

let lightSess = parseLightJson("""{"relay-mode": false}""").valueOr:
  quit(error)
echo "LightJson port:  ", lightSess.state.node.port

let badLight = parseLightJson("""{"relay-mode": false, "max-peers": 10}""")
echo "LightJson err:   ", badLight.error()

let badRemoved = parseRelayJson("""{"relay-mode": true, "legacy-key": "old"}""")
echo "Tombstone err:   ", badRemoved.error()
