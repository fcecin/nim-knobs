# ch02/standalone_server.nim
import knobs, knobs/[net, scalars]

knobs ServerConf:
  configFile string,    "Flat TOML config file."
  host       IpAddress, "Bind address.", default = static parseIpAddress("127.0.0.1")
  port       Port,      "TCP port.",     abbr = "p", default = Port(8080)
  minPeers   int,       "Min peers.",    default = 2
  maxPeers   int,       "Max peers.",    default = 50
  timeout    Seconds,   "Dial timeout.", abbr = "t", default = Seconds(10)
  token      Secret[string], "API token.", required

  check minPeers >= 1: "min-peers must be >= 1"
  check minPeers <= maxPeers: "min-peers cannot exceed max-peers"

surface ServerCli(ServerConf):
  prog "myserver"
  version "1.0.0"
  speaks cli, env("MYSERVER"), toml(via = configFile)

let loaded = loadServerCli(
  args = @["-p", "9000", "--min-peers=4", "--timeout=30s", "--token=sk_live_99"],
  readEnv = false,
).valueOr:
  quit(error)

if loaded.kind != KnobLoadKind.klLoaded:
  echo loaded.text
  quit(0)

let sess = loaded.session
echo "host:      ", sess.state.host
echo "port:      ", sess.state.port
echo "min-peers: ", sess.state.minPeers
echo "timeout:   ", sess.state.timeout
echo "summary:   ", $sess.state
