## Example 3: Standalone Single-App CLI (`knobs` + `knobs/net`).

import knobs, knobs/net

knobs ServerConf:
  prog "myserver"
  version "1.0.0"
  env "MYSERVER"
  toml via = configFile

  configFile string,    "TOML config file."
  host       IpAddress, "Bind address.", default = static parseIpAddress("127.0.0.1")
  port       Port,      "TCP port.",     abbr = "p", default = Port(8080)
  minPeers   int,       "Min peers.",    default = 2
  maxPeers   int,       "Max peers.",    default = 50
  timeout    Seconds,   "Timeout.",      abbr = "t", default = Seconds(10)
  token      Secret[string], "API token.", required

  check minPeers <= maxPeers: "min-peers cannot exceed max-peers"

proc main() =
  let loaded = ServerConf.parse(
    args = @["-p", "9000", "--min-peers=4", "--timeout=30s", "--token=sk_secret_42"],
    readEnv = false,
  ).valueOr:
    quit("ServerConf parse failed: " & error)

  let sess = loaded.session
  echo "host:      ", sess.state.host
  echo "port:      ", sess.state.port
  echo "min-peers: ", sess.state.minPeers
  echo "timeout:   ", sess.state.timeout
  echo "redacted:  ", $sess.state

when isMainModule:
  main()
