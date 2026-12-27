## Example 3: Standalone CLI (`surface` over `knobs` + `knobs/net` + `knobs/scalars`).

import knobs, knobs/[net, scalars]

knobs ServerConf:
  configFile string, "TOML config file."
  host IpAddress, "Bind address.", default = static parseIpAddress("127.0.0.1")
  port Port, "TCP port.", abbr = "p", default = Port(8080)
  minPeers int, "Min peers.", default = 2
  maxPeers int, "Max peers.", default = 50
  timeout Seconds, "Timeout.", abbr = "t", default = Seconds(10)
  token Secret[string], "API token.", required

  check minPeers <= maxPeers:
    "min-peers cannot exceed max-peers"

surface ServerCli(ServerConf):
  prog "myserver"
  version "1.0.0"
  speaks cli, env("MYSERVER"), toml(via = configFile)

proc main() =
  let loaded = loadServerCli(
    args = @["-p", "9000", "--min-peers=4", "--timeout=30s", "--token=sk_secret_42"],
    readEnv = false,
  ).valueOr:
    quit("ServerConf load failed: " & error)

  if loaded.kind != KnobLoadKind.klLoaded:
    echo loaded.text
    return

  let sess = loaded.session
  echo "host:      ", sess.state.host
  echo "port:      ", sess.state.port
  echo "min-peers: ", sess.state.minPeers
  echo "timeout:   ", sess.state.timeout
  echo "redacted:  ", $sess.state

when isMainModule:
  main()
