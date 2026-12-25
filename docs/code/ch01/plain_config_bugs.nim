# ch01/plain_config_bugs.nim
type
  NodeConf = object
    maxPeers: int
    tls: bool
    tlsCert: string
    tlsKey: string

proc loadPlain(cliMaxPeers: int, presetMaxPeers: int): NodeConf =
  var c = NodeConf(maxPeers: 50, tls: false)
  # Bug 1: Setting `tlsCert` without `tls = true` is silently ignored.
  c.tlsCert = "/etc/certs/node.pem"
  # Bug 2: Cannot distinguish explicit `--max-peers=0` from "unset".
  c.maxPeers = cliMaxPeers
  if c.maxPeers == 0:
    c.maxPeers = presetMaxPeers
  c

let conf = loadPlain(cliMaxPeers = 0, presetMaxPeers = 25)
echo "max-peers (wanted 0): ", conf.maxPeers
echo "tls active:           ", conf.tls
echo "tls-cert on disk:     ", conf.tlsCert
