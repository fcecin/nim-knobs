# ch04/laws_live.nim
import knobs/core

knobs NetConf:
  tls       bool,   "Enable TLS."
  mtls      bool,   "Enable mutual TLS."
  tlsCert   string, "TLS certificate path."
  tlsKey    string, "TLS private key path."
  ephemeral bool,   "Disable persistence."
  dataDir   string, "Data directory."

panel NetPanel(net: NetConf):
  precedence cli > preset > default

  laws:
    mtls ==> tls
    tls ?> {tlsCert, tlsKey}
    tlsCert --> tlsKey
    tlsKey --> tlsCert
    ephemeral >< dataDir: "cannot combine ephemeral with data-dir"

var session = initNetPanelSession()
let okOv = KnobOverlay(
  rank: NetPanel.rank("cli"),
  name: "args",
  entries: @[
    knobEntry("mtls", true),
    knobEntry("tls-cert", "/etc/cert.pem"),
    knobEntry("tls-key", "/etc/key.pem"),
  ],
)
doAssert session.apply(okOv).isOk()
echo "tls (implied by mtls): ", session.state.net.tls, " [", session.source("tls"), "]"

let badConflict = KnobOverlay(
  rank: NetPanel.rank("cli"),
  name: "conflict",
  entries: @[
    knobEntry("ephemeral", true),
    knobEntry("data-dir", "/var/lib/node"),
  ],
)
echo "conflict err: ", session.apply(badConflict).error()
