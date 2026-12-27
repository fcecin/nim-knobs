# ch05/gates_and_replay.nim
import knobs/core

knobs TlsConf:
  tls     bool,   "Enable TLS."
  tlsCert string, "TLS certificate path."
  tlsKey  string, "TLS private key path."

panel TlsPanel(t: TlsConf):
  precedence cli > preset > default

  laws:
    tls ?> {tlsCert, tlsKey}
    tlsCert --> tlsKey
    tlsKey --> tlsCert

var session = initTlsPanelSession()

# Preset supplies cert and key while `tls` is still false: validated, deferred, and warned.
let presetOv = KnobOverlay(
  rank: TlsPanel.rank("preset"),
  name: "default-certs",
  entries: @[
    knobEntry("tls-cert", "/etc/certs/node.pem"),
    knobEntry("tls-key", "/etc/certs/node.key"),
  ],
)
doAssert session.apply(presetOv).isOk()
echo "tls off -> cert live:     '", session.state.t.tlsCert, "'"
echo "tls off -> cert deferred: ", session.deferredVal("tls-cert").isSome()
echo "gate notices:             ", session.notices.len
for n in session.notices:
  echo "  ", n.key, ": ", n.reason

# Later, CLI opens the gate: deferred cert and key replay automatically.
let openGate = KnobOverlay(
  rank: TlsPanel.rank("cli"),
  name: "args",
  entries: @[knobEntry("tls", true)],
)
doAssert session.apply(openGate).isOk()
echo "tls on  -> cert live:     '", session.state.t.tlsCert, "'"
echo "tls on  -> cert source:   ", session.source("tls-cert")
echo "gate notices now:         ", session.notices.len
