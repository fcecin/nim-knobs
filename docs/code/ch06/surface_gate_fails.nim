# ch06/surface_gate_fails.nim
import knobs

knobs TlsConf:
  tls     bool,   "Enable TLS."
  tlsCert string, "TLS certificate path."

panel BrokenSurfacePanel(t: TlsConf):
  precedence json > default

  laws:
    tls ?> tlsCert

surface MissingGateJson(BrokenSurfacePanel):
  speaks json
  admits tlsCert
