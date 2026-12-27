## Example 2: Multi-Surface Projection (OperatorCli + EmbeddedJson over one panel).

import knobs

knobs ControlsConf:
  configFile string, "Path to flat TOML config."
  apiMode bool, "Enable API mode.", default = true

knobs ServiceConf:
  port uint16, "Listen port.", default = 8080'u16
  tls bool, "Enable TLS."
  tlsCert string, "TLS certificate path."
  tlsKey string, "TLS private key path."
  apiToken Secret[string], "API bearer token."

panel ServicePanel(ctrl: ControlsConf, svc: ServiceConf):
  precedence cli > env > toml > json > preset > default

  laws:
    tls ?> {tlsCert, tlsKey}
    tlsCert --> tlsKey
    tlsKey --> tlsCert
    check svc.port == 0 or svc.port >= 1024:
      "port must be 0 or >= 1024"

surface OperatorCli(ServicePanel):
  prog "myservice"
  version "1.0.0"
  speaks cli, env("MYSERVICE", "MYSERVICE_LEGACY"), toml(via = configFile)
  admits ControlsConf, ServiceConf
  defaults apiMode = false

surface EmbeddedJson(ServicePanel):
  speaks json
  admits apiMode, ServiceConf
  forbids configFile:
    "$key is only for the command line"
  requires apiToken:
    "api-token is required for embedded JSON"
  defaults port = 0

proc main() =
  let cliLoaded = loadOperatorCli(
    args =
      @["--port=9090", "--tls", "--tls-cert=/etc/cert.pem", "--tls-key=/etc/key.pem"],
    readEnv = false,
  ).valueOr:
    quit("CLI load failed: " & error)

  if cliLoaded.kind != KnobLoadKind.klLoaded:
    echo cliLoaded.text
    return

  let cliSession = cliLoaded.session
  echo "CLI port:     ", cliSession.state.svc.port, " (", cliSession.source("port"), ")"
  echo "CLI api-mode: ", cliSession.state.ctrl.apiMode
  echo "CLI tls:      ", cliSession.state.svc.tls

  let jsonSession = parseEmbeddedJson("""{"api-token": "tok_secret_99", "port": 0}""").valueOr:
    quit("JSON load failed: " & error)

  echo "JSON port:    ",
    jsonSession.state.svc.port, " (", jsonSession.source("port"), ")"
  echo "JSON summary: ", $jsonSession.state.svc

when isMainModule:
  main()
