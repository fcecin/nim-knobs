## Compiles and executes all README.md examples to guard against doc drift.

import std/[strutils, unittest]
import knobs, knobs/net

# --- README Example 1: Layer 1 pure policy panel ------------------------------

knobs PolicyConf:
  minWorkers int, "Minimum worker threads.", default = 2
  maxWorkers int, "Maximum worker threads.", default = 16
  sampleRate float64, "Telemetry sample rate.", default = 0.1
  tlsRequired bool, "Require TLS."
  mtls bool, "Require mutual TLS."
  ephemeral bool, "Run without persistence."
  dataDir string, "Persistent data directory."
  allowCidrs seq[string], "Allowed CIDR blocks."
  auditSecret Secret[string], "Audit signing key."

panel OrgPanel(org: PolicyConf):
  precedence orgPolicy > cluster > tenant > default

  laws:
    prepend {allowCidrs}
    mtls ==> tlsRequired
    ephemeral >< dataDir do:
      "cannot combine ephemeral with data-dir"

    check org.minWorkers >= 1:
      "min-workers must be >= 1"
    check org.minWorkers <= org.maxWorkers:
      "min-workers cannot exceed max-workers"
    check org.sampleRate >= 0.0 and org.sampleRate <= 1.0:
      "sample-rate must be in [0, 1]"

const CorpBaseline = KnobOverlay(
  rank: OrgPanel.rank("orgPolicy"),
  name: "corp-sec",
  entries: @[
    knobEntry(
      "tls-required", true, mandatory = true, mandatoryMsg = "corp mandates TLS"
    ),
    knobEntry("allow-cidrs", @["10.0.0.0/8"]),
    knobEntry("min-workers", 4),
  ],
)

static:
  doAssert verifyOrgPanel(CorpBaseline).isOk()

# --- README Example 2: Multi-surface wire frontends ---------------------------

knobs ControlsConf:
  configFile string, "Path to flat TOML config."
  apiMode bool, "Enable API mode.", default = true

knobs ServiceConf:
  port uint16, "Listen port.", default = 8080'u16
  tls bool, "Enable TLS."
  tlsCert string, "TLS certificate path."
  tlsKey string, "TLS private key path."
  apiToken Secret[string], "API bearer token.", alias = "apiToken"

panel ServicePanel(ctrl: ControlsConf, svc: ServiceConf):
  precedence cli > env > toml > json > preset > default

  laws:
    tls ?> {tlsCert, tlsKey}
    tlsCert --> tlsKey
    check svc.port == 0 or svc.port >= 1024:
      "port must be 0 or >= 1024"

  surface OperatorCli:
    prog "myservice"
    version "1.0.0"
    speaks cli, env("MYSERVICE", "MYSERVICE_LEGACY"), toml(via = configFile)
    admits ControlsConf, ServiceConf
    defaults apiMode = false

  surface EmbeddedJson:
    speaks json
    admits apiMode, ServiceConf
    forbids configFile:
      "$key is only for the command line"
    requires apiToken:
      "api-token is required for embedded JSON"
    defaults port = 0

# --- README Example 3: Standalone single-app CLI ------------------------------

knobs ServerConf:
  prog "myserver"
  version "1.0.0"
  env "MYSERVER"
  toml via = configFile

  configFile string, "TOML config file."
  host IpAddress, "Bind address.", default = static parseIpAddress("127.0.0.1")
  port Port, "TCP port.", abbr = "p", default = Port(8080)
  minPeers int, "Min peers.", default = 2
  maxPeers int, "Max peers.", default = 50
  timeout Seconds, "Timeout.", abbr = "t", default = Seconds(10)
  token Secret[string], "API token.", required

  check minPeers <= maxPeers:
    "min-peers cannot exceed max-peers"

suite "README.md examples compile and behave identically to docs":
  test "Example 1: OrgPanel pure policy session":
    var session = initOrgPanelSession()
    let tenantOv = KnobOverlay(
      rank: OrgPanel.rank("tenant"),
      name: "team-alpha",
      entries: @[
        knobEntry("min-workers", 2, overrideMsg = "raised by orgPolicy"),
        knobEntry("allow-cidrs", @["192.168.0.0/16"]),
        knobEntry("audit-secret", "sk_live_secret"),
      ],
    )
    check session.apply([tenantOv, CorpBaseline]).isOk()
    check:
      session.state.org.minWorkers == 4
      session.state.org.allowCidrs == @["10.0.0.0/8", "192.168.0.0/16"]
      session.source("min-workers") == "orgPolicy (corp-sec)"
      "sk_live_secret" notin session.explain()
      "audit-secret=<redacted>" in session.explain()

  test "Example 2: ServicePanel OperatorCli and EmbeddedJson":
    let cliRes = loadOperatorCli(
      @["--tls", "--tls-cert=/a.pem", "--tls-key=/a.key"], readEnv = false
    )
    check cliRes.isOk()
    check not cliRes.get().session.state.ctrl.apiMode
    check loadOperatorCli(@["--tls", "--tls-cert=/a.pem"], readEnv = false).isErr()
    check loadOperatorCli(@["--port=80"], readEnv = false).isErr()

    let jsonRes = parseEmbeddedJson("""{"apiToken": "tok_xyz"}""")
    check jsonRes.isOk()
    check jsonRes.get().session.state.svc.port == 0'u16
    check "tok_xyz" notin $jsonRes.get()
    check "tok_xyz" notin $jsonRes.get().session.state.svc

  test "Example 3: ServerConf standalone CLI":
    let conf =
      ServerConf.parse(@["--token=sk_srv_123", "-p=9090"], readEnv = false).get()
    check:
      uint16(conf.session.state.port) == 9090'u16
      "sk_srv_123" notin $conf.session.state
      "sk_srv_123" notin $conf.session.state.token
      "<redacted>" in $conf.session.state
