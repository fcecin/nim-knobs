## Compiles and executes all README.md examples to guard against doc drift.

import std/[strutils, unittest]
import knobs, knobs/[net, scalars]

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

# --- README Example 3: Standalone single-app CLI ------------------------------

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

suite "README.md examples compile and behave identically to docs":
  test "Example 1: OrgPanel pure policy session":
    var session = initOrgPanelSession()
    let tenantOv = KnobOverlay(
      rank: OrgPanel.rank("tenant"),
      name: "team-alpha",
      entries: @[
        knobEntry("min-workers", 2),
        knobEntry("allow-cidrs", @["192.168.0.0/16"]),
        knobEntry("audit-secret", "sk_live_secret"),
      ],
    )
    check session.apply([tenantOv, CorpBaseline]).isOk()
    require session.notices.len == 1
    check:
      session.state.org.minWorkers == 4
      session.state.org.allowCidrs == @["10.0.0.0/8", "192.168.0.0/16"]
      session.source("min-workers") == "orgPolicy (corp-sec)"
      session.notices[0].kind == KnobNoticeKind.nkShadowed
      "sk_live_secret" notin session.explain()
      "audit-secret=<redacted>" in session.explain()

  test "Example 2: ServicePanel OperatorCli and EmbeddedJson":
    let cliLoaded = loadOperatorCli(
      @["--tls", "--tls-cert=/a.pem", "--tls-key=/a.key"], readEnv = false
    ).valueOr:
      raiseAssert error
    require cliLoaded.kind == KnobLoadKind.klLoaded
    check not cliLoaded.session.state.ctrl.apiMode
    check loadOperatorCli(@["--tls", "--tls-cert=/a.pem"], readEnv = false).isErr()
    check loadOperatorCli(@["--tls", "--tls-key=/a.key"], readEnv = false).isErr()
    check loadOperatorCli(@["--port=80"], readEnv = false).isErr()

    let jsonSess = parseEmbeddedJson("""{"apiToken": "tok_xyz"}""").valueOr:
      raiseAssert error
    check:
      jsonSess.state.svc.port == 0'u16
      "tok_xyz" notin $jsonSess
      "tok_xyz" notin $jsonSess.state.svc

  test "Example 3: ServerConf standalone CLI":
    let conf = loadServerCli(@["--token=sk_srv_123", "-p=9090"], readEnv = false).valueOr:
      raiseAssert error
    require conf.kind == KnobLoadKind.klLoaded
    check:
      uint16(conf.session.state.port) == 9090'u16
      "sk_srv_123" notin $conf.session.state
      "sk_srv_123" notin $conf.session.state.token
      "<redacted>" in $conf.session.state
