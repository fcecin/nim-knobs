# ch03/first_panel.nim
import knobs

knobs PolicyConf:
  minWorkers  int,         "Minimum worker threads.", default = 2
  maxWorkers  int,         "Maximum worker threads.", default = 16
  tlsRequired bool,        "Require TLS."
  auditSecret Secret[string], "Audit signing key."

panel OrgPanel(org: PolicyConf):
  precedence orgPolicy > cluster > tenant > default

  laws:
    check org.minWorkers >= 1: "min-workers must be >= 1"
    check org.minWorkers <= org.maxWorkers: "min-workers cannot exceed max-workers"

const CorpBaseline = KnobOverlay(
  rank: OrgPanel.rank("orgPolicy"),
  name: "corp-sec",
  entries: @[
    knobEntry("tls-required", true),
    knobEntry("min-workers", 4),
  ],
)

static:
  doAssert verifyOrgPanel(CorpBaseline).isOk()

var session = initOrgPanelSession()
let tenantOv = KnobOverlay(
  rank: OrgPanel.rank("tenant"),
  name: "team-alpha",
  entries: @[
    knobEntry("min-workers", 2, overrideMsg = "raised by orgPolicy"),
    knobEntry("audit-secret", "sk_live_secret"),
  ],
)

# Batch `apply([a, b])` is atomic and rank-ordered regardless of argument order.
doAssert session.apply([tenantOv, CorpBaseline]).isOk()
echo "min-workers: ", session.state.org.minWorkers
echo "source:      ", session.source("min-workers")
echo "notices:     ", session.notices.len
for n in session.notices:
  echo "  ", n.key, ": ", n.reason, " (", n.detail, ")"
echo session.explain()
