## Example 1: Zero-surface Policy Panel using Layer 2 DSL macros (`import knobs`).
## See `e04_pure_core.nim` for strict zero-`std/os` Layer 1 (`import knobs/core`).

import knobs

knobs PolicyConf:
  minWorkers  int,         "Minimum worker threads.",  default = 2
  maxWorkers  int,         "Maximum worker threads.",  default = 16
  sampleRate  float64,     "Telemetry sample rate.",   default = 0.1
  tlsRequired bool,        "Require TLS."
  mtls        bool,        "Require mutual TLS."
  ephemeral   bool,        "Run without persistence."
  dataDir     string,      "Persistent data directory."
  allowCidrs  seq[string], "Allowed CIDR blocks."
  auditSecret Secret[string], "Audit signing key."

panel OrgPanel(org: PolicyConf):
  precedence orgPolicy > cluster > tenant > default

  laws:
    prepend {allowCidrs}
    mtls ==> tlsRequired
    ephemeral >< dataDir: "cannot combine ephemeral with data-dir"

    check org.minWorkers >= 1: "min-workers must be >= 1"
    check org.minWorkers <= org.maxWorkers: "min-workers cannot exceed max-workers"
    check org.sampleRate >= 0.0 and org.sampleRate <= 1.0:
      "sample-rate must be in [0, 1]"

const CorpBaseline = KnobOverlay(
  rank: OrgPanel.rank("orgPolicy"),
  name: "corp-sec",
  entries: @[
    knobEntry("tls-required", true, mandatory = true, mandatoryMsg = "corp mandates TLS"),
    knobEntry("allow-cidrs", @["10.0.0.0/8"]),
    knobEntry("min-workers", 4),
  ],
)

static:
  doAssert verifyOrgPanel(CorpBaseline).isOk()

proc main() =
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

  doAssert session.apply([tenantOv, CorpBaseline]).isOk()
  echo "min-workers: ", session.state.org.minWorkers, " (", session.source("min-workers"), ")"
  echo "allow-cidrs: ", session.state.org.allowCidrs
  echo "notices:     ", session.notices.len
  for n in session.notices:
    echo "  - ", n.key, ": ", n.reason, " (", n.detail, ")"

  # Attempting to override a mandatory lock (e.g. a conflicting same-rank or higher-rank
  # overlay flipping `tls-required` off) fails atomically without mutating session.
  let conflictingPolicy = KnobOverlay(
    rank: OrgPanel.rank("orgPolicy"),
    name: "hotfix",
    entries: @[knobEntry("tls-required", false)],
  )
  let res = session.apply(conflictingPolicy)
  doAssert res.isErr()
  echo "rejected:    ", res.error()
  echo session.explain()

when isMainModule:
  main()
