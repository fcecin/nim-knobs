## Example 4: Direct Layer 1 (`import knobs/core`) with zero `std/os`, zero `std/net`,
## zero wire codecs, and plain annotated Nim structs.

import knobs/core

type
  QuotaConf = object
    maxRetries {.knob("Maximum retries.").}: int = 3
    backoffMs {.knob("Initial backoff in ms.").}: int = 50
    strictMode {.knob("Fail fast on degraded peers.").}: bool
    allowFallback {.knob("Permit fallback route.").}: bool

  QuotaState = object
    quota {.knobGroup.}: QuotaConf

const QuotaPanel = compilePanel(
  PanelSpec(
    precedence: @["fleet", "service", "default"],
    conflicts: @[
      KnobConflictRule(
        a: "strict-mode",
        b: "allow-fallback",
        msg: "strict-mode cannot combine with allow-fallback",
      )
    ],
  ),
  [("quota", "QuotaConf", schemaMetas(QuotaConf()))],
)

proc main() =
  var session = initSession(QuotaPanel, QuotaState()).valueOr:
    quit("init failed: " & error)

  let fleet = KnobOverlay(
    rank: QuotaPanel.rank("fleet"),
    name: "prod-baseline",
    entries: @[
      knobEntry(
        "strict-mode",
        true,
        mandatory = true,
        mandatoryMsg = "fleet requires strict-mode",
      ),
      knobEntry("max-retries", 5),
    ],
  )
  let service = KnobOverlay(
    rank: QuotaPanel.rank("service"),
    name: "payments",
    entries: @[knobEntry("backoff-ms", 120)],
  )

  doAssert QuotaPanel.apply(session, [service, fleet]).isOk()
  echo "max-retries: ", session.state.quota.maxRetries, " (", session.source("max-retries"), ")"
  echo "backoff-ms:  ", session.state.quota.backoffMs, " (", session.source("backoff-ms"), ")"
  echo "strict-mode: ", session.state.quota.strictMode, " (", session.source("strict-mode"), ")"

when isMainModule:
  main()
