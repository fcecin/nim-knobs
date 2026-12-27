## Example 4: Direct Layer 1 with raw `{.knob.}` pragmas and `OverlayBuilder`.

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

  var fleetBuilder =
    initOverlayBuilder(QuotaState, QuotaPanel, "fleet", name = "prod-baseline")
  fleetBuilder.emit(
    "strict-mode", true, mandatory = true, mandatoryMsg = "fleet requires strict-mode"
  )
  fleetBuilder.emit("max-retries", 5)

  var serviceBuilder =
    initOverlayBuilder(QuotaState, QuotaPanel, "service", name = "payments")
  serviceBuilder.emit("backoff-ms", 120)

  doAssert QuotaPanel
    .apply(session, [serviceBuilder.finish(), fleetBuilder.finish()])
    .isOk()
  echo "max-retries: ",
    session.state.quota.maxRetries, " (", session.source("max-retries"), ")"
  echo "backoff-ms:  ",
    session.state.quota.backoffMs, " (", session.source("backoff-ms"), ")"
  echo "strict-mode: ",
    session.state.quota.strictMode, " (", session.source("strict-mode"), ")"

when isMainModule:
  main()
