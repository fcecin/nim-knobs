{.push raises: [].}

import results, knobs

knobs CrossModCfg:
  prog "crossmod"
  version "1.0.0"
  port uint16, "Port.", default = 8000'u16
  token Secret[string], "Secret token."
  tags seq[string], "Tags."

panel CrossModPanel(cfg: CrossModCfg):
  precedence cli > policy > default

  surface CrossCli:
    prog "crossmod"
    speaks cli
    admits CrossModCfg

proc loadCrossCfg*(T: type CrossModCfg, args: openArray[string]): Result[T, string] =
  let l = ?CrossModCfg.parse(args, readEnv = false)
  case l.kind
  of KnobLoadKind.klLoaded:
    ok(l.session.state)
  of KnobLoadKind.klHelp, KnobLoadKind.klVersion:
    err("meta")

proc loadCrossToml*(T: type CrossModCfg, text: string): Result[T, string] =
  CrossModCfg.parseToml(text)

proc runCrossPanel*(
    T: type CrossModPanelState, args: openArray[string]
): Result[string, string] =
  let l = ?loadCrossCli(args, readEnv = false)
  case l.kind
  of KnobLoadKind.klLoaded:
    var sess = l.session
    ?sess.apply(
      KnobOverlay(
        rank: CrossModPanel.rank("policy"),
        name: "pol",
        entries: @[knobEntry("port", 9090'u16)],
      )
    )
    ?sess.retract(CrossModPanel.rank("policy"), "pol")
    ok(sess.explain() & "|" & $sess)
  of KnobLoadKind.klHelp, KnobLoadKind.klVersion:
    err("meta")

{.pop.}
