# ch03/replace_and_rollback.nim
import knobs/core

knobs WorkerConf:
  minWorkers int, "Minimum workers.", default = 2
  maxWorkers int, "Maximum workers.", default = 8

panel WorkerPanel(w: WorkerConf):
  precedence cluster > tenant > default

  laws:
    check w.minWorkers <= w.maxWorkers: "min-workers cannot exceed max-workers"

var session = initWorkerPanelSession()
let t1 = KnobOverlay(
  rank: WorkerPanel.rank("tenant"),
  name: "team-a",
  entries: @[knobEntry("min-workers", 6)],
)
doAssert session.apply(t1).isOk()
echo "after t1:       min=", session.state.w.minWorkers, " max=", session.state.w.maxWorkers

# Same `(rank, name)` replaces `t1` cleanly in place.
let t2 = KnobOverlay(
  rank: WorkerPanel.rank("tenant"),
  name: "team-a",
  entries: @[knobEntry("min-workers", 4)],
)
doAssert session.apply(t2).isOk()
echo "after replace:  min=", session.state.w.minWorkers, " max=", session.state.w.maxWorkers

# Violating `check` rolls back atomically; previous session stays intact.
let bad = KnobOverlay(
  rank: WorkerPanel.rank("cluster"),
  name: "shrink",
  entries: @[knobEntry("max-workers", 2)],
)
let res = session.apply(bad)
echo "bad apply err:  ", res.error()
echo "after rollback: min=", session.state.w.minWorkers, " max=", session.state.w.maxWorkers
