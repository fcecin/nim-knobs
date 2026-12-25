# ch04/cycle_fails.nim
import knobs

knobs CycleConf:
  alpha bool, "Enable alpha."
  beta  bool, "Enable beta."

panel CyclePanel(c: CycleConf):
  precedence cli > default

  laws:
    alpha ==> beta
    beta ==> alpha
