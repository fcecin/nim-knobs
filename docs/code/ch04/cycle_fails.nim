# ch04/cycle_fails.nim
import knobs/core

knobs CycleConf:
  alpha bool, "Enable alpha."
  beta  bool, "Enable beta."

panel CyclePanel(c: CycleConf):
  precedence fleet > default

  laws:
    alpha ==> beta
    beta ==> alpha
