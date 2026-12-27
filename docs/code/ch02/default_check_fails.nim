# ch02/default_check_fails.nim
import knobs/core

knobs BrokenConf:
  minWorkers int, "Minimum workers.", default = 16
  maxWorkers int, "Maximum workers.", default = 4
  check minWorkers <= maxWorkers: "min-workers cannot exceed max-workers"

panel BrokenPanel(b: BrokenConf):
  precedence fleet > default

discard initBrokenPanelSession()
