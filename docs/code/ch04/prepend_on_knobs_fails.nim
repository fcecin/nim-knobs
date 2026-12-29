# ch04/prepend_on_knobs_fails.nim
import knobs/core

knobs BadPrependConf:
  peers seq[string], "Bootstrap peers."

  laws:
    prepend {peers}
