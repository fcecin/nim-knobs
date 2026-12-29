# ch02/non_fixpoint_fails.nim
import knobs/core

knobs NonFixpointConf:
  secure bool, "Require secure mode.", default = true
  tls bool, "Enable TLS.", default = false

  laws:
    secure ==> tls
