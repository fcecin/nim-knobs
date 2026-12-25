# ch04/forced_conflict_fails.nim
import knobs

knobs StorageConf:
  auditLog  bool,   "Write audit records.", default = true
  ephemeral bool,   "Disable disk writes.", default = true
  diskMode  bool,   "Enable disk storage."

panel StoragePanel(s: StorageConf):
  precedence json > default

  laws:
    auditLog ==> diskMode
    ephemeral >< diskMode: "ephemeral cannot combine with disk-mode"

  surface Embedded:
    speaks json
    admits auditLog, diskMode
