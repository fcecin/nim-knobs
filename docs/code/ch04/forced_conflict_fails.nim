# ch04/forced_conflict_fails.nim
import knobs

knobs StorageConf:
  auditDir  string, "Audit log directory."
  ephemeral bool,   "Disable disk writes.", default = true
  diskMode  bool,   "Enable disk storage."

panel StoragePanel(s: StorageConf):
  precedence json > default

  laws:
    auditDir --> diskMode
    ephemeral >< diskMode: "ephemeral cannot combine with disk-mode"

surface Embedded(StoragePanel):
  speaks json
  admits auditDir, diskMode
  requires auditDir: "audit-dir is required"
