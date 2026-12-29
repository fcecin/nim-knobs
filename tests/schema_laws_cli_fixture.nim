## Isolated Frontend 1 (`{a, b, c, d, e, f}`): imports ZERO library-only knobs.

import knobs
from ./schema_laws_shared import SharedCoreConf

knobs CliOnlyConf:
  configFile string, "Optional TOML config file."
  tlsDebug bool,
    "CLI-only TLS debug flag (must NOT be captured by SharedCoreConf glob)."

panel IsolatedCliPanel(cli: CliOnlyConf, core: SharedCoreConf):
  precedence cli > env > toml > preset > default

  laws:
    prepend {peers}

surface IsolatedCli(IsolatedCliPanel):
  prog "isocli"
  speaks cli, env("ISOCLI"), toml(via = configFile)
  admits CliOnlyConf, SharedCoreConf
  removed mode:
    "mode is library-only"
