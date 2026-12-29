## Isolated Frontend 2 (`{b, c, d, e, f, g}`): imports ZERO CLI-only knobs.

import knobs
from ./schema_laws_shared import SharedCoreConf

type AliasedSharedConf* = SharedCoreConf

knobs LibOnlyConf:
  mode Opt[string], "Library operating mode."

panel IsolatedLibPanel(core: AliasedSharedConf, lib: LibOnlyConf):
  precedence json > preset > default

  laws:
    prepend {peers}

surface IsolatedLibJson(IsolatedLibPanel):
  speaks json(keys = camel)
  admits AliasedSharedConf, LibOnlyConf
  requires mode:
    "mode is required on library JSON"
  removed "configFile":
    "configFile is CLI-only"
