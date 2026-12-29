## Pure Layer 1 shared domain schema fixture for testing selective imports,
## type aliases, repeated prefixed embeddings, and `{a..f}` / `{b..g}` isolation.
## Imports ONLY `knobs/core` (zero wire codecs, zero frontend types).

{.push raises: [].}

import knobs/core

knobs SharedCoreConf:
  tls bool, "Enable TLS."
  tlsCert string, "TLS certificate path."
  tlsKey string, "TLS private key path."
  mtls bool, "Enable mutual TLS."
  ephemeral bool, "Disable disk persistence."
  dataDir string, "Persistent data directory."
  peers seq[string], "Bootstrap peer list."
  port uint16, "Listen port.", default = 8080'u16

  laws:
    tls ?> "tls-*"
    tlsCert --> tlsKey do:
      "tls-cert requires tls-key"
    tlsKey --> tlsCert do:
      "tls-key requires tls-cert"
    mtls ==> tls
    ephemeral >< dataDir do:
      "cannot combine ephemeral with data-dir"

  check port == 0'u16 or port >= 1024'u16:
    "port must be 0 or >= 1024"

knobs ReplicaTlsConf:
  tls bool, "Enable replica TLS."
  tlsCert string, "Replica TLS cert."
  ephemeral bool, "Replica ephemeral mode."
  dataDir string, "Replica data dir."

  laws:
    tls ?> tlsCert
    ephemeral >< dataDir do:
      "replica cannot combine ephemeral with data-dir"

knobs OptSubLawsConf:
  enableInner bool, "Inner gate toggle."
  innerTarget string, "Inner gated target."
  innerDep string, "Required when inner-target is active."
  modeA bool, "Mutually exclusive mode A."
  modeB bool, "Mutually exclusive mode B."

  laws:
    enableInner ?> innerTarget
    innerTarget --> innerDep
    modeA >< modeB do:
      "mode-a conflicts with mode-b"

{.pop.}
