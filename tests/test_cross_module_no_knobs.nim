## Regression test calling generated wrappers from a module without `import knobs`.

import std/[os, strutils, unittest], results
from knobs/core import CompiledPanel, rank, state, reveal
import ./cross_mod_fixture
import ./helper_standalone_bank

const PolRank = RankOnlyPanel.rank("policy")

suite "cross-module generic instantiation without importing knobs":
  test "standalone surface, toml, Secret redaction, and panel apply/retract/explain":
    let cfg = CrossModCfg.loadCrossCfg(
      @["--port=9100", "--token=supersecret", "--tags=a", "--tags=b"]
    ).valueOr:
      raiseAssert error
    check:
      cfg.port == 9100'u16
      cfg.tags == @["a", "b"]
      "<redacted>" in $cfg
      "supersecret" notin $cfg

    let fromToml = CrossModCfg.loadCrossToml("port = 9200\n").valueOr:
      raiseAssert error
    check fromToml.port == 9200'u16

    let explained = CrossModPanelState.runCrossPanel(@["--port=9300", "--token=s3cr3t"]).valueOr:
      raiseAssert error
    check:
      "port=9300" in explained
      "<redacted>" in explained
      "s3cr3t" notin explained

  test "standalone surface loaders and TOML helpers work without importing knobs/net":
    check string(PolRank) == "policy"
    let parsed = loadStandaloneRemoteCli(
      @["--host=::1", "--port=443", "--timeout=30s", "--token=stok_xyz"],
      readEnv = false,
    ).valueOr:
      raiseAssert error
    require $parsed.kind == "klLoaded"
    check:
      parsed.session.state.token.reveal() == StandaloneToken("stok_xyz")
      "stok_xyz" notin $parsed.session.state

    let fromToml = parseStandaloneToml(
      "host = \"127.0.0.2\"\nport = 8443\ntoken = \"stok_toml\"\n"
    ).valueOr:
      raiseAssert error
    check:
      fromToml.token.reveal() == StandaloneToken("stok_toml")
      "stok_toml" notin $fromToml

    let tmpPath =
      getTempDir() / ("knobs_standalone_cross_mod_" & $getCurrentProcessId() & ".toml")
    writeFile(tmpPath, "port = 7777\ntoken = \"stok_file\"\n")
    defer:
      removeFile(tmpPath)
    let fromFile = loadStandaloneToml(tmpPath).valueOr:
      raiseAssert error
    check fromFile.token.reveal() == StandaloneToken("stok_file")
