# Package
version = "0.0.4"
author = "Fabiana Cecin"
description =
  "Two-layer compile-time-proved hierarchical authority, law, and constraint panels for Nim (pure Layer 1 core + optional Layer 2 CLI, environment, flat TOML, and flat JSON surfaces)."
license = "Unlicense"
skipDirs = @["tests", "examples", "docs", "build", "tmp", "local", "nimbledeps"]
skipFiles = @["config.nims", "nimble.paths", "nimble.develop"]

# Dependencies
requires "nim >= 2.2.4"
requires "results >= 0.5.1"

const tests = [
  "test_core_layer1",
  "test_knobs",
  "test_wire_codecs",
  "test_panel_prover",
  "test_panel_surfaces",
  "test_overlays",
  "test_net_and_duration",
  "test_cross_module",
  "test_cross_module_no_knobs",
  "test_readme_examples",
  "test_torture_regressions",
  "test_surfaces_and_builder",
  "test_structured_and_testing",
  "test_schema_laws",
]

const examples = [
  "e01_policy_panel",
  "e02_multi_surface",
  "e03_standalone_cli",
  "e04_pure_core",
]

task test, "Run all tests on ORC and REFC":
  for t in tests:
    exec "nim c -r --mm:orc --threads:on --warning:UnusedImport:on --warningAsError:UnusedImport:on --outdir:build --hints:off tests/" &
      t & ".nim"
    exec "nim c -r --mm:refc --threads:on --warning:UnusedImport:on --warningAsError:UnusedImport:on --outdir:build --hints:off tests/" &
      t & ".nim"

task examples, "Compile and run all examples on ORC":
  for e in examples:
    exec "nim c -r --mm:orc --threads:on --warning:UnusedImport:on --warningAsError:UnusedImport:on --outdir:build --hints:off examples/" &
      e & ".nim"

task lint, "Check formatting with nph":
  exec "nph --check knobs.nim knobs/ examples/ tests/ docs/tools/"

task book, "Compile and run book listings and update Markdown pages":
  exec "nim c -r --mm:orc --threads:on --outdir:build --hints:off docs/tools/book.nim run"

task bookcheck, "Verify book listings and Markdown pages are in step":
  exec "nim c -r --mm:orc --threads:on --outdir:build --hints:off docs/tools/book.nim check"

task html, "Build static HTML book and editorial story in build/book-html/":
  exec "nim c -r --mm:orc --threads:on --outdir:build --hints:off docs/tools/book.nim html"
