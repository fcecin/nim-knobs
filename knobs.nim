## `nim-knobs` — Compile-time-proved hierarchical authority, law, and constraint panels.

{.push raises: [].}

import knobs/[core, scalars]
import knobs/internal/[panel, schema, surface, wire_cli]

export core
export
  scalars.Seconds, scalars.MaxDurationSeconds, scalars.`==`, scalars.`<`, scalars.`<=`,
  scalars.`$`, scalars.toKnobScalar, scalars.parseKnobScalar

export
  wire_cli.WireCodec, wire_cli.KnobLoadKind, wire_cli.CliWireOutput, wire_cli.krCli,
  wire_cli.krEnv, wire_cli.krToml, wire_cli.krJson

export surface.SurfaceSpec, surface.CompiledSurface, surface.KnobLoad,
  surface.compileSurface, surface.canonicalSurfaceMetas, surface.peekJsonBool, surface.`$`

export schema.knobs, schema.loadToml, schema.parseToml

export panel.panel

{.pop.}
