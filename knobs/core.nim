## Pure Layer 1 authority, law prover, constraint resolver, and `knobs`/`panel` DSL.
## Imports zero `std/os`, zero `std/net`, zero wire codecs, and zero surface types.

{.push raises: [].}

import std/tables

import results

import ./internal/[builder, core_dsl, parsers, prover, reflect, resolver, types]

export results
export
  tables.Table, tables.hasKey, tables.`[]`, tables.getOrDefault, tables.len,
  tables.pairs, tables.keys

export
  types.knob, types.knobGroup, types.knobOptGroup, types.Secret, types.secret,
  types.reveal, types.KnobRank, types.krDefault, types.`$`, types.`==`, types.hash,
  types.KnobProvenance, types.KnobOverlay, types.OverlayEntry, types.KnobInvariant,
  types.KnobNotice, types.KnobNoticeKind, types.KnobLawKind, types.DeclaredKnobLaw,
  types.KnobMeta, types.KnobEdge, types.KnobRequiresRule, types.KnobConflictRule,
  types.PanelSpec, types.CompiledPanel, types.KnobScalar, types.KnobScalarKind,
  types.KnobVal, types.toKnobScalar, types.toKnobVal, types.knobEntry

export parsers.parseKnobScalar

export
  reflect.schemaMetas, reflect.formatKnobs, reflect.diff, reflect.fieldsDiffer,
  reflect.readKnobStr

export prover.compilePanel

export
  resolver.KnobSession, resolver.rank, resolver.outranks, resolver.diffOverlay,
  resolver.initSession, resolver.apply, resolver.retract, resolver.retractMany,
  resolver.verify, resolver.state, resolver.provenance, resolver.notices,
  resolver.overlays, resolver.source, resolver.explain, resolver.deferredVal,
  resolver.updatePriv, resolver.`$`

export builder.OverlayBuilder, builder.initOverlayBuilder, builder.emit, builder.finish

export core_dsl.knobs, core_dsl.panel

{.pop.}
