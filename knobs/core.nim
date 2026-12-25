## Pure Layer 1 authority, law, CTFE prover, and constraint resolver surface.
## Imports zero `std/os`, zero `std/net`, zero wire codecs, and zero surface types.

{.push raises: [].}

import std/tables, results
import ./internal/[parsers, prover, reflect, resolver, types]

export results
export
  tables.Table, tables.hasKey, tables.`[]`, tables.getOrDefault, tables.len,
  tables.pairs, tables.keys

export
  types.knob, types.knobGroup, types.knobOptGroup, types.Secret, types.secret,
  types.initSecret, types.reveal, types.KnobRank, types.krDefault, types.`$`,
  types.`==`, types.hash, types.KnobProvenance, types.KnobOverlay, types.OverlayEntry,
  types.KnobInvariant, types.KnobNotice, types.KnobNoticeLevel, types.KnobNoticeKind,
  types.KnobMeta, types.KnobEdge, types.KnobKeyMsgRule, types.KnobRequiresRule,
  types.KnobConflictRule, types.PanelSpec, types.CompiledPanel, types.KnobScalar,
  types.KnobScalarKind, types.KnobVal

export parsers.parseKnobScalar

export reflect.schemaMetas, reflect.formatKnobs, reflect.diff, reflect.readKnobStr

export prover.compilePanel

export
  resolver.KnobSession, resolver.rank, resolver.outranks, resolver.toKnobScalar,
  resolver.toKnobVal, resolver.knobEntry, resolver.diffOverlay, resolver.initSession,
  resolver.apply, resolver.retract, resolver.retractMany, resolver.verify, resolver.state,
  resolver.provenance, resolver.notices, resolver.overlays, resolver.source,
  resolver.explain, resolver.deferredVal, resolver.updatePriv, resolver.`$`

{.pop.}
