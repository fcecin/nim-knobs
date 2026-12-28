## Pure Layer 2 strict RFC 8259 flat JSON helpers (`parseJsonFlatObject`,
## `peekJsonScalar`, `toJson`, and `knobJsonObject` for custom leaf-object parsers).
## Imports zero `std/os`, zero `std/net`, zero `std/json`, and zero `std/parsejson`.

{.push raises: [].}

import ./internal/[types, wire_json]

export results

export
  types.KnobScalarKind, types.KnobScalar, types.KnobVal, types.knobJsonObject,
  types.kebabToCamel

export
  wire_json.FlatJsonKind, wire_json.FlatJsonEntry, wire_json.MaxJsonBytes,
  wire_json.MaxJsonEntries, wire_json.MaxJsonArrayItems, wire_json.MaxJsonTotalItems,
  wire_json.MaxJsonNesting, wire_json.parseJsonFlatObject, wire_json.peekJsonScalar,
  wire_json.escapeJsonStr, wire_json.toJson

{.pop.}
