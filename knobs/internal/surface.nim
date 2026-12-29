## Layer 2 surface compiler, `KnobLoad[T]` case object, and wire-to-overlay drivers.
## Every surface compiles into named `KnobOverlay`s and runs through Layer 1 `resolver`.

{.push raises: [].}

import std/[sets, strutils, tables]

import results

import ./[gates, prover, reflect, resolver, types, wire_cli, wire_json]

type
  JsonKeyStyle* {.pure.} = enum
    jksFlexible = "flexible"
    jksKebab = "kebab"
    jksCamel = "camel"

  KnobKeyMsgRule* = object
    key*, msg*: string

  SurfaceSpec* = object
    name*, prog*, version*, tomlVia*: string
    speaks*, envPrefixes*, admits*, hiddens*: seq[string]
    removed*: seq[KnobKeyMsgRule]
    requires*: seq[KnobKeyMsgRule]
    forbids*: seq[KnobKeyMsgRule]
    defaults*: seq[tuple[key, val: string]]
    descriptions*: seq[KnobKeyMsgRule]
    renames*: seq[tuple[key, wireName: string]]
    ignoreUnknownToml*: bool
    jsonKeys*: JsonKeyStyle

  CompiledSurface* = object
    name*, prog*, version*, tomlVia*: string
    speaks*: set[WireCodec]
    envPrefixes*: seq[string]
    metas*: seq[KnobMeta]
      ## Canonical names; use `wireMetas` for renamed wire projection.
    removed*: seq[KnobKeyMsgRule]
    forbiddenKeys*: seq[string]
    requiredMsgs*, forbiddenMsgs*: Table[string, string]
    defaults*: seq[tuple[key, val: string]]
    wireToCanonical*, canonicalToWire*: Table[string, string]
    ignoreUnknownToml*: bool
    jsonKeys*: JsonKeyStyle

  KnobLoad*[T] = object
    ## Layer 2 CLI load result where `klLoaded` holds a validated `KnobSession[T]`.
    case kind*: KnobLoadKind
    of KnobLoadKind.klLoaded:
      session*: KnobSession[T]
    of KnobLoadKind.klHelp, KnobLoadKind.klVersion:
      text*: string

func `$`*[T](loaded: KnobLoad[T]): string =
  case loaded.kind
  of KnobLoadKind.klHelp:
    return "KnobLoad(kind: klHelp)"
  of KnobLoadKind.klVersion:
    return "KnobLoad(kind: klVersion, text: " & loaded.text & ")"
  of KnobLoadKind.klLoaded:
    return "KnobLoad(kind: klLoaded, state: " & formatSessionState(loaded.session) & ")"

func isCamelOnlyJson(surf: CompiledSurface): bool =
  return surf.speaks == {WireCodec.wcJson} and surf.jsonKeys == JsonKeyStyle.jksCamel

func jsonDisplayWireName(surf: CompiledSurface, canonical: string): string =
  let base = surf.canonicalToWire.getOrDefault(canonical, canonical)
  if surf.jsonKeys == JsonKeyStyle.jksCamel:
    return kebabToCamel(base)
  return base

func jsonWireKeys(style: JsonKeyStyle, wireName, alias: string): seq[string] =
  case style
  of JsonKeyStyle.jksFlexible:
    let lowName = wireName.toLowerAscii()
    result.add(lowName)
    let dashless = lowName.replace("-", "")
    if dashless != lowName:
      result.add(dashless)
    if alias.len > 0:
      let lowA = alias.toLowerAscii()
      if lowA notin result:
        result.add(lowA)
      let normA = normalizeAliasKebab(alias)
      if normA.len > 0:
        if normA notin result:
          result.add(normA)
        let dashlessA = normA.replace("-", "")
        if dashlessA.len > 0 and dashlessA notin result:
          result.add(dashlessA)
  of JsonKeyStyle.jksKebab:
    result.add(wireName)
    if alias.len > 0 and alias notin result:
      result.add(alias)
  of JsonKeyStyle.jksCamel:
    result.add(kebabToCamel(wireName))
    if alias.len > 0 and alias notin result:
      result.add(alias)

func projectMetas(
    metas: openArray[KnobMeta], keyMap: Table[string, string], camel = false
): seq[KnobMeta] =
  if keyMap.len == 0 and not camel:
    return @metas
  template proj(k: string): string =
    let base = keyMap.getOrDefault(k, k)
    if camel:
      kebabToCamel(base)
    else:
      base

  var projected = newSeqOfCap[KnobMeta](metas.len)
  for m in metas:
    var wm = m
    wm.name = proj(wm.name)
    if wm.parent.len > 0:
      wm.parent = proj(wm.parent)
    for i in 0 ..< wm.implies.len:
      wm.implies[i] = proj(wm.implies[i])
    for i in 0 ..< wm.requires.len:
      wm.requires[i] = proj(wm.requires[i])
    for i in 0 ..< wm.conflicts.len:
      wm.conflicts[i] = proj(wm.conflicts[i])
    for i in 0 ..< wm.declaredLaws.len:
      wm.declaredLaws[i].target = proj(wm.declaredLaws[i].target)
    projected.add(wm)
  return projected

func renameMetas(surf: CompiledSurface): seq[KnobMeta] =
  ## Applies explicit kebab-case `rename` mappings without JSON camelCase projection.
  return projectMetas(surf.metas, surf.canonicalToWire, camel = false)

func wireMetas*(surf: CompiledSurface): seq[KnobMeta] =
  ## Projects `surf.metas` to wire names (camelCase on JSON-only `keys = camel` surfaces).
  return projectMetas(surf.metas, surf.canonicalToWire, camel = surf.isCamelOnlyJson())

func parseWireCodec(s: string): WireCodec {.compileTime.} =
  for v in WireCodec:
    if $v == s:
      return v
  raiseAssert("unknown wire codec: '" & s & "'")

func assertCliNamesAvailable(
    metas: openArray[KnobMeta], label: string
) {.compileTime.} =
  for m in metas:
    doAssert m.name notin ["help", "version"],
      label & " uses CLI-reserved knob name: '" & m.name & "'"
    if m.alias.len > 0:
      doAssert m.alias.toLowerAscii() notin ["help", "version"],
        label & " uses CLI-reserved alias '" & m.alias & "' on '" & m.name & "'"
    if m.abbr.len > 0:
      doAssert m.abbr.toLowerAscii() notin ["h", "v"],
        label & " uses CLI-reserved short option '-" & m.abbr & "' on '" & m.name & "'"

func validateSurfaceCodecs(
    panel: CompiledPanel, sSpec: SurfaceSpec
): set[WireCodec] {.compileTime.} =
  var codecs: set[WireCodec]
  for cName in sSpec.speaks:
    let codec = parseWireCodec(cName)
    doAssert codec notin codecs,
      "surface '" & sSpec.name & "' lists duplicate wire codec: '" & cName & "'"
    codecs.incl(codec)
    let needed =
      case codec
      of WireCodec.wcCli: krCli
      of WireCodec.wcEnv: krEnv
      of WireCodec.wcToml: krToml
      of WireCodec.wcJson: krJson
    doAssert needed in panel.precedence,
      "surface '" & sSpec.name & "' speaks " & cName & " but panel precedence omits " &
        cName
  doAssert codecs.len > 0,
    "surface '" & sSpec.name & "' must declare at least one codec"
  if WireCodec.wcEnv in codecs:
    doAssert sSpec.envPrefixes.len > 0,
      "surface '" & sSpec.name & "' speaks env without any prefix"
    for ep in sSpec.envPrefixes:
      doAssert isValidEnvPrefix(ep),
        "surface '" & sSpec.name & "' has an invalid env prefix: '" & ep & "'"
  if sSpec.prog.len > 0:
    doAssert sSpec.prog.strip().len > 0,
      "surface '" & sSpec.name & "' prog must not be whitespace-only"
  if sSpec.jsonKeys != JsonKeyStyle.jksFlexible:
    doAssert WireCodec.wcJson in codecs,
      "surface '" & sSpec.name & "' sets jsonKeys without speaking json"
  return codecs

func validateSurfaceRemovedKeys(
    removed: openArray[KnobKeyMsgRule],
    allMetas: openArray[KnobMeta],
    canonicalToWire: Table[string, string],
    surfName: string,
    codecs: set[WireCodec],
    jsonKeys: JsonKeyStyle,
) {.compileTime.} =
  let strictJsonOnly =
    codecs == {WireCodec.wcJson} and jsonKeys != JsonKeyStyle.jksFlexible
  var liveKeys = initHashSet[string]()
  for m in allMetas:
    let effName = canonicalToWire.getOrDefault(m.name, m.name)
    if strictJsonOnly:
      for jk in jsonWireKeys(jsonKeys, effName, m.alias):
        liveKeys.incl(jk)
    else:
      let lowName = effName.toLowerAscii()
      liveKeys.incl(lowName)
      liveKeys.incl(lowName.replace("-", ""))
      if m.alias.len > 0:
        liveKeys.incl(m.alias.toLowerAscii())
        let normA = normalizeAliasKebab(m.alias)
        liveKeys.incl(normA)
        liveKeys.incl(normA.replace("-", ""))
      if m.abbr.len > 0:
        liveKeys.incl(m.abbr.toLowerAscii())
  var seenRemoved = initHashSet[string]()
  for rem in removed:
    doAssert rem.key.len > 0 and rem.key == rem.key.strip(),
      "surface '" & surfName &
        "' removed key must not be empty or padded with whitespace"
    doAssert rem.msg.strip().len > 0,
      "surface '" & surfName & "' removed message for '" & rem.key &
        "' must not be empty"
    if strictJsonOnly:
      let exact = rem.key.strip()
      doAssert exact notin liveKeys,
        "surface '" & surfName & "' removed key collides with live knob: '" & rem.key &
          "'"
      doAssert exact notin seenRemoved,
        "surface '" & surfName & "' duplicate removed key: '" & rem.key & "'"
      seenRemoved.incl(exact)
    else:
      let low = rem.key.toLowerAscii()
      let kebab = normalizeAliasKebab(rem.key)
      for variant in [low, low.replace("_", "-"), kebab, kebab.replace("-", "")]:
        doAssert variant notin liveKeys,
          "surface '" & surfName & "' removed key collides with live knob: '" & rem.key &
            "'"
      let dashless = kebab.replace("-", "")
      doAssert kebab notin seenRemoved and dashless notin seenRemoved,
        "surface '" & surfName & "' duplicate removed key: '" & rem.key & "'"
      seenRemoved.incl(kebab)
      seenRemoved.incl(dashless)

func proveSurfaceConflicts(
    panel: CompiledPanel,
    surfName: string,
    codecs: set[WireCodec],
    idx: PanelNameIndex,
    enriched: Table[string, KnobMeta],
    admittedOrder: openArray[string],
    admittedSet: HashSet[string],
    requiredKeys: openArray[string],
    defaultsMap: Table[string, string],
) {.compileTime.} =
  if panel.conflicts.len == 0:
    return
  var impliesMap, requiresMap: Table[string, seq[string]]
  for (s, d) in panel.implies:
    impliesMap.mgetOrPut(s, @[]).add(d)
  for r in panel.requires:
    requiresMap.mgetOrPut(r.src, @[]).add(r.dst)
  let gateParentMap = panelGateParentMap(panel)
  let cliOnly = codecs == {WireCodec.wcCli}

  var reqSeeds: seq[string]
  var surfReqByGate = initTable[string, seq[string]]()
  for k in requiredKeys:
    let m = enriched.getOrDefault(k)
    if m.isBool:
      continue
    if m.parent.len == 0:
      reqSeeds.add(k)
    else:
      surfReqByGate.mgetOrPut(m.parent, @[]).add(k)
  for k in idx.allNames:
    let m = enriched.getOrDefault(k)
    let cliSeqIrrevocable =
      cliOnly and m.isRepeatable and m.seqElemIrrevocable and m.defaultActive
    let forcedDefault =
      m.defaultIrrevocable or (m.defaultSetIrrevocable and defaultsMap.hasKey(k)) or
      cliSeqIrrevocable or (
        k notin admittedSet and (
          m.defaultActive or (m.isBool and m.defaultValue.toLowerAscii() == "true") or
          (m.typeName == "string" and m.defaultValue.strip().len > 0)
        )
      )
    if not forcedDefault:
      continue
    if m.parent.len == 0:
      if k notin reqSeeds:
        reqSeeds.add(k)
    elif k notin surfReqByGate.getOrDefault(m.parent):
      surfReqByGate.mgetOrPut(m.parent, @[]).add(k)
  if reqSeeds.len > 0:
    let forced =
      forcedClosure(reqSeeds, impliesMap, requiresMap, gateParentMap, surfReqByGate)
    for c in panel.conflicts:
      doAssert not (c.a in forced and c.b in forced),
        "unsatisfiable surface '" & surfName &
          "': required knobs force mutually exclusive '" & c.a & "' and '" & c.b & "'"
  for u in admittedOrder:
    let forced = forcedClosure(
      @[u] & reqSeeds, impliesMap, requiresMap, gateParentMap, surfReqByGate
    )
    for c in panel.conflicts:
      doAssert not (c.a in forced and c.b in forced),
        "unsatisfiable surface '" & surfName & "': activating '" & u &
          "' forces mutually exclusive '" & c.a & "' and '" & c.b & "'"

func validateSurfaceCodecCollisions(
    sSpec: SurfaceSpec,
    codecs: set[WireCodec],
    compiled: CompiledSurface,
    enriched: Table[string, KnobMeta],
    sMetas: openArray[KnobMeta],
    sCanonIds: openArray[string],
    forbiddenKeys: openArray[string],
    canonicalToWire: Table[string, string],
) {.compileTime.} =
  let wMetas = renameMetas(compiled)
  assertSchemaUnique(wMetas)
  if WireCodec.wcEnv in codecs:
    var seenEnv = initTable[string, tuple[ownerId, label: string]]()
    var envEntries = newSeqOfCap[tuple[ownerId: string, meta: KnobMeta]](
      wMetas.len + forbiddenKeys.len
    )
    for i, m in wMetas:
      envEntries.add((sCanonIds[i], m))
    for fk in forbiddenKeys:
      if enriched.hasKey(fk):
        envEntries.add(("forbidden:" & fk, enriched.getOrDefault(fk)))
    for item in envEntries:
      let m = item.meta
      let mainEnv = m.name.toUpperAscii().replace("-", "_")
      doAssert not seenEnv.hasKey(mainEnv) or
        seenEnv.getOrDefault(mainEnv).ownerId == item.ownerId,
        "surface '" & sSpec.name & "' has colliding env key '" & mainEnv & "' for '" &
          m.name & "' and '" & seenEnv.getOrDefault(mainEnv).label & "'"
      seenEnv[mainEnv] = (item.ownerId, m.name)
      if m.alias.len > 0:
        let aliasEnv = normalizeAliasKebab(m.alias).toUpperAscii().replace("-", "_")
        doAssert not seenEnv.hasKey(aliasEnv) or
          seenEnv.getOrDefault(aliasEnv).ownerId == item.ownerId,
          "surface '" & sSpec.name & "' has colliding env key '" & aliasEnv & "' for '" &
            m.name & "' and '" & seenEnv.getOrDefault(aliasEnv).label & "'"
        seenEnv[aliasEnv] = (item.ownerId, m.name)
  if WireCodec.wcJson in codecs:
    var seenJson = initTable[string, tuple[ownerId, label: string]]()
    var jsonEntries = newSeqOfCap[tuple[ownerId, wireName: string, meta: KnobMeta]](
      sMetas.len + forbiddenKeys.len
    )
    for i, m in sMetas:
      jsonEntries.add((sCanonIds[i], canonicalToWire.getOrDefault(m.name, m.name), m))
    for fk in forbiddenKeys:
      if enriched.hasKey(fk):
        let fm = enriched.getOrDefault(fk)
        jsonEntries.add(("forbidden:" & fk, fm.name, fm))
    for item in jsonEntries:
      for jk in jsonWireKeys(sSpec.jsonKeys, item.wireName, item.meta.alias):
        if jk.len == 0:
          continue
        doAssert not seenJson.hasKey(jk) or
          seenJson.getOrDefault(jk).ownerId == item.ownerId,
          "surface '" & sSpec.name & "' has colliding JSON key '" & jk & "' for '" &
            item.wireName & "' and '" & seenJson.getOrDefault(jk).label & "'"
        seenJson[jk] = (item.ownerId, item.wireName)
  if WireCodec.wcCli in codecs:
    assertCliNamesAvailable(wMetas, "surface '" & sSpec.name & "'")

func compileSurface*(
    panel: CompiledPanel, sSpec: SurfaceSpec
): CompiledSurface {.compileTime.} =
  ## Compiles and proves a Layer 2 `SurfaceSpec` against a compiled Layer 1 panel at CTFE.
  let idx = collectGroups(panel.groups)
  let panelLawRes =
    checkPanelHasSchemaLaws(panel, idx.allMetas, "surface '" & sSpec.name & "'")
  doAssert panelLawRes.isOk(), panelLawRes.error()
  let enrichedList = enrichPanelMetas(panel, idx.allMetas)
  doAssert enrichedList == panel.allMetas,
    "surface '" & sSpec.name & "' panel.groups metadata does not match panel.allMetas"
  var enriched = initTable[string, KnobMeta]()
  for em in enrichedList:
    enriched[em.name] = em
  let codecs = validateSurfaceCodecs(panel, sSpec)

  var admittedOrder, forbiddenKeys, requiredKeys: seq[string]
  var admittedSet, forbiddenSet, hiddenSet = initHashSet[string]()
  var forbiddenMsgs, requiredMsgs = initTable[string, string]()

  for target in sSpec.admits:
    for k in expandTarget(target, idx):
      if k notin admittedSet:
        admittedSet.incl(k)
        admittedOrder.add(k)
  doAssert admittedOrder.len > 0,
    "surface '" & sSpec.name & "' must admit at least one knob"

  for h in sSpec.hiddens:
    for k in expandTarget(h, idx):
      doAssert k in admittedSet,
        "surface '" & sSpec.name & "' hides non-admitted '" & k & "'"
      hiddenSet.incl(k)

  for rule in sSpec.forbids:
    for k in expandTarget(rule.key, idx):
      doAssert k notin admittedSet,
        "surface '" & sSpec.name & "' admits and forbids '" & k & "'"
      if k notin forbiddenSet:
        forbiddenSet.incl(k)
        forbiddenKeys.add(k)
      if rule.msg.len > 0:
        forbiddenMsgs[k] = rule.msg
  for rule in sSpec.requires:
    for k in expandTarget(rule.key, idx):
      doAssert k in admittedSet and k notin forbiddenSet,
        "surface '" & sSpec.name & "' requires non-admitted/forbidden '" & k & "'"
      if k notin requiredKeys:
        requiredKeys.add(k)
      if rule.msg.len > 0:
        requiredMsgs[k] = rule.msg

  var resolvedDefaults: seq[tuple[key, val: string]]
  var defaultsMap: Table[string, string]
  for (rawK, v) in sSpec.defaults:
    let expanded = expandTarget(rawK, idx)
    doAssert expanded.len == 1 and expanded[0] in admittedSet,
      "surface '" & sSpec.name & "' sets default on non-admitted '" & rawK & "'"
    let k = expanded[0]
    doAssert not defaultsMap.hasKey(k),
      "surface '" & sSpec.name & "' sets duplicate default on '" & k & "'"
    defaultsMap[k] = v
    resolvedDefaults.add((k, v))

  var reachableGates = initHashSet[string]()
  for k in admittedSet:
    if enriched.getOrDefault(k).isBool:
      reachableGates.incl(k)
  while true:
    var progressed = false
    for k in idx.allNames:
      let m = enriched.getOrDefault(k)
      if k in reachableGates or not m.isBool:
        continue
      let effTrue = m.defaultActive or m.defaultValue.toLowerAscii() == "true"
      if effTrue and (m.parent.len == 0 or m.parent in reachableGates):
        reachableGates.incl(k)
        progressed = true
    if not progressed:
      break

  for k in idx.allNames:
    let m = enriched.getOrDefault(k)
    if m.required and k notin forbiddenSet and
        (m.parent.len == 0 or m.parent in reachableGates):
      doAssert k in admittedSet,
        "surface '" & sSpec.name & "' omits required knob '" & k &
          "' (admit it or explicitly forbid it)"
  for k in admittedOrder:
    if enriched.getOrDefault(k).required and k notin requiredKeys:
      requiredKeys.add(k)

  proveSurfaceConflicts(
    panel, sSpec.name, codecs, idx, enriched, admittedOrder, admittedSet, requiredKeys,
    defaultsMap,
  )

  for k in idx.allNames:
    let m = enriched.getOrDefault(k)
    if k in admittedSet:
      continue
    let gateReachable = m.parent.len == 0 or m.parent in reachableGates
    if not gateReachable:
      continue
    let defActive =
      m.defaultActive or (m.isBool and m.defaultValue.toLowerAscii() == "true")
    if m.implies.len > 0 and m.isBool and defActive:
      doAssert false,
        "surface '" & sSpec.name & "' can activate default-true implies source '" & k &
          "' without admitting it"
    if m.requires.len > 0 and defActive:
      for reqTarget in m.requires:
        let tm = enriched.getOrDefault(reqTarget)
        var targetAlwaysOn =
          tm.defaultActive or (tm.isBool and tm.defaultValue.toLowerAscii() == "true")
        var anc = tm.parent
        var hops = 0
        while targetAlwaysOn and anc.len > 0 and hops <= enriched.len:
          let am = enriched.getOrDefault(anc)
          # An admitted gate ancestor can be turned off at runtime.
          if anc in admittedSet or
              not (
                am.defaultActive or
                (am.isBool and am.defaultValue.toLowerAscii() == "true")
              ):
            targetAlwaysOn = false
            break
          anc = am.parent
          hops.inc()
        if reqTarget notin admittedSet and not targetAlwaysOn:
          doAssert false,
            "surface '" & sSpec.name & "' can activate default-active requires source '" &
              k & "' without admitting target '" & reqTarget & "'"

  var resolvedTomlVia = ""
  if WireCodec.wcToml in codecs:
    if sSpec.tomlVia.len > 0:
      let expanded = expandTarget(sSpec.tomlVia, idx)
      doAssert expanded.len == 1, "surface toml via must name one knob"
      resolvedTomlVia = expanded[0]
    else:
      resolvedTomlVia = "config-file"
    doAssert resolvedTomlVia in admittedSet,
      "surface '" & sSpec.name & "' speaks toml but '" & resolvedTomlVia &
        "' is not admitted"
    let tm = enriched.getOrDefault(resolvedTomlVia)
    doAssert tm.parent.len == 0,
      "surface '" & sSpec.name & "' toml via '" & resolvedTomlVia &
        "' cannot be inside a gated group"
    doAssert tm.typeName in ["string", "Opt[string]"],
      "surface '" & sSpec.name & "' toml via '" & resolvedTomlVia &
        "' must be a string or Opt[string] knob"

  var descMap = initTable[string, string]()
  for rule in sSpec.descriptions:
    let expanded = expandTarget(rule.key, idx)
    doAssert expanded.len == 1 and expanded[0] in admittedSet,
      "surface '" & sSpec.name & "' describes non-admitted '" & rule.key & "'"
    let k = expanded[0]
    doAssert rule.msg.strip().len > 0,
      "surface '" & sSpec.name & "' description for '" & k & "' must not be empty"
    doAssert not descMap.hasKey(k),
      "surface '" & sSpec.name & "' sets duplicate description on '" & k & "'"
    descMap[k] = rule.msg

  var forbiddenCollision = initHashSet[string]()
  for fk in forbiddenKeys:
    if enriched.hasKey(fk):
      let fm = enriched.getOrDefault(fk)
      forbiddenCollision.incl(fm.name)
      forbiddenCollision.incl(fm.name.replace("-", ""))
      if fm.alias.len > 0:
        let ak = normalizeAliasKebab(fm.alias)
        forbiddenCollision.incl(fm.alias.toLowerAscii())
        forbiddenCollision.incl(ak)
        forbiddenCollision.incl(ak.replace("-", ""))
      if fm.abbr.len > 0:
        forbiddenCollision.incl(fm.abbr.toLowerAscii())

  var canonicalToWire = initTable[string, string]()
  var wireToCanonical = initTable[string, string]()
  for (rawK, rawWire) in sSpec.renames:
    let expanded = expandTarget(rawK, idx)
    doAssert expanded.len == 1 and expanded[0] in admittedSet,
      "surface '" & sSpec.name & "' renames non-admitted '" & rawK & "'"
    let k = expanded[0]
    let w = rawWire.strip()
    doAssert isValidKebab(w),
      "surface '" & sSpec.name & "' rename target '" & rawWire & "' must be kebab-case"
    doAssert not canonicalToWire.hasKey(k),
      "surface '" & sSpec.name & "' sets duplicate rename on '" & k & "'"
    doAssert not wireToCanonical.hasKey(w),
      "surface '" & sSpec.name & "' renames two knobs to '" & w & "'"
    doAssert w notin forbiddenCollision and w.replace("-", "") notin forbiddenCollision,
      "surface '" & sSpec.name & "' rename target '" & w &
        "' collides with a forbidden knob"
    canonicalToWire[k] = w
    wireToCanonical[w] = k
  for w in wireToCanonical.keys():
    doAssert not idx.byName.hasKey(w) or canonicalToWire.hasKey(w),
      "surface '" & sSpec.name & "' rename target '" & w & "' collides with panel knob '" &
        w & "'"
  validateSurfaceRemovedKeys(
    sSpec.removed, idx.allMetas, canonicalToWire, sSpec.name, codecs, sSpec.jsonKeys
  )

  var sMetas = newSeqOfCap[KnobMeta](admittedOrder.len)
  var sCanonIds = newSeqOfCap[string](admittedOrder.len)
  for k in admittedOrder:
    var em = enriched.getOrDefault(k)
    em.hidden = em.hidden or (k in hiddenSet)
    if k in requiredKeys:
      em.required = true
    if descMap.hasKey(k):
      em.desc = descMap.getOrDefault(k)
    if defaultsMap.hasKey(k):
      let dv = defaultsMap.getOrDefault(k)
      em.defaultValue =
        if em.isSecret or "Secret[" in em.typeName:
          if dv.len > 0: "<redacted>" else: ""
        else:
          dv
    if em.parent.len > 0:
      doAssert em.parent in admittedSet,
        "surface '" & sSpec.name & "' admits '" & em.name & "' without gate parent '" &
          em.parent & "'"
    for target in em.implies:
      doAssert target in admittedSet,
        "surface '" & sSpec.name & "' admits '" & em.name & "' without implied target '" &
          target & "'"
    for target in em.requires:
      doAssert target in admittedSet,
        "surface '" & sSpec.name & "' admits '" & em.name & "' without required target '" &
          target & "'"
    var liveConflicts: seq[string]
    for target in em.conflicts:
      if target in admittedSet:
        liveConflicts.add(target)
    em.conflicts = liveConflicts
    var liveDeclared: seq[DeclaredKnobLaw]
    for law in em.declaredLaws:
      if law.target in admittedSet:
        liveDeclared.add(law)
    em.declaredLaws = liveDeclared
    sMetas.add(em)
    sCanonIds.add("admitted:" & k)

  let compiled = CompiledSurface(
    name: sSpec.name,
    prog: (if sSpec.prog.len > 0: sSpec.prog
    else: sSpec.name.toLowerAscii()),
    version: sSpec.version,
    tomlVia: (
      if resolvedTomlVia.len > 0:
        canonicalToWire.getOrDefault(resolvedTomlVia, resolvedTomlVia)
      else:
        ""
    ),
    speaks: codecs,
    envPrefixes: sSpec.envPrefixes,
    metas: sMetas,
    removed: sSpec.removed,
    forbiddenKeys: forbiddenKeys,
    requiredMsgs: requiredMsgs,
    forbiddenMsgs: forbiddenMsgs,
    defaults: resolvedDefaults,
    wireToCanonical: wireToCanonical,
    canonicalToWire: canonicalToWire,
    ignoreUnknownToml: sSpec.ignoreUnknownToml,
    jsonKeys: sSpec.jsonKeys,
  )

  validateSurfaceCodecCollisions(
    sSpec, codecs, compiled, enriched, sMetas, sCanonIds, forbiddenKeys, canonicalToWire
  )
  return compiled

# --- Surface defaults & unified rejection table -------------------------------

func surfaceDefaultEntries(surf: CompiledSurface): seq[OverlayEntry] =
  var entries = newSeqOfCap[OverlayEntry](surf.defaults.len)
  for (k, v) in surf.defaults:
    entries.add(OverlayEntry(key: k, val: knobVal(knobRaw(v))))
  return entries

proc openSurfaceSession[T](
    panel: CompiledPanel,
    surf: CompiledSurface,
    initState: T,
    invariant: KnobInvariant[T] = nil,
    validate = false,
    baseNotices: openArray[KnobNotice] = @[],
    diagCamelKeys = false,
): Result[KnobSession[T], string] =
  return initSurfaceSession(
    panel,
    initState,
    metas = surf.metas,
    invariant = invariant,
    validate = validate,
    baseNotices = baseNotices,
    surfaceDefaults = surfaceDefaultEntries(surf),
    baseRequiredMsgs = surf.requiredMsgs,
    baseForbiddenKeys = surf.forbiddenKeys,
    canonicalToWire = surf.canonicalToWire,
    jsonCamelKeys = (surf.jsonKeys == JsonKeyStyle.jksCamel),
    diagCamelKeys = diagCamelKeys,
  )

proc initSurfaceState*[T](
    panel: CompiledPanel,
    initVal: T,
    surf: CompiledSurface,
    invariant: KnobInvariant[T] = nil,
): Result[T, string] =
  ## Computes and proves stabilized surface defaults via Layer 1 `initSurfaceSession`.
  var sess = ?openSurfaceSession(
    panel,
    surf,
    initVal,
    invariant = invariant,
    validate = true,
    diagCamelKeys = surf.isCamelOnlyJson(),
  )
  let parentOf = panelGateParentMap(panel, surf.metas)
  for (dk, _) in surf.defaults:
    if isDisabledOptGroupChild(sess.state, dk):
      return err(
        "surface default on '" & dk & "' cannot be applied while its gate '" &
          parentOf.getOrDefault(dk) & "' is disabled"
      )
  for (k, v) in surf.defaults:
    let probe = ?probeLiveKnobVal(
      sess.state, initVal, k, knobVal(knobRaw(v)), false, KnobVal(), displayKey = k
    )
    if probe.found and probe.differs:
      return err(
        "surface '" & surf.name & "' default '" & k & "=" & probe.valStr &
          "' is contradicted by panel laws (resolved to '" & probe.curStr & "')"
      )
  return ok(sess.state)

proc syncSurfaceDefaults*[T](
    panel: static CompiledPanel,
    initVal: T,
    rawSurf: CompiledSurface,
    versionStr = "",
    invariant: KnobInvariant[T] = nil,
): CompiledSurface {.compileTime.} =
  ## Proves surface defaults via Layer 1 at CTFE and syncs displayed default strings.
  assertPanelMatchesState[T](panel)
  let st = initSurfaceState(panel, initVal, rawSurf, invariant = invariant).valueOr:
    raiseAssert(error)
  var synced = rawSurf
  if versionStr.len > 0 and synced.version.len == 0:
    synced.version = versionStr
  var stByName = initTable[string, KnobMeta]()
  for sm in schemaMetas(st):
    stByName[sm.name] = sm
  var surfDefSet = initHashSet[string]()
  for (dk, _) in rawSurf.defaults:
    surfDefSet.incl(dk)
  for i in 0 ..< synced.metas.len:
    let k = synced.metas[i].name
    let actual = readKnobStr(st, k)
    doAssert actual.isSome(),
      "surface '" & synced.name & "' knob '" & k & "' does not exist on state " & $T
    synced.metas[i].defaultValue = actual.get()
    if stByName.hasKey(k):
      let sm = stByName.getOrDefault(k)
      let seededIrrev = k in surfDefSet and sm.defaultSetIrrevocable
      synced.metas[i].defaultIrrevocable = sm.defaultIrrevocable or seededIrrev
      synced.metas[i].defaultActive = sm.defaultActive or seededIrrev
  return synced

func buildRejectedFlags(
    surf: CompiledSurface, allMetas: openArray[KnobMeta]
): tuple[flags: Table[string, string], abbrs: Table[string, string]] =
  ## Unified rejection table for both `removed` and `forbids` across CLI/env/TOML.
  var rejected = initTable[string, string]()
  var rejectedAbbrs = initTable[string, string]()
  for rem in surf.removed:
    let low = rem.key.toLowerAscii()
    let kebab = normalizeAliasKebab(rem.key)
    rejected[low] = rem.msg
    rejected[low.replace("_", "-")] = rem.msg
    rejected[kebab] = rem.msg
    rejected[kebab.replace("-", "")] = rem.msg
  for m in allMetas:
    if m.name notin surf.forbiddenKeys:
      continue
    let custom = surf.forbiddenMsgs.getOrDefault(m.name)
    let msg =
      if custom.len > 0:
        custom
      else:
        "option not allowed on " & surf.name & ": '$key'"
    rejected[m.name.toLowerAscii()] = msg
    rejected[m.name.toLowerAscii().replace("-", "")] = msg
    if m.alias.len > 0:
      rejected[m.alias.toLowerAscii()] = msg
      let normAlias = normalizeAliasKebab(m.alias)
      if normAlias.len > 0:
        rejected[normAlias] = msg
    if m.abbr.len > 0:
      rejectedAbbrs[m.abbr] = msg
  return (rejected, rejectedAbbrs)

func buildJsonRejected(
    surf: CompiledSurface, allMetas: openArray[KnobMeta]
): Table[string, tuple[canonical, msg: string, isRemoved: bool]] =
  var rejected = initTable[string, tuple[canonical, msg: string, isRemoved: bool]]()
  for rem in surf.removed:
    case surf.jsonKeys
    of JsonKeyStyle.jksFlexible:
      let low = rem.key.toLowerAscii()
      let kebab = normalizeAliasKebab(rem.key)
      let rec = (kebab, rem.msg, true)
      rejected[low] = rec
      rejected[low.replace("_", "-")] = rec
      rejected[kebab] = rec
      rejected[kebab.replace("-", "")] = rec
    of JsonKeyStyle.jksKebab, JsonKeyStyle.jksCamel:
      let exact = rem.key.strip()
      rejected[exact] = (exact, rem.msg, true)
  for m in allMetas:
    if m.name notin surf.forbiddenKeys:
      continue
    let custom = surf.forbiddenMsgs.getOrDefault(m.name)
    let msg =
      if custom.len > 0:
        custom
      else:
        "option not allowed on " & surf.name & ": '$key'"
    let rec = (m.name, msg, false)
    for jk in jsonWireKeys(surf.jsonKeys, m.name, m.alias):
      rejected[jk] = rec
  return rejected

func checkWireOverlayCollisions(
    overlays: openArray[KnobOverlay],
    reserved: openArray[tuple[rank: KnobRank, name: string]],
): Result[void, string] =
  for ov in overlays:
    if ov.name.len == 0:
      continue
    for res in reserved:
      if ov.rank == res.rank and ov.name == res.name:
        return err(
          "caller overlay (" & $ov.rank & ", '" & ov.name &
            "') collides with reserved wire overlay; use a distinct name or rank"
        )
  return ok()

# --- Wire -> Named Overlays & Surface Loaders (ALL via Layer 1 `resolver`) ----

proc initSurfaceSessionFromSpec*[T](
    panel: CompiledPanel,
    surf: CompiledSurface,
    initState: T,
    overlays: openArray[KnobOverlay] = [],
    validate = true,
    invariant: KnobInvariant[T] = nil,
): Result[KnobSession[T], string] =
  ## Initializes a live Layer 1 `KnobSession[T]` pre-configured with `surf`'s contract.
  var sess = ?openSurfaceSession(
    panel,
    surf,
    initState,
    invariant = invariant,
    validate = false,
    diagCamelKeys = surf.isCamelOnlyJson(),
  )
  if overlays.len > 0 or validate:
    ?panel.apply(sess, overlays, invariant = invariant, validate = validate)
  return ok(sess)

proc parseSurfaceCliOverlays*(
    panel: CompiledPanel,
    surf: CompiledSurface,
    args: openArray[string],
    readEnv = true,
    version = "",
    ignoreUnknownToml = false,
    extraOverlays: openArray[KnobOverlay] = [],
): Result[CliWireOutput, string] =
  let effVersion = if version.len > 0: version else: surf.version
  let effIgnoreToml = ignoreUnknownToml or surf.ignoreUnknownToml
  let precText = formatPrecedence(
    panel.precedence, surf.speaks, surf.envPrefixes, tomlFlag = surf.tomlVia
  )
  let (rejected, rejectedAbbrs) = buildRejectedFlags(surf, panel.allMetas)
  let wMetas = renameMetas(surf)
  let tomlCanon =
    if surf.tomlVia.len > 0:
      surf.wireToCanonical.getOrDefault(surf.tomlVia, surf.tomlVia)
    else:
      ""
  var wire = ?parseCliWireOverlays(
    wMetas,
    surf.prog,
    effVersion,
    surf.envPrefixes,
    args,
    readCli = WireCodec.wcCli in surf.speaks,
    readEnv = readEnv and (WireCodec.wcEnv in surf.speaks),
    supportToml = WireCodec.wcToml in surf.speaks,
    tomlFlag = surf.tomlVia,
    tomlCanonicalKey = tomlCanon,
    ignoreUnknownToml = effIgnoreToml,
    precedenceText = precText,
    precedence = panel.precedence,
    rejectedFlags = rejected,
    rejectedAbbrs = rejectedAbbrs,
    extraOverlays = extraOverlays,
  )
  if surf.wireToCanonical.len > 0 and wire.kind == KnobLoadKind.klLoaded:
    for i in 0 ..< wire.overlays.len:
      for j in 0 ..< wire.overlays[i].entries.len:
        let wk = wire.overlays[i].entries[j].key
        if surf.wireToCanonical.hasKey(wk):
          wire.overlays[i].entries[j].key = surf.wireToCanonical.getOrDefault(wk)
  return ok(wire)

proc loadSurfaceCli*[T](
    panel: CompiledPanel,
    surf: CompiledSurface,
    initState: T,
    args: openArray[string],
    readEnv = true,
    version = "",
    validate = true,
    ignoreUnknownToml = false,
    invariant: KnobInvariant[T] = nil,
    overlays: openArray[KnobOverlay] = [],
): Result[KnobLoad[T], string] =
  var reserved: seq[tuple[rank: KnobRank, name: string]]
  if WireCodec.wcCli in surf.speaks:
    reserved.add((krCli, "cli"))
  if WireCodec.wcEnv in surf.speaks:
    reserved.add((krEnv, "env"))
  if WireCodec.wcToml in surf.speaks:
    reserved.add((krToml, "toml"))
  ?checkWireOverlayCollisions(overlays, reserved)
  let wire = ?parseSurfaceCliOverlays(
    panel,
    surf,
    args,
    readEnv = readEnv,
    version = version,
    ignoreUnknownToml = ignoreUnknownToml,
    extraOverlays = overlays,
  )
  case wire.kind
  of KnobLoadKind.klHelp:
    return ok(KnobLoad[T](kind: KnobLoadKind.klHelp, text: wire.text))
  of KnobLoadKind.klVersion:
    return ok(KnobLoad[T](kind: KnobLoadKind.klVersion, text: wire.text))
  of KnobLoadKind.klLoaded:
    var sess = ?openSurfaceSession(
      panel,
      surf,
      initState,
      invariant = invariant,
      validate = false,
      baseNotices = wire.notices,
      diagCamelKeys = surf.isCamelOnlyJson(),
    )
    var allOverlays = newSeqOfCap[KnobOverlay](overlays.len + wire.overlays.len)
    allOverlays.add(overlays)
    allOverlays.add(wire.overlays)
    ?panel.apply(sess, allOverlays, invariant = invariant, validate = validate)
    return ok(KnobLoad[T](kind: KnobLoadKind.klLoaded, session: sess))

func buildJsonKeyLookup(surf: CompiledSurface): Table[string, string] =
  var lookup = initTable[string, string](max(16, surf.metas.len * 3))
  for m in surf.metas:
    let canon = m.name
    let renamed = surf.canonicalToWire.getOrDefault(canon, canon)
    for jk in jsonWireKeys(surf.jsonKeys, renamed, m.alias):
      if not lookup.hasKey(jk):
        lookup[jk] = canon
  return lookup

proc parseSurfaceJsonOverlay*(
    panel: CompiledPanel,
    surf: CompiledSurface,
    jsonStr: string,
    rank: KnobRank = krJson,
    name = "json",
): Result[KnobOverlay, string] =
  ## Parses a flat RFC 8259 JSON object into a named `KnobOverlay` (default `(krJson, "json")`).
  let entries = ?parseJsonFlatObject(jsonStr)
  let rejected = buildJsonRejected(surf, panel.allMetas)
  let surfLookup = buildJsonKeyLookup(surf)
  var
    seen = initTable[string, string]()
    jsonEntries: seq[OverlayEntry]
    unknownKeys: seq[string]
    unknownSeen = initHashSet[string]()
    firstValueErr = ""

  for entry in entries:
    let lookupKey =
      if surf.jsonKeys == JsonKeyStyle.jksFlexible:
        entry.key.toLowerAscii()
      else:
        entry.key
    if surfLookup.hasKey(lookupKey):
      let cKey = surfLookup.getOrDefault(lookupKey)
      if seen.hasKey(cKey):
        let shownOpt = surf.jsonDisplayWireName(cKey)
        return err(
          "config option '" & shownOpt & "' was set twice, via '" &
            sanitizeDiagKey(seen.getOrDefault(cKey)) & "' and '" &
            sanitizeDiagKey(entry.key) & "'"
        )
      seen[cKey] = entry.key
      if entry.kind == FlatJsonKind.fjkNull:
        continue
      if entry.kind == FlatJsonKind.fjkBadArray:
        if firstValueErr.len == 0:
          firstValueErr =
            "invalid value for '" & sanitizeDiagKey(entry.key) &
            "': expected flat array of scalars or leaf objects (no nested arrays or null)"
        continue
      jsonEntries.add(OverlayEntry(key: cKey, val: entry.val, source: entry.key))
      continue

    if rejected.hasKey(lookupKey):
      let (cKey, msg, isRemoved) = rejected.getOrDefault(lookupKey)
      if isRemoved:
        return err(msg.replace("$key", sanitizeDiagKey(entry.key)))
      if seen.hasKey(cKey):
        let shownOpt = surf.jsonDisplayWireName(cKey)
        return err(
          "config option '" & shownOpt & "' was set twice, via '" &
            sanitizeDiagKey(seen.getOrDefault(cKey)) & "' and '" &
            sanitizeDiagKey(entry.key) & "'"
        )
      seen[cKey] = entry.key
      if entry.kind == FlatJsonKind.fjkNull:
        continue
      return err(msg.replace("$key", sanitizeDiagKey(entry.key)))
    if entry.key notin unknownSeen:
      unknownSeen.incl(entry.key)
      unknownKeys.add(entry.key)

  if unknownKeys.len > 0:
    return err(sortedUnknownKeysError(unknownKeys, "unknown config fields"))
  if firstValueErr.len > 0:
    return err(firstValueErr)
  return ok(KnobOverlay(rank: rank, name: name, entries: jsonEntries))

proc parseSurfaceJson*[T](
    panel: CompiledPanel,
    surf: CompiledSurface,
    initState: T,
    jsonStr: string,
    validate = true,
    invariant: KnobInvariant[T] = nil,
    overlays: openArray[KnobOverlay] = [],
): Result[KnobSession[T], string] =
  ## Parses a flat RFC 8259 JSON object directly into a live Layer 1 `KnobSession[T]`.
  ?checkWireOverlayCollisions(overlays, [(krJson, "json")])
  let ov = ?parseSurfaceJsonOverlay(panel, surf, jsonStr)
  var sess = ?openSurfaceSession(
    panel,
    surf,
    initState,
    invariant = invariant,
    validate = false,
    diagCamelKeys = (surf.jsonKeys == JsonKeyStyle.jksCamel),
  )
  var allOverlays =
    newSeqOfCap[KnobOverlay](overlays.len + (if ov.entries.len > 0: 1 else: 0))
  allOverlays.add(overlays)
  if ov.entries.len > 0:
    allOverlays.add(ov)
  ?panel.apply(sess, allOverlays, invariant = invariant, validate = validate)
  return ok(sess)

{.pop.}
