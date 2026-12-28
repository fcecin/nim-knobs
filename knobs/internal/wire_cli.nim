## Layer 2 pure POSIX CLI parser, OS environment reader, help formatter, and wire->overlay builder.

{.push raises: [].}

import std/[algorithm, os, sets, strutils, tables]

import results

import ./[parsers, types, wire_json, wire_toml]

type
  WireCodec* {.pure.} = enum
    wcCli = "cli"
    wcEnv = "env"
    wcToml = "toml"
    wcJson = "json"

  KnobLoadKind* {.pure.} = enum
    klLoaded
    klHelp
    klVersion

  FlagSets* = object
    knownFlags*, boolFlags*, repeatableFlags*: HashSet[string]
    aliasToFlag*, explicitAliases*, abbrToFlag*: Table[string, string]

  CliWireOutput* = object
    kind*: KnobLoadKind
    text*: string
    overlays*: seq[KnobOverlay]
    notices*: seq[KnobNotice]

const
  krCli* = KnobRank("cli")
  krEnv* = KnobRank("env")
  krToml* = KnobRank("toml")
  krJson* = KnobRank("json")

func normalizeEnvPrefix*(prefix: string): string =
  return
    prefix.strip().toUpperAscii().multiReplace(("-", "_"), (" ", "_")).strip(
      leading = false, trailing = true, chars = {'_'}
    ) & "_"

func isValidEnvPrefix*(prefix: string): bool =
  ## True when `normalizeEnvPrefix(prefix)` is a valid non-empty POSIX env prefix.
  let norm = normalizeEnvPrefix(prefix)
  if norm.len <= 1 or norm[0] in {'0' .. '9'}:
    return false
  var hasAlnum = false
  for ch in norm[0 .. ^2]:
    if ch in {'A' .. 'Z', '0' .. '9'}:
      hasAlnum = true
    elif ch != '_':
      return false
  return hasAlnum

const MaxUnknownKeysShown = 20

func sortedUnknownKeysError*(keys: openArray[string], prefix: string): string =
  var sortedKeys = newSeqOfCap[string](keys.len)
  for k in keys:
    sortedKeys.add(sanitizeDiagKey(k))
  sortedKeys.sort()
  if sortedKeys.len > MaxUnknownKeysShown:
    let hidden = sortedKeys.len - MaxUnknownKeysShown
    return
      prefix & ": " & sortedKeys[0 ..< MaxUnknownKeysShown].join(", ") & " (+" & $hidden &
      " more)"
  return prefix & ": " & sortedKeys.join(", ")

func buildFlagSets*(metas: openArray[KnobMeta]): FlagSets =
  var sets = FlagSets(
    knownFlags: initHashSet[string](),
    boolFlags: initHashSet[string](),
    repeatableFlags: initHashSet[string](),
    aliasToFlag: initTable[string, string](),
    explicitAliases: initTable[string, string](),
    abbrToFlag: initTable[string, string](),
  )
  for m in metas:
    sets.knownFlags.incl(m.name)
    if m.isBool:
      sets.boolFlags.incl(m.name)
    if m.isRepeatable:
      sets.repeatableFlags.incl(m.name)
    if m.abbr.len > 0:
      sets.abbrToFlag[m.abbr] = m.name
  for m in metas:
    if m.alias.len > 0:
      let lowAlias = m.alias.toLowerAscii()
      if lowAlias != m.name and lowAlias notin sets.knownFlags:
        sets.aliasToFlag[lowAlias] = m.name
      let aKebab = normalizeAliasKebab(m.alias)
      if aKebab.len > 0 and aKebab != m.name and aKebab notin sets.knownFlags:
        sets.explicitAliases[aKebab] = m.name
        if not sets.aliasToFlag.hasKey(aKebab):
          sets.aliasToFlag[aKebab] = m.name
  return sets

func formatSchemaHelp*(header, footer: string, metas: openArray[KnobMeta]): string =
  var lines = @[header, ""]
  lines.add("Boolean flags take true when bare; pass --<flag>=false to disable.")
  lines.add("")
  lines.add("Options:")
  for m in metas:
    if m.hidden:
      continue
    let label =
      if m.abbr.len > 0:
        "-" & m.abbr & ", --" & m.name
      else:
        "--" & m.name
    let pad =
      if label.len < 32:
        repeat(' ', 32 - label.len)
      else:
        " "
    var line = "  " & label & pad & "  " & m.desc
    var tags: seq[string]
    if m.required:
      tags.add("required")
    for imp in m.implies:
      tags.add("implies --" & imp)
    for req in m.requires:
      tags.add("requires --" & req)
    for c in m.conflicts:
      tags.add("conflicts with --" & c)
    if m.parent.len > 0 and m.parent notin m.requires:
      tags.add("requires --" & m.parent)
    if m.isRepeatable:
      tags.add("repeatable")
    if tags.len > 0:
      line.add(" (" & tags.join(", ") & ")")
    if m.defaultValue.len > 0 and m.defaultValue != "[]":
      line.add(" [default: " & m.defaultValue & "]")
    lines.add(line)
  if footer.len > 0:
    lines.add("")
    lines.add(footer)
  return lines.join("\n")

func formatPrecedence*(
    precedence: openArray[KnobRank],
    codecs: set[WireCodec],
    envPrefixes: openArray[string],
    tomlFlag = "config-file",
): string =
  var parts: seq[string]
  var sawDefault = false
  for rank in precedence:
    case string(rank)
    of "cli":
      if WireCodec.wcCli in codecs:
        parts.add("CLI flags")
    of "env":
      if WireCodec.wcEnv in codecs:
        for i in countdown(envPrefixes.len - 1, 0):
          parts.add(normalizeEnvPrefix(envPrefixes[i]) & "* env vars")
    of "toml":
      if WireCodec.wcToml in codecs:
        parts.add("--" & tomlFlag & " TOML")
    of "json":
      if WireCodec.wcJson in codecs and WireCodec.wcCli notin codecs:
        parts.add("JSON")
    of "default":
      parts.add("defaults")
      sawDefault = true
    else:
      parts.add($rank)
  if not sawDefault:
    parts.add("defaults")
  return parts.join(" > ")

func safeOptionPrefix*(arg: string): string =
  ## Strips `=value` / `:value` before echoing an unknown CLI option.
  for idx, ch in arg:
    if ch in {'=', ':'}:
      return arg[0 ..< idx]
  return arg

func recordCliVal(
    values: var Table[string, SourcedVal], key, val: string, sets: FlagSets
) =
  let src = "--" & key
  if key in sets.repeatableFlags and values.hasKey(key):
    values.mgetOrPut(key, SourcedVal()).val.items.add(knobRaw(val))
  else:
    let cv =
      if key in sets.repeatableFlags:
        knobSeq(@[knobRaw(val)])
      else:
        knobVal(knobRaw(val))
    values[key] = SourcedVal(source: src, rank: krCli, val: cv)

func parseCliArgs*(
    args: openArray[string],
    sets: FlagSets,
    allowVersion: bool,
    rejectedFlags: Table[string, string] = initTable[string, string](),
    rejectedAbbrs: Table[string, string] = initTable[string, string](),
): Result[tuple[kind: KnobLoadKind, values: Table[string, SourcedVal]], string] =
  var values: Table[string, SourcedVal]
  var i = 0
  while i < args.len:
    let arg = args[i]
    if arg in ["-h", "--help"]:
      return ok((KnobLoadKind.klHelp, values))
    if allowVersion and arg in ["-v", "--version"]:
      return ok((KnobLoadKind.klVersion, values))
    if not arg.startsWith("-") or arg in ["-", "--"]:
      return err(
        if arg.startsWith("-"):
          "unknown or unexpected option: " & safeOptionPrefix(arg)
        else:
          "unexpected positional argument"
      )
    let isLong = arg.startsWith("--")
    let body =
      if isLong:
        arg[2 .. ^1]
      else:
        arg[1 .. ^1]
    var sepIdx = -1
    for idx, ch in body:
      if ch in {'=', ':'}:
        sepIdx = idx
        break
    let rawKey =
      if sepIdx >= 0:
        body[0 ..< sepIdx]
      else:
        body
    let key =
      if isLong:
        let lk = rawKey.toLowerAscii()
        if lk in sets.knownFlags:
          lk
        elif sets.aliasToFlag.hasKey(lk):
          sets.aliasToFlag.getOrDefault(lk)
        elif rejectedFlags.hasKey(lk):
          return err(rejectedFlags.getOrDefault(lk).replace("$key", rawKey))
        elif lk.startsWith("no-") and lk[3 .. ^1] in sets.boolFlags:
          return err("unknown option: --" & lk & " (use --" & lk[3 .. ^1] & "=false)")
        else:
          return err("unknown option: --" & safeOptionPrefix(lk))
      else:
        if sets.abbrToFlag.hasKey(rawKey):
          sets.abbrToFlag.getOrDefault(rawKey)
        elif rejectedAbbrs.hasKey(rawKey):
          return err(rejectedAbbrs.getOrDefault(rawKey).replace("$key", rawKey))
        elif rawKey.len > 1 and sets.abbrToFlag.hasKey(rawKey[0 .. 0]):
          return err(
            "unknown or unexpected option: -" & rawKey[0] &
              " (pass values with space or '=')"
          )
        elif rawKey.len > 1:
          return err("unknown or unexpected option: -" & rawKey[0] & "...")
        else:
          return err("unknown or unexpected option: -" & safeOptionPrefix(rawKey))
    if sepIdx >= 0:
      values.recordCliVal(key, body[sepIdx + 1 .. ^1], sets)
      i.inc()
    elif key in sets.boolFlags:
      if i + 1 < args.len and not args[i + 1].startsWith("-"):
        let boolRes = parseBoolValue(args[i + 1])
        if boolRes.isErr():
          return err("invalid boolean value for --" & key & ": " & boolRes.error())
        values.recordCliVal(key, args[i + 1], sets)
        i.inc(2)
      else:
        values.recordCliVal(key, "true", sets)
        i.inc()
    else:
      let isNegNum =
        i + 1 < args.len and args[i + 1].len >= 2 and args[i + 1][0] == '-' and (
          args[i + 1][1] in {'0' .. '9'} or (
            args[i + 1].len >= 3 and args[i + 1][1] == '.' and
            args[i + 1][2] in {'0' .. '9'}
          )
        )
      let nextIsFlag =
        i + 1 < args.len and (
          args[i + 1].startsWith("--") or
          (args[i + 1].len >= 2 and args[i + 1][0] == '-' and not isNegNum)
        )
      if i + 1 >= args.len or nextIsFlag:
        return err("option requires a value: --" & key)
      values.recordCliVal(key, args[i + 1], sets)
      i.inc(2)
  return ok((KnobLoadKind.klLoaded, values))

func firstWhitespaceToken(s: string): string =
  var stop = 0
  while stop < s.len and s[stop] notin {' ', '\t', '\r', '\n'}:
    stop.inc()
  return s[0 ..< stop]

func looksLikeIpv6BracketToken(tok: string): bool =
  let closeIdx = tok.find(']')
  if closeIdx <= 2:
    return false
  if closeIdx + 1 < tok.len and tok[closeIdx + 1] != ':':
    return false
  let inner = tok[1 ..< closeIdx]
  let pctIdx = inner.find('%')
  let addrPart =
    if pctIdx >= 0:
      inner[0 ..< pctIdx]
    else:
      inner
  if pctIdx >= 0:
    let zone = inner[pctIdx + 1 .. ^1]
    if zone.len == 0:
      return false
    for ch in zone:
      if ch in {'"', ',', '{', '}', '[', ']', ' ', '\t'}:
        return false
  var colons = 0
  for ch in addrPart:
    if ch == ':':
      colons.inc()
    elif ch notin {'0' .. '9', 'a' .. 'f', 'A' .. 'F', '.'}:
      return false
  return colons >= 2

proc parseEnvSeq*(raw: string): Result[KnobVal, string] =
  ## Parses RFC 8259 JSON arrays (`[...]`) or whitespace-separated scalar lists.
  let trimmed = raw.strip()
  if trimmed.len == 0:
    return ok(knobSeq(@[]))
  if trimmed.len > MaxJsonBytes:
    return err("environment list exceeds maximum size limit")
  if trimmed[0] == '[':
    let firstTok = firstWhitespaceToken(trimmed)
    if not looksLikeIpv6BracketToken(firstTok):
      let parsed =
        parseJsonScalarArray(trimmed, "invalid JSON array in environment variable")
      if parsed.isErr():
        return err("invalid JSON array in environment variable")
      return parsed
  var res: seq[KnobScalar]
  for tok in trimmed.splitWhitespace():
    res.add(knobRaw(tok))
  return ok(knobSeq(res))

proc readEnvVars*(
    prefix: string,
    sets: FlagSets,
    extraKnownEnvKeys: HashSet[string] = initHashSet[string](),
    rejectedFlags: Table[string, string] = initTable[string, string](),
    claimedEnvKeys: HashSet[string] = initHashSet[string](),
): Result[tuple[values: Table[string, SourcedVal], unknownEnv: seq[string]], string] =
  let envPrefix = normalizeEnvPrefix(prefix)
  var values: Table[string, SourcedVal]
  var knownEnvKeys = extraKnownEnvKeys
  for flag in sets.knownFlags:
    let envKey = envPrefix & flag.toUpperAscii().replace("-", "_")
    knownEnvKeys.incl(envKey)
    if envKey in claimedEnvKeys or not existsEnv(envKey):
      continue
    let envVal = getEnv(envKey)
    let val =
      if flag in sets.repeatableFlags:
        parseEnvSeq(envVal).valueOr:
          return err("invalid environment variable " & envKey & ": " & error)
      else:
        knobVal(knobRaw(envVal))
    values[flag] = SourcedVal(source: envKey, rank: krEnv, val: val)

  for aliasKebab, canonical in sets.explicitAliases.pairs():
    let aliasEnvKey = envPrefix & aliasKebab.toUpperAscii().replace("-", "_")
    knownEnvKeys.incl(aliasEnvKey)
    if values.hasKey(canonical) or aliasEnvKey in claimedEnvKeys or
        not existsEnv(aliasEnvKey):
      continue
    let envVal = getEnv(aliasEnvKey)
    let val =
      if canonical in sets.repeatableFlags:
        parseEnvSeq(envVal).valueOr:
          return err("invalid environment variable " & aliasEnvKey & ": " & error)
      else:
        knobVal(knobRaw(envVal))
    values[canonical] = SourcedVal(source: aliasEnvKey, rank: krEnv, val: val)

  var unknownEnv: seq[string]
  try:
    for rawKey, _ in envPairs():
      let nk =
        when defined(windows):
          rawKey.toUpperAscii()
        else:
          rawKey
      if not nk.startsWith(envPrefix) or nk in knownEnvKeys or nk in claimedEnvKeys:
        continue
      let tailKebab = nk[envPrefix.len .. ^1].toLowerAscii().replace("_", "-")
      if rejectedFlags.hasKey(tailKebab):
        return err(rejectedFlags.getOrDefault(tailKebab).replace("$key", rawKey))
      unknownEnv.add(rawKey)
  except OSError as e:
    return err("failed to read environment variables: " & e.msg)
  unknownEnv.sort()
  return ok((values, unknownEnv))

func buildHelpText*(
    metas: openArray[KnobMeta],
    progName, version: string,
    envPrefixes: openArray[string],
    supportToml = false,
    tomlFlag = "config-file",
    precedenceText = "",
): string =
  let precLine =
    if precedenceText.len > 0:
      precedenceText
    else:
      var chain = @["CLI flags"]
      for i in countdown(envPrefixes.len - 1, 0):
        chain.add(normalizeEnvPrefix(envPrefixes[i]) & "* env vars")
      if supportToml:
        chain.add("--" & tomlFlag & " TOML")
      chain.add("defaults")
      chain.join(" > ")
  var header =
    "Usage: " & progName & " [OPTIONS]\n\nPrecedence: " & precLine & ".\nFlags:\n" &
    "  -h, --help                        Show this help message and exit."
  if version.len > 0:
    header.add(
      "\n  -v, --version                     Show version information and exit."
    )
  let footer =
    if envPrefixes.len > 0:
      "Environment variables use " & normalizeEnvPrefix(envPrefixes[^1]) &
        "<OPTION_UPPER_SNAKE> (repeatable options accept JSON arrays or whitespace-separated values)."
    else:
      ""
  return formatSchemaHelp(header, footer, metas)

proc collectEnvLayers(
    envPrefixes: openArray[string], sets: FlagSets, rejectedFlags: Table[string, string]
): Result[
    tuple[layers: seq[Table[string, SourcedVal]], notices: seq[KnobNotice]], string
] =
  var layers = newSeq[Table[string, SourcedVal]](envPrefixes.len)
  var allEnvKeys = initHashSet[string]()
  for pfx in envPrefixes:
    let normPfx = normalizeEnvPrefix(pfx)
    for flag in sets.knownFlags:
      allEnvKeys.incl(normPfx & flag.toUpperAscii().replace("-", "_"))
    for aliasKebab in sets.explicitAliases.keys():
      allEnvKeys.incl(normPfx & aliasKebab.toUpperAscii().replace("-", "_"))

  var claimed, seenUnknown = initHashSet[string]()
  var unknownEnv: seq[string]
  for i in countdown(envPrefixes.len - 1, 0):
    let envRes = ?readEnvVars(
      envPrefixes[i],
      sets,
      extraKnownEnvKeys = allEnvKeys,
      rejectedFlags = rejectedFlags,
      claimedEnvKeys = claimed,
    )
    layers[i] = envRes.values
    for _, sv in envRes.values.pairs():
      claimed.incl(sv.source)
    for unk in envRes.unknownEnv:
      if unk notin seenUnknown:
        seenUnknown.incl(unk)
        unknownEnv.add(unk)
  unknownEnv.sort()
  var notices = newSeqOfCap[KnobNotice](unknownEnv.len)
  for envKey in unknownEnv:
    notices.add(
      KnobNotice(
        kind: KnobNoticeKind.nkUnknownKey,
        key: envKey,
        reason: "unknown environment variable ignored",
        detail: envKey,
        rank: krEnv,
      )
    )
  return ok((layers, notices))

proc resolveAndLoadToml(
    order: openArray[KnobRank],
    metas: openArray[KnobMeta],
    sets: FlagSets,
    rawCliVals: Table[string, SourcedVal],
    envLayers: openArray[Table[string, SourcedVal]],
    extraOverlays: openArray[KnobOverlay],
    tomlFlag: string,
    tomlCanonKey: string,
    ignoreUnknownToml: bool,
    rejectedFlags: Table[string, string],
): Result[Table[string, SourcedVal], string] =
  let effCanon = if tomlCanonKey.len > 0: tomlCanonKey else: tomlFlag
  let effectiveExtra = collapseNamedOverlays([], extraOverlays)
  var hasFile, clearedBySource = false
  var filePath = ""
  for rank in order:
    var foundAtRank = false
    var rankHasPath = false
    var rankPath = ""
    # Within the same rank, `loadSurfaceCli` applies `extraOverlays` before wire overlays.
    for ov in effectiveExtra:
      if ov.rank != rank:
        continue
      for entry in ov.entries:
        if entry.key == effCanon:
          if entry.val.isSeq or entry.val.items.len != 1 or
              entry.val.items[0].kind notin
              {KnobScalarKind.ksRaw, KnobScalarKind.ksString}:
            continue
          foundAtRank = true
          if entry.val.items[0].raw.strip().len > 0:
            rankHasPath = true
            rankPath = entry.val.items[0].raw
          else:
            rankHasPath = false
            rankPath = ""
    case string(rank)
    of "cli":
      if rawCliVals.hasKey(tomlFlag):
        foundAtRank = true
        rankHasPath = true
        let v = rawCliVals.getOrDefault(tomlFlag).val
        rankPath =
          if v.items.len > 0:
            v.items[^1].raw
          else:
            ""
    of "env":
      for i in countdown(envLayers.len - 1, 0):
        if envLayers[i].hasKey(tomlFlag):
          foundAtRank = true
          let v = envLayers[i].getOrDefault(tomlFlag).val
          if v.items.len > 0 and v.items[^1].raw.strip().len > 0:
            rankHasPath = true
            rankPath = v.items[^1].raw
          else:
            rankHasPath = false
            rankPath = ""
          break
    else:
      discard
    if foundAtRank:
      if rankHasPath:
        hasFile = true
        filePath = rankPath
      else:
        clearedBySource = true
      break
  if not hasFile and not clearedBySource:
    for m in metas:
      if m.name == tomlFlag and m.defaultValue.strip().len > 0:
        hasFile = true
        filePath = m.defaultValue
        break
  if not hasFile:
    return ok(initTable[string, SourcedVal]())
  if filePath.strip().len == 0:
    return err(tomlFlag & " path must not be empty")
  return readTomlFileValues(
    filePath,
    sets.knownFlags,
    sets.repeatableFlags,
    sets.aliasToFlag,
    ignoreUnknown = ignoreUnknownToml,
    tomlFlag = tomlFlag,
    rejectedFlags = rejectedFlags,
    tomlRank = krToml,
  )

func toNamedOverlay(
    rank: KnobRank, name: string, vals: Table[string, SourcedVal]
): KnobOverlay =
  var entries = newSeqOfCap[OverlayEntry](vals.len)
  for k, sv in vals.pairs():
    entries.add(OverlayEntry(key: k, val: sv.val, source: sv.source))
  return KnobOverlay(rank: rank, name: name, entries: entries)

proc parseCliWireOverlays*(
    metas: openArray[KnobMeta],
    progName, version: string,
    envPrefixes: openArray[string],
    args: openArray[string] = commandLineParams(),
    readCli = true,
    readEnv = true,
    supportToml = false,
    tomlFlag = "config-file",
    tomlCanonicalKey = "",
    ignoreUnknownToml = false,
    precedenceText = "",
    precedence: openArray[KnobRank] = @[],
    rejectedFlags: Table[string, string] = initTable[string, string](),
    rejectedAbbrs: Table[string, string] = initTable[string, string](),
    extraOverlays: openArray[KnobOverlay] = [],
): Result[CliWireOutput, string] =
  ## Parses CLI, OS env, and optional TOML into named `KnobOverlay`s (`cli`, `env`, `toml`).
  let sets = buildFlagSets(metas)
  var rawCliVals: Table[string, SourcedVal]
  if readCli:
    let rawCli = ?parseCliArgs(
      args,
      sets,
      allowVersion = version.len > 0,
      rejectedFlags = rejectedFlags,
      rejectedAbbrs = rejectedAbbrs,
    )
    case rawCli.kind
    of KnobLoadKind.klHelp:
      return ok(
        CliWireOutput(
          kind: KnobLoadKind.klHelp,
          text: buildHelpText(
            metas, progName, version, envPrefixes, supportToml, tomlFlag, precedenceText
          ),
        )
      )
    of KnobLoadKind.klVersion:
      return ok(CliWireOutput(kind: KnobLoadKind.klVersion, text: version))
    of KnobLoadKind.klLoaded:
      rawCliVals = rawCli.values

  let order =
    if precedence.len > 0:
      @precedence
    else:
      @[krCli, krEnv, krToml, krDefault]
  var envLayers: seq[Table[string, SourcedVal]]
  var notices: seq[KnobNotice]
  if readEnv and krEnv in order:
    (envLayers, notices) = ?collectEnvLayers(envPrefixes, sets, rejectedFlags)

  let tomlVals =
    if supportToml and krToml in order:
      ?resolveAndLoadToml(
        order, metas, sets, rawCliVals, envLayers, extraOverlays, tomlFlag,
        tomlCanonicalKey, ignoreUnknownToml, rejectedFlags,
      )
    else:
      initTable[string, SourcedVal]()

  var envMerged: Table[string, SourcedVal]
  for layer in envLayers:
    for k, sv in layer.pairs():
      envMerged[k] = sv

  var overlays: seq[KnobOverlay]
  for i in countdown(order.len - 1, 0):
    case string(order[i])
    of "toml":
      if tomlVals.len > 0:
        overlays.add(toNamedOverlay(krToml, "toml", tomlVals))
    of "env":
      if envMerged.len > 0:
        overlays.add(toNamedOverlay(krEnv, "env", envMerged))
    of "cli":
      if rawCliVals.len > 0:
        overlays.add(toNamedOverlay(krCli, "cli", rawCliVals))
    else:
      discard
  return
    ok(CliWireOutput(kind: KnobLoadKind.klLoaded, overlays: overlays, notices: notices))

{.pop.}
