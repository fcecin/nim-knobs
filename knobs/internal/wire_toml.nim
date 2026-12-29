## Pure-Nim strict flat TOML 1.0 reader, standalone loaders, and redacted serializer.
## Zero external TOML dependency.

{.push raises: [].}

import std/[os, sets, strutils, tables, unicode]

import results

import ./[parsers, prover, reflect, resolver, types, wire_json]

const
  MaxTomlBytes* = 16 * 1024 * 1024
  MaxTomlEntries* = 100_000
  MaxTomlArrayItems* = 100_000
  MaxTomlTotalItems* = 100_000

type TomlCursor = object
  src: string
  pos: int
  line: int

func atEnd(c: TomlCursor): bool {.inline.} =
  return c.pos >= c.src.len

func peek(c: TomlCursor, offset = 0): char {.inline.} =
  return
    if c.pos + offset < c.src.len:
      c.src[c.pos + offset]
    else:
      '\0'

proc skipSpaces(c: var TomlCursor) =
  while not c.atEnd() and c.src[c.pos] in {' ', '\t'}:
    c.pos.inc()

proc skipTomlComment(c: var TomlCursor): Result[void, string] =
  c.pos.inc()
  while not c.atEnd() and c.src[c.pos] != '\n':
    let ch = c.src[c.pos]
    if ch == '\r':
      if c.peek(1) != '\n':
        return err("bare carriage return in comment at line " & $c.line)
      break
    if (ord(ch) < 0x20 and ch != '\t') or ord(ch) == 0x7F:
      return err("control character in comment at line " & $c.line)
    c.pos.inc()
  return ok()

proc skipWsAndComments(c: var TomlCursor): Result[void, string] =
  while not c.atEnd():
    case c.src[c.pos]
    of ' ', '\t':
      c.pos.inc()
    of '\r':
      if c.peek(1) != '\n':
        return err("bare carriage return is not valid TOML at line " & $c.line)
      c.pos.inc(2)
      c.line.inc()
    of '\n':
      c.pos.inc()
      c.line.inc()
    of '#':
      ?c.skipTomlComment()
    else:
      break
  return ok()

proc skipToEol(c: var TomlCursor): Result[void, string] =
  c.skipSpaces()
  if not c.atEnd() and c.src[c.pos] == '#':
    ?c.skipTomlComment()
  if c.atEnd():
    return ok()
  if c.src[c.pos] == '\r':
    if c.peek(1) != '\n':
      return err("bare carriage return at line " & $c.line)
    c.pos.inc(2)
    c.line.inc()
    return ok()
  if c.src[c.pos] == '\n':
    c.pos.inc()
    c.line.inc()
    return ok()
  return err("expected newline after TOML value at line " & $c.line)

func parseHexDigits(s: string): Result[uint32, string] =
  var acc = 0'u32
  for ch in s:
    let d =
      case ch
      of '0' .. '9':
        uint32(ord(ch) - ord('0'))
      of 'a' .. 'f':
        uint32(ord(ch) - ord('a') + 10)
      of 'A' .. 'F':
        uint32(ord(ch) - ord('A') + 10)
      else:
        return err("invalid hex escape digit")
    acc = (acc shl 4) or d
  if acc > 0x10FFFF'u32 or (acc >= 0xD800'u32 and acc <= 0xDFFF'u32):
    return err("invalid Unicode scalar value in TOML escape")
  return ok(acc)

proc parseBasicString(c: var TomlCursor, multiline: bool): Result[string, string] =
  if multiline:
    c.pos.inc(3)
    if c.peek() == '\r' and c.peek(1) == '\n':
      c.pos.inc(2)
      c.line.inc()
    elif c.peek() == '\n':
      c.pos.inc()
      c.line.inc()
  else:
    c.pos.inc()

  var res = newStringOfCap(32)
  while not c.atEnd():
    let ch = c.src[c.pos]
    if multiline and ch == '"' and c.peek(1) == '"' and c.peek(2) == '"':
      var qCount = 0
      while c.peek(qCount) == '"':
        qCount.inc()
      if qCount > 5:
        return err("too many consecutive quotes in multiline string at line " & $c.line)
      for _ in 0 ..< qCount - 3:
        res.add('"')
      c.pos.inc(qCount)
      return ok(res)
    if not multiline and ch == '"':
      c.pos.inc()
      return ok(res)
    if ch == '\n':
      if not multiline:
        return err("unterminated string at line " & $c.line)
      res.add('\n')
      c.pos.inc()
      c.line.inc()
      continue
    if ch == '\r':
      if not multiline:
        return err("unterminated string at line " & $c.line)
      c.pos.inc()
      if c.peek() == '\n':
        res.add('\n')
        c.pos.inc()
        c.line.inc()
      else:
        return err("bare carriage return in string at line " & $c.line)
      continue
    if ch == '\\':
      c.pos.inc()
      if c.atEnd():
        return err("unterminated escape at line " & $c.line)
      let esc = c.src[c.pos]
      c.pos.inc()
      case esc
      of 'b':
        res.add('\b')
      of 't':
        res.add('\t')
      of 'n':
        res.add('\n')
      of 'f':
        res.add('\f')
      of 'r':
        res.add('\r')
      of '"':
        res.add('"')
      of '\\':
        res.add('\\')
      of 'u', 'U':
        let n = if esc == 'u': 4 else: 8
        if c.pos + n > c.src.len:
          return err("truncated unicode escape at line " & $c.line)
        let cp = ?parseHexDigits(c.src[c.pos ..< c.pos + n])
        c.pos.inc(n)
        res.add($Rune(cp))
      of ' ', '\t', '\r', '\n':
        if not multiline:
          return err("line-ending backslash only allowed in multiline strings")
        var sawNewline = false
        if esc == '\n':
          sawNewline = true
          c.line.inc()
        elif esc == '\r':
          if c.peek() != '\n':
            return err("bare carriage return after backslash at line " & $c.line)
          c.pos.inc()
          sawNewline = true
          c.line.inc()
        while not c.atEnd() and c.src[c.pos] in {' ', '\t', '\r', '\n'}:
          let ws = c.src[c.pos]
          if ws == '\n':
            sawNewline = true
            c.line.inc()
            c.pos.inc()
          elif ws == '\r':
            if c.peek(1) != '\n':
              return err("bare carriage return after backslash at line " & $c.line)
            sawNewline = true
            c.line.inc()
            c.pos.inc(2)
          else:
            c.pos.inc()
        if not sawNewline:
          return err("line-ending backslash requires a newline at line " & $c.line)
      else:
        return err("invalid escape sequence in string at line " & $c.line)
    elif (ord(ch) < 0x20 and ch != '\t') or ord(ch) == 0x7F:
      return err("unescaped control character in string at line " & $c.line)
    else:
      res.add(ch)
      c.pos.inc()
  return err("unterminated string at line " & $c.line)

proc parseLiteralString(c: var TomlCursor, multiline: bool): Result[string, string] =
  if multiline:
    c.pos.inc(3)
    if c.peek() == '\r' and c.peek(1) == '\n':
      c.pos.inc(2)
      c.line.inc()
    elif c.peek() == '\n':
      c.pos.inc()
      c.line.inc()
  else:
    c.pos.inc()
  var res = newStringOfCap(32)
  while not c.atEnd():
    let ch = c.src[c.pos]
    if multiline and ch == '\'' and c.peek(1) == '\'' and c.peek(2) == '\'':
      var qCount = 0
      while c.peek(qCount) == '\'':
        qCount.inc()
      if qCount > 5:
        return err("too many consecutive quotes in literal string at line " & $c.line)
      for _ in 0 ..< qCount - 3:
        res.add('\'')
      c.pos.inc(qCount)
      return ok(res)
    if not multiline and ch == '\'':
      c.pos.inc()
      return ok(res)
    if ch == '\n':
      if not multiline:
        return err("unterminated literal string at line " & $c.line)
      res.add('\n')
      c.pos.inc()
      c.line.inc()
    elif ch == '\r':
      if not multiline:
        return err("unterminated literal string at line " & $c.line)
      c.pos.inc()
      if c.peek() == '\n':
        res.add('\n')
        c.pos.inc()
        c.line.inc()
      else:
        return err("bare carriage return in literal string at line " & $c.line)
    elif (ord(ch) < 0x20 and ch != '\t') or ord(ch) == 0x7F:
      return err("control character in literal string at line " & $c.line)
    else:
      res.add(ch)
      c.pos.inc()
  return err("unterminated literal string at line " & $c.line)

func stripTomlUnderscores(raw: string, allowed: set[char]): Result[string, string] =
  if raw.len == 0 or raw[0] == '_' or raw[^1] == '_':
    return err("invalid underscore in integer literal")
  var res = newStringOfCap(raw.len)
  var prevUnderscore = false
  for ch in raw:
    if ch == '_':
      if prevUnderscore:
        return err("consecutive underscores in integer literal")
      prevUnderscore = true
    elif ch in allowed:
      res.add(ch)
      prevUnderscore = false
    else:
      return err("invalid character in integer literal")
  return ok(res)

proc parseTomlNumberOrBool(c: var TomlCursor): Result[KnobScalar, string] =
  let start = c.pos
  while not c.atEnd() and c.src[c.pos] notin {' ', '\t', '\r', '\n', ',', ']', '#'}:
    c.pos.inc()
  let tok = c.src[start ..< c.pos]
  if tok == "true":
    return ok(knobBool(true))
  if tok == "false":
    return ok(knobBool(false))
  if tok.len == 0:
    return err("missing TOML value")
  if tok in ["inf", "+inf", "-inf", "nan", "+nan", "-nan"]:
    return err("non-finite TOML floats are not supported")

  var body = tok
  var isNeg = false
  if body[0] in {'+', '-'}:
    isNeg = body[0] == '-'
    body = body[1 .. ^1]
  if body.len == 0:
    return
      err("invalid TOML value (expected number or boolean; strings must be quoted)")

  if body.len >= 2 and body[0] == '0' and body[1] in {'x', 'o', 'b'}:
    if tok[0] in {'+', '-'}:
      return err("signed non-decimal integer is not valid TOML")
    let (radix, allowed) =
      case body[1]
      of 'x':
        (16'u64, {'0' .. '9', 'a' .. 'f', 'A' .. 'F'})
      of 'o':
        (8'u64, {'0' .. '7'})
      else:
        (2'u64, {'0', '1'})
    let digits = ?stripTomlUnderscores(body[2 .. ^1], allowed)
    let v = ?parseBaseUInt64(digits, radix)
    return ok(knobInt($v))

  if body[0] notin {'0' .. '9'}:
    return
      err("invalid TOML value (expected number or boolean; strings must be quoted)")

  var hasFloatMark = false
  for idx, ch in body:
    if ch in {':', 'T', 't'}:
      return err("TOML dates are not supported")
    if ch == '-' and (idx == 0 or body[idx - 1] notin {'e', 'E'}):
      return err("TOML dates are not supported")
    if ch in {'.', 'e', 'E'}:
      hasFloatMark = true

  if hasFloatMark:
    let expIdx = body.find({'e', 'E'})
    let mantissa =
      if expIdx >= 0:
        body[0 ..< expIdx]
      else:
        body
    let expPart =
      if expIdx >= 0:
        body[expIdx + 1 .. ^1]
      else:
        ""
    let dotIdx = mantissa.find('.')
    if dotIdx >= 0 and mantissa.find('.', dotIdx + 1) >= 0:
      return err("invalid TOML float")
    let intPart =
      if dotIdx >= 0:
        mantissa[0 ..< dotIdx]
      else:
        mantissa
    let fracPart =
      if dotIdx >= 0:
        mantissa[dotIdx + 1 .. ^1]
      else:
        ""
    if intPart.len == 0 or (dotIdx >= 0 and fracPart.len == 0):
      return err("invalid TOML float")
    let cleanInt = ?stripTomlUnderscores(intPart, {'0' .. '9'})
    if cleanInt.len > 1 and cleanInt[0] == '0':
      return err("leading zeros are not allowed in TOML floats")
    var cleaned = (if isNeg: "-" else: "") & cleanInt
    if dotIdx >= 0:
      cleaned.add('.')
      cleaned.add(?stripTomlUnderscores(fracPart, {'0' .. '9'}))
    if expIdx >= 0:
      if expPart.len == 0:
        return err("invalid TOML float exponent")
      var expSign = ""
      var expDigits = expPart
      if expDigits[0] in {'+', '-'}:
        expSign = $expDigits[0]
        expDigits = expDigits[1 .. ^1]
      if expDigits.len == 0:
        return err("invalid TOML float exponent")
      cleaned.add('e')
      cleaned.add(expSign)
      cleaned.add(?stripTomlUnderscores(expDigits, {'0' .. '9'}))
    return ok(knobFloat(cleaned))

  let digits = ?stripTomlUnderscores(body, {'0' .. '9'})
  if digits.len > 1 and digits[0] == '0':
    return err("leading zeros are not allowed in TOML integers")
  return ok(
    knobInt(
      if isNeg:
        "-" & digits
      else:
        digits
    )
  )

proc parseTomlScalar(c: var TomlCursor): Result[KnobScalar, string] =
  c.skipSpaces()
  if c.atEnd():
    return err("unexpected EOF in TOML value at line " & $c.line)
  let ch = c.src[c.pos]
  if ch == '"':
    return ok(knobStr(?c.parseBasicString(c.peek(1) == '"' and c.peek(2) == '"')))
  if ch == '\'':
    return ok(knobStr(?c.parseLiteralString(c.peek(1) == '\'' and c.peek(2) == '\'')))
  if ch == '{':
    return err("nested TOML tables are not supported at line " & $c.line)
  if ch == '[':
    return err("expected scalar TOML value, got Array at line " & $c.line)
  return c.parseTomlNumberOrBool()

proc parseTomlKey(c: var TomlCursor): Result[string, string] =
  if c.atEnd():
    return err("unexpected EOF reading TOML key")
  let ch = c.src[c.pos]
  if ch == '[':
    return err(
      "nested TOML tables are not supported (use flat kebab-case keys) at line " &
        $c.line
    )
  if ch == '"':
    if c.peek(1) == '"' and c.peek(2) == '"':
      return err("multiline keys are not valid TOML")
    return c.parseBasicString(multiline = false)
  if ch == '\'':
    if c.peek(1) == '\'' and c.peek(2) == '\'':
      return err("multiline keys are not valid TOML")
    return c.parseLiteralString(multiline = false)
  let start = c.pos
  while not c.atEnd() and c.src[c.pos] in {'A' .. 'Z', 'a' .. 'z', '0' .. '9', '_', '-'}:
    c.pos.inc()
  if c.pos == start:
    return err("invalid TOML key at line " & $c.line)
  return ok(c.src[start ..< c.pos])

proc parseTomlFlat*(
    content: string,
    maxBytes = MaxTomlBytes,
    maxEntries = MaxTomlEntries,
    maxArrayItems = MaxTomlArrayItems,
    maxTotalItems = MaxTomlTotalItems,
): Result[seq[tuple[key: string, isArray: bool, items: seq[KnobScalar]]], string] =
  ## Parses a flat TOML document (no `[table]` headers, dotted keys, or duplicates).
  if content.len > maxBytes:
    return err("TOML document exceeds size limit")
  if not isValidUtf8Strict(content):
    return err("invalid UTF-8 in TOML document")
  let startPos =
    if content.len >= 3 and content[0] == '\xEF' and content[1] == '\xBB' and
        content[2] == '\xBF': 3 else: 0
  var c = TomlCursor(src: content, pos: startPos, line: 1)
  var entries: seq[tuple[key: string, isArray: bool, items: seq[KnobScalar]]]
  var seenRaw = initHashSet[string]()
  var totalItems = 0
  while true:
    ?c.skipWsAndComments()
    if c.atEnd():
      break
    let keyLine = c.line
    let key = ?c.parseTomlKey()
    if key in seenRaw:
      return err("duplicate TOML key at line " & $keyLine)
    seenRaw.incl(key)
    c.skipSpaces()
    if c.peek() == '.':
      return err("nested TOML tables are not supported (use flat kebab-case keys)")
    if c.peek() != '=':
      return err("expected '=' after key at line " & $c.line)
    c.pos.inc()
    c.skipSpaces()
    if entries.len >= maxEntries or totalItems >= maxTotalItems:
      return err("TOML document exceeds maximum entry limit")
    if c.peek() == '[':
      c.pos.inc()
      var items: seq[KnobScalar]
      while true:
        ?c.skipWsAndComments()
        if c.atEnd():
          return err("unterminated TOML array at line " & $keyLine)
        if c.src[c.pos] == ']':
          c.pos.inc()
          break
        if items.len >= maxArrayItems or totalItems + items.len >= maxTotalItems:
          return err("TOML array exceeds maximum element limit at line " & $c.line)
        let item = c.parseTomlScalar().valueOr:
          return err("invalid TOML value at line " & $c.line & ": " & error)
        items.add(item)
        ?c.skipWsAndComments()
        if c.peek() == ',':
          c.pos.inc()
        elif c.peek() != ']':
          return err("expected ',' or ']' in TOML array at line " & $c.line)
      totalItems.inc(max(1, items.len))
      entries.add((key, true, items))
    else:
      let item = c.parseTomlScalar().valueOr:
        return err("invalid TOML value at line " & $c.line & ": " & error)
      totalItems.inc()
      entries.add((key, false, @[item]))
    ?c.skipToEol()
  return ok(entries)

proc readBoundedTomlFile*(
    path: string, maxBytes = MaxTomlBytes
): Result[string, string] =
  try:
    let info = getFileInfo(path, followSymlink = true)
    if info.kind != pcFile or info.isSpecial:
      return err("could not read config file '" & path & "': not a regular file")
    if info.size > int64(maxBytes):
      return err("could not read config file '" & path & "': file exceeds size limit")
  except OSError as e:
    return err("could not read config file '" & path & "': " & e.msg)
  var f: File
  if not open(f, path, fmRead):
    return err("could not read config file '" & path & "': failed to open file")
  defer:
    close(f)
  var content = newStringOfCap(4096)
  var buf: array[8192, char]
  try:
    while true:
      let n = f.readBuffer(addr buf[0], buf.len)
      if n <= 0:
        break
      if n > maxBytes - content.len:
        return err("could not read config file '" & path & "': file exceeds size limit")
      let oldLen = content.len
      content.setLen(oldLen + n)
      copyMem(addr content[oldLen], addr buf[0], n)
  except IOError as e:
    return err("could not read config file '" & path & "': " & e.msg)
  return ok(content)

proc parseTomlToValues*(
    content: string,
    knownFlags, repeatableFlags: HashSet[string],
    aliasToFlag: Table[string, string],
    sourceLabel = "<toml>",
    ignoreUnknown = false,
    tomlFlag = "",
    rejectedFlags: Table[string, string] = initTable[string, string](),
    tomlRank = KnobRank("toml"),
    maxBytes = MaxTomlBytes,
): Result[Table[string, SourcedVal], string] =
  if content.len > maxBytes:
    return err("invalid TOML in '" & sourceLabel & "': document exceeds size limit")
  let entries = parseTomlFlat(content, maxBytes = maxBytes).valueOr:
    return err("invalid TOML in '" & sourceLabel & "': " & error)
  var values: Table[string, SourcedVal]
  for (rawKey, isArr, items) in entries:
    let lk = rawKey.toLowerAscii()
    let canonical =
      if lk in knownFlags:
        lk
      elif aliasToFlag.hasKey(lk):
        aliasToFlag.getOrDefault(lk)
      elif rejectedFlags.hasKey(lk):
        return err(rejectedFlags.getOrDefault(lk).replace("$key", rawKey))
      elif ignoreUnknown:
        continue
      else:
        return
          err("unknown option in TOML config file: '" & sanitizeDiagKey(rawKey) & "'")
    if tomlFlag.len > 0 and canonical == tomlFlag:
      return err(tomlFlag & " cannot be set inside a TOML config file")
    if values.hasKey(canonical):
      return err("duplicate option in TOML config file: '" & rawKey & "'")
    if isArr != (canonical in repeatableFlags):
      return err(
        "invalid TOML value for '" & rawKey & "': expected " &
          (if isArr: "scalar TOML value" else: "TOML array")
      )
    values[canonical] = SourcedVal(
      source: sourceLabel & " (" & rawKey & ")",
      rank: tomlRank,
      val: KnobVal(isSeq: isArr, items: items),
    )
  return ok(values)

proc readTomlFileValues*(
    path: string,
    knownFlags, repeatableFlags: HashSet[string],
    aliasToFlag: Table[string, string],
    ignoreUnknown = false,
    tomlFlag = "",
    rejectedFlags: Table[string, string] = initTable[string, string](),
    tomlRank = KnobRank("toml"),
    maxBytes = MaxTomlBytes,
): Result[Table[string, SourcedVal], string] =
  let content = ?readBoundedTomlFile(path, maxBytes)
  return parseTomlToValues(
    content,
    knownFlags,
    repeatableFlags,
    aliasToFlag,
    sourceLabel = path,
    ignoreUnknown = ignoreUnknown,
    tomlFlag = tomlFlag,
    rejectedFlags = rejectedFlags,
    tomlRank = tomlRank,
    maxBytes = maxBytes,
  )

# --- Standalone TOML loaders (single engine via Layer 1 `resolver`) -----------

func buildTomlFlagSets(
    metas: openArray[KnobMeta]
): tuple[
  knownFlags, repeatableFlags: HashSet[string], aliasToFlag: Table[string, string]
] =
  var knownFlags, repeatableFlags = initHashSet[string]()
  var aliasToFlag = initTable[string, string]()
  for m in metas:
    knownFlags.incl(m.name)
    if m.isRepeatable:
      repeatableFlags.incl(m.name)
  for m in metas:
    if m.alias.len > 0:
      let lowAlias = m.alias.toLowerAscii()
      if lowAlias != m.name and lowAlias notin knownFlags:
        aliasToFlag[lowAlias] = m.name
      let aKebab = normalizeAliasKebab(m.alias)
      if aKebab.len > 0 and aKebab != m.name and aKebab notin knownFlags and
          not aliasToFlag.hasKey(aKebab):
        aliasToFlag[aKebab] = m.name
  return (knownFlags, repeatableFlags, aliasToFlag)

proc applyTomlOverlay*[T](
    initVal: T,
    tomlVals: Table[string, SourcedVal],
    optMetas: openArray[KnobMeta],
    invariant: KnobInvariant[T] = nil,
): Result[T, string] =
  when hasTypeSchemaLaws[T]():
    const schemaPanel = compilePanel(
      PanelSpec(precedence: @["toml", "default"]), [("", $T, schemaMetas(default(T)))]
    )
    let panel = schemaPanel
  else:
    let panel = CompiledPanel(precedence: @[KnobRank("toml"), krDefault])
  var entries = newSeqOfCap[OverlayEntry](tomlVals.len)
  for k, sv in tomlVals.pairs():
    entries.add(OverlayEntry(key: k, val: sv.val, source: sv.source))
  var sess = ?initSession(
    panel, initVal, metas = optMetas, invariant = invariant, validate = false
  )
  let ovs =
    if entries.len > 0:
      @[KnobOverlay(rank: KnobRank("toml"), name: "toml", entries: entries)]
    else:
      @[]
  ?panel.apply(sess, ovs, invariant = invariant, validate = true)
  return ok(sess.state)

proc parseToml*[T](
    initVal: T,
    content: string,
    metas: openArray[KnobMeta] = @[],
    ignoreUnknown = false,
    tomlFlag = "",
    invariant: KnobInvariant[T] = nil,
): Result[T, string] =
  ## Parses a flat TOML string into `initVal` through Layer 1 validation.
  let optMetas =
    if metas.len > 0:
      @metas
    else:
      schemaMetas(initVal)
  let (knownFlags, repeatableFlags, aliasToFlag) = buildTomlFlagSets(optMetas)
  let tomlVals = ?parseTomlToValues(
    content,
    knownFlags,
    repeatableFlags,
    aliasToFlag,
    sourceLabel = "<toml>",
    ignoreUnknown = ignoreUnknown,
    tomlFlag = tomlFlag,
    tomlRank = KnobRank("toml"),
  )
  return applyTomlOverlay(initVal, tomlVals, optMetas, invariant = invariant)

proc loadToml*[T](
    initVal: T,
    path: string,
    metas: openArray[KnobMeta] = @[],
    ignoreUnknown = false,
    tomlFlag = "",
    invariant: KnobInvariant[T] = nil,
): Result[T, string] =
  ## Reads a bounded regular TOML file into `initVal` through Layer 1 validation.
  let optMetas =
    if metas.len > 0:
      @metas
    else:
      schemaMetas(initVal)
  let (knownFlags, repeatableFlags, aliasToFlag) = buildTomlFlagSets(optMetas)
  let tomlVals = ?readTomlFileValues(
    path,
    knownFlags,
    repeatableFlags,
    aliasToFlag,
    ignoreUnknown = ignoreUnknown,
    tomlFlag = tomlFlag,
    tomlRank = KnobRank("toml"),
  )
  return applyTomlOverlay(initVal, tomlVals, optMetas, invariant = invariant)

proc parseToml*[T](
    _: typedesc[T],
    content: string,
    metas: openArray[KnobMeta] = @[],
    ignoreUnknown = false,
    tomlFlag = "",
    invariant: KnobInvariant[T] = nil,
): Result[T, string] =
  return parseToml(
    T(),
    content,
    metas = metas,
    ignoreUnknown = ignoreUnknown,
    tomlFlag = tomlFlag,
    invariant = invariant,
  )

proc loadToml*[T](
    _: typedesc[T],
    path: string,
    metas: openArray[KnobMeta] = @[],
    ignoreUnknown = false,
    tomlFlag = "",
    invariant: KnobInvariant[T] = nil,
): Result[T, string] =
  return loadToml(
    T(),
    path,
    metas = metas,
    ignoreUnknown = ignoreUnknown,
    tomlFlag = tomlFlag,
    invariant = invariant,
  )

# --- Redacted flat TOML 1.0 serializer (`toToml`) -----------------------------

func escapeTomlStr(s: string): string =
  var res = newStringOfCap(s.len + 2)
  res.add('"')
  var i = 0
  while i < s.len:
    let ch = s[i]
    if byte(ch) <= 0x7F'u8:
      case ch
      of '"':
        res.add("\\\"")
      of '\\':
        res.add("\\\\")
      of '\b':
        res.add("\\b")
      of '\f':
        res.add("\\f")
      of '\n':
        res.add("\\n")
      of '\r':
        res.add("\\r")
      of '\t':
        res.add("\\t")
      else:
        if ord(ch) < 0x20 or ord(ch) == 0x7F:
          res.add("\\u00" & toHex(ord(ch), 2))
        else:
          res.add(ch)
      i.inc()
    else:
      let step = utf8SeqLen(s, i)
      if step == 0:
        res.add("\\uFFFD")
        i.inc()
      else:
        res.add(s[i ..< i + step])
        i.inc(step)
  res.add('"')
  return res

func isValidDecimalTomlInt(raw: string): bool =
  if raw.len == 0:
    return false
  var i = 0
  if raw[0] in {'+', '-'}:
    i = 1
    if i >= raw.len:
      return false
  if raw[i] == '0':
    return i + 1 == raw.len
  if raw[i] notin {'1' .. '9'}:
    return false
  while i < raw.len:
    if raw[i] notin {'0' .. '9'}:
      return false
    i.inc()
  return true

func isValidDecimalTomlFloat(raw: string): bool =
  if raw.len == 0:
    return false
  var i = 0
  if raw[0] in {'+', '-'}:
    i = 1
    if i >= raw.len:
      return false
  if raw[i] == '0':
    i.inc()
  elif raw[i] in {'1' .. '9'}:
    while i < raw.len and raw[i] in {'0' .. '9'}:
      i.inc()
  else:
    return false
  var sawFracOrExp = false
  if i < raw.len and raw[i] == '.':
    sawFracOrExp = true
    i.inc()
    let fracStart = i
    while i < raw.len and raw[i] in {'0' .. '9'}:
      i.inc()
    if i == fracStart:
      return false
  if i < raw.len and raw[i] in {'e', 'E'}:
    sawFracOrExp = true
    i.inc()
    if i < raw.len and raw[i] in {'+', '-'}:
      i.inc()
    let expStart = i
    while i < raw.len and raw[i] in {'0' .. '9'}:
      i.inc()
    if i == expStart:
      return false
  return i == raw.len and sawFracOrExp

func formatTomlScalar(s: KnobScalar): string =
  case s.kind
  of KnobScalarKind.ksBool:
    if s.raw == "true" or s.raw == "false":
      return s.raw
    return escapeTomlStr(s.raw)
  of KnobScalarKind.ksInt:
    if isValidDecimalTomlInt(s.raw):
      return s.raw
    return escapeTomlStr(s.raw)
  of KnobScalarKind.ksFloat:
    if isNonFiniteFloatScalar(s):
      return ""
    if isValidDecimalTomlInt(s.raw) or isValidDecimalTomlFloat(s.raw):
      return s.raw
    return escapeTomlStr(s.raw)
  of KnobScalarKind.ksRaw, KnobScalarKind.ksString, KnobScalarKind.ksJsonObject:
    return escapeTomlStr(s.raw)

func formatTomlFields(fields: openArray[WireField]): string =
  var lines = newSeqOfCap[string](fields.len)
  for f in fields:
    case f.kind
    of WireFieldKind.wfkNone, WireFieldKind.wfkNonFinite:
      continue
    of WireFieldKind.wfkSecretEmptySeq:
      lines.add(f.key & " = []")
    of WireFieldKind.wfkSecret:
      lines.add(f.key & " = " & escapeTomlStr(f.val.items[0].raw))
    of WireFieldKind.wfkValue:
      if f.val.isSeq:
        var parts = newSeqOfCap[string](f.val.items.len)
        for item in f.val.items:
          if not isNonFiniteFloatScalar(item):
            parts.add(formatTomlScalar(item))
        lines.add(f.key & " = [" & parts.join(", ") & "]")
      elif f.val.items.len > 0 and not isNonFiniteFloatScalar(f.val.items[0]):
        lines.add(f.key & " = " & formatTomlScalar(f.val.items[0]))
  if lines.len == 0:
    return ""
  return lines.join("\n") & "\n"

func toToml*[T](obj: T): string =
  ## Serializes a struct or panel state to flat TOML 1.0 with redacted secrets.
  var fields: seq[WireField]
  collectWireFields(obj, fields)
  return formatTomlFields(fields)

func toToml*[T](s: KnobSession[T]): string =
  ## Serializes a `KnobSession[T]` state to flat TOML 1.0 with redacted secrets.
  return formatTomlFields(collectSessionWireFields(s))

{.pop.}
