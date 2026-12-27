## Pure-Nim strict RFC 8259 streaming flat JSON reader and redacted serializer.
## Zero `std/json`, zero `std/parsejson`, zero `std/streams`.
## Rejects NUL truncation, lone surrogates, duplicate keys, comments, and REFC aliasing.

{.push raises: [].}

import std/[sets, strutils, unicode]

import results

import ./[reflect, resolver, types]

const
  MaxJsonBytes* = 16 * 1024 * 1024
  MaxJsonEntries* = 100_000
  MaxJsonArrayItems* = 100_000
  MaxJsonTotalItems* = 100_000
  MaxJsonNesting* = 32

type
  FlatJsonKind* {.pure.} = enum
    fjkValue
    fjkNull
    fjkObject
    fjkBadArray

  FlatJsonEntry* = tuple[key: string, kind: FlatJsonKind, val: KnobVal]

func isValidUtf8Strict*(s: string): bool =
  ## Strict RFC 3629 UTF-8 validator: rejects overlong encodings, UTF-16 surrogates
  ## (U+D800..U+DFFF), truncated sequences, and code points above U+10FFFF.
  var i = 0
  while i < s.len:
    let b0 = byte(s[i])
    if b0 <= 0x7F'u8:
      i.inc()
    elif b0 in 0xC2'u8 .. 0xDF'u8:
      if i + 1 >= s.len or byte(s[i + 1]) notin 0x80'u8 .. 0xBF'u8:
        return false
      i.inc(2)
    elif b0 == 0xE0'u8:
      if i + 2 >= s.len or byte(s[i + 1]) notin 0xA0'u8 .. 0xBF'u8 or
          byte(s[i + 2]) notin 0x80'u8 .. 0xBF'u8:
        return false
      i.inc(3)
    elif b0 in 0xE1'u8 .. 0xEC'u8 or b0 in 0xEE'u8 .. 0xEF'u8:
      if i + 2 >= s.len or byte(s[i + 1]) notin 0x80'u8 .. 0xBF'u8 or
          byte(s[i + 2]) notin 0x80'u8 .. 0xBF'u8:
        return false
      i.inc(3)
    elif b0 == 0xED'u8:
      if i + 2 >= s.len or byte(s[i + 1]) notin 0x80'u8 .. 0x9F'u8 or
          byte(s[i + 2]) notin 0x80'u8 .. 0xBF'u8:
        return false
      i.inc(3)
    elif b0 == 0xF0'u8:
      if i + 3 >= s.len or byte(s[i + 1]) notin 0x90'u8 .. 0xBF'u8 or
          byte(s[i + 2]) notin 0x80'u8 .. 0xBF'u8 or
          byte(s[i + 3]) notin 0x80'u8 .. 0xBF'u8:
        return false
      i.inc(4)
    elif b0 in 0xF1'u8 .. 0xF3'u8:
      if i + 3 >= s.len or byte(s[i + 1]) notin 0x80'u8 .. 0xBF'u8 or
          byte(s[i + 2]) notin 0x80'u8 .. 0xBF'u8 or
          byte(s[i + 3]) notin 0x80'u8 .. 0xBF'u8:
        return false
      i.inc(4)
    elif b0 == 0xF4'u8:
      if i + 3 >= s.len or byte(s[i + 1]) notin 0x80'u8 .. 0x8F'u8 or
          byte(s[i + 2]) notin 0x80'u8 .. 0xBF'u8 or
          byte(s[i + 3]) notin 0x80'u8 .. 0xBF'u8:
        return false
      i.inc(4)
    else:
      return false
  return true

type JsonCursor = object
  src: string
  pos: int

func atEnd(c: JsonCursor): bool {.inline.} =
  return c.pos >= c.src.len

proc skipWs(c: var JsonCursor) =
  while c.pos < c.src.len and c.src[c.pos] in {' ', '\t', '\r', '\n'}:
    c.pos.inc()

func parseHex4(s: string, pos: int): Result[uint32, string] =
  if pos + 4 > s.len:
    return err("truncated \\u escape in JSON string")
  var acc = 0'u32
  for i in 0 ..< 4:
    let ch = s[pos + i]
    let d =
      case ch
      of '0' .. '9':
        uint32(ord(ch) - ord('0'))
      of 'a' .. 'f':
        uint32(ord(ch) - ord('a') + 10)
      of 'A' .. 'F':
        uint32(ord(ch) - ord('A') + 10)
      else:
        return err("invalid hex digit in JSON \\u escape")
    acc = (acc shl 4) or d
  return ok(acc)

proc parseJsonString(c: var JsonCursor): Result[string, string] =
  if c.atEnd() or c.src[c.pos] != '"':
    return err("expected JSON string")
  c.pos.inc()
  var res = newStringOfCap(32)
  while c.pos < c.src.len:
    let ch = c.src[c.pos]
    if ch == '"':
      c.pos.inc()
      return ok(res)
    if ord(ch) < 0x20:
      return err("unescaped control character in JSON string")
    if ch == '\\':
      c.pos.inc()
      if c.atEnd():
        return err("unterminated escape sequence in JSON string")
      let esc = c.src[c.pos]
      c.pos.inc()
      case esc
      of '"':
        res.add('"')
      of '\\':
        res.add('\\')
      of '/':
        res.add('/')
      of 'b':
        res.add('\b')
      of 'f':
        res.add('\f')
      of 'n':
        res.add('\n')
      of 'r':
        res.add('\r')
      of 't':
        res.add('\t')
      of 'u':
        let cp = ?parseHex4(c.src, c.pos)
        c.pos.inc(4)
        if cp >= 0xD800'u32 and cp <= 0xDBFF'u32:
          if c.pos + 2 > c.src.len or c.src[c.pos] != '\\' or c.src[c.pos + 1] != 'u':
            return err("lone UTF-16 high surrogate in JSON string")
          c.pos.inc(2)
          let lo = ?parseHex4(c.src, c.pos)
          c.pos.inc(4)
          if lo < 0xDC00'u32 or lo > 0xDFFF'u32:
            return err("invalid UTF-16 surrogate pair in JSON string")
          let combined = 0x10000'u32 + ((cp - 0xD800'u32) shl 10) + (lo - 0xDC00'u32)
          res.add($Rune(combined))
        elif cp >= 0xDC00'u32 and cp <= 0xDFFF'u32:
          return err("lone UTF-16 low surrogate in JSON string")
        else:
          res.add($Rune(cp))
      else:
        return err("invalid escape sequence in JSON string")
    else:
      res.add(ch)
      c.pos.inc()
  return err("unterminated JSON string")

proc parseJsonNumber(c: var JsonCursor): Result[KnobScalar, string] =
  let start = c.pos
  if c.pos < c.src.len and c.src[c.pos] == '-':
    c.pos.inc()
  if c.atEnd():
    return err("invalid JSON number")
  if c.src[c.pos] == '0':
    c.pos.inc()
    if c.pos < c.src.len and c.src[c.pos] in {'0' .. '9'}:
      return err("leading zeros are not allowed in JSON numbers")
  elif c.src[c.pos] in {'1' .. '9'}:
    while c.pos < c.src.len and c.src[c.pos] in {'0' .. '9'}:
      c.pos.inc()
  else:
    return err("invalid JSON number")

  var isFloat = false
  if c.pos < c.src.len and c.src[c.pos] == '.':
    isFloat = true
    c.pos.inc()
    let fracStart = c.pos
    while c.pos < c.src.len and c.src[c.pos] in {'0' .. '9'}:
      c.pos.inc()
    if c.pos == fracStart:
      return err("invalid JSON number")

  if c.pos < c.src.len and c.src[c.pos] in {'e', 'E'}:
    isFloat = true
    c.pos.inc()
    if c.pos < c.src.len and c.src[c.pos] in {'+', '-'}:
      c.pos.inc()
    let expStart = c.pos
    while c.pos < c.src.len and c.src[c.pos] in {'0' .. '9'}:
      c.pos.inc()
    if c.pos == expStart:
      return err("invalid JSON number")

  let raw = c.src[start ..< c.pos]
  if isFloat:
    return ok(knobFloat(raw))
  return ok(knobInt(raw))

proc parseJsonKeyword(c: var JsonCursor, kw: string): bool =
  if c.pos + kw.len > c.src.len:
    return false
  for i in 0 ..< kw.len:
    if c.src[c.pos + i] != kw[i]:
      return false
  c.pos.inc(kw.len)
  return true

proc skipJsonValue(
    c: var JsonCursor, remainingItems: var int, depth = 0
): Result[void, string] =
  if depth > MaxJsonNesting:
    return err("JSON nesting too deep")
  if remainingItems <= 0:
    return err("input exceeds maximum item limit")
  remainingItems.dec()
  c.skipWs()
  if c.atEnd():
    return err("unexpected EOF in JSON value")
  case c.src[c.pos]
  of '"':
    discard ?c.parseJsonString()
    return ok()
  of '-', '0' .. '9':
    discard ?c.parseJsonNumber()
    return ok()
  of 't':
    if not c.parseJsonKeyword("true"):
      return err("invalid JSON token")
    return ok()
  of 'f':
    if not c.parseJsonKeyword("false"):
      return err("invalid JSON token")
    return ok()
  of 'n':
    if not c.parseJsonKeyword("null"):
      return err("invalid JSON token")
    return ok()
  of '{':
    c.pos.inc()
    c.skipWs()
    if not c.atEnd() and c.src[c.pos] == '}':
      c.pos.inc()
      return ok()
    var seenNested = initHashSet[string]()
    while true:
      c.skipWs()
      if c.atEnd() or c.src[c.pos] != '"':
        return err("expected JSON object key")
      let k = ?c.parseJsonString()
      if k in seenNested:
        return err("duplicate JSON key")
      seenNested.incl(k)
      c.skipWs()
      if c.atEnd() or c.src[c.pos] != ':':
        return err("expected ':' in JSON object")
      c.pos.inc()
      ?c.skipJsonValue(remainingItems, depth + 1)
      c.skipWs()
      if c.atEnd():
        return err("unterminated JSON object")
      if c.src[c.pos] == ',':
        c.pos.inc()
        c.skipWs()
        if not c.atEnd() and c.src[c.pos] == '}':
          return err("trailing comma in JSON object")
      elif c.src[c.pos] == '}':
        c.pos.inc()
        return ok()
      else:
        return err("expected ',' or '}' in JSON object")
  of '[':
    c.pos.inc()
    c.skipWs()
    if not c.atEnd() and c.src[c.pos] == ']':
      c.pos.inc()
      return ok()
    while true:
      ?c.skipJsonValue(remainingItems, depth + 1)
      c.skipWs()
      if c.atEnd():
        return err("unterminated JSON array")
      if c.src[c.pos] == ',':
        c.pos.inc()
        c.skipWs()
        if not c.atEnd() and c.src[c.pos] == ']':
          return err("trailing comma in JSON array")
      elif c.src[c.pos] == ']':
        c.pos.inc()
        return ok()
      else:
        return err("expected ',' or ']' in JSON array")
  else:
    return err("invalid JSON value")

proc readJsonScalar(c: var JsonCursor): Result[KnobScalar, string] =
  c.skipWs()
  if c.atEnd():
    return err("unexpected EOF in JSON value")
  case c.src[c.pos]
  of '"':
    return ok(knobStr(?c.parseJsonString()))
  of '-', '0' .. '9':
    return c.parseJsonNumber()
  of 't':
    if not c.parseJsonKeyword("true"):
      return err("invalid JSON token")
    return ok(knobBool(true))
  of 'f':
    if not c.parseJsonKeyword("false"):
      return err("invalid JSON token")
    return ok(knobBool(false))
  of 'n':
    if not c.parseJsonKeyword("null"):
      return err("invalid JSON token")
    return err("null elements are not allowed inside arrays")
  else:
    return err("expected scalar value inside JSON array")

proc readFlatJsonArray(
    c: var JsonCursor, remainingItems: var int, maxItems = MaxJsonArrayItems
): Result[tuple[kind: FlatJsonKind, val: KnobVal], string] =
  c.pos.inc()
  c.skipWs()
  var items: seq[KnobScalar]
  var isBad = false
  var count = 0
  if not c.atEnd() and c.src[c.pos] == ']':
    c.pos.inc()
    if remainingItems <= 0:
      return err("input exceeds maximum item limit")
    remainingItems.dec()
    return ok((FlatJsonKind.fjkValue, knobSeq(items)))
  while true:
    c.skipWs()
    if c.atEnd():
      return err("unterminated JSON array")
    if count >= maxItems:
      return err("JSON array exceeds maximum element limit")
    count.inc()
    if isBad or c.src[c.pos] in {'{', '[', 'n'}:
      isBad = true
      ?c.skipJsonValue(remainingItems, depth = 1)
    else:
      if remainingItems <= 0:
        return err("input exceeds maximum item limit")
      remainingItems.dec()
      items.add(?c.readJsonScalar())
    c.skipWs()
    if c.atEnd():
      return err("unterminated JSON array")
    if c.src[c.pos] == ',':
      c.pos.inc()
      c.skipWs()
      if not c.atEnd() and c.src[c.pos] == ']':
        return err("trailing comma in JSON array")
    elif c.src[c.pos] == ']':
      c.pos.inc()
      break
    else:
      return err("expected ',' or ']' in JSON array")
  if isBad:
    return ok((FlatJsonKind.fjkBadArray, KnobVal()))
  return ok((FlatJsonKind.fjkValue, knobSeq(items)))

proc parseJsonScalarArray*(
    raw: string,
    nestedErrMsg = "expected scalar value inside JSON array",
    maxBytes = MaxJsonBytes,
    maxItems = MaxJsonArrayItems,
): Result[KnobVal, string] =
  ## Strictly parses an RFC 8259 flat JSON scalar array.
  if raw.len > maxBytes:
    return err("JSON array exceeds maximum size limit")
  if not isValidUtf8Strict(raw):
    return err("invalid JSON: invalid UTF-8")
  var c = JsonCursor(src: raw, pos: 0)
  c.skipWs()
  if c.atEnd() or c.src[c.pos] != '[':
    return err("expected a JSON array")
  var rem = maxItems
  let parsed = ?c.readFlatJsonArray(rem, maxItems = maxItems)
  if parsed.kind == FlatJsonKind.fjkBadArray:
    return err(nestedErrMsg)
  c.skipWs()
  if not c.atEnd():
    return err("unexpected trailing tokens after JSON array")
  return ok(parsed.val)

proc parseJsonFlatObject*(
    jsonStr: string,
    maxBytes = MaxJsonBytes,
    maxEntries = MaxJsonEntries,
    maxTotalItems = MaxJsonTotalItems,
): Result[seq[FlatJsonEntry], string] =
  ## Streams a flat RFC 8259 JSON object with duplicate checks and item bounds.
  if jsonStr.len > maxBytes:
    return err("invalid JSON: input exceeds maximum size limit")
  if not isValidUtf8Strict(jsonStr):
    return err("invalid JSON: invalid UTF-8")
  var c = JsonCursor(src: jsonStr, pos: 0)
  c.skipWs()
  if c.atEnd() or c.src[c.pos] != '{':
    return err("expected a JSON object")
  c.pos.inc()
  c.skipWs()
  var entries: seq[FlatJsonEntry]
  var seenRaw = initHashSet[string]()
  var remainingItems = maxTotalItems
  if not c.atEnd() and c.src[c.pos] == '}':
    c.pos.inc()
    c.skipWs()
    if not c.atEnd():
      return err("invalid JSON: unexpected trailing tokens")
    return ok(entries)
  while true:
    c.skipWs()
    if c.atEnd() or c.src[c.pos] != '"':
      return err("invalid JSON: expected string key")
    let key = c.parseJsonString().valueOr:
      return err("invalid JSON: " & error)
    if key in seenRaw:
      return err("invalid JSON: duplicate key")
    seenRaw.incl(key)
    c.skipWs()
    if c.atEnd() or c.src[c.pos] != ':':
      return err("invalid JSON: expected ':' after key")
    c.pos.inc()
    c.skipWs()
    if c.atEnd():
      return err("invalid JSON: missing value")
    if entries.len >= maxEntries:
      return err("invalid JSON: object exceeds maximum entry limit")
    case c.src[c.pos]
    of 'n':
      if not c.parseJsonKeyword("null"):
        return err("invalid JSON: malformed token")
      if remainingItems <= 0:
        return err("invalid JSON: input exceeds maximum item limit")
      remainingItems.dec()
      entries.add((key, FlatJsonKind.fjkNull, KnobVal()))
    of '{':
      let skipRes = c.skipJsonValue(remainingItems, depth = 0)
      if skipRes.isErr():
        return err("invalid JSON: " & skipRes.error())
      entries.add((key, FlatJsonKind.fjkObject, KnobVal()))
    of '[':
      let arr = c.readFlatJsonArray(
        remainingItems, maxItems = min(MaxJsonArrayItems, remainingItems)
      ).valueOr:
        return err("invalid JSON array: " & error)
      entries.add((key, arr.kind, arr.val))
    of '"', '-', '0' .. '9', 't', 'f':
      if remainingItems <= 0:
        return err("invalid JSON: input exceeds maximum item limit")
      remainingItems.dec()
      let sc = c.readJsonScalar().valueOr:
        return err("invalid JSON value: " & error)
      entries.add((key, FlatJsonKind.fjkValue, knobVal(sc)))
    else:
      return err("invalid JSON value")
    c.skipWs()
    if c.atEnd():
      return err("invalid JSON: expected ',' or '}'")
    if c.src[c.pos] == ',':
      c.pos.inc()
      c.skipWs()
      if not c.atEnd() and c.src[c.pos] == '}':
        return err("invalid JSON: trailing comma")
    elif c.src[c.pos] == '}':
      c.pos.inc()
      break
    else:
      return err("invalid JSON: expected ',' or '}'")
  c.skipWs()
  if not c.atEnd():
    return err("invalid JSON: unexpected trailing tokens")
  return ok(entries)

# --- Redacted RFC 8259 flat JSON serializer (`toJson`) ------------------------

func escapeJsonStr(s: string): string =
  var res = newStringOfCap(s.len + 2)
  res.add('"')
  for ch in s:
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
      if ord(ch) < 0x20:
        res.add("\\u00" & toHex(ord(ch), 2))
      else:
        res.add(ch)
  res.add('"')
  return res

func formatJsonScalar(s: KnobScalar): string =
  case s.kind
  of KnobScalarKind.ksBool, KnobScalarKind.ksInt:
    return s.raw
  of KnobScalarKind.ksFloat:
    if isNonFiniteFloatScalar(s):
      return "null"
    return s.raw
  of KnobScalarKind.ksRaw, KnobScalarKind.ksString:
    return escapeJsonStr(s.raw)

func formatJsonFields(fields: openArray[WireField]): string =
  var parts = newSeqOfCap[string](fields.len)
  for f in fields:
    case f.kind
    of WireFieldKind.wfkNone, WireFieldKind.wfkNonFinite:
      parts.add(escapeJsonStr(f.key) & ": null")
    of WireFieldKind.wfkSecretEmptySeq:
      parts.add(escapeJsonStr(f.key) & ": []")
    of WireFieldKind.wfkSecret:
      parts.add(escapeJsonStr(f.key) & ": " & escapeJsonStr(f.val.items[0].raw))
    of WireFieldKind.wfkValue:
      if f.val.isSeq:
        var elems = newSeqOfCap[string](f.val.items.len)
        for item in f.val.items:
          if not isNonFiniteFloatScalar(item):
            elems.add(formatJsonScalar(item))
        parts.add(escapeJsonStr(f.key) & ": [" & elems.join(", ") & "]")
      elif f.val.items.len > 0:
        parts.add(escapeJsonStr(f.key) & ": " & formatJsonScalar(f.val.items[0]))
      else:
        parts.add(escapeJsonStr(f.key) & ": null")
  if parts.len == 0:
    return "{}"
  return "{\n  " & parts.join(",\n  ") & "\n}"

func toJson*[T](obj: T): string =
  ## Serializes a struct or panel state to flat RFC 8259 JSON with redacted secrets.
  var fields: seq[WireField]
  collectWireFields(obj, fields)
  return formatJsonFields(fields)

func toJson*[T](s: KnobSession[T]): string =
  ## Serializes a `KnobSession[T]` state to flat RFC 8259 JSON with redacted secrets.
  return formatJsonFields(collectSessionWireFields(s))

{.pop.}
