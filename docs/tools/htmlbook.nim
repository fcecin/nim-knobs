## Pure-Nim static HTML book renderer for `docs/`.
##
## Uses only the Nim standard library (`packages/docutils/highlite` for official
## Nim syntax highlighting). Converts every top-level `docs/*.md` into a linked
## static HTML page with a sidebar TOC, dark/light theme, and keyboard nav.

import std/[algorithm, os, sets, strutils]
import packages/docutils/highlite

type NavEntry = object
  label: string
  href: string ## e.g. "03-first-panel.html"
  isPart: bool

const BookCss = """
:root {
  --bg: #ffffff;
  --fg: #1d232a;
  --muted: #59636e;
  --sidebar-bg: #f6f8fa;
  --border: #d8dee4;
  --code-bg: #f4f6f8;
  --quote-bg: #f8fafc;
  --accent: #0969da;
  --accent-soft: #e8f1fb;
  --kw: #cf222e;
  --ty: #0550ae;
  --str: #0a3069;
  --num: #116329;
  --cmt: #6e7781;
  --op: #24292f;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0f1419;
    --fg: #e6edf3;
    --muted: #8b949e;
    --sidebar-bg: #161b22;
    --border: #30363d;
    --code-bg: #161b22;
    --quote-bg: #161b22;
    --accent: #58a6ff;
    --accent-soft: #1f2d3d;
    --kw: #ff7b72;
    --ty: #79c0ff;
    --str: #a5d6ff;
    --num: #7ee787;
    --cmt: #8b949e;
    --op: #d2a8ff;
  }
}
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; background: var(--bg); color: var(--fg); }
body {
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  font-size: 16.5px;
  line-height: 1.65;
  display: flex;
  min-height: 100vh;
}
nav.sidebar {
  width: 280px;
  flex-shrink: 0;
  background: var(--sidebar-bg);
  border-right: 1px solid var(--border);
  padding: 1.4rem 1.1rem 2rem;
  position: sticky;
  top: 0;
  height: 100vh;
  overflow-y: auto;
  font-size: 0.9rem;
}
nav.sidebar .brand {
  display: block;
  font-weight: 700;
  font-size: 1.1rem;
  color: var(--fg);
  text-decoration: none;
  margin-bottom: 1rem;
  padding-bottom: 0.6rem;
  border-bottom: 1px solid var(--border);
}
nav.sidebar .part {
  font-size: 0.75rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--muted);
  margin: 1.1rem 0 0.35rem;
}
nav.sidebar a.item {
  display: block;
  padding: 0.28rem 0.55rem;
  margin: 0.1rem 0;
  border-radius: 6px;
  color: var(--fg);
  text-decoration: none;
  line-height: 1.35;
}
nav.sidebar a.item:hover { background: var(--accent-soft); color: var(--accent); }
nav.sidebar a.item.active {
  background: var(--accent-soft);
  color: var(--accent);
  font-weight: 600;
}
main {
  flex: 1;
  min-width: 0;
  padding: 2.2rem 2.5rem 4rem;
}
article {
  max-width: 48rem;
  margin: 0 auto;
}
h1, h2, h3, h4 { line-height: 1.25; margin-top: 2rem; margin-bottom: 0.7rem; }
h1 { font-size: 2rem; margin-top: 0.4rem; padding-bottom: 0.4rem; border-bottom: 1px solid var(--border); }
h2 { font-size: 1.42rem; }
h3 { font-size: 1.15rem; }
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
code, pre {
  font-family: ui-monospace, "SFMono-Regular", "DejaVu Sans Mono", Menlo, Consolas, monospace;
}
code {
  background: var(--code-bg);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 0.08em 0.32em;
  font-size: 0.86em;
}
pre {
  background: var(--code-bg);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 0.9rem 1.05rem;
  overflow-x: auto;
  line-height: 1.45;
  font-size: 0.86rem;
}
pre code {
  background: none;
  border: none;
  padding: 0;
  font-size: 1em;
}
pre.out {
  border-left: 3px solid var(--muted);
}
table {
  width: 100%;
  border-collapse: collapse;
  margin: 1.2rem 0;
  font-size: 0.93rem;
}
th, td {
  border: 1px solid var(--border);
  padding: 0.48rem 0.7rem;
  vertical-align: top;
  text-align: left;
}
th { background: var(--sidebar-bg); font-weight: 600; }
td:first-child code, th:first-child { white-space: nowrap; }
blockquote {
  border-left: 4px solid var(--accent);
  margin: 1.2rem 0;
  padding: 0.3rem 1rem;
  background: var(--quote-bg);
  border-radius: 0 6px 6px 0;
}
blockquote p { margin: 0.45rem 0; }
hr { border: none; border-top: 1px solid var(--border); margin: 2.2rem 0; }
ul, ol { padding-left: 1.5rem; }
li { margin: 0.28rem 0; }
.pager {
  display: flex;
  justify-content: space-between;
  gap: 1rem;
  margin-top: 2.5rem;
  padding-top: 1rem;
  border-top: 1px solid var(--border);
  font-size: 0.95rem;
}
.pager a { font-weight: 500; }
.hl-kw { color: var(--kw); font-weight: 600; }
.hl-ty { color: var(--ty); }
.hl-str { color: var(--str); }
.hl-num { color: var(--num); }
.hl-cmt { color: var(--cmt); font-style: italic; }
.hl-op { color: var(--op); }
@media (max-width: 860px) {
  body { flex-direction: column; }
  nav.sidebar {
    width: 100%;
    height: auto;
    position: static;
    border-right: none;
    border-bottom: 1px solid var(--border);
  }
  main { padding: 1.4rem 1.1rem 3rem; }
}
"""

func escHtml(s: string): string =
  result = newStringOfCap(s.len + 16)
  for c in s:
    case c
    of '&':
      result.add("&amp;")
    of '<':
      result.add("&lt;")
    of '>':
      result.add("&gt;")
    of '"':
      result.add("&quot;")
    else:
      result.add(c)

func slugify(text: string): string =
  var prevDash = false
  for c in text.toLowerAscii:
    if c in {'a' .. 'z', '0' .. '9'}:
      result.add(c)
      prevDash = false
    elif c in {' ', '-', '_', '.'}:
      if result.len > 0 and not prevDash:
        result.add('-')
        prevDash = true
  result = result.strip(chars = {'-'})

func highlightNim(code: string): string =
  var g: GeneralTokenizer
  initGeneralTokenizer(g, code)
  result = newStringOfCap(code.len * 2)
  while true:
    getNextToken(g, langNim)
    if g.kind == gtEof:
      break
    let tok = code[g.start ..< g.start + g.length]
    let e = escHtml(tok)
    case g.kind
    of gtKeyword, gtDirective:
      result.add("<span class=\"hl-kw\">" & e & "</span>")
    of gtStringLit, gtLongStringLit, gtCharLit, gtRawData:
      result.add("<span class=\"hl-str\">" & e & "</span>")
    of gtDecNumber, gtBinNumber, gtHexNumber, gtOctNumber, gtFloatNumber:
      result.add("<span class=\"hl-num\">" & e & "</span>")
    of gtComment, gtLongComment:
      result.add("<span class=\"hl-cmt\">" & e & "</span>")
    of gtOperator:
      result.add("<span class=\"hl-op\">" & e & "</span>")
    of gtIdentifier:
      # Highlight capitalized Nim type/enum identifiers lightly.
      if tok.len > 0 and tok[0] in {'A' .. 'Z'}:
        result.add("<span class=\"hl-ty\">" & e & "</span>")
      else:
        result.add(e)
    else:
      result.add(e)
  deinitGeneralTokenizer(g)

const DefaultRepoBlobBase* = "https://github.com/fcecin/nim-knobs/blob/main/"

proc rewriteHref(href: string, mdNames: HashSet[string], docsDir: string): string =
  if href.len == 0 or href.startsWith("#") or href.startsWith("/") or
      href.startsWith("http://") or href.startsWith("https://") or
      href.startsWith("mailto:") or href.startsWith("file://"):
    return href
  let hashIdx = href.find('#')
  let (pathPart, frag) =
    if hashIdx >= 0:
      (href[0 ..< hashIdx], href[hashIdx .. ^1])
    else:
      (href, "")
  var normPart = pathPart.replace('\\', '/')
  while normPart.startsWith("./"):
    normPart = normPart[2 .. ^1]
  if normPart in mdNames:
    return normPart[0 ..< normPart.len - 3] & ".html" & frag
  let repoRoot = absolutePath(docsDir).parentDir
  let target = normalizedPath(absolutePath(docsDir) / pathPart)
  let relFromRepo = relativePath(target, repoRoot).replace('\\', '/')
  if relFromRepo.len > 0 and relFromRepo != "." and relFromRepo != ".." and
      not relFromRepo.startsWith("../") and not isAbsolute(relFromRepo):
    DefaultRepoBlobBase & relFromRepo & frag
  else:
    normPart & frag

proc findClosingParen(text: string, startPos: int): int =
  ## Finds the matching `)` for a Markdown link/image destination, supporting
  ## balanced nested parentheses such as Wikipedia URLs (`Joe_Armstrong_(programmer)`).
  var depth = 0
  var k = startPos
  while k < text.len:
    if text[k] == '(':
      inc depth
    elif text[k] == ')':
      if depth == 0:
        return k
      dec depth
    inc k
  -1

proc renderInline(text: string, mdNames: HashSet[string], docsDir: string): string =
  ## Renders inline code, images, links, bold, and italics with safe HTML escaping.
  var i = 0
  let n = text.len
  while i < n:
    # 1) Inline code span (`...`)
    if text[i] == '`':
      var ticks = 0
      while i + ticks < n and text[i + ticks] == '`':
        inc ticks
      let sep = repeat('`', ticks)
      let closePos = text.find(sep, i + ticks)
      if closePos >= 0:
        var inner = text[i + ticks ..< closePos]
        if inner.len >= 2 and inner[0] == ' ' and inner[^1] == ' ' and
            inner.strip.len > 0:
          inner = inner[1 .. ^2]
        result.add("<code>" & escHtml(inner) & "</code>")
        i = closePos + ticks
        continue
    # 2) Image: ![alt](src)
    if i + 1 < n and text[i] == '!' and text[i + 1] == '[':
      let closeB = text.find(']', i + 2)
      if closeB > i + 1 and closeB + 1 < n and text[closeB + 1] == '(':
        let closeParen = findClosingParen(text, closeB + 2)
        if closeParen >= 0:
          let alt = text[i + 2 ..< closeB]
          let src = text[closeB + 2 ..< closeParen].strip
          result.add("<img src=\"" & escHtml(src) & "\" alt=\"" & escHtml(alt) & "\">")
          i = closeParen + 1
          continue
    # 3) Link: [label](href)
    if text[i] == '[':
      # Find matching `]` skipping code spans inside label.
      var j = i + 1
      var inCode = false
      while j < n:
        if text[j] == '`':
          inCode = not inCode
        elif not inCode and text[j] == ']':
          break
        inc j
      if j < n and j + 1 < n and text[j + 1] == '(':
        let closeParen = findClosingParen(text, j + 2)
        if closeParen >= 0:
          let label = text[i + 1 ..< j]
          let href = text[j + 2 ..< closeParen].strip
          let dest = rewriteHref(href, mdNames, docsDir)
          result.add(
            "<a href=\"" & escHtml(dest) & "\">" & renderInline(label, mdNames, docsDir) &
              "</a>"
          )
          i = closeParen + 1
          continue
    # 3) Bold: **...**
    if i + 1 < n and text[i] == '*' and text[i + 1] == '*':
      let closePos = text.find("**", i + 2)
      if closePos > i + 2:
        result.add(
          "<strong>" & renderInline(text[i + 2 ..< closePos], mdNames, docsDir) &
            "</strong>"
        )
        i = closePos + 2
        continue
    # 4) Italic: *...* (skip inline backtick code spans while searching for closing `*`)
    if text[i] == '*' and (i + 1 < n and text[i + 1] != ' '):
      var closePos = i + 1
      var inTick = false
      while closePos < n:
        if text[closePos] == '`':
          inTick = not inTick
        elif not inTick and text[closePos] == '*' and
            not (closePos + 1 < n and text[closePos + 1] == '*'):
          break
        inc closePos
      if closePos < n and closePos > i + 1:
        result.add(
          "<em>" & renderInline(text[i + 1 ..< closePos], mdNames, docsDir) & "</em>"
        )
        i = closePos + 1
        continue
    # 5) Backslash escape (e.g. `\*`, `\|`)
    if text[i] == '\\' and i + 1 < n and
        text[i + 1] in {'\\', '*', '_', '`', '[', ']', '|'}:
      result.add(escHtml($text[i + 1]))
      i += 2
      continue
    # 6) Plain character
    result.add(escHtml($text[i]))
    inc i

func splitTableRow(line: string): seq[string] =
  var s = line.strip
  if s.startsWith("|"):
    s = s[1 .. ^1]
  if s.endsWith("|") and not s.endsWith("\\|"):
    s = s[0 .. ^2]
  var cell = ""
  var i = 0
  while i < s.len:
    if s[i] == '\\' and i + 1 < s.len and s[i + 1] == '|':
      cell.add('|')
      i += 2
    elif s[i] == '|':
      result.add(cell.strip)
      cell = ""
      inc i
    else:
      cell.add(s[i])
      inc i
  result.add(cell.strip)

func isTableSep(line: string): bool =
  let s = line.strip
  if '|' notin s:
    return false
  let cells = splitTableRow(s)
  if cells.len == 0:
    return false
  for c in cells:
    let t = c.strip(chars = {':', '-', ' '})
    if t.len > 0 or '-' notin c:
      return false
  true

func isOrderedItem(line: string, num: var int, rest: var string): bool =
  let s = line.strip(trailing = false)
  var i = 0
  while i < s.len and s[i] in {'0' .. '9'}:
    inc i
  if i in 1 .. 9 and i + 1 < s.len and s[i] == '.' and s[i + 1] == ' ':
    num = parseInt(s[0 ..< i])
    rest = s[i + 2 .. ^1]
    return true
  false

func isBulletItem(line: string, rest: var string): bool =
  let s = line.strip(trailing = false)
  if s.startsWith("- ") or s.startsWith("* "):
    rest = s[2 .. ^1]
    return true
  false

func indentOf(line: string): int =
  ## Leading indentation width in columns (CommonMark: tabs expand to 4-column stops).
  for ch in line:
    if ch == ' ':
      inc result
    elif ch == '\t':
      result += 4 - (result mod 4)
    else:
      break

func stripIndentCols(line: string, maxCols: int): string =
  ## Strips up to `maxCols` columns of leading spaces/tabs from `line`, expanding
  ## immediately-following leading tabs when `maxCols mod 4 != 0` so column
  ## indentation stays invariant (`indentOf(stripIndentCols(s, c)) == max(0, indentOf(s) - c)`).
  var col = 0
  var idx = 0
  var prefix = ""
  while idx < line.len and col < maxCols:
    if line[idx] == ' ':
      inc col
      inc idx
    elif line[idx] == '\t':
      let nextStop = col + (4 - (col mod 4))
      if nextStop > maxCols:
        prefix = repeat(" ", nextStop - maxCols)
        col = nextStop
        inc idx
        break
      col = nextStop
      inc idx
    else:
      break
  if col >= maxCols and (maxCols mod 4) != 0:
    while idx < line.len and line[idx] in {' ', '\t'}:
      if line[idx] == ' ':
        prefix.add(' ')
        inc col
      else:
        let step = 4 - (col mod 4)
        prefix.add(repeat(" ", step))
        col += step
      inc idx
  if prefix.len > 0:
    prefix & line[idx .. ^1]
  else:
    line[idx .. ^1]

func parseFenceOpen(stripped: string, ticks: var int, lang: var string): bool =
  ## CommonMark backtick fence opener: >= 3 leading backticks and no backtick in info string.
  var k = 0
  while k < stripped.len and stripped[k] == '`':
    inc k
  if k < 3:
    return false
  let info = stripped[k .. ^1]
  if '`' in info:
    return false
  ticks = k
  let tok = info.strip
  let sp = tok.find({' ', '\t'})
  lang = (if sp >= 0: tok[0 ..< sp] else: tok).toLowerAscii
  true

func isFenceClose(stripped: string, openTicks: int): bool =
  if stripped.len < openTicks:
    return false
  for ch in stripped:
    if ch != '`':
      return false
  true

func isBlockStart(line: string): bool =
  let s = line.strip
  if s.len == 0:
    return true
  if s.startsWith("#") or s.startsWith(">") or s.startsWith("<!--") or s == "---" or
      s == "***":
    return true
  var dummyInt: int
  var dummyStr: string
  if parseFenceOpen(s, dummyInt, dummyStr):
    return true
  if isBulletItem(line, dummyStr) or isOrderedItem(line, dummyInt, dummyStr):
    return true
  false

proc renderMarkdown(
    source: string, mdNames: HashSet[string], docsDir: string
): tuple[title, body: string] =
  let lines = source.splitLines
  var outHtml: seq[string]
  var i = 0
  let n = lines.len
  var title = ""

  while i < n:
    let line = lines[i]
    let stripped = line.strip

    # Blank line
    if stripped.len == 0:
      inc i
      continue

    # HTML comment (e.g. `<!-- listing: ... -->`)
    if stripped.startsWith("<!--"):
      while i < n and "-->" notin lines[i]:
        inc i
      inc i
      continue

    # Horizontal rule
    if stripped == "---" or stripped == "***":
      outHtml.add("<hr>")
      inc i
      continue

    # Fenced code block
    var openTicks = 0
    var lang = ""
    if parseFenceOpen(stripped, openTicks, lang):
      let openIndent = indentOf(line)
      inc i
      var codeLines: seq[string]
      while i < n and
          not (
            indentOf(lines[i]) <= openIndent + 3 and
            isFenceClose(lines[i].strip, openTicks)
          )
      :
        codeLines.add(stripIndentCols(lines[i], openIndent))
        inc i
      if i < n:
        inc i
      let raw = codeLines.join("\n")
      if lang == "nim":
        outHtml.add(
          "<pre><code class=\"lang-nim\">" & highlightNim(raw) & "</code></pre>"
        )
      elif lang.len > 0:
        outHtml.add(
          "<pre><code class=\"lang-" & escHtml(lang) & "\">" & escHtml(raw) &
            "</code></pre>"
        )
      else:
        outHtml.add("<pre class=\"out\"><code>" & escHtml(raw) & "</code></pre>")
      continue

    # Heading (# .. ####)
    if stripped.startsWith("#"):
      var level = 0
      while level < stripped.len and stripped[level] == '#':
        inc level
      if level in 1 .. 6 and level < stripped.len and stripped[level] == ' ':
        let headingText = stripped[level + 1 .. ^1].strip
        if level == 1 and title.len == 0:
          title = headingText
        let idAttr = slugify(headingText)
        outHtml.add(
          "<h" & $level & " id=\"" & escHtml(idAttr) & "\">" &
            renderInline(headingText, mdNames, docsDir) & "</h" & $level & ">"
        )
        inc i
        continue

    # Blockquote
    if stripped.startsWith(">"):
      var qLines: seq[string]
      while i < n and lines[i].strip.startsWith(">"):
        var q = lines[i].strip[1 .. ^1]
        if q.startsWith(" "):
          q = q[1 .. ^1]
        qLines.add(q)
        inc i
      let (_, inner) = renderMarkdown(qLines.join("\n"), mdNames, docsDir)
      outHtml.add("<blockquote>\n" & inner & "\n</blockquote>")
      continue

    # GFM Pipe Table
    if '|' in stripped and i + 1 < n and isTableSep(lines[i + 1]):
      let headers = splitTableRow(lines[i])
      i += 2
      var tbl = "<table>\n<thead><tr>"
      for h in headers:
        tbl.add("<th>" & renderInline(h, mdNames, docsDir) & "</th>")
      tbl.add("</tr></thead>\n<tbody>\n")
      while i < n and lines[i].strip.len > 0 and '|' in lines[i]:
        let cols = splitTableRow(lines[i])
        tbl.add("<tr>")
        for c in cols:
          tbl.add("<td>" & renderInline(c, mdNames, docsDir) & "</td>")
        tbl.add("</tr>\n")
        inc i
      tbl.add("</tbody></table>")
      outHtml.add(tbl)
      continue

    # Lists (unordered and ordered, with single-level nested sub-lists)
    var ordNum = 0
    var itemRest = ""
    let isOrd = isOrderedItem(line, ordNum, itemRest)
    let isBul = not isOrd and isBulletItem(line, itemRest)
    if isOrd or isBul:
      let baseIndent = indentOf(line)
      let tag = if isOrd: "ol" else: "ul"
      var htmlList =
        if isOrd and ordNum != 1:
          "<ol start=\"" & $ordNum & "\">\n"
        else:
          "<" & tag & ">\n"
      while i < n:
        let cur = lines[i]
        if cur.strip.len == 0:
          break
        let ind = indentOf(cur)
        var nNum = 0
        var nRest = ""
        let matchSame =
          if isOrd:
            ind == baseIndent and isOrderedItem(cur, nNum, nRest)
          else:
            ind == baseIndent and isBulletItem(cur, nRest)
        if not matchSame:
          break
        var itemText = nRest
        var subLines: seq[string]
        var subIndent = -1
        var inFence = false
        var fenceTicks = 0
        var fenceIndent = 0
        var fenceCut = 0
        inc i
        while i < n:
          let nxt = lines[i]
          let nxtStripped = nxt.strip
          if inFence:
            subLines.add(stripIndentCols(nxt, fenceCut))
            if indentOf(nxt) <= fenceIndent + 3 and isFenceClose(
              nxtStripped, fenceTicks
            ):
              inFence = false
            inc i
            continue
          if nxtStripped.len == 0:
            break
          let nInd = indentOf(nxt)
          if nInd > baseIndent:
            var sNum = 0
            var sRest = ""
            var fTicks = 0
            var fLang = ""
            if parseFenceOpen(nxtStripped, fTicks, fLang):
              if subIndent < 0:
                subIndent = nInd
              inFence = true
              fenceTicks = fTicks
              fenceIndent = nInd
              fenceCut = min(nInd, subIndent)
              subLines.add(stripIndentCols(nxt, fenceCut))
            elif subLines.len > 0 or isBulletItem(nxt, sRest) or
                isOrderedItem(nxt, sNum, sRest) or nxtStripped.startsWith(">"):
              if subIndent < 0:
                subIndent = nInd
              subLines.add(stripIndentCols(nxt, min(nInd, subIndent)))
            else:
              itemText.add(" " & nxtStripped)
            inc i
          else:
            break
        htmlList.add("<li>" & renderInline(itemText, mdNames, docsDir))
        if subLines.len > 0:
          let (_, subHtml) = renderMarkdown(subLines.join("\n"), mdNames, docsDir)
          htmlList.add("\n" & subHtml)
        htmlList.add("</li>\n")
      htmlList.add("</" & tag & ">")
      outHtml.add(htmlList)
      continue

    # Paragraph
    var pLines: seq[string]
    while i < n and not isBlockStart(lines[i]):
      if '|' in lines[i] and i + 1 < n and isTableSep(lines[i + 1]):
        break
      pLines.add(lines[i].strip)
      inc i
    if pLines.len > 0:
      outHtml.add("<p>" & renderInline(pLines.join(" "), mdNames, docsDir) & "</p>")
    else:
      # Safety fallback so we never infinite-loop on an unexpected line.
      outHtml.add("<p>" & renderInline(stripped, mdNames, docsDir) & "</p>")
      inc i

  (title, outHtml.join("\n"))

proc parseSidebar(readmeText: string, mdNames: HashSet[string]): seq[NavEntry] =
  ## Extracts Parts and chapter links in reading order from `docs/README.md`.
  for line in readmeText.splitLines:
    let s = line.strip
    if s.startsWith("**") and "[" notin s:
      let closeBold = s.find("**", 2)
      if closeBold > 2:
        let heading = s[2 ..< closeBold]
        if heading.startsWith("Part ") or heading == "Appendices":
          result.add(NavEntry(label: heading, isPart: true))
    # Extract `[Label](file.md)` from Contents section lines.
    if s.startsWith("[") or s.startsWith("- [") or
        (s.len > 3 and s[0] in {'0' .. '9'} and ". [" in s):
      let openB = s.find('[')
      let closeB = s.find("](", openB + 1)
      let closeP =
        if closeB > 0:
          s.find(')', closeB + 2)
        else:
          -1
      if openB >= 0 and closeB > openB and closeP > closeB:
        let label = s[openB + 1 ..< closeB]
        let target = s[closeB + 2 ..< closeP]
        if target in mdNames and not s.startsWith("Start:"):
          var display = label
          # Keep chapter number prefix if present (e.g. "10. Deterministic...")
          if s[0] in {'0' .. '9'}:
            let dotPos = s.find(". [")
            if dotPos > 0:
              display = s[0 ..< dotPos] & ". " & label
          result.add(
            NavEntry(label: display, href: target[0 ..< target.len - 3] & ".html")
          )

const StoryCss = """
  :root {
    --paper: #fcfbf7;
    --ink: #1b1917;
    --muted: #6c655c;
    --rule: #e2dcd0;
    --accent: #9b3d1f;
    --code-bg: #f3efe6;
  }

  * { box-sizing: border-box; }

  html {
    background: var(--paper);
    color: var(--ink);
    font-family: "Iowan Old Style", "Palatino Linotype", Palatino, Georgia, "Liberation Serif", serif;
    font-size: 19px;
    line-height: 1.72;
    -webkit-font-smoothing: antialiased;
  }

  body {
    margin: 0;
    padding: 4.5rem 1.5rem 6rem;
    background: var(--paper);
  }

  article {
    max-width: 37rem;
    margin: 0 auto;
  }

  header {
    margin-bottom: 3rem;
    text-align: left;
  }

  .kicker {
    font-size: 0.72rem;
    letter-spacing: 0.16em;
    text-transform: uppercase;
    color: var(--accent);
    margin: 0 0 0.85rem;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    font-weight: 600;
  }

  h1 {
    font-size: 2.55rem;
    font-weight: 400;
    letter-spacing: -0.025em;
    line-height: 1.12;
    margin: 0 0 1.1rem;
    color: var(--ink);
  }

  .subtitle {
    font-size: 1.08rem;
    font-style: italic;
    color: var(--muted);
    margin: 0;
    line-height: 1.5;
  }

  .byline {
    font-size: 0.8rem;
    letter-spacing: 0.04em;
    color: var(--muted);
    margin: 1.05rem 0 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  }

  .header-rule {
    width: 3.5rem;
    height: 1px;
    background: var(--accent);
    border: none;
    margin: 1.65rem 0 0;
  }

  h2 {
    font-size: 1.42rem;
    font-weight: 400;
    letter-spacing: -0.01em;
    line-height: 1.25;
    margin: 3.5rem 0 1.15rem;
    color: var(--ink);
  }

  h2::before {
    content: "";
    display: block;
    width: 2.2rem;
    height: 1px;
    background: var(--rule);
    margin-bottom: 1.25rem;
  }

  h3 {
    font-size: 1.15rem;
    font-weight: 600;
    line-height: 1.3;
    margin: 2rem 0 0.7rem;
    color: var(--ink);
  }

  p {
    margin: 0 0 1.18rem;
  }

  ul, ol {
    margin: 0 0 1.25rem;
    padding-left: 1.45rem;
  }

  li {
    margin: 0.35rem 0;
  }

  p.lead::first-letter {
    float: left;
    font-size: 3.35rem;
    line-height: 0.86;
    padding: 0.08rem 0.22rem 0 0;
    color: var(--accent);
    font-weight: 400;
  }

  em {
    font-style: italic;
  }

  article a {
    color: inherit;
    text-decoration: underline;
    text-decoration-color: #c8bfb0;
    text-decoration-thickness: 1px;
    text-underline-offset: 0.18em;
    transition: text-decoration-color 0.15s ease, color 0.15s ease;
  }

  article a:hover {
    color: var(--accent);
    text-decoration-color: var(--accent);
  }

  article a code {
    color: inherit;
  }

  code {
    font-family: "JetBrains Mono", "SFMono-Regular", Menlo, Consolas, monospace;
    font-size: 0.8em;
    background: var(--code-bg);
    padding: 0.08em 0.3em;
    border-radius: 2px;
    color: #2c2620;
  }

  pre {
    margin: 1.65rem 0 1.75rem;
    padding: 1.15rem 1.35rem;
    background: var(--code-bg);
    border-left: 2px solid var(--accent);
    overflow-x: auto;
    line-height: 1.52;
  }

  pre code {
    background: none;
    padding: 0;
    font-size: 0.72rem;
  }

  figure.plate {
    margin: 2.3rem -2.4rem 2.5rem;
    padding: 0;
  }

  @media (max-width: 760px) {
    figure.plate { margin: 2rem 0; }
    h1 { font-size: 2rem; }
  }

  figure.plate img {
    display: block;
    width: 100%;
    height: auto;
    mix-blend-mode: multiply;
  }

  figcaption {
    margin-top: 0.55rem;
    padding: 0 2.4rem;
    font-size: 0.8rem;
    font-style: italic;
    color: var(--muted);
    text-align: center;
    line-height: 1.5;
  }

  @media (max-width: 760px) {
    figcaption { padding: 0 0.4rem; }
  }

  footer.book-nav {
    margin-top: 3.2rem;
    padding-top: 1.35rem;
    border-top: 1px solid var(--rule);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    font-size: 0.85rem;
    color: var(--muted);
  }

  footer.book-nav p {
    margin: 0;
  }
"""

const MaxJpegHeaderBytes = 256 * 1024

proc splitRootAndSegs(absPath: string): tuple[root: string, segs: seq[string]] =
  when defined(windows):
    if absPath.len >= 2 and absPath[1] == ':':
      return (absPath[0 .. 1] & '\\', absPath[2 .. ^1].split({'\\', '/'}))
    if absPath.startsWith("\\\\"):
      let rest = absPath[2 .. ^1].split({'\\', '/'})
      if rest.len >= 2:
        return ("\\\\" & rest[0] & "\\" & rest[1] & "\\", rest[2 .. ^1])
    return ("\\", absPath.split({'\\', '/'}))
  else:
    return ("/", absPath.split('/'))

proc normCmpPath(p: string): string =
  when defined(windows):
    p.toLowerAscii().replace('\\', '/')
  else:
    p

proc isFilesystemRoot(p, root: string): bool =
  p == root or isRootDir(p) or parentDir(p).len == 0 or parentDir(p) == p

proc expandSafe(p: string): tuple[ok: bool, path: string] =
  if not dirExists(p) and not fileExists(p):
    return (false, "")
  try:
    return (true, expandFilename(p))
  except OSError:
    return (false, "")

proc resolveRealPath(path: string): tuple[ok: bool, real: string, finalSymlink: bool] =
  ## Resolves symlinks component by component before applying `..` steps.
  let absPath = absolutePath(path)
  let (root, segs) = splitRootAndSegs(absPath)
  var cur = root
  var symStack: seq[bool]
  for seg in segs:
    if seg.len == 0 or seg == ".":
      continue
    if seg == "..":
      if symlinkExists(cur):
        let exp = expandSafe(cur)
        if not exp.ok:
          return (false, "", false)
        cur = exp.path
      if symStack.len > 0:
        discard symStack.pop()
      if not isFilesystemRoot(cur, root):
        let p = parentDir(cur)
        cur = if p.len == 0: root else: p
    else:
      cur = cur / seg
      var isSym = false
      if symlinkExists(cur):
        let exp = expandSafe(cur)
        if not exp.ok:
          return (false, "", false)
        cur = exp.path
        isSym = true
      symStack.add(isSym)
  (true, cur, symStack.len > 0 and symStack[^1])

proc readJpegDims(docsDir, src: string): tuple[w, h: int] =
  ## Reads width/height from a bounded regular JPEG inside `docsDir`.
  if src.len == 0 or isAbsolute(src) or src.startsWith("http://") or
      src.startsWith("https://"):
    return (0, 0)
  let docsRes = resolveRealPath(docsDir)
  let imgRes = resolveRealPath(docsDir / src)
  if not docsRes.ok or not imgRes.ok or imgRes.finalSymlink:
    return (0, 0)
  let cmpDocs =
    normCmpPath(docsRes.real).strip(leading = false, trailing = true, chars = {'/'})
  let cmpImg = normCmpPath(imgRes.real)
  if not cmpImg.startsWith(cmpDocs & "/"):
    return (0, 0)
  if not fileExists(imgRes.real):
    return (0, 0)
  try:
    if getFileInfo(imgRes.real, followSymlink = false).kind != pcFile:
      return (0, 0)
  except OSError:
    return (0, 0)
  var f: File
  if not open(f, imgRes.real, fmRead):
    return (0, 0)
  defer:
    close(f)
  var data = newString(MaxJpegHeaderBytes)
  let nRead = readBuffer(f, addr data[0], MaxJpegHeaderBytes)
  if nRead < 4:
    return (0, 0)
  data.setLen(nRead)
  if data[0].byte != 0xFF or data[1].byte != 0xD8:
    return (0, 0)
  var pos = 2
  while pos + 4 <= data.len:
    if data[pos].byte != 0xFF:
      inc pos
      continue
    while pos < data.len and data[pos].byte == 0xFF:
      inc pos
    if pos >= data.len:
      break
    let marker = data[pos].byte
    inc pos
    if marker == 0xD9 or marker == 0xDA: # EOI / SOS
      break
    if marker in {0xC0'u8, 0xC1'u8, 0xC2'u8, 0xC3'u8}:
      if pos + 7 <= data.len:
        let h = (int(data[pos + 3].byte) shl 8) or int(data[pos + 4].byte)
        let w = (int(data[pos + 5].byte) shl 8) or int(data[pos + 6].byte)
        return (w, h)
      break
    if pos + 2 > data.len:
      break
    let segLen = (int(data[pos].byte) shl 8) or int(data[pos + 1].byte)
    if segLen < 2:
      break
    pos += segLen
  (0, 0)

proc parseImageLine(stripped: string, alt, src: var string): bool =
  if not stripped.startsWith("!["):
    return false
  let closeB = stripped.find(']', 2)
  if closeB < 2 or closeB + 1 >= stripped.len or stripped[closeB + 1] != '(':
    return false
  let closeP = findClosingParen(stripped, closeB + 2)
  if closeP != stripped.len - 1:
    return false
  alt = stripped[2 ..< closeB]
  src = stripped[closeB + 2 ..< closeP].strip
  true

func isSingleItalicLine(stripped: string): bool =
  stripped.len >= 3 and stripped[0] == '*' and stripped[^1] == '*' and
    not stripped.startsWith("**") and not stripped.endsWith("**")

proc renderStoryPage(
    source: string, mdNames: HashSet[string], docsDir: string
): string =
  ## Renders `docs/story.md` into the standalone warm-ivory editorial HTML page
  ## so `story.md` is the single source of truth with zero visual drift.
  let lines = source.splitLines
  let n = lines.len
  var i = 0
  var title = "The Story of nim-knobs"
  var subtitle = ""
  var byline = ""

  # Header block: `# Title`, optional `*Subtitle*`, optional `*By ...*`.
  while i < n and lines[i].strip.len == 0:
    inc i
  if i < n and lines[i].strip.startsWith("# "):
    title = lines[i].strip[2 .. ^1].strip
    inc i
  var metaLines: seq[string]
  while i < n:
    let s = lines[i].strip
    if s.len == 0:
      inc i
      continue
    if isSingleItalicLine(s) and metaLines.len < 2:
      metaLines.add(s[1 .. ^2].strip)
      inc i
      continue
    break
  if metaLines.len == 2:
    subtitle = metaLines[0]
    byline = metaLines[1]
  elif metaLines.len == 1:
    if metaLines[0].startsWith("By "):
      byline = metaLines[0]
    else:
      subtitle = metaLines[0]

  var blocks: seq[tuple[isPara: bool, html: string]]
  var footerLines: seq[string]
  var plateCount = 0

  while i < n:
    let line = lines[i]
    let stripped = line.strip
    if stripped.len == 0:
      inc i
      continue
    # Bottom `---` marks the Markdown nav footer; emit structured `<footer class="book-nav">`.
    if stripped == "---" or stripped == "***":
      inc i
      while i < n:
        let fLine = lines[i].strip
        if fLine.len > 0:
          footerLines.add(fLine)
        inc i
      break
    # Plate image + optional italic caption on the next line.
    var alt, src = ""
    if parseImageLine(stripped, alt, src):
      inc i
      var caption = ""
      if i < n and isSingleItalicLine(lines[i].strip):
        caption = lines[i].strip[1 .. ^2].strip
        inc i
      let (w, h) = readJpegDims(docsDir, src)
      var attrs = "src=\"" & escHtml(src) & "\""
      if w > 0 and h > 0:
        attrs.add(" width=\"" & $w & "\" height=\"" & $h & "\"")
      if plateCount > 0:
        attrs.add(" loading=\"lazy\"")
      attrs.add(" alt=\"" & escHtml(alt) & "\"")
      var fig = "<figure class=\"plate\">\n  <img " & attrs & ">\n"
      if caption.len > 0:
        fig.add(
          "  <figcaption>" & renderInline(caption, mdNames, docsDir) & "</figcaption>\n"
        )
      fig.add("</figure>")
      blocks.add((false, fig))
      inc plateCount
      continue
    # Fenced code block (editorial print style).
    var openTicks = 0
    var lang = ""
    if parseFenceOpen(stripped, openTicks, lang):
      let openIndent = indentOf(line)
      inc i
      var codeLines: seq[string]
      while i < n and
          not (
            indentOf(lines[i]) <= openIndent + 3 and
            isFenceClose(lines[i].strip, openTicks)
          )
      :
        codeLines.add(stripIndentCols(lines[i], openIndent))
        inc i
      if i < n:
        inc i
      let raw = codeLines.join("\n")
      blocks.add((false, "<pre><code>" & escHtml(raw) & "</code></pre>"))
      continue
    # Section headings (`## ...`, `### ...`).
    if stripped.startsWith("### "):
      let headingText = stripped[4 .. ^1].strip
      blocks.add(
        (false, "<h3>" & renderInline(headingText, mdNames, docsDir) & "</h3>")
      )
      inc i
      continue
    if stripped.startsWith("## "):
      let headingText = stripped[3 .. ^1].strip
      blocks.add(
        (false, "<h2>" & renderInline(headingText, mdNames, docsDir) & "</h2>")
      )
      inc i
      continue
    # Unordered bullet list (`- ` or `* `).
    if stripped.startsWith("- ") or stripped.startsWith("* "):
      var items: seq[string]
      while i < n:
        let cur = lines[i].strip
        if cur.startsWith("- ") or cur.startsWith("* "):
          items.add(
            "  <li>" & renderInline(cur[2 .. ^1].strip, mdNames, docsDir) & "</li>"
          )
          inc i
        elif cur.len == 0:
          break
        else:
          if items.len > 0:
            items[^1] =
              items[^1][0 .. ^6] & " " & renderInline(cur, mdNames, docsDir) & "</li>"
          inc i
      blocks.add((false, "<ul>\n" & items.join("\n") & "\n</ul>"))
      continue
    # Body paragraph.
    var pLines: seq[string]
    while i < n:
      let cur = lines[i].strip
      if cur.len == 0 or cur == "---" or cur == "***" or cur.startsWith("#") or
          cur.startsWith("![") or cur.startsWith("```") or cur.startsWith("- ") or
          cur.startsWith("* "):
        break
      pLines.add(cur)
      inc i
    if pLines.len > 0:
      blocks.add((true, renderInline(pLines.join(" "), mdNames, docsDir)))
    else:
      inc i

  var firstPara = -1
  for idx, blk in blocks:
    if blk.isPara:
      firstPara = idx
      break

  var bodyParts: seq[string]
  for idx, blk in blocks:
    if blk.isPara:
      if idx == firstPara:
        bodyParts.add("<p class=\"lead\">" & blk.html & "</p>")
      else:
        bodyParts.add("<p>" & blk.html & "</p>")
    else:
      bodyParts.add(blk.html)

  var headerHtml = "<header>\n  <p class=\"kicker\">nim-knobs</p>\n"
  headerHtml.add("  <h1>" & renderInline(title, mdNames, docsDir) & "</h1>\n")
  if subtitle.len > 0:
    headerHtml.add(
      "  <p class=\"subtitle\">" & renderInline(subtitle, mdNames, docsDir) & "</p>\n"
    )
  if byline.len > 0:
    headerHtml.add(
      "  <p class=\"byline\">" & renderInline(byline, mdNames, docsDir) & "</p>\n"
    )
  headerHtml.add("  <hr class=\"header-rule\">\n</header>")

  var footerHtml = ""
  if footerLines.len > 0:
    footerHtml =
      "\n\n<footer class=\"book-nav\">\n  <p>" &
      renderInline(footerLines.join(" "), mdNames, docsDir) & "</p>\n</footer>"

  "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n" &
    "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n" &
    "<title>" & escHtml(title) & " — nim-knobs</title>\n" & "<style>\n" & StoryCss &
    "</style>\n</head>\n<body>\n<article>\n\n" & headerHtml & "\n\n" &
    bodyParts.join("\n\n") & footerHtml & "\n\n" & "</article>\n</body>\n</html>\n"

proc buildHtmlBook*(docsDir, outDir: string): int =
  ## Compiles every top-level `*.md` file in `docsDir` into static HTML in `outDir`.
  ## Returns the number of pages generated.
  var sources: seq[string]
  for kind, path in walkDir(docsDir):
    if kind == pcFile and path.endsWith(".md"):
      sources.add(path.extractFilename)
  sources.sort()

  var mdNames: HashSet[string]
  for name in sources:
    mdNames.incl(name)

  let sidebar =
    if "README.md" in mdNames:
      parseSidebar(readFile(docsDir / "README.md"), mdNames)
    else:
      @[]

  # Build ordered page list for prev/next navigation.
  var order: seq[NavEntry]
  order.add(NavEntry(label: "Contents", href: "README.html"))
  for entry in sidebar:
    if not entry.isPart:
      order.add(entry)

  let outRes = resolveRealPath(outDir)
  let docsRes = resolveRealPath(docsDir)
  doAssert outDir.strip().len > 0 and outRes.ok and not outRes.finalSymlink,
    "refusing symlink, broken, or empty HTML output directory: " & outDir
  doAssert docsRes.ok, "invalid docs directory: " & docsDir
  let normOut = outRes.real
  let normDocs = docsRes.real
  let cmpOut =
    normCmpPath(normOut).strip(leading = false, trailing = true, chars = {'/'})
  let cmpDocs =
    normCmpPath(normDocs).strip(leading = false, trailing = true, chars = {'/'})
  let isRoot =
    isRootDir(normOut) or parentDir(normOut).len == 0 or parentDir(normOut) == normOut
  let isSame = cmpOut == cmpDocs
  let isDocsAncestor = cmpOut.len == 0 or cmpDocs.startsWith(cmpOut & "/")
  let isInsideDocs = cmpOut.startsWith(cmpDocs & "/")
  doAssert not isRoot and not isSame and not isDocsAncestor and not isInsideDocs,
    "refusing unsafe HTML output directory: " & outDir
  removeDir(normOut)
  createDir(normOut)

  # Copy static image assets (such as `docs/images/story/*`) into `normOut/images`
  # so both hand-crafted pages (`story.html`) and Markdown pages resolve relative
  # `images/...` paths identically in `docs/` and `build/book-html/`.
  let imagesSrc = docsDir / "images"
  if dirExists(imagesSrc):
    copyDir(imagesSrc, normOut / "images")

  for name in sources:
    let htmlName = name[0 ..< name.len - 3] & ".html"
    let src = readFile(docsDir / name)
    if name == "story.md":
      writeFile(normOut / htmlName, renderStoryPage(src, mdNames, docsDir))
      continue

    let (title, body) = renderMarkdown(src, mdNames, docsDir)
    let pageTitle =
      if title.len > 0:
        title
      else:
        name[0 ..< name.len - 3]

    var navHtml = "<nav class=\"sidebar\">\n"
    navHtml.add("<a class=\"brand\" href=\"README.html\">nim-knobs</a>\n")
    for entry in sidebar:
      if entry.isPart:
        navHtml.add("<div class=\"part\">" & escHtml(entry.label) & "</div>\n")
      else:
        let cls = if entry.href == htmlName: "item active" else: "item"
        navHtml.add(
          "<a class=\"" & cls & "\" href=\"" & escHtml(entry.href) & "\">" &
            escHtml(entry.label) & "</a>\n"
        )
    navHtml.add("</nav>")

    var prevHref, prevLabel, nextHref, nextLabel = ""
    for idx, entry in order:
      if entry.href == htmlName:
        if idx > 0:
          prevHref = order[idx - 1].href
          prevLabel = order[idx - 1].label
        if idx + 1 < order.len:
          nextHref = order[idx + 1].href
          nextLabel = order[idx + 1].label
        break

    var pagerHtml = "<div class=\"pager\">"
    if prevHref.len > 0:
      pagerHtml.add(
        "<a id=\"prev-link\" href=\"" & escHtml(prevHref) & "\">&larr; " &
          escHtml(prevLabel) & "</a>"
      )
    else:
      pagerHtml.add("<span></span>")
    if nextHref.len > 0:
      pagerHtml.add(
        "<a id=\"next-link\" href=\"" & escHtml(nextHref) & "\">" & escHtml(nextLabel) &
          " &rarr;</a>"
      )
    else:
      pagerHtml.add("<span></span>")
    pagerHtml.add("</div>")

    let keyJs =
      "<script>document.addEventListener('keydown',function(e){" &
      "if(e.metaKey||e.ctrlKey||e.altKey)return;" &
      "var id=e.key==='ArrowLeft'?'prev-link':e.key==='ArrowRight'?'next-link':null;" &
      "var el=id&&document.getElementById(id);if(el)window.location.href=el.href;});</script>"

    let page =
      "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n" &
      "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n" &
      "<title>" & escHtml(pageTitle) & " — nim-knobs</title>\n" & "<style>\n" & BookCss &
      "</style>\n</head>\n<body>\n" & navHtml & "\n<main><article>\n" & body & "\n" &
      pagerHtml & "\n</article></main>\n" & keyJs & "\n</body>\n</html>\n"

    writeFile(normOut / htmlName, page)
    if name == "README.md":
      writeFile(normOut / "index.html", page)

  sources.len
