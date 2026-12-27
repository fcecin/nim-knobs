## The tool of the book. The chapters of the book are the Markdown files of
## `docs`. The listings are the Nim files of `docs/code`. This tool keeps the
## two in step.
##
## - It compiles and runs each listing, and it writes the output to a `.out`
##   file next to the listing.
## - A listing with a name that ends in `_fails.nim` must not compile. The
##   tool writes the first error of the compiler to the `.out` file.
## - It fills each code block of a chapter that has a marker before it.
##
## A marker is a comment line of the Markdown, and a code block follows it.
## The text of an attribute must not have `-->` in it, because that text ends
## the comment, and the rest of the line shows on the page.
##
## - `<!-- listing: code/ch03/first_panel.nim -->` gives the full file.
## - `<!-- listing: code/ch03/first_panel.nim from="A" to="B" -->` gives a part:
##   from the first line that has the text `A` to the first line, at that line
##   or after it, that has the text `B`. Without `to`, the part goes to the end
##   of the file.
## - `<!-- output: code/ch03/first_panel.nim -->` gives the output of the run.
## - `<!-- error: code/ch04/cycle_fails.nim -->` gives the error of the compiler.
##
## Usage: `book run [chNN ...]`, `book text`, `book check`, or `book html [outDir]`.

import std/[algorithm, os, osproc, strutils]
import ./proc_runner

const
  docs = currentSourcePath().parentDir.parentDir
  root = docs.parentDir
  runLimit = 30 ## The seconds that a listing can run.
  runsAtOneTime = 4

proc workDir(): string =
  let base =
    if getEnv("KNOBS_BUILD_DIR").len > 0:
      getEnv("KNOBS_BUILD_DIR")
    else:
      root / "build"
  base / "listings"

type
  Mode* = enum
    Run
    Text
    Check

  Listing = object
    path: string ## The path from `docs`, as `code/ch03/first_panel.nim`.
    fails: bool ## True when the listing must not compile.

func outPath(path: string): string =
  path.changeFileExt("out")

func key(l: Listing): string =
  ## The name of the work directory of the listing.
  l.path.changeFileExt("").replace("code/", "").replace('/', '_')

func chapter(l: Listing): string =
  l.path.split('/')[1]

proc listings(): seq[Listing] =
  ## Each Nim file of a chapter directory is a listing. A directory in a
  ## chapter directory is one listing, and its `main.nim` is the file that
  ## runs.
  if not dirExists(docs / "code"):
    return @[]
  for kind, chapterDir in walkDir(docs / "code"):
    if kind != pcDir:
      continue
    for kind, path in walkDir(chapterDir):
      let relative = path.relativePath(docs).replace('\\', '/')
      if kind == pcFile and path.endsWith(".nim"):
        result.add(Listing(path: relative, fails: path.endsWith("_fails.nim")))
      elif kind == pcDir and fileExists(path / "main.nim"):
        result.add(Listing(path: relative & "/main.nim"))
  result.sort(
    proc(a, b: Listing): int =
      cmp(a.path, b.path)
  )

proc sourceFiles(): seq[string] =
  ## Each Nim file under `docs/code`, with the files of a listing directory.
  if not dirExists(docs / "code"):
    return @[]
  for path in walkDirRec(docs / "code"):
    if path.endsWith(".nim"):
      result.add(path.relativePath(docs).replace('\\', '/'))
  result.sort()

func isAbsPathPrefix(prefix: string): bool =
  prefix.startsWith("/") or prefix.startsWith("\\\\") or (
    prefix.len >= 3 and prefix[0].isAlphaAscii and prefix[1] == ':' and
    prefix[2] in {'\\', '/'}
  )

func cutPaths(text: string): string =
  ## Strips local repository root prefixes and shortens absolute Nim paths to basenames.
  let rootNorm = root.replace('\\', '/') & "/"
  for line in text.replace("\r\n", "\n").splitLines:
    var line = line.replace('\\', '/').replace(rootNorm, "")
    let stop = line.find(".nim(")
    if stop > 0:
      let prefix = line[0 ..< stop]
      if isAbsPathPrefix(prefix):
        let sep = prefix.rfind('/')
        if sep >= 0:
          line = prefix[sep + 1 .. ^1] & line[stop .. ^1]
    result.add(line & "\n")
  result = result.strip(leading = false) & "\n"

func isDiagnostic(line: string): bool =
  ## True for the first line of a message of the compiler.
  let stop = line.find(".nim(")
  stop > 0 and (
    " Error:" in line or " Warning:" in line or " Hint:" in line or
    "instantiation" in line
  )

func firstError(log: string): string =
  ## The first error of the output of the compiler, with the lines that
  ## continue it.
  let lines = log.splitLines
  for i, line in lines:
    if "Error:" in line:
      var last = i
      while last + 1 < lines.len and not lines[last + 1].isDiagnostic:
        inc last
      return lines[i .. last].join("\n").strip(leading = false) & "\n"
  ""

proc extraFlags(path: string): string =
  ## Optional `# flags: ...` directive on line 2 of a listing.
  let lines = readFile(docs / path).splitLines
  if lines.len >= 2 and lines[1].startsWith("# flags: "):
    return lines[1]["# flags: ".len .. ^1].strip & " "
  ""

proc compileAndRun(
    all: seq[Listing], problems: var seq[string]
): seq[tuple[listing: Listing, output: string]] =
  ## Compiles the listings at the same time, and then runs them. Gives the
  ## text of the `.out` file of each listing.
  var compileSpecs: seq[ProcSpec]
  var binPaths = newSeq[string](all.len)
  let work = workDir()
  for i, l in all:
    let dir = work / l.key
    removeDir(dir)
    createDir(dir)
    var args = @[
      "c",
      "--hints:off",
      "--colors:off",
      "--mm:orc",
      "--threads:on",
      "--warning:UnusedImport:on",
      "--path:" & root,
    ]
    for f in parseCmdLine(extraFlags(l.path)):
      if f.len > 0:
        args.add(f)
    args.add("--nimcache:" & (dir / "cache"))
    let binPath = dir / "listing".addFileExt(ExeExt)
    binPaths[i] = binPath
    if l.fails:
      args.add("--compileOnly")
    else:
      args.add("--out:" & binPath)
    args.add(docs / l.path)
    compileSpecs.add(ProcSpec(exe: "nim", args: args, timeoutSec: 0))

  let compileResults = runProcessesParallel(compileSpecs, max(1, countProcessors()))

  var runSpecs: seq[ProcSpec]
  var runListingIndices: seq[int]
  for i, l in all:
    if not l.fails and compileResults[i].exitCode == 0 and fileExists(binPaths[i]):
      runSpecs.add(ProcSpec(exe: binPaths[i], args: @[], timeoutSec: runLimit))
      runListingIndices.add(i)

  let runResults = runProcessesParallel(runSpecs, runsAtOneTime)
  var runResultByListing = newSeq[ProcResult](all.len)
  var hasRunResult = newSeq[bool](all.len)
  for rIdx, lIdx in runListingIndices:
    runResultByListing[lIdx] = runResults[rIdx]
    hasRunResult[lIdx] = true

  for i, l in all:
    let compiled = compileResults[i].exitCode == 0
    let log = compileResults[i].output
    if l.fails:
      let error = log.firstError
      if compiled or error.len == 0:
        problems.add(l.path & " must not compile, and it compiles")
        continue
      let cutLog = log.replace('\\', '/')
      let expectedPrefix = (docs / l.path).replace('\\', '/') & "("
      let matchesExpected =
        when defined(windows):
          expectedPrefix.toLowerAscii in cutLog.toLowerAscii
        else:
          expectedPrefix in cutLog
      if not matchesExpected:
        problems.add(
          l.path & ": the compiler log does not mention this listing: " &
            error.splitLines[0]
        )
        continue
      result.add((l, error.cutPaths))
    else:
      if not compiled:
        problems.add(l.path & " does not compile:\n" & log.cutPaths)
        continue
      if log.strip.len > 0:
        problems.add(l.path & ": the compile prints:\n" & log.cutPaths)
      if not hasRunResult[i]:
        problems.add(l.path & " compiled but produced no executable")
        continue
      let runRes = runResultByListing[i]
      if runRes.exitCode != 0:
        problems.add(
          l.path & " ends with the code " & $runRes.exitCode & ":\n" & runRes.output
        )
        continue
      result.add((l, runRes.output))

func dedent(lines: seq[string]): seq[string] =
  ## The lines with their common indentation removed.
  var common = int.high
  for line in lines:
    if line.strip.len > 0:
      common = min(common, line.len - line.strip(trailing = false).len)
  for line in lines:
    result.add(
      if line.strip.len > 0:
        line[common .. ^1]
      else:
        ""
    )

func part(text, first, last, where: string, problems: var seq[string]): seq[string] =
  ## The lines of the text from the first line that has `first` to the first
  ## line, at that line or after it, that has `last`.
  var lines = text.strip(leading = false).splitLines
  if first.len == 0 and last.len == 0:
    return lines
  var a = 0
  if first.len > 0:
    a = -1
    for i, line in lines:
      if first in line:
        a = i
        break
    if a < 0:
      problems.add(where & ": no line has the text `" & first & "`")
      return @[]
  var b = lines.high
  if last.len > 0:
    b = -1
    for i in a .. lines.high:
      if last in lines[i]:
        b = i
        break
    if b < 0:
      problems.add(where & ": no line after that has the text `" & last & "`")
      return @[]
  lines[a .. b].dedent

type Marker = object
  kind, path, first, last: string

func attribute(line, name: string): string =
  let needle = " " & name & "=\""
  let start = line.find(needle)
  if start < 0:
    return ""
  let open = start + needle.len
  let close = line.find('"', open)
  if close < 0:
    return ""
  return line[open ..< close]

func marker(line: string): Marker =
  ## The marker of the line. The kind is empty when the line is not a marker.
  let text = line.strip
  if not (text.startsWith("<!-- ") and text.endsWith(" -->")):
    return
  for kind in ["listing", "output", "error"]:
    if text.startsWith("<!-- " & kind & ": "):
      let rest = text[kind.len + 7 .. ^5].strip
      return Marker(
        kind: kind,
        path: rest.split(' ')[0],
        first: rest.attribute("from"),
        last: rest.attribute("to"),
      )

proc filled(
    chapterFile: string, used: var seq[string], problems: var seq[string]
): string =
  ## The text of the chapter with each marked block filled from its file.
  let lines = readFile(docs / chapterFile).splitLines
  var output: seq[string]
  var i = 0
  while i < lines.len:
    output.add(lines[i])
    let m = lines[i].marker
    inc i
    if m.kind.len == 0:
      continue
    let where = chapterFile & ", marker of " & m.path
    if lines[i - 1].count("-->") > 1:
      problems.add(
        where & ": an attribute has `-->` in it, and that ends the comment too early"
      )
    let source = if m.kind == "listing": m.path else: m.path.outPath
    used.add(m.kind & ":" & m.path)
    var body: seq[string]
    if not fileExists(docs / source):
      problems.add(where & ": the file " & source & " is not there")
    elif m.kind == "error" and not m.path.endsWith("_fails.nim"):
      problems.add(where & ": an error block needs a `_fails.nim` listing")
    elif m.kind == "output" and m.path.endsWith("_fails.nim"):
      problems.add(where & ": a `_fails.nim` listing has no output")
    else:
      body = readFile(docs / source).part(m.first, m.last, where, problems)
    # The block that follows the marker goes away, and the new one comes in.
    if i < lines.len and lines[i].startsWith("```"):
      inc i
      while i < lines.len and lines[i].strip != "```":
        inc i
      inc i
    output.add(if m.kind == "listing": "```nim" else: "```")
    output.add(body)
    output.add("```")
  output.join("\n")

proc chapterFiles(): seq[string] =
  for kind, path in walkDir(docs):
    if kind == pcFile and path.endsWith(".md"):
      result.add(path.extractFilename)
  result.sort()

proc book*(mode: Mode, chapters: seq[string] = @[]): seq[string] =
  ## Does the work of the mode, and gives the problems that it found.
  var problems: seq[string]
  var all = listings()

  # The first line of a listing is a comment with its path, so that a reader
  # of the book knows which file a block is.
  for path in sourceFiles():
    let wanted = "# " & path.replace("code/", "")
    if not readFile(docs / path).replace("\r\n", "\n").startsWith(wanted & "\n"):
      problems.add(path & ": the first line must be `" & wanted & "`")

  if mode != Text:
    var selected: seq[Listing]
    for l in all:
      if chapters.len == 0 or l.chapter in chapters:
        selected.add(l)
    for (l, output) in compileAndRun(selected, problems):
      let path = docs / l.path.outPath
      if mode == Run:
        writeFile(path, output)
      elif not fileExists(path) or readFile(path).replace("\r\n", "\n") != output:
        problems.add(l.path.outPath & " is not what the listing gives now")

  var used: seq[string]
  for file in chapterFiles():
    let text = filled(file, used, problems)
    if text != readFile(docs / file).replace("\r\n", "\n"):
      if mode == Check:
        problems.add(file & ": a block is not the same as its file")
      else:
        writeFile(docs / file, text)

  # Each listing must be in the book.
  for l in all:
    if l.fails and "error:" & l.path notin used:
      problems.add(l.path & " has no error block in a chapter")
    if "listing:" & l.path notin used:
      problems.add(l.path & " has no listing block in a chapter")
  problems

when isMainModule:
  import ./htmlbook
  const htmlOut = root / "build" / "book-html"
  let arguments = commandLineParams()
  if arguments.len > 0 and arguments[0] == "html":
    let dest =
      if arguments.len > 1:
        arguments[1]
      else:
        htmlOut
    let count = buildHtmlBook(docs, dest)
    echo count, " HTML pages built in ", dest
    quit(0)
  var mode = Run
  if arguments.len > 0:
    case arguments[0]
    of "run":
      mode = Run
    of "text":
      mode = Text
    of "check":
      mode = Check
    else:
      quit("usage: book run [chNN ...] | book text | book check | book html [outDir]")
  let problems = book(
    mode,
    if arguments.len > 1:
      arguments[1 .. ^1]
    else:
      @[],
  )
  for problem in problems:
    echo "PROBLEM: ", problem
  if problems.len > 0:
    quit($problems.len & " problems", 1)
  echo "the book and its listings are in step"
