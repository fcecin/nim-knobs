## Cross-platform bounded parallel process runner shared by the book builder
## (`docs/tools/book.nim`).
## Uses non-blocking pipe draining (`PeekNamedPipe` on Windows, `O_NONBLOCK` on
## POSIX) so child processes never deadlock on full OS pipes and runaway writers
## cannot starve timeout checks or exhaust memory.

import std/[monotimes, os, osproc, strutils, times]
when defined(windows):
  import std/streams
  proc cPeekNamedPipe(
      hNamedPipe: FileHandle,
      lpBuffer: pointer,
      nBufferSize: uint32,
      lpBytesRead: ptr uint32,
      lpTotalBytesAvail: ptr uint32,
      lpBytesLeftThisMessage: ptr uint32,
  ): int32 {.importc: "PeekNamedPipe", stdcall, dynlib: "kernel32".}
else:
  import std/posix

type
  ProcSpec* = object
    exe*: string
    args*: seq[string]
    timeoutSec*: int ## `<= 0` disables the per-process timeout.

  ProcResult* = object
    exitCode*: int
    output*: string
    timedOut*: bool

  ActiveProc = object
    idx: int
    spec: ProcSpec
    process: Process
    startedAt: MonoTime
    buf: string

const
  MaxDrainPerPoll = 64 * 1024
  MaxOutputBytes = 4 * 1024 * 1024

proc appendChunk(ap: var ActiveProc, chunk: openArray[char], n: int) =
  if n <= 0 or ap.buf.len >= MaxOutputBytes:
    return
  let take = min(n, MaxOutputBytes - ap.buf.len)
  let oldLen = ap.buf.len
  ap.buf.setLen(oldLen + take)
  copyMem(addr ap.buf[oldLen], unsafeAddr chunk[0], take)

proc drainAvailable(ap: var ActiveProc, maxBytes = MaxDrainPerPoll) =
  let p = ap.process
  var drained = 0
  when defined(windows):
    let h = p.outputHandle
    if h == 0 or h == -1 or p.outputStream.isNil:
      return
    var avail: uint32
    var chunk: array[4096, char]
    while drained < maxBytes and
        cPeekNamedPipe(h, nil, 0'u32, nil, addr avail, nil) != 0 and avail > 0'u32:
      let want = min(chunk.len, min(int(avail), maxBytes - drained))
      let n = p.outputStream.readData(addr chunk[0], want)
      if n <= 0:
        break
      ap.appendChunk(chunk, n)
      drained += n
  else:
    let fd = cint(p.outputHandle)
    if fd < 0:
      return
    var chunk: array[4096, char]
    while drained < maxBytes:
      let want = min(chunk.len, maxBytes - drained)
      let n = posix.read(fd, addr chunk[0], want)
      if n > 0:
        ap.appendChunk(chunk, n)
        drained += n
      elif n < 0 and errno == EINTR:
        continue
      else:
        break

proc drainRemaining(ap: var ActiveProc) =
  drainAvailable(ap)
  when defined(windows):
    if not ap.process.outputStream.isNil:
      var chunk: array[4096, char]
      while true:
        let n = ap.process.outputStream.readData(addr chunk[0], chunk.len)
        if n <= 0:
          break
        ap.appendChunk(chunk, n)
  else:
    let fd = cint(ap.process.outputHandle)
    if fd >= 0:
      let flags = fcntl(fd, F_GETFL, 0)
      if flags >= 0:
        discard fcntl(fd, F_SETFL, flags and (not O_NONBLOCK))
      var chunk: array[4096, char]
      while true:
        let n = posix.read(fd, addr chunk[0], chunk.len)
        if n > 0:
          ap.appendChunk(chunk, n)
        elif n < 0 and errno == EINTR:
          continue
        else:
          break

proc runProcessesParallel*(
    specs: openArray[ProcSpec], maxWorkers: int
): seq[ProcResult] =
  ## Runs `specs` concurrently (at most `maxWorkers` at once) without relying on
  ## POSIX shell built-ins or GNU `timeout` (works on Linux, macOS, and Windows).
  ## Output line endings are normalized to `\n`.
  result = newSeq[ProcResult](specs.len)
  if specs.len == 0:
    return
  let limit = max(1, maxWorkers)
  var nextIdx = 0
  var active: seq[ActiveProc]
  try:
    while nextIdx < specs.len or active.len > 0:
      while nextIdx < specs.len and active.len < limit:
        let idx = nextIdx
        let spec = specs[idx]
        inc nextIdx
        let hasSep = DirSep in spec.exe or AltSep in spec.exe
        let missingExe =
          if hasSep: not fileExists(spec.exe)
          else: findExe(spec.exe).len == 0
        if missingExe:
          result[idx] = ProcResult(
            exitCode: 127,
            output: "executable not found: " & spec.exe & "\n",
            timedOut: false,
          )
          continue
        let p = startProcess(
          spec.exe,
          args = spec.args,
          options = {poUsePath, poStdErrToStdOut},
        )
        when not defined(windows):
          let fd = cint(p.outputHandle)
          if fd >= 0:
            let flags = fcntl(fd, F_GETFL, 0)
            if flags >= 0:
              discard fcntl(fd, F_SETFL, flags or O_NONBLOCK)
        active.add(
          ActiveProc(idx: idx, spec: spec, process: p, startedAt: getMonoTime())
        )

      var i = 0
      var progressed = false
      while i < active.len:
        drainAvailable(active[i])
        let p = active[i].process
        let stillRunning = p.running()
        let timedOut =
          stillRunning and active[i].spec.timeoutSec > 0 and
          (getMonoTime() - active[i].startedAt).inSeconds >= active[i].spec.timeoutSec
        if not stillRunning or timedOut:
          var exitCode = 0
          if timedOut:
            try:
              p.terminate()
            except CatchableError:
              discard
            sleep(50)
            drainAvailable(active[i])
            if p.running():
              try:
                p.kill()
              except CatchableError:
                discard
            discard p.waitForExit()
            exitCode = 124
            drainAvailable(active[i], MaxOutputBytes)
          else:
            exitCode = p.waitForExit()
            drainRemaining(active[i])
          let ap = active[i]
          active.delete(i)
          let output = ap.buf.replace("\r\n", "\n")
          ap.process.close()
          result[ap.idx] = ProcResult(
            exitCode: exitCode,
            output: output,
            timedOut: timedOut,
          )
          progressed = true
        else:
          inc i
      if not progressed and active.len > 0:
        sleep(10)
  finally:
    for ap in active:
      if not ap.process.isNil:
        try:
          if ap.process.running():
            ap.process.terminate()
            sleep(20)
            if ap.process.running():
              ap.process.kill()
          discard ap.process.waitForExit()
        except CatchableError:
          discard
        try:
          ap.process.close()
        except CatchableError:
          discard
