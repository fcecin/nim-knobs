# 5. Gates, Deferred Replay, `prepend`, and `mandatory` Locks

Three runtime behaviors separate a real multi-authority resolver from a flat key-value merge: conditional gates that preserve values until opened, ordered list composition across ranks, and non-overridable locks.

## 5.1 Gates (`a ?> b`) and deferred replay

Under `tls ?> {tlsCert, tlsKey}`, `tls` controls whether `tlsCert` and `tlsKey` take effect.

When an overlay supplies `tls-cert` while `tls` is `false`, `nim-knobs` does **not** discard it and does **not** accept it silently:

1. It still type-parses and validates the value immediately (a malformed value fails early).
2. It parks the validated value in `deferred` storage (`session.deferredVal("tls-cert")`).
3. It appends a structured `KnobNotice(kind: nkGateIgnored)` to `session.notices` for every non-default rank so the operator sees the ghost flag.
4. If a later or higher-ranked overlay opens `tls = true` (explicitly or through `mtls ==> tls`), the replay engine automatically replays `tls-cert` and `tls-key` into live state and clears the notice.

<!-- listing: code/ch05/gates_and_replay.nim -->
```nim
# ch05/gates_and_replay.nim
import knobs/core

knobs TlsConf:
  tls     bool,   "Enable TLS."
  tlsCert string, "TLS certificate path."
  tlsKey  string, "TLS private key path."

panel TlsPanel(t: TlsConf):
  precedence cli > preset > default

  laws:
    tls ?> {tlsCert, tlsKey}
    tlsCert --> tlsKey
    tlsKey --> tlsCert

var session = initTlsPanelSession()

# Preset supplies cert and key while `tls` is still false: validated, deferred, and warned.
let presetOv = KnobOverlay(
  rank: TlsPanel.rank("preset"),
  name: "default-certs",
  entries: @[
    knobEntry("tls-cert", "/etc/certs/node.pem"),
    knobEntry("tls-key", "/etc/certs/node.key"),
  ],
)
doAssert session.apply(presetOv).isOk()
echo "tls off -> cert live:     '", session.state.t.tlsCert, "'"
echo "tls off -> cert deferred: ", session.deferredVal("tls-cert").isSome()
echo "gate notices:             ", session.notices.len
for n in session.notices:
  echo "  ", n.key, ": ", n.reason

# Later, CLI opens the gate: deferred cert and key replay automatically.
let openGate = KnobOverlay(
  rank: TlsPanel.rank("cli"),
  name: "args",
  entries: @[knobEntry("tls", true)],
)
doAssert session.apply(openGate).isOk()
echo "tls on  -> cert live:     '", session.state.t.tlsCert, "'"
echo "tls on  -> cert source:   ", session.source("tls-cert")
echo "gate notices now:         ", session.notices.len
```

Run it:

<!-- output: code/ch05/gates_and_replay.nim -->
```
tls off -> cert live:     ''
tls off -> cert deferred: true
gate notices:             2
  tls-cert: ignored because gate 'tls' is not enabled
  tls-key: ignored because gate 'tls' is not enabled
tls on  -> cert live:     '/etc/certs/node.pem'
tls on  -> cert source:   preset (default-certs)
gate notices now:         0
```

While `tls` is off, `tlsCert` stays empty in live state, `deferredVal("tls-cert")` holds the validated string, and `session.notices` reports both inert options (`KnobNoticeKind.nkGateIgnored`, with `n.rank` recording the ignored entry's rank so callers can filter user vs preset notices). Once `cli` enables `tls = true`, both deferred values land in `session.state`, keep their original `preset (default-certs)` provenance, and drop the notice count back to `0`.

Every `KnobNotice` carries structured `rank` and `winnerRank` fields alongside `kind`, `key`, `reason`, and `detail` (`nkShadowed` sets `rank` to the shadowed overlay's rank and `winnerRank` to the winning rank; `nkGateIgnored` and `nkUnknownKey` set `rank` to the originating source rank).

## 5.2 List composition (`prepend`) and `mandatory` locks

By default, a `seq` knob obeys the same rule as a scalar: the highest rank replaces lower ranks completely.

Listing a `seq` knob inside `prepend {allowCidrs}` switches it to **precedence-ordered composition**: overlays compose from highest rank to lowest rank (and in application order within the same rank), replacing any static struct default.

A **`mandatory = true`** flag on an entry asserts that the **final resolved live state** must equal that entry's typed value (and that its gate chain must stay open):

- **Scalar `mandatory`:** If a strictly *lower* rank disagrees with a higher rank's `mandatory` entry, the higher rank already wins cleanly and records an automatic `KnobNotice(kind: nkShadowed)`. If a *higher* rank or a later *same-rank* overlay tries to change a `mandatory` scalar to a different value, `apply` rejects the entire batch atomically with `mandatoryMsg`.
- **`prepend` `mandatory`:** Because every overlay's items compose into the final list (with no silent deduplication), marking a `prepend` list `mandatory = true` asserts that the final resolved list equals that exact list—rejecting any extra items from higher, same, or lower ranks while allowing empty `@[]` no-op entries.
- **Closed gate over `mandatory`:** Closing a gate (`tls = false`) while a gated child carries `mandatory = true` also fails atomically (except a boolean locked to `false` whose live typed value is already `false`, or inside a closed `optGroup`).

<!-- listing: code/ch05/prepend_and_mandatory.nim -->
```nim
# ch05/prepend_and_mandatory.nim
import knobs/core

knobs SecConf:
  tls        bool,        "Enable TLS."
  allowCidrs seq[string], "Allowed CIDR blocks."

panel SecPanel(s: SecConf):
  precedence cli > orgPolicy > tenant > default

  laws:
    prepend {allowCidrs}

var session = initSecPanelSession()
let orgOv = KnobOverlay(
  rank: SecPanel.rank("orgPolicy"),
  name: "corp",
  entries: @[
    knobEntry("tls", true, mandatory = true, mandatoryMsg = "corp policy requires TLS"),
    knobEntry("allow-cidrs", @["10.0.0.0/8"]),
  ],
)
let tenantOv = KnobOverlay(
  rank: SecPanel.rank("tenant"),
  name: "team-a",
  entries: @[
    # Lower rank disagreeing on scalar `tls` is shadowed with an automatic notice.
    knobEntry("tls", false),
    knobEntry("allow-cidrs", @["192.168.0.0/16"]),
  ],
)

doAssert session.apply([tenantOv, orgOv]).isOk()
echo "tls:         ", session.state.s.tls, " [", session.source("tls"), "]"
echo "allow-cidrs: ", session.state.s.allowCidrs
echo "notices:     ", session.notices.len, " (", session.notices[0].reason, ")"

# Higher rank attempting to flip a mandatory lock fails atomically.
let cliDisableTls = KnobOverlay(
  rank: SecPanel.rank("cli"),
  name: "args",
  entries: @[knobEntry("tls", false)],
)
echo "higher-rank vs mandatory: ", session.apply(cliDisableTls).error()

# On a `prepend` list, `mandatory = true` asserts the exact final resolved list.
var locked = initSecPanelSession()
let lockedOrg = KnobOverlay(
  rank: SecPanel.rank("orgPolicy"),
  name: "strict",
  entries: @[
    knobEntry(
      "allow-cidrs",
      @["10.0.0.0/8"],
      mandatory = true,
      mandatoryMsg = "allow-cidrs list is frozen by orgPolicy",
    )
  ],
)
echo "prepend mandatory err:    ", locked.apply([lockedOrg, tenantOv]).error()
```

Run it:

<!-- output: code/ch05/prepend_and_mandatory.nim -->
```
tls:         true [orgPolicy (corp)]
allow-cidrs: @["10.0.0.0/8", "192.168.0.0/16"]
notices:     1 (overridden by orgPolicy (corp))
higher-rank vs mandatory: corp policy requires TLS
prepend mandatory err:    allow-cidrs list is frozen by orgPolicy
```

---

[Contents](README.md) · Previous: [4. Graph Laws and Compile-Time Proofs](04-laws-and-proofs.md) · Next: [6. Surfaces, Defaults Sync, and Wire Overlays](06-surfaces-and-wire-overlays.md)
