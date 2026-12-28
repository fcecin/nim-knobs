# Appendix B. Compiler & Runtime Diagnostics Guide

Every compile-time rejection in `nim-knobs` stops `nim c` before codegen. This guide maps the most common compile-time and runtime messages to their exact cause and fix.

## B.1 Compile-Time Prover Rejections (`compilePanel` / `compileSurface` / `emit` / `static:`)

| Diagnostic Pattern | Cause | Fix |
| --- | --- | --- |
| `panel implies (==>) cycle at '...'` (or `gates`, `implies + gates`) | Two or more implication/gate laws form a directed cycle (note: mutual `a --> b; b --> a` is allowed). | Break the cycle so implication and gate edges form a DAG. |
| `panel precedence must place 'default' last` / `duplicate precedence rank` | `default` appears before the end of `precedence`, uses non-lowercase casing, or a rank name is repeated. | Place `default` last in lowercase (or omit it for implicit fallback) and use distinct rank names. |
| `rank '...' is not declared in panel precedence` | `Panel.rank("typo")` or `initOverlayBuilder(..., "typo")` names a rank absent from `precedence`. | Fix the spelling or add the rank to `precedence`. |
| `overlay emit target knob '...' does not exist` / `overlay emit type mismatch` | `builder.emit(key, val)` named an unknown key, mismatched type, passed `Opt[T]`, or tried to emit `Secret[T]` into a non-`Secret` field. | Fix the key/value type, unwrap `Opt[T]`, or keep `Secret[T]` on `Secret` targets. |
| `surface '...' speaks json but panel precedence omits json` (same for `cli`, `env`, `toml`) | A `surface`'s `speaks` codec is missing from `panel`'s `precedence`. | Add the codec rank (`cli`, `env`, `toml`, or `json`) to `precedence`. |
| `surface '...' admits '...' without gate parent '...'` | A `surface` exposes a gated child (`a ?> b`) without admitting `a`. | Add the gate parent to `admits` or remove the child from that surface. |
| `surface '...' admits '...' without required target '...'` / `without implied target '...'` | A `surface` admits `a` in `a --> b` or `a ==> b` without admitting `b` (or non-admitted default-active `a` lacks an admitted or always-on `b`). | Add `b` to `admits` on that surface. |
| `impossible laws: activating '...' forces conflicting knobs` / `unsatisfiable surface '...'` | Forced-active closure (`==>`, `-->`, `?>`, `required`, irrevocable or non-admitted defaults) activates both sides of `a >< b`. | Change the conflicting default, admit the knob so callers can turn it off, or revise the law. |
| `... defaults violate check invariant: <msg>` (or bare `<msg>` on surface defaults) | Struct, panel, or surface defaults fail a `check expr: "msg"` predicate inside `static:` (when no active `required` knob is empty). | Fix the default value(s) or the `check` expression so defaults start valid. |
| `conflicting gate and requires rule between '...' and '...'` / `gated child '...' cannot transitively imply its own gate ancestor '...'` | A gated child tries to require or imply its own gate parent. | Keep `parent ?> child; parent --> child` or sibling laws `parent ?> {c1, c2}; c1 ==> c2`, never upward `child --> parent`. |
| `surface '...' removed key collides with live knob: '...'` / `removed key must not be empty or padded with whitespace` | A `removed` tombstone shares a post-rename wire name, alias, or abbreviation with a live knob, or has empty/whitespace-padded text. | Rename, trim, or remove the tombstone once the live knob name is reused. |
| `surface '...' sets jsonKeys without speaking json` (`compileSurface` API) | A raw `SurfaceSpec` configured a strict `jsonKeys` style (`kebab`/`camel`) without including `json` in `speaks`. | Add `json` to `speaks` or leave `jsonKeys` at `jksFlexible`. |
| `surface '...' uses CLI-reserved knob name / short option` | A CLI surface exposes `help`, `version`, `-h`, or `-v`. | Rename the knob/abbr, or expose it only on non-CLI surfaces (JSON/env/Layer 1). |

## B.2 Runtime Resolution Errors (`Result.err`)

| Diagnostic Pattern | Cause | Resolution |
| --- | --- | --- |
| `<mandatoryMsg>` / `overlay mandates '<key>=<val>' (cannot override with '<cur>')` / `mandatory knob '<key>' is disabled because '<anc>' is not enabled` | A higher or later same-rank overlay conflicted with a `mandatory` scalar, another overlay altered a `mandatory` `prepend` list, or a gate closed over a `mandatory` child. | Remove the conflicting override or drop `mandatory` if overriding is intended. `session` stays unchanged (atomic rollback). |
| `unknown option: --<key>` / `unknown or unexpected option: -<c>...` | Unrecognized CLI flag (values after `=` or `:` are stripped and glued short options `-t...` are truncated before echoing). | Fix the flag name or check `help<Surface>()`. |
| `unknown option: --no-<flag> (use --<flag>=false)` | Passed `--no-tls` style negation. | Pass `--tls=false`. |
| `invalid boolean/integer/unsigned/float/secret value` / `out of range` | Type parser rejected a wire string, out-of-range integer, or non-finite float (`nan`/`inf`); `Secret[T]` parse failures mask the raw input. | Supply a valid scalar matching the knob's type. |
| `nested JSON objects are not supported` / `invalid JSON: duplicate key` | A JSON payload passed a `{...}` object to a built-in scalar/sequence knob (or a duplicate raw key, nested array, or `null` array element). | Pass a scalar value for built-in knobs, opt in with a custom `parseKnobScalar` + `knobs/json` for typed leaf objects, and remove duplicate keys. |
| `lower(session) is non-deterministic or Target contains pointer-compared/incomparable fields` | `knobs/testing` (`auditKnobEffects`/`verifyKnobEffects`) detected that calling `lower(session)` twice on the same baseline produced differing values under `fieldsDiffer`. | Return deterministic value-comparable target structs from `lower` (avoid freshly allocated `ref`/closure fields). |
| `missing required knob: '...'` | An active `required` knob (or surface `requires` key) has an empty or unset value. | Provide the key via overlay/wire input, or pass `checkRequired = false` to `verify<Panel>` for partial policy overlays. |
| `uninitialized KnobSession: construct via initSession` | Attempted to `apply`, `retract`, `retractMany`, or `updatePriv` on a default-zeroed `KnobSession[T]()`. | Construct sessions via `initSession` or `init<Panel>Session()`. |
| `panel mismatch: session was initialized with a different panel` | Passed a session created from one panel to `OtherPanel.apply(...)` / `retract(...)`. | Call `session.apply(...)` or pass the matching panel constant. |
| `caller overlay (<rank>, '<name>') collides with reserved wire overlay` | Passed a caller overlay to `load<Surf>` or `parse<Surf>` using the same `(rank, name)` as a spoken wire codec (`(krJson, "json")`, `(krCli, "cli")`, `(krEnv, "env")`, `(krToml, "toml")`). | Give caller overlays a distinct name or rank (e.g. `parse<Surf>Overlay(js, rank = ..., name = "preset")`). |
| `<conflictMsg>` / `<requiresMsg>` / `<checkMsg>` | Resolved state violated `a >< b`, `a --> b`, or a `check` invariant (including during `updatePriv`). | Adjust conflicting overlays or `priv` fields; failed operations roll back atomically. |

---

[Contents](README.md) · Previous: [A. Syntax & API Reference](appendix-a-reference.md)
