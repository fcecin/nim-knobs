# Appendix B. Compiler & Runtime Diagnostics Guide

Every compile-time rejection in `nim-knobs` stops `nim c` before codegen. This guide maps the most common compile-time and runtime messages to their exact cause and fix.

## B.1 Compile-Time Prover Rejections (`compilePanel` / `compileSurface` / `static:`)

| Diagnostic Pattern | Cause | Fix |
| --- | --- | --- |
| `panel implies (==>) cycle at '...'` (or `requires`, `gates`, `implies + gates`, `implies + requires`) | Two or more laws form a directed cycle. | Break the cycle so dependency/implication edges form a DAG. |
| `panel precedence must place 'default' last` / `duplicate precedence rank` | `default` appears before the end of `precedence`, uses non-lowercase casing, or a rank name is repeated. | Place `default` last in lowercase (or omit it for implicit fallback) and use distinct rank names. |
| `rank '...' is not declared in panel precedence` | `Panel.rank("typo")` names a rank absent from `precedence`. | Fix the spelling or add the rank to `precedence`. |
| `surface '...' speaks json but panel precedence omits json` (same for `cli`, `env`, `toml`) | A `surface`'s `speaks` codec is missing from `panel`'s `precedence`. | Add the codec rank (`cli`, `env`, `toml`, or `json`) to `precedence`. |
| `surface '...' admits '...' without gate parent '...'` | A `surface` exposes a gated child (`a ?> b`) without admitting `a`. | Add the gate parent to `admits` or remove the child from that surface. |
| `surface '...' admits '...' without required target '...'` | A `surface` admits `a` in `a --> b` without admitting `b`. | Add `b` to `admits` on that surface. |
| `impossible laws: activating '...' forces conflicting knobs` / `unsatisfiable surface '...'` | Forced-active closure (`==>`, `-->`, `?>`, `required`, irrevocable or non-admitted defaults) activates both sides of `a >< b`. | Change the conflicting default, admit the knob so callers can turn it off, or revise the law. |
| `... defaults violate check invariant: <msg>` | Struct, panel, or surface defaults fail a `check expr: "msg"` predicate inside `static:`. | Fix the default value(s) or the `check` expression so defaults start valid. |
| `conflicting gate and requires rule between '...' and '...'` / `gated child '...' cannot transitively imply its own gate ancestor '...'` | A gated child tries to require or imply its own gate parent. | Keep `parent ?> child; parent --> child` or sibling laws `parent ?> {c1, c2}; c1 ==> c2`, never upward `child --> parent`. |
| `panel removed key collides with live knob: '...'` | A `removed` tombstone shares a name, alias, or abbreviation with an active knob. | Rename or remove the tombstone once the live knob name is reused. |
| `surface '...' uses CLI-reserved knob name / short option` | A CLI surface exposes `help`, `version`, `-h`, or `-v`. | Rename the knob/abbr, or expose it only on non-CLI surfaces (JSON/env/Layer 1). |

## B.2 Runtime Resolution Errors (`Result.err`)

| Diagnostic Pattern | Cause | Resolution |
| --- | --- | --- |
| `<mandatoryMsg>` / `overlay mandates '<key>=<val>' (cannot override with '<cur>')` / `mandatory knob '<key>' is disabled because '<anc>' is not enabled` | A higher or later same-rank overlay conflicted with a `mandatory` scalar, another overlay extended a `mandatory` `prepend` list, or a gate closed over a `mandatory` child. | Remove the conflicting override or drop `mandatory` if overriding is intended. `session` stays unchanged (atomic rollback). |
| `unknown option: --<key>` / `unknown or unexpected option: -<c>...` | Unrecognized CLI flag (values after `=` or `:` are stripped and glued short options are truncated before echoing). | Fix the flag name or check `help<Surface>()`. |
| `unknown option: --no-<flag> (use --<flag>=false)` | Passed `--no-tls` style negation. | Pass `--tls=false`. |
| `invalid boolean/integer/unsigned/float/secret value` | Type parser rejected a wire string or non-finite float (`nan`/`inf`); `Secret[T]` parse failures mask the raw input. | Supply a valid scalar matching the knob's type. |
| `missing required knob: '...'` | An active `required` knob (or surface `requires` key) has an empty or unset value. | Provide the key via overlay/wire input, or pass `checkRequired = false` to `verify<Panel>` for partial policy overlays. |
| `uninitialized KnobSession: construct via initSession` | Attempted to `apply` or `retract` on a default-zeroed `KnobSession[T]()`. | Construct sessions via `initSession` or `init<Panel>Session()`. |
| `<conflictMsg>` / `<requiresMsg>` / `<checkMsg>` | Resolved state violated `a >< b`, `a --> b`, or a `check` invariant. | Adjust conflicting overlays; failed `apply` rolls back atomically. |

---

[Contents](README.md) · Previous: [A. Syntax & API Reference](appendix-a-reference.md)
