import std/unittest
import knobs
import knobs/internal/[prover, reflect, surface, types]

template failsPanel(spec, groups: untyped): bool =
  not compiles(
    (
      block:
        const p {.used.} = compilePanel(spec, groups)
    )
  )

template failsSurface(spec, sSpec, groups: untyped): bool =
  not compiles(
    (
      block:
        const p = compilePanel(spec, groups)
        const s {.used.} = compileSurface(p, sSpec, groups)
    )
  )

knobs MiniConf:
  alpha bool, "Alpha switch.", abbr = "a"
  beta bool, "Beta switch.", abbr = "b"
  gamma bool, "Gamma switch."
  port uint16, "Port.", default = 8000'u16
  certPath string, "Cert path."
  keyPath string, "Key path."
  items seq[string], "Items."

knobs QuadConf:
  alpha bool, "Alpha."
  beta bool, "Beta."
  gamma bool, "Gamma."
  delta bool, "Delta."

knobs EmptyConf:
  priv hiddenInt, int

type
  MetricsSub* = object
    token* {.knob("Metrics token.").}: string
    port* {.knob("Metrics port.").}: uint16 = 9000'u16

  RestSub* = object
    port* {.knob("REST port.").}: uint16 = 8645'u16
    admin* {.knob("REST admin.").}: bool = false

knobs OptGroupConf:
  reqTok string, "Required token.", required
  optGroup rest, Opt[RestSub], "rest", "rest", "REST server."

knobs ShadowConf:
  token string, "Top-level token."
  group metrics, MetricsSub, "metrics"

knobs AmbigConf:
  group metrics, MetricsSub, "metrics"
  group rest, RestSub, "rest"

knobs PolicyConf:
  minPeers int, "Min peers.", default = 2
  maxPeers int, "Max peers.", default = 10
  ephemeral bool, "Ephemeral mode."
  persistPath string, "Persist path."

# Pure Layer 1 panel with ZERO wire surfaces — default state & overlays proved at CTFE!
panel PurePolicyPanel(p: PolicyConf):
  precedence orgPolicy > cluster > tenant > default

  laws:
    ephemeral >< persistPath do:
      "cannot combine ephemeral with persist-path"
    check p.minPeers >= 0:
      "min-peers must be non-negative"
    check p.minPeers <= p.maxPeers:
      "min-peers cannot exceed max-peers"

const GoodPolicyOverlay = KnobOverlay(
  rank: PurePolicyPanel.rank("orgPolicy"),
  name: "prod",
  entries: @[knobEntry("min-peers", 4), knobEntry("max-peers", 32)],
)

const BadInvariantOverlay = KnobOverlay(
  rank: PurePolicyPanel.rank("orgPolicy"),
  entries: @[knobEntry("min-peers", 50), knobEntry("max-peers", 10)],
)

const BadConflictOverlay = KnobOverlay(
  rank: PurePolicyPanel.rank("tenant"),
  entries: @[knobEntry("ephemeral", true), knobEntry("persist-path", "/data")],
)

static:
  doAssert verifyPurePolicyPanel(GoodPolicyOverlay).isOk()
  doAssert verifyPurePolicyPanel(BadInvariantOverlay).isErr()
  doAssert verifyPurePolicyPanel(BadConflictOverlay).isErr()

const MiniGroups = [("mini", "MiniConf", schemaMetas(MiniConf()))]
const QuadGroups = [("quad", "QuadConf", schemaMetas(QuadConf()))]
const ShadowGroups = [("shadow", "ShadowConf", schemaMetas(ShadowConf()))]
const AmbigGroups = [("ambig", "AmbigConf", schemaMetas(AmbigConf()))]
const EmptyAndMiniGroups = [
  ("empty", "EmptyConf", schemaMetas(EmptyConf())),
  ("mini", "MiniConf", schemaMetas(MiniConf())),
]
const OptGroupGroups = [("og", "OptGroupConf", schemaMetas(OptGroupConf()))]

const ValidMiniPanel = compilePanel(PanelSpec(precedence: @["cli", "default"]), MiniGroups)

suite "compile-time panel & surface prover rejects every unsound specification":
  test "positive control, open precedence ranks, non-bool requires, and exact resolution":
    check not failsSurface(
      PanelSpec(
        precedence: @["cli", "orgPolicy", "tenant", "default"],
        requires: @[KnobRequiresRule(src: "cert-path", dst: "key-path")],
        conflicts: @[KnobConflictRule(a: "alpha", b: "beta")],
      ),
      SurfaceSpec(name: "S", speaks: @["cli"], admits: @["MiniConf"]),
      MiniGroups,
    )

    # Exact knob resolution: `hidden {token}` binds to `token`, not `metrics-token`.
    const shadowCompiled =
      compilePanel(PanelSpec(precedence: @["cli"], hiddens: @["token"]), ShadowGroups)
    check shadowCompiled.hiddenKeys == @["token"]

    check failsPanel(
      PanelSpec(precedence: @["cli"]), [("alpha", "MiniConf", schemaMetas(MiniConf()))]
    )
    check failsPanel(PanelSpec(precedence: @["cli"], hiddens: @["port"]), AmbigGroups)

    check:
      PurePolicyPanel.rank("orgPolicy") == KnobRank("orgPolicy")
      not compiles(PurePolicyPanel.rank("nonexistent"))

  test "precedence, wire codecs, removed collisions, duplicate, unknown, glob, and type checks":
    check:
      failsPanel(PanelSpec(precedence: @[]), MiniGroups)
      failsPanel(PanelSpec(precedence: @["cli", "cli"]), MiniGroups)
      failsPanel(PanelSpec(precedence: @["orgPolicy", "orgpolicy"]), MiniGroups)
      failsPanel(PanelSpec(precedence: @["123bad"]), MiniGroups)
      failsPanel(PanelSpec(precedence: @["bad rank"]), MiniGroups)
      failsPanel(PanelSpec(precedence: @["default", "cli"]), MiniGroups)
      failsPanel(PanelSpec(precedence: @["cli", "Default"]), MiniGroups)

      # Surface speaking a wire codec omitted from precedence or bad env/toml settings.
      failsSurface(
        PanelSpec(precedence: @["cli", "default"]),
        SurfaceSpec(
          name: "S", speaks: @["cli", "env"], envPrefixes: @["APP"], admits: @["MiniConf"]
        ),
        MiniGroups,
      )
      failsSurface(
        PanelSpec(precedence: @["cli", "default"]),
        SurfaceSpec(name: "S", speaks: @["json"], admits: @["MiniConf"]),
        MiniGroups,
      )
      # Env-only surface without CLI is ALLOWED when env rank & prefix exist!
      not failsSurface(
        PanelSpec(precedence: @["env", "default"]),
        SurfaceSpec(
          name: "EnvOnly",
          speaks: @["env"],
          envPrefixes: @["APP"],
          admits: @["MiniConf"],
        ),
        MiniGroups,
      )
      failsSurface(
        PanelSpec(precedence: @["cli", "env", "default"]),
        SurfaceSpec(
          name: "S", speaks: @["cli", "env"], envPrefixes: @["  "], admits: @["MiniConf"]
        ),
        MiniGroups,
      )
      failsSurface(
        PanelSpec(precedence: @["cli", "toml", "default"]),
        SurfaceSpec(
          name: "S", speaks: @["cli", "toml"], tomlVia: "port", admits: @["MiniConf"]
        ),
        MiniGroups,
      )
      failsSurface(
        PanelSpec(precedence: @["cli", "env", "default"]),
        SurfaceSpec(name: "S", speaks: @["cli", "env"], admits: @["MiniConf"]),
        MiniGroups,
      )
      failsSurface(
        PanelSpec(precedence: @["cli", "toml", "default"]),
        SurfaceSpec(name: "S", speaks: @["cli", "toml"], admits: @["MiniConf"]),
        MiniGroups,
      )

      # Removed key colliding with a live knob/abbr or duplicated.
      failsPanel(
        PanelSpec(
          precedence: @["cli"], removed: @[KnobKeyMsgRule(key: "port", msg: "gone")]
        ),
        MiniGroups,
      )
      failsPanel(
        PanelSpec(
          precedence: @["cli"],
          removed: @[KnobKeyMsgRule(key: "a", msg: "collides with abbr")],
        ),
        MiniGroups,
      )
      failsPanel(
        PanelSpec(
          precedence: @["cli"],
          removed: @[
            KnobKeyMsgRule(key: "old-key", msg: "m1"),
            KnobKeyMsgRule(key: "old_key", msg: "m2"),
          ],
        ),
        MiniGroups,
      )

      # Empty group validates RHS; gated child cannot imply gate ancestor; etc.
      failsPanel(
        PanelSpec(precedence: @["cli"], implies: @[("empty", "totallyBogus")]),
        EmptyAndMiniGroups,
      )
      failsPanel(
        PanelSpec(precedence: @["cli"], implies: @[("rest-admin", "rest")]),
        OptGroupGroups,
      )
      failsPanel(
        PanelSpec(
          precedence: @["cli"],
          gates: @[("alpha", "beta")],
          implies: @[("beta", "gamma"), ("gamma", "alpha")],
        ),
        MiniGroups,
      )
      failsSurface(
        PanelSpec(precedence: @["cli", "env", "default"]),
        SurfaceSpec(
          name: "S", speaks: @["cli", "env"], envPrefixes: @["___"], admits: @["MiniConf"]
        ),
        MiniGroups,
      )
      failsSurface(
        PanelSpec(precedence: @["cli", "env", "default"]),
        SurfaceSpec(
          name: "S", speaks: @["cli", "env"], envPrefixes: @["..."], admits: @["MiniConf"]
        ),
        MiniGroups,
      )
      failsSurface(
        PanelSpec(precedence: @["cli", "env", "default"]),
        SurfaceSpec(
          name: "S",
          speaks: @["cli", "env"],
          envPrefixes: @["3SCALE"],
          admits: @["MiniConf"],
        ),
        MiniGroups,
      )
      failsPanel(
        PanelSpec(
          precedence: @["cli"], removed: @[KnobKeyMsgRule(key: "", msg: "empty")]
        ),
        MiniGroups,
      )
      failsSurface(
        PanelSpec(precedence: @["cli", "default"]),
        SurfaceSpec(name: "S", speaks: @["cli"], admits: @["rest"]),
        OptGroupGroups,
      )
      failsSurface(
        PanelSpec(precedence: @["cli", "default"]),
        SurfaceSpec(
          name: "S",
          speaks: @["cli"],
          admits: @["MiniConf"],
          defaults: @[("port", "1"), ("port", "2")],
        ),
        MiniGroups,
      )

      # Unknown knob, zero-match glob, non-seq prepend, non-bool implies/gates.
      failsPanel(PanelSpec(precedence: @["cli"], hiddens: @["doesNotExist"]), MiniGroups)
      failsPanel(PanelSpec(precedence: @["cli"], hiddens: @["zzz-*"]), MiniGroups)
      failsPanel(PanelSpec(precedence: @["cli"], prepends: @["port"]), MiniGroups)
      failsPanel(PanelSpec(precedence: @["cli"], implies: @[("port", "alpha")]), MiniGroups)
      failsPanel(PanelSpec(precedence: @["cli"], implies: @[("alpha", "port")]), MiniGroups)
      failsPanel(PanelSpec(precedence: @["cli"], gates: @[("port", "items")]), MiniGroups)
      failsPanel(
        PanelSpec(precedence: @["cli"]),
        [("a", "A", schemaMetas(MiniConf())), ("b", "B", schemaMetas(MiniConf()))],
      )

  test "self-targets, cycles, cross-law >< contradictions, and surface contradictions":
    check:
      failsPanel(
        PanelSpec(precedence: @["cli"], implies: @[("alpha", "alpha")]), MiniGroups
      )
      failsPanel(
        PanelSpec(
          precedence: @["cli"],
          requires: @[KnobRequiresRule(src: "alpha", dst: "alpha")],
        ),
        MiniGroups,
      )
      failsPanel(
        PanelSpec(
          precedence: @["cli"], conflicts: @[KnobConflictRule(a: "alpha", b: "alpha")]
        ),
        MiniGroups,
      )

      # Cycles (individual and combined union).
      failsPanel(
        PanelSpec(
          precedence: @["cli"], implies: @[("alpha", "beta"), ("beta", "alpha")]
        ),
        MiniGroups,
      )
      failsPanel(
        PanelSpec(
          precedence: @["cli"],
          requires: @[
            KnobRequiresRule(src: "alpha", dst: "beta"),
            KnobRequiresRule(src: "beta", dst: "alpha"),
          ],
        ),
        MiniGroups,
      )
      failsPanel(
        PanelSpec(
          precedence: @["cli"],
          implies: @[("alpha", "beta")],
          gates: @[("alpha", "beta")],
        ),
        MiniGroups,
      )
      failsPanel(
        PanelSpec(
          precedence: @["cli"],
          requires: @[KnobRequiresRule(src: "beta", dst: "alpha")],
          gates: @[("alpha", "beta")],
        ),
        MiniGroups,
      )

      # Cross-law `><` impossibility proofs at CTFE:
      failsPanel(
        PanelSpec(
          precedence: @["cli"],
          implies: @[("alpha", "beta")],
          conflicts: @[KnobConflictRule(a: "alpha", b: "beta")],
        ),
        MiniGroups,
      )
      failsPanel(
        PanelSpec(
          precedence: @["cli"],
          implies: @[("alpha", "beta"), ("beta", "gamma")],
          conflicts: @[KnobConflictRule(a: "alpha", b: "gamma")],
        ),
        MiniGroups,
      )
      failsPanel(
        PanelSpec(
          precedence: @["cli"],
          requires: @[KnobRequiresRule(src: "alpha", dst: "beta")],
          conflicts: @[KnobConflictRule(a: "alpha", b: "beta")],
        ),
        MiniGroups,
      )
      failsPanel(
        PanelSpec(
          precedence: @["cli"],
          gates: @[("alpha", "beta")],
          conflicts: @[KnobConflictRule(a: "beta", b: "alpha")],
        ),
        MiniGroups,
      )
      failsPanel(
        PanelSpec(
          precedence: @["cli"],
          implies: @[("alpha", "beta"), ("alpha", "gamma")],
          conflicts: @[KnobConflictRule(a: "beta", b: "gamma")],
        ),
        MiniGroups,
      )
      failsPanel(
        PanelSpec(
          precedence: @["cli"],
          requires: @[
            KnobRequiresRule(src: "alpha", dst: "beta"),
            KnobRequiresRule(src: "alpha", dst: "gamma"),
          ],
          conflicts: @[KnobConflictRule(a: "beta", b: "gamma")],
        ),
        MiniGroups,
      )
      failsPanel(
        PanelSpec(
          precedence: @["cli"],
          implies: @[("alpha", "beta")],
          requires: @[KnobRequiresRule(src: "beta", dst: "gamma")],
          conflicts: @[KnobConflictRule(a: "alpha", b: "gamma")],
        ),
        MiniGroups,
      )
      failsPanel(
        PanelSpec(
          precedence: @["cli"],
          gates: @[("gamma", "alpha")],
          implies: @[("alpha", "beta")],
          conflicts: @[KnobConflictRule(a: "beta", b: "gamma")],
        ),
        MiniGroups,
      )
      not failsPanel(
        PanelSpec(
          precedence: @["cli"],
          gates: @[("alpha", "cert-path"), ("alpha", "key-path")],
          requires: @[KnobRequiresRule(src: "cert-path", dst: "key-path")],
        ),
        MiniGroups,
      )
      not failsPanel(
        PanelSpec(
          precedence: @["cli"],
          gates: @[("alpha", "cert-path")],
          requires: @[KnobRequiresRule(src: "alpha", dst: "cert-path")],
        ),
        MiniGroups,
      )
      not failsSurface(
        PanelSpec(
          precedence: @["cli"], conflicts: @[KnobConflictRule(a: "alpha", b: "beta")]
        ),
        SurfaceSpec(
          name: "S",
          speaks: @["cli"],
          admits: @["MiniConf"],
          requires: @[KnobKeyMsgRule(key: "alpha"), KnobKeyMsgRule(key: "beta")],
        ),
        MiniGroups,
      )
      failsSurface(
        PanelSpec(
          precedence: @["cli"], conflicts: @[KnobConflictRule(a: "cert-path", b: "key-path")]
        ),
        SurfaceSpec(
          name: "S",
          speaks: @["cli"],
          admits: @["MiniConf"],
          requires: @[KnobKeyMsgRule(key: "cert-path"), KnobKeyMsgRule(key: "key-path")],
        ),
        MiniGroups,
      )
      failsSurface(
        PanelSpec(
          precedence: @["cli"],
          requires: @[KnobRequiresRule(src: "cert-path", dst: "port")],
          conflicts: @[KnobConflictRule(a: "port", b: "key-path")],
        ),
        SurfaceSpec(
          name: "S",
          speaks: @["cli"],
          admits: @["MiniConf"],
          requires: @[KnobKeyMsgRule(key: "cert-path"), KnobKeyMsgRule(key: "key-path")],
        ),
        MiniGroups,
      )
      failsPanel(
        PanelSpec(
          precedence: @["orgPolicy"],
          conflicts: @[KnobConflictRule(a: "req-a", b: "req-b")],
        ),
        [
          (
            "b",
            "B",
            @[
              KnobMeta(name: "req-a", desc: "A.", typeName: "string", required: true),
              KnobMeta(name: "req-b", desc: "B.", typeName: "string", required: true),
            ],
          )
        ],
      )
      failsPanel(
        PanelSpec(
          precedence: @["orgPolicy"],
          gates: @[("gate", "kid")],
          requires: @[KnobRequiresRule(src: "tok", dst: "gate")],
          conflicts: @[KnobConflictRule(a: "kid", b: "tok")],
        ),
        [
          (
            "b",
            "B",
            @[
              KnobMeta(name: "tok", desc: "Token.", typeName: "string", required: true),
              KnobMeta(name: "gate", desc: "Gate.", typeName: "bool", isBool: true),
              KnobMeta(name: "kid", desc: "Kid.", typeName: "string", required: true),
            ],
          )
        ],
      )
      failsSurface(
        PanelSpec(
          precedence: @["cli"],
          gates: @[("alpha", "cert-path"), ("alpha", "key-path")],
          conflicts: @[KnobConflictRule(a: "cert-path", b: "key-path")],
        ),
        SurfaceSpec(
          name: "GS",
          speaks: @["cli"],
          admits: @["MiniConf"],
          requires: @[KnobKeyMsgRule(key: "cert-path"), KnobKeyMsgRule(key: "key-path")],
        ),
        MiniGroups,
      )
      failsPanel(
        PanelSpec(
          precedence: @["orgPolicy"], conflicts: @[KnobConflictRule(a: "tok", b: "tls")]
        ),
        [
          (
            "b",
            "B",
            @[
              KnobMeta(name: "tok", desc: "Token.", typeName: "string", required: true),
              KnobMeta(name: "tls", desc: "TLS.", typeName: "bool", isBool: true),
            ],
          )
        ],
      )
      failsSurface(
        PanelSpec(
          precedence: @["cli", "default"], conflicts: @[KnobConflictRule(a: "x", b: "d")]
        ),
        SurfaceSpec(name: "Cli", speaks: @["cli"], admits: @["x"]),
        [
          (
            "b",
            "B",
            @[
              KnobMeta(
                name: "d",
                desc: "Default on.",
                typeName: "bool",
                defaultValue: "true",
                isBool: true,
              ),
              KnobMeta(name: "x", desc: "X.", typeName: "bool", isBool: true),
            ],
          )
        ],
      )

      # Surface contradictions: admit+forbid, missing target of implies/requires/gates.
      failsSurface(
        PanelSpec(precedence: @["cli"]),
        SurfaceSpec(
          name: "S",
          speaks: @["cli"],
          admits: @["MiniConf"],
          forbids: @[KnobKeyMsgRule(key: "alpha")],
        ),
        MiniGroups,
      )
      failsSurface(
        PanelSpec(precedence: @["cli"], implies: @[("alpha", "beta")]),
        SurfaceSpec(
          name: "S",
          speaks: @["cli"],
          admits: @["alpha"],
          forbids: @[KnobKeyMsgRule(key: "beta")],
        ),
        MiniGroups,
      )
      failsSurface(
        PanelSpec(
          precedence: @["cli"],
          requires: @[KnobRequiresRule(src: "alpha", dst: "beta")],
        ),
        SurfaceSpec(
          name: "S",
          speaks: @["cli"],
          admits: @["alpha"],
          forbids: @[KnobKeyMsgRule(key: "beta")],
        ),
        MiniGroups,
      )
      failsSurface(
        PanelSpec(precedence: @["cli"], gates: @[("alpha", "items")]),
        SurfaceSpec(name: "S", speaks: @["cli"], admits: @["items"]),
        MiniGroups,
      )

  test "CTFE default value proofs: check invariants, >< conflicts, CLI-only reserved names, and surface sync":
    check:
      compiles(
        (
          block:
            static:
              assertSchemaUnique(
                @[
                  KnobMeta(name: "valid-flag", abbr: "x", desc: "Ok."),
                  KnobMeta(name: "a", abbr: "a", desc: "Single-letter own abbr ok."),
                  # Layer 1 allows `help` and `version` (only Layer 2 CLI surfaces reserve them!).
                  KnobMeta(name: "help", desc: "Non-CLI knob named help."),
                  KnobMeta(name: "version", desc: "Non-CLI knob named version."),
                ]
              )
        )
      )
      compiles(
        (
          block:
            static:
              let okSurf = CompiledSurface(
                name: "S", metas: schemaMetas(MiniConf()), defaults: @[("port", "9000")]
              )
              discard syncSurfaceDefaults(ValidMiniPanel, MiniConf(), okSurf)
        )
      )

    # CLI surface rejects reserved `help`/`version`/`h`/`v` while JSON surface allows `version`!
    check:
      failsSurface(
        PanelSpec(precedence: @["cli", "default"]),
        SurfaceSpec(name: "CliHelp", speaks: @["cli"], admits: @["version"]),
        [("b", "B", @[KnobMeta(name: "version", desc: "Version.", typeName: "string")])],
      )
      not failsSurface(
        PanelSpec(precedence: @["json", "default"]),
        SurfaceSpec(name: "JsonVer", speaks: @["json"], admits: @["version"]),
        [("b", "B", @[KnobMeta(name: "version", desc: "Version.", typeName: "string")])],
      )

    check:
      not compiles(
        (
          block:
            func checkPolicy(x: PolicyConf): Result[void, string] =
              if x.minPeers <= x.maxPeers: ok() else: err("min-peers cannot exceed max-peers")
            const groups = [("p", "PolicyConf", schemaMetas(PolicyConf()))]
            const p = compilePanel(PanelSpec(precedence: @["cli", "default"]), groups)
            const badSurf = compileSurface(
              p,
              SurfaceSpec(
                name: "BadCli",
                speaks: @["cli"],
                admits: @["PolicyConf"],
                defaults: @[("min-peers", "100")],
              ),
              groups,
            )
            const _ = syncSurfaceDefaults(p, PolicyConf(), badSurf, invariant = checkPolicy)
        )
      )
      compiles(
        (
          block:
            func checkPolicy(x: PolicyConf): Result[void, string] =
              if x.minPeers <= x.maxPeers: ok() else: err("min-peers cannot exceed max-peers")
            const groups = [("p", "PolicyConf", schemaMetas(PolicyConf()))]
            const p = compilePanel(PanelSpec(precedence: @["cli", "default"]), groups)
            const goodSurf = compileSurface(
              p,
              SurfaceSpec(
                name: "GoodCli",
                speaks: @["cli"],
                admits: @["PolicyConf"],
                defaults: @[("min-peers", "5")],
              ),
              groups,
            )
            const _ = syncSurfaceDefaults(p, PolicyConf(), goodSurf, invariant = checkPolicy)
        )
      )

    # All CTFE default/invariant/conflict proofs tested via non-exported local types
    # paired with positive controls (never false-green from top-level `*` export errors).
    check:
      not compiles(
        (
          block:
            type LowPortObj = object
              port {.knob("Port.").}: int = 80
            func checkPort(x: LowPortObj): Result[void, string] =
              if x.port >= 1024: ok() else: err("port must be >= 1024")
            const p = compilePanel(
              PanelSpec(precedence: @["cli", "default"]),
              [("b", "LowPortObj", schemaMetas(LowPortObj()))],
            )
            static:
              let r = initSession(p, LowPortObj(), invariant = checkPort)
              doAssert r.isOk()
        )
      )
      compiles(
        (
          block:
            type HighPortObj = object
              port {.knob("Port.").}: int = 8080
            func checkPort(x: HighPortObj): Result[void, string] =
              if x.port >= 1024: ok() else: err("port must be >= 1024")
            const p = compilePanel(
              PanelSpec(precedence: @["cli", "default"]),
              [("b", "HighPortObj", schemaMetas(HighPortObj()))],
            )
            static:
              let r = initSession(p, HighPortObj(), invariant = checkPort)
              doAssert r.isOk()
        )
      )

    check:
      not compiles(
        (
          block:
            type ScaleObj = object
              autoscale {.knob("Autoscale.").}: bool = true
              replicas {.knob("Replicas.").}: int = 3
            const p = compilePanel(
              PanelSpec(
                precedence: @["cli", "default"],
                requires: @[KnobRequiresRule(src: "autoscale", dst: "replicas")],
              ),
              [("s", "ScaleObj", schemaMetas(ScaleObj()))],
            )
            static:
              let r = initSession(p, ScaleObj())
              doAssert r.isOk()
        )
      )
      compiles(
        (
          block:
            type ScaleOffObj = object
              autoscale {.knob("Autoscale.").}: bool = false
              replicas {.knob("Replicas.").}: int = 3
            const p = compilePanel(
              PanelSpec(
                precedence: @["cli", "default"],
                requires: @[KnobRequiresRule(src: "autoscale", dst: "replicas")],
              ),
              [("s", "ScaleOffObj", schemaMetas(ScaleOffObj()))],
            )
            static:
              let r = initSession(p, ScaleOffObj())
              doAssert r.isOk()
        )
      )

    check:
      not compiles(
        (
          block:
            type BrokenConflictObj = object
              a {.knob("A.").}: bool = true
              b {.knob("B.").}: bool = true
            const p = compilePanel(
              PanelSpec(
                precedence: @["orgPolicy", "default"],
                conflicts: @[KnobConflictRule(a: "a", b: "b")],
              ),
              [("x", "BrokenConflictObj", schemaMetas(BrokenConflictObj()))],
            )
            static:
              let r = initSession(p, BrokenConflictObj())
              doAssert r.isOk()
        )
      )
      compiles(
        (
          block:
            type GoodConflictObj = object
              a {.knob("A.").}: bool = true
              b {.knob("B.").}: bool = false
            const p = compilePanel(
              PanelSpec(
                precedence: @["orgPolicy", "default"],
                conflicts: @[KnobConflictRule(a: "a", b: "b")],
              ),
              [("x", "GoodConflictObj", schemaMetas(GoodConflictObj()))],
            )
            static:
              let r = initSession(p, GoodConflictObj())
              doAssert r.isOk()
        )
      )

    check:
      not compiles(
        (
          block:
            type OptDirObj = object
              ephemeral {.knob("Ephemeral.").}: bool
              dataDir {.knob("Dir.").}: Opt[string] = Opt.some("/var/lib")
            const g = [("x", "OptDirObj", schemaMetas(OptDirObj()))]
            const p = compilePanel(
              PanelSpec(
                precedence: @["cli", "default"],
                conflicts: @[KnobConflictRule(a: "ephemeral", b: "data-dir")],
              ),
              g,
            )
            const s {.used.} = compileSurface(
              p, SurfaceSpec(name: "S", speaks: @["cli"], admits: @["ephemeral"]), g
            )
        )
      )
      compiles(
        (
          block:
            type OptDirObj = object
              ephemeral {.knob("Ephemeral.").}: bool
              dataDir {.knob("Dir.").}: Opt[string] = Opt.some("/var/lib")
            const g = [("x", "OptDirObj", schemaMetas(OptDirObj()))]
            const p = compilePanel(
              PanelSpec(
                precedence: @["cli", "default"],
                conflicts: @[KnobConflictRule(a: "ephemeral", b: "data-dir")],
              ),
              g,
            )
            const s {.used.} = compileSurface(
              p,
              SurfaceSpec(
                name: "S", speaks: @["cli"], admits: @["ephemeral", "data-dir"]
              ),
              g,
            )
        )
      )

    check:
      not compiles(
        (
          block:
            type IrrevocableOptObj = object
              nocache {.knob("No cache.").}: bool
              workers {.knob("Workers.").}: Opt[int] = Opt.some(4)
            const p {.used.} = compilePanel(
              PanelSpec(
                precedence: @["orgPolicy", "default"],
                conflicts: @[KnobConflictRule(a: "nocache", b: "workers")],
              ),
              [("x", "IrrevocableOptObj", schemaMetas(IrrevocableOptObj()))],
            )
        )
      )
      compiles(
        (
          block:
            type RevocableOptObj = object
              nocache {.knob("No cache.").}: bool
              workers {.knob("Workers.").}: Opt[int]
            const p {.used.} = compilePanel(
              PanelSpec(
                precedence: @["orgPolicy", "default"],
                conflicts: @[KnobConflictRule(a: "nocache", b: "workers")],
              ),
              [("x", "RevocableOptObj", schemaMetas(RevocableOptObj()))],
            )
        )
      )

    check:
      not compiles(
        (
          block:
            type SurfOptObj = object
              level {.knob("Level.").}: Opt[int]
              quiet {.knob("Quiet.").}: bool
              turbo {.knob("Turbo.").}: bool
            const g = [("x", "SurfOptObj", schemaMetas(SurfOptObj()))]
            const p = compilePanel(
              PanelSpec(
                precedence: @["cli", "default"],
                implies: @[("turbo", "quiet")],
                conflicts: @[KnobConflictRule(a: "level", b: "quiet")],
              ),
              g,
            )
            const s {.used.} = compileSurface(
              p,
              SurfaceSpec(
                name: "S",
                speaks: @["cli"],
                admits: @["SurfOptObj"],
                defaults: @[("level", "5")],
              ),
              g,
            )
        )
      )
      compiles(
        (
          block:
            type SurfOptObj = object
              level {.knob("Level.").}: Opt[int]
              quiet {.knob("Quiet.").}: bool
              turbo {.knob("Turbo.").}: bool
            const g = [("x", "SurfOptObj", schemaMetas(SurfOptObj()))]
            const p = compilePanel(
              PanelSpec(
                precedence: @["cli", "default"],
                implies: @[("turbo", "quiet")],
                conflicts: @[KnobConflictRule(a: "level", b: "quiet")],
              ),
              g,
            )
            const s {.used.} = compileSurface(
              p, SurfaceSpec(name: "S", speaks: @["cli"], admits: @["SurfOptObj"]), g
            )
        )
      )

    check not compiles(
      (
        block:
          static:
            const cPanel = compilePanel(
              PanelSpec(
                precedence: @["cli", "default"],
                conflicts: @[KnobConflictRule(a: "alpha", b: "beta")],
              ),
              MiniGroups,
            )
            let badDef = CompiledSurface(
              name: "S",
              metas: schemaMetas(MiniConf()),
              defaults: @[("alpha", "true"), ("beta", "true")],
            )
            discard syncSurfaceDefaults(cPanel, MiniConf(), badDef)
      )
    )

    check:
      not compiles(
        (
          block:
            static:
              assertSchemaUnique(@[KnobMeta(name: "-leading", desc: "Bad.")])
        )
      )
      not compiles(
        (
          block:
            static:
              assertSchemaUnique(@[KnobMeta(name: "bad--name", desc: "Bad.")])
        )
      )
      not compiles(
        (
          block:
            static:
              assertSchemaUnique(@[KnobMeta(name: "foo", abbr: "a=b", desc: "Bad.")])
        )
      )
      not compiles(
        (
          block:
            static:
              assertSchemaUnique(@[KnobMeta(name: "foo", alias: "a=b", desc: "Bad.")])
        )
      )
      not compiles(
        (
          block:
            static:
              assertSchemaUnique(
                @[
                  KnobMeta(name: "port", abbr: "p", desc: "Port."),
                  KnobMeta(name: "profile", abbr: "P", desc: "Case collision."),
                ]
              )
        )
      )
      not compiles(
        (
          block:
            static:
              assertSchemaUnique(
                @[
                  KnobMeta(name: "p", desc: "Flag p."),
                  KnobMeta(name: "port", abbr: "p", desc: "Collides with name p."),
                ]
              )
        )
      )
      not compiles(
        (
          block:
            static:
              let badSurf = CompiledSurface(
                name: "S",
                metas: schemaMetas(MiniConf()),
                defaults: @[("port", "not-a-uint16")],
              )
              discard syncSurfaceDefaults(ValidMiniPanel, MiniConf(), badSurf)
        )
      )
      not compiles(
        (
          block:
            static:
              const ogPanel = compilePanel(
                PanelSpec(precedence: @["cli", "default"]), OptGroupGroups
              )
              let badOptDef = CompiledSurface(
                name: "S",
                metas: schemaMetas(OptGroupConf()),
                defaults: @[("rest-port", "9000")],
              )
              discard syncSurfaceDefaults(ogPanel, OptGroupConf(), badOptDef)
        )
      )
      not compiles(
        (
          block:
            static:
              const lawPanel = compilePanel(
                PanelSpec(
                  precedence: @["cli", "default"],
                  implies: @[("alpha", "beta")],
                  requires: @[KnobRequiresRule(src: "beta", dst: "gamma")],
                ),
                MiniGroups,
              )
              let badDef = CompiledSurface(
                name: "S",
                metas: schemaMetas(MiniConf()),
                defaults: @[("alpha", "true")],
              )
              discard syncSurfaceDefaults(lawPanel, MiniConf(), badDef)
        )
      )
      failsPanel(
        PanelSpec(
          precedence: @["cli", "default"],
          gates: @[("alpha", "beta"), ("delta", "gamma")],
          implies: @[("beta", "gamma"), ("delta", "alpha")],
        ),
        QuadGroups,
      )
      not failsPanel(
        PanelSpec(
          precedence: @["cli", "default"],
          gates: @[("alpha", "beta"), ("delta", "gamma")],
          implies: @[("beta", "gamma")],
        ),
        QuadGroups,
      )
      not failsPanel(
        PanelSpec(
          precedence: @["cli", "default"],
          gates: @[("alpha", "beta"), ("alpha", "gamma")],
          implies: @[("beta", "gamma")],
        ),
        MiniGroups,
      )
      failsSurface(
        PanelSpec(precedence: @["cli", "default"], implies: @[("rest-tls", "certs")]),
        SurfaceSpec(
          name: "PlainRestCli",
          speaks: @["cli"],
          admits: @["rest", "rest-port"],
          forbids: @[KnobKeyMsgRule(key: "rest-tls"), KnobKeyMsgRule(key: "certs")],
        ),
        @[
          (
            "b",
            "B",
            @[
              KnobMeta(
                name: "rest", fieldName: "rest", desc: "Rest.", typeName: "bool",
                defaultValue: "false", isBool: true,
              ),
              KnobMeta(
                name: "rest-port", fieldName: "port", desc: "Port.", typeName: "uint16",
                defaultValue: "8645", parent: "rest",
              ),
              KnobMeta(
                name: "rest-tls", fieldName: "tls", desc: "Tls.", typeName: "bool",
                defaultValue: "true", parent: "rest", isBool: true,
              ),
              KnobMeta(
                name: "certs", fieldName: "certs", desc: "Certs.", typeName: "bool",
                defaultValue: "false", isBool: true,
              ),
            ],
          )
        ],
      )
      not failsSurface(
        PanelSpec(precedence: @["cli", "default"], implies: @[("rest-tls", "certs")]),
        SurfaceSpec(
          name: "FullRestCli",
          speaks: @["cli"],
          admits: @["rest", "rest-port", "rest-tls", "certs"],
        ),
        @[
          (
            "b",
            "B",
            @[
              KnobMeta(
                name: "rest", fieldName: "rest", desc: "Rest.", typeName: "bool",
                defaultValue: "false", isBool: true,
              ),
              KnobMeta(
                name: "rest-port", fieldName: "port", desc: "Port.", typeName: "uint16",
                defaultValue: "8645", parent: "rest",
              ),
              KnobMeta(
                name: "rest-tls", fieldName: "tls", desc: "Tls.", typeName: "bool",
                defaultValue: "true", parent: "rest", isBool: true,
              ),
              KnobMeta(
                name: "certs", fieldName: "certs", desc: "Certs.", typeName: "bool",
                defaultValue: "false", isBool: true,
              ),
            ],
          )
        ],
      )
      failsSurface(
        PanelSpec(precedence: @["cli", "default"], implies: @[("src", "dst")]),
        SurfaceSpec(name: "S", speaks: @["cli"], admits: @["other"]),
        @[
          (
            "b",
            "B",
            @[
              KnobMeta(
                name: "src", fieldName: "src", desc: "Src.", typeName: "bool",
                defaultValue: "true", isBool: true,
              ),
              KnobMeta(
                name: "dst", fieldName: "dst", desc: "Dst.", typeName: "bool",
                defaultValue: "false", isBool: true,
              ),
              KnobMeta(
                name: "other", fieldName: "other", desc: "Other.", typeName: "bool",
                defaultValue: "false", isBool: true,
              ),
            ],
          )
        ],
      )
      failsSurface(
        PanelSpec(precedence: @["cli", "default"], gates: @[("gate", "tok")]),
        SurfaceSpec(name: "OmitGateReq", speaks: @["cli"], admits: @["relay"]),
        @[
          (
            "b",
            "B",
            @[
              KnobMeta(
                name: "relay", fieldName: "relay", desc: "Relay.", typeName: "bool",
                defaultValue: "false", isBool: true,
              ),
              KnobMeta(
                name: "gate", fieldName: "gate", desc: "Gate.", typeName: "bool",
                defaultValue: "true", isBool: true,
              ),
              KnobMeta(
                name: "tok", fieldName: "tok", desc: "Tok.", typeName: "string",
                defaultValue: "", required: true,
              ),
            ],
          )
        ],
      )
      failsSurface(
        PanelSpec(precedence: @["cli", "default"]),
        SurfaceSpec(name: "OmitOptReq", speaks: @["cli"], admits: @["relay"]),
        @[
          (
            "b",
            "B",
            @[
              KnobMeta(
                name: "relay", fieldName: "relay", desc: "Relay.", typeName: "bool",
                defaultValue: "false", isBool: true,
              ),
              KnobMeta(
                name: "metrics", fieldName: "metrics", desc: "Metrics.", typeName: "bool",
                defaultValue: "true", isBool: true,
              ),
              KnobMeta(
                name: "metrics-token", fieldName: "token", desc: "Token.", typeName: "string",
                defaultValue: "", parent: "metrics", required: true,
              ),
            ],
          )
        ],
      )
      # Non-admitted default-active requires source behind reachable gate is rejected.
      failsSurface(
        PanelSpec(
          precedence: @["cli", "default"],
          gates: @[("gate", "child")],
          requires: @[KnobRequiresRule(src: "child", dst: "target")],
        ),
        SurfaceSpec(name: "BadReqGate", speaks: @["cli"], admits: @["gate"]),
        @[
          (
            "b",
            "B",
            @[
              KnobMeta(
                name: "gate", fieldName: "gate", desc: "Gate.", typeName: "bool",
                defaultValue: "false", isBool: true,
              ),
              KnobMeta(
                name: "child", fieldName: "child", desc: "Child.", typeName: "bool",
                defaultValue: "true", isBool: true, defaultActive: true,
              ),
              KnobMeta(
                name: "target", fieldName: "target", desc: "Target.", typeName: "string",
                defaultValue: "",
              ),
            ],
          )
        ],
      )
      not failsSurface(
        PanelSpec(
          precedence: @["cli", "default"],
          gates: @[("gate", "child")],
          requires: @[KnobRequiresRule(src: "child", dst: "target")],
        ),
        SurfaceSpec(name: "OkReqGate", speaks: @["cli"], admits: @["gate", "target"]),
        @[
          (
            "b",
            "B",
            @[
              KnobMeta(
                name: "gate", fieldName: "gate", desc: "Gate.", typeName: "bool",
                defaultValue: "false", isBool: true,
              ),
              KnobMeta(
                name: "child", fieldName: "child", desc: "Child.", typeName: "bool",
                defaultValue: "true", isBool: true, defaultActive: true,
              ),
              KnobMeta(
                name: "target", fieldName: "target", desc: "Target.", typeName: "string",
                defaultValue: "",
              ),
            ],
          )
        ],
      )
      # Explicit surface default contradicted by `implies` fails CTFE syncSurfaceDefaults.
      not compiles(
        (
          block:
            static:
              const impPanel = compilePanel(
                PanelSpec(
                  precedence: @["cli", "default"], implies: @[("alpha", "beta")]
                ),
                MiniGroups,
              )
              let badDef = CompiledSurface(
                name: "S",
                metas: schemaMetas(MiniConf()),
                defaults: @[("alpha", "true"), ("beta", "false")],
              )
              discard syncSurfaceDefaults(impPanel, MiniConf(), badDef)
        )
      )
      compiles(
        (
          block:
            static:
              const impPanel = compilePanel(
                PanelSpec(
                  precedence: @["cli", "default"], implies: @[("alpha", "beta")]
                ),
                MiniGroups,
              )
              let okDef = CompiledSurface(
                name: "S",
                metas: schemaMetas(MiniConf()),
                defaults: @[("alpha", "true"), ("beta", "true")],
              )
              discard syncSurfaceDefaults(impPanel, MiniConf(), okDef)
        )
      )
