# ch05/prepend_and_mandatory.nim
import knobs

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
    # Lower rank disagreeing on scalar `tls` is shadowed cleanly, not an error.
    knobEntry("tls", false, overrideMsg = "forced on by orgPolicy"),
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

# On a `prepend` list, `mandatory = true` forbids any other overlay from extending it.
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
