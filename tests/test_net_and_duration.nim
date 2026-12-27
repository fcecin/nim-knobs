import std/[strutils, unittest]
import knobs, knobs/[net, scalars]

knobs NetConf:
  listenAddress IpAddress, "Listen IP.", default = static parseIpAddress("0.0.0.0")
  port Port, "TCP port.", default = Port(60000)
  timeout Seconds, "Timeout.", default = Seconds(10)

surface NetCli(NetConf):
  prog "netapp"
  speaks cli

suite "knobs/net and knobs/scalars duration bounds":
  test "IpAddress, Port, and Seconds parse and round-trip through CLI, toToml, and toJson":
    let loaded = loadNetCli(
      @["--listen-address=2001:db8::1", "--port=443", "--timeout=30s"], readEnv = false
    ).valueOr:
      raiseAssert error
    require loaded.kind == KnobLoadKind.klLoaded
    let c = loaded.session.state
    check:
      $c.listenAddress == "2001:db8::1"
      c.port == Port(443)
      c.timeout == Seconds(30)
      $c.timeout == "30s"

    # `toToml` and `toJson` emit typed ints for `Port`/`Seconds` for round-trip parsing.
    let tomlText = toToml(c)
    let jsonText = toJson(c)
    check:
      "port = 443" in tomlText
      "timeout = 30" in tomlText
      "\"port\": 443" in jsonText
      "\"timeout\": 30" in jsonText
    let rt = NetConf.parseToml(tomlText).valueOr:
      raiseAssert error
    check:
      rt.listenAddress == c.listenAddress
      rt.port == Port(443)
      rt.timeout == Seconds(30)

    check:
      loadNetCli(@["--listen-address=999.999.999.999"], readEnv = false).isErr()
      loadNetCli(@["--port=70000"], readEnv = false).isErr()
      loadNetCli(@["--timeout=-1"], readEnv = false).isErr()
      loadNetCli(@["--timeout=99999999999"], readEnv = false).isErr()
