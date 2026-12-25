import std/unittest
import knobs, knobs/net

knobs NetConf:
  prog "netapp"
  listenAddress IpAddress, "Listen IP.", default = static parseIpAddress("0.0.0.0")
  port Port, "TCP port.", default = Port(60000)
  timeout Seconds, "Timeout.", default = Seconds(10)

suite "knobs/net and duration bounds":
  test "IpAddress, Port, and Seconds parse and round-trip cleanly":
    let res = NetConf.parse(
      @["--listen-address=2001:db8::1", "--port=443", "--timeout=30s"], readEnv = false
    )
    check res.isOk()
    let c = res.get().session.state
    check:
      $c.listenAddress == "2001:db8::1"
      c.port == Port(443)
      c.timeout == Seconds(30)
      $c.timeout == "30s"

    check:
      NetConf.parse(@["--listen-address=999.999.999.999"], readEnv = false).isErr()
      NetConf.parse(@["--port=70000"], readEnv = false).isErr()
      NetConf.parse(@["--timeout=-1"], readEnv = false).isErr()
      NetConf.parse(@["--timeout=99999999999"], readEnv = false).isErr()
