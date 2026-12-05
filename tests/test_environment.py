"""The wrappers around system tools (route, networksetup, ifconfig, system_profiler, curl, whois,
traceroute, ping, id) and the environment checks, with every tool faked. No network."""
import argparse
import json
import socket
import sys
import time

import pytest

from conftest import FakeRun


def which_only(*names):
    found = {n: f"/usr/bin/{n}" for n in names}
    return lambda name, *a, **kw: found.get(name)


# ---------------------------------------------------------------- run()

def test_run_returns_code_and_stripped_output(ift):
    rc, out, err = ift.run([sys.executable, "-c", "import sys; print(' hi '); sys.stderr.write('e\\n'); sys.exit(3)"])
    assert (rc, out, err) == (3, "hi", "e")


def test_run_missing_program_and_timeout(ift):
    assert ift.run(["definitely-not-a-real-program-xyz"]) == (127, "", "definitely-not-a-real-program-xyz not found")
    assert ift.run([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.2) == (124, "", "timeout")


def test_run_never_gives_the_child_the_terminal(ift):
    rc, out, _ = ift.run([sys.executable, "-c", "import sys; print(repr(sys.stdin.read()))"])
    assert rc == 0 and out == "''"


# ---------------------------------------------------------------- routes and interfaces

MAC_ROUTE = """   route to: default
destination: default
       mask: default
    gateway: 192.0.2.1
  interface: en7
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
"""


def test_default_route_macos(ift, monkeypatch):
    fake = FakeRun(route=(0, MAC_ROUTE, ""))
    monkeypatch.setattr(ift, "run", fake)
    monkeypatch.setattr(ift.platform, "system", lambda: "Darwin")
    assert ift.default_route(4) == ("192.0.2.1", "en7")
    ift.default_route(6)
    assert fake.calls == [["route", "-n", "get", "default"], ["route", "-n", "get", "-inet6", "default"]]


def test_default_route_macos_without_route(ift, monkeypatch):
    monkeypatch.setattr(ift, "run", FakeRun(route=(1, "", "route: writing to routing socket: not in table")))
    monkeypatch.setattr(ift.platform, "system", lambda: "Darwin")
    assert ift.default_route(4) == (None, None)


def test_default_route_linux(ift, monkeypatch):
    fake = FakeRun(ip=[(0, "default via 192.0.2.1 dev eth0 proto dhcp metric 100", ""), (0, "", "")])
    monkeypatch.setattr(ift, "run", fake)
    monkeypatch.setattr(ift.platform, "system", lambda: "Linux")
    assert ift.default_route(4) == ("192.0.2.1", "eth0")
    assert ift.default_route(6) == (None, None)
    assert fake.calls[1] == ["ip", "-6", "route", "show", "default"]


def test_hardware_ports(ift, monkeypatch):
    out = ("\nHardware Port: Ethernet\nDevice: en0\nEthernet Address: 00:00:5e:00:53:01\n\n"
           "Hardware Port: Wi-Fi\nDevice: en1\nEthernet Address: 00:00:5e:00:53:02\n\nVLAN Configurations\n")
    monkeypatch.setattr(ift, "run", FakeRun(networksetup=(0, out, "")))
    assert ift.hardware_ports() == {"en0": "Ethernet", "en1": "Wi-Fi"}


def test_iface_media(ift, monkeypatch):
    monkeypatch.setattr(ift, "run", FakeRun(ifconfig=(0, "en7: flags=8863<UP>\n\tmedia: autoselect (10Gbase-T <full-duplex>)\n", "")))
    assert ift.iface_media("en7") == "autoselect (10Gbase-T <full-duplex>)"
    assert ift.iface_media(None) == ""
    monkeypatch.setattr(ift, "run", FakeRun(ifconfig=(0, "lo0: flags=8049<UP>\n", "")))
    assert ift.iface_media("lo0") == ""


def test_wifi_info(ift, monkeypatch):
    profile = {"SPAirPortDataType": [{"spairport_airport_interfaces": [
        {"_name": "awdl0"},
        {"_name": "en1", "spairport_current_network_information": {
            "_name": "not recorded", "spairport_network_phymode": "802.11ax", "spairport_network_channel": "36 (5GHz, 80MHz)",
            "spairport_network_rate": 1200, "spairport_signal_noise": "-51 dBm / -94 dBm"}}]}]}
    monkeypatch.setattr(ift, "run", FakeRun(system_profiler=(0, json.dumps(profile), "")))
    w = ift.wifi_info()
    assert w == {"interface": "en1", "phy_mode": "802.11ax", "channel": "36 (5GHz, 80MHz)", "tx_rate_mbps": 1200,
                 "signal_noise": "-51 dBm / -94 dBm"}
    assert "_name" not in w                        # the network name never leaves the machine
    for out in ("not json", json.dumps({"SPAirPortDataType": [{"spairport_airport_interfaces": [{"_name": "en1"}]}]}),
                json.dumps([1, 2])):
        monkeypatch.setattr(ift, "run", FakeRun(system_profiler=(0, out, "")))
        assert ift.wifi_info() == {}


def test_public_ip(ift, monkeypatch):
    def curl(cmd):
        if "api.ipify.org?format=json" in cmd[-1]:
            return 0, '{"ip": "198.51.100.7"}', ""
        if cmd[-1] == "https://ipinfo.io/198.51.100.7/json":
            return 0, json.dumps({"org": "AS64500 Example ISP", "hostname": "host.example.net", "city": "Testville"}), ""
        return 6, "", "could not resolve"
    fake = FakeRun(curl=curl)
    monkeypatch.setattr(ift, "run", fake)
    assert ift.public_ip(4) == {"ip": "198.51.100.7", "org": "AS64500 Example ISP", "hostname": "host.example.net",
                                "city": "Testville"}
    assert "-4" in fake.calls[0]
    assert ift.public_ip(6) is None                 # api6 fails: no IPv6


def test_public_ip_survives_bad_answers(ift, monkeypatch):
    monkeypatch.setattr(ift, "run", FakeRun(curl=[(0, "<html>", "")]))
    assert ift.public_ip(4) is None
    monkeypatch.setattr(ift, "run", FakeRun(curl=[(0, '{"ip": "198.51.100.7"}', ""), (0, "rate limited", "")]))
    assert ift.public_ip(4) == {"ip": "198.51.100.7", "org": ""}


def test_is_public(ift):
    assert ift.is_public("9.9.9.9") and ift.is_public("2620:fe::fe")
    assert not ift.is_public("192.0.2.1") and not ift.is_public("10.0.0.1") and not ift.is_public("fe80::1%en0")
    assert not ift.is_public("not-an-ip")


def test_rdns_caches_and_tolerates_failure(ift, monkeypatch):
    calls = []

    def lookup(ip):
        calls.append(ip)
        if ip == "192.0.2.1":
            return ("gw.example.net", [], [ip])
        raise socket.herror(1, "unknown host")
    monkeypatch.setattr(ift.socket, "gethostbyaddr", lookup)
    assert ift.rdns("192.0.2.1") == "gw.example.net"
    assert ift.rdns("192.0.2.1") == "gw.example.net"
    assert ift.rdns("192.0.2.2") == ""
    assert calls == ["192.0.2.1", "192.0.2.2"]


CYMRU = """AS      | IP               | BGP Prefix          | CC | Registry | Allocated  | AS Name
64500   | 9.9.9.9          | 9.9.9.0/24          | GB | ripencc  | 2001-01-01 | EXAMPLE-NET Example Networks, GB"""


def test_asn_lookup(ift, monkeypatch):
    fake = FakeRun(whois=(0, CYMRU, ""))
    monkeypatch.setattr(ift, "run", fake)
    monkeypatch.setattr(ift.shutil, "which", which_only("whois"))
    want = {"asn": "64500", "prefix": "9.9.9.0/24", "cc": "GB", "as_name": "EXAMPLE-NET Example Networks, GB"}
    assert ift.asn_lookup("9.9.9.9") == want
    assert ift.asn_lookup("9.9.9.9") == want and len(fake.calls) == 1        # cached
    assert fake.calls[0] == ["whois", "-h", "whois.cymru.com", " -v 9.9.9.9"]
    assert ift.asn_lookup("192.0.2.1") == {} and len(fake.calls) == 1        # private: never sent anywhere


def test_asn_lookup_without_whois_or_answer(ift, monkeypatch):
    monkeypatch.setattr(ift.shutil, "which", which_only())
    assert ift.asn_lookup("9.9.9.9") == {}
    monkeypatch.setattr(ift.shutil, "which", which_only("whois"))
    monkeypatch.setattr(ift, "run", FakeRun(whois=(0, "AS | IP\n64500 | 9.9.9.10 | short", "")))
    assert ift.asn_lookup("9.9.9.10") == {}


def test_forward_dns(ift, monkeypatch):
    def gai(host, port, proto=0):
        return [(socket.AF_INET, 1, 6, "", ("192.0.2.10", 0)), (socket.AF_INET, 1, 6, "", ("192.0.2.10", 0)),
                (socket.AF_INET6, 1, 6, "", ("2001:db8::10", 0, 0, 0))]
    monkeypatch.setattr(ift.socket, "getaddrinfo", gai)
    assert ift.forward_dns("speed.example.net") == {"A": ["192.0.2.10"], "AAAA": ["2001:db8::10"]}


def test_forward_dns_failure_is_recorded(ift):
    out = ift.forward_dns("speed.example.invalid")      # the network guard refuses every name
    assert out["A"] == [] and out["AAAA"] == [] and "blocked" in out["error"]


# ---------------------------------------------------------------- traceroute and ping

TRACE = """traceroute to 192.0.2.10 (192.0.2.10), 18 hops max, 40 byte packets
 1  192.0.2.1  0.5 ms  0.4 ms  0.4 ms
 2  * * *
 3  195.66.224.10  4.0 ms 195.66.224.11  4.2 ms  4.1 ms
 4  192.0.2.10  9.9 ms  9.8 ms  9.7 ms
"""


def test_traceroute_enriches_hops_and_finds_the_exchange(ift, monkeypatch):
    fake = FakeRun(traceroute=(0, TRACE, ""))
    monkeypatch.setattr(ift, "run", fake)
    monkeypatch.setattr(ift.shutil, "which", which_only("traceroute"))
    monkeypatch.setattr(ift, "rdns", lambda ip: {"192.0.2.1": "gw.example.net"}.get(ip, ""))
    monkeypatch.setattr(ift, "asn_lookup", lambda ip: {"asn": "64501", "as_name": "TRANSIT"} if ip.startswith("195.") else {})
    monkeypatch.setattr(ift, "ix_member", lambda ip: {"ix_member_asn": 64502, "ix_member": "Peer Net"}
                        if ip == "195.66.224.10" else {})
    tr = ift.traceroute("192.0.2.10", 4)
    assert fake.calls == [["traceroute", "-n", "-q", "3", "-w", "1", "-m", "18", "192.0.2.10"]]
    assert tr["raw"] == TRACE
    assert tr["via_ix"] == "LINX" and tr["via_ix_member"] == "AS64502 Peer Net"
    h1, h2, h3, h4 = tr["hops"]
    assert h1["rdns"] == "gw.example.net" and h1["ix"] is None and h1["alts"] == []
    assert h2["ip"] is None and "rdns" not in h2
    assert h3["ix"] == "LINX" and h3["asn"] == "64501" and h3["ix_member"] == "Peer Net"
    assert [a["ip"] for a in h3["alts"]] == ["195.66.224.11"] and h3["alts"][0]["ix"] == "LINX"
    assert h4["ip"] == "192.0.2.10"


def test_traceroute_without_the_tool(ift, monkeypatch):
    monkeypatch.setattr(ift.shutil, "which", which_only())
    assert ift.traceroute("2001:db8::10", 6) == {"error": "traceroute6 not available", "hops": []}


def test_traceroute_failure_keeps_stderr(ift, monkeypatch):
    monkeypatch.setattr(ift, "run", FakeRun(traceroute=(1, "", "traceroute: unknown host")))
    monkeypatch.setattr(ift.shutil, "which", which_only("traceroute"))
    assert ift.traceroute("x.example", 4) == {"raw": "traceroute: unknown host", "hops": [], "via_ix": None,
                                              "via_ix_member": None}


MAC_PING = """PING 192.0.2.10 (192.0.2.10): 56 data bytes

--- 192.0.2.10 ping statistics ---
20 packets transmitted, 19 packets received, 5.0% packet loss
round-trip min/avg/max/stddev = 9.100/9.500/10.200/0.300 ms"""
LINUX_PING = """--- 2001:db8::10 ping statistics ---
20 packets transmitted, 20 received, 0% packet loss, time 3805ms
rtt min/avg/max/mdev = 1.000/2.000/3.000/0.100 ms"""


def test_ping_macos_output(ift, monkeypatch):
    fake = FakeRun(ping=(2, MAC_PING, ""))
    monkeypatch.setattr(ift, "run", fake)
    monkeypatch.setattr(ift.shutil, "which", which_only("ping"))
    r = ift.ping("192.0.2.10", 4)
    assert r == {"raw": MAC_PING.splitlines()[-2:], "sent": 20, "received": 19, "loss_pct": 5.0,
                 "rtt_min": 9.1, "rtt_avg": 9.5, "rtt_max": 10.2}
    assert fake.calls == [["ping", "-c", "20", "-q", "-i", "0.2", "192.0.2.10"]]


def test_ping_retries_without_fast_interval_and_falls_back_to_ping_dash_6(ift, monkeypatch):
    fake = FakeRun(ping=[(2, "", "ping: -i interval too short: Operation not permitted"), (0, LINUX_PING, "")])
    monkeypatch.setattr(ift, "run", fake)
    monkeypatch.setattr(ift.shutil, "which", which_only("ping"))           # no ping6 (modern Linux)
    r = ift.ping("2001:db8::10", 6, count=20)
    assert r["sent"] == 20 and r["received"] == 20 and r["loss_pct"] == 0.0 and r["rtt_avg"] == 2.0
    assert fake.calls == [["ping", "-6", "-c", "20", "-q", "-i", "0.2", "2001:db8::10"],
                          ["ping", "-6", "-c", "20", "-q", "2001:db8::10"]]


def test_ping_unavailable(ift, monkeypatch):
    monkeypatch.setattr(ift.shutil, "which", which_only())
    assert ift.ping("192.0.2.10", 4) == {"error": "ping unavailable or failed"}
    monkeypatch.setattr(ift.shutil, "which", which_only("ping"))
    monkeypatch.setattr(ift, "run", FakeRun(ping=(68, "", "cannot resolve")))
    assert ift.ping("192.0.2.10", 4) == {"error": "ping unavailable or failed"}


# ---------------------------------------------------------------- environment

def env_args(**kw):
    base = dict(own_gateway=None, isp_gateway=None, expect_isp=None, expect_link=None)
    base.update(kw)
    return argparse.Namespace(**base)


def an_env(**kw):
    env = {"gateway_v4": "192.0.2.1", "iface_v4": "en7", "iface_port_name": "USB 10G LAN",
           "iface_media": "autoselect (10Gbase-T <full-duplex>)", "is_wifi": False, "wifi": {},
           "public_v4": {"ip": "198.51.100.7", "org": "AS64500 Example ISP"}, "public_v6": {"ip": "2001:db8::7"}}
    env.update(kw)
    return env


def fresh_seen():
    return {"gateway": {}, "org": ""}


def test_check_env_clean(ift):
    assert ift.check_env("isp-wired", an_env(), env_args(), fresh_seen()) == ([], [])


@pytest.mark.parametrize("phase,env,args,seen,expect", [
    ("isp-wired", {"gateway_v4": None}, {}, None, "no IPv4 default route"),
    ("isp-wired", {"iface_v4": "utun4"}, {}, None, "a VPN"),
    ("isp-wired", {}, {"isp_gateway": "192.0.2.254"}, None, "expected 192.0.2.254"),
    ("isp-wired", {}, {}, {"gateway": {"own": "192.0.2.1"}, "org": ""}, "own-network phases used"),
    ("own-wired", {}, {}, {"gateway": {"isp": "192.0.2.1"}, "org": ""}, "ISP-router phases used"),
    ("isp-wired", {}, {"expect_isp": "AS64999"}, None, "not 'AS64999'"),
    ("isp-wired", {"public_v4": None}, {"expect_isp": "AS64500"}, None, "belongs to 'unknown'"),
    ("isp-wired", {}, {}, {"gateway": {}, "org": "AS64511 Other ISP"}, "dual-WAN or failover"),
    ("isp-wifi", {}, {}, None, "not Wi-Fi"),
    ("isp-wired", {"is_wifi": True}, {}, None, "turn Wi-Fi off"),
])
def test_check_env_fatal_problems(ift, phase, env, args, seen, expect):
    fatal, _ = ift.check_env(phase, an_env(**env), env_args(**args), seen or fresh_seen())
    assert any(expect in f for f in fatal), fatal


def test_check_env_accepts_matching_expectations(ift):
    seen = {"gateway": {"isp": "192.0.2.1"}, "org": "AS64500 Example ISP"}
    args = env_args(isp_gateway="192.0.2.1", expect_isp="as64500", expect_link="10Gbase")
    assert ift.check_env("isp-wired", an_env(), args, seen) == ([], [])
    assert ift.check_env("own-wifi", an_env(is_wifi=True), env_args(), fresh_seen()) == ([], [])


def test_check_env_warnings(ift):
    fatal, warn = ift.check_env("isp-wired", an_env(public_v6=None), env_args(expect_link="25G"), fresh_seen())
    assert fatal == []
    assert any("not 25G" in w for w in warn) and any("no working IPv6" in w for w in warn)


def test_detect_env_wired_and_wifi(ift, monkeypatch):
    monkeypatch.setattr(ift, "default_route", lambda fam: ("192.0.2.1", "en1") if fam == 4 else ("fe80::1", "en1"))
    monkeypatch.setattr(ift, "hardware_ports", lambda: {"en1": "Wi-Fi"})
    monkeypatch.setattr(ift, "iface_media", lambda i: "autoselect")
    monkeypatch.setattr(ift, "public_ip", lambda fam: {"ip": "198.51.100.7", "org": "AS64500 Example ISP"} if fam == 4 else None)
    monkeypatch.setattr(ift, "wifi_info", lambda: {"phy_mode": "802.11ax"})
    env = ift.detect_env(env_args())
    assert env["is_wifi"] and env["wifi"] == {"phy_mode": "802.11ax"} and env["iface_port_name"] == "Wi-Fi"
    assert env["gateway_v6"] == "fe80::1" and env["public_v6"] is None
    assert ift._ISP_ASN["asn"] == "64500"
    monkeypatch.setattr(ift, "hardware_ports", lambda: {"en1": "Thunderbolt Ethernet"})
    monkeypatch.setattr(ift, "wifi_info", lambda: pytest.fail("Wi-Fi details read on a wired link"))
    env = ift.detect_env(env_args())
    assert not env["is_wifi"] and env["wifi"] == {}


def test_wait_for_network(ift, monkeypatch):
    tried = []

    class Conn:
        def close(self):
            pass

    def connect(addr, timeout=None):
        tried.append(addr)
        if len(tried) < 3:
            raise OSError("unreachable")
        return Conn()
    monkeypatch.setattr(ift.socket, "create_connection", connect)
    assert ift.wait_for_network(timeout=5)
    assert tried[0] == ("github.com", 443) and tried[2] == ("ash-speed.hetzner.com", 80)


def test_wait_for_network_gives_up(ift, monkeypatch):
    clock = iter(range(0, 1000, 50))
    monkeypatch.setattr(ift.time, "time", lambda: next(clock))
    monkeypatch.setattr(ift.time, "sleep", lambda s: None)

    def refuse(addr, timeout=None):
        raise OSError("unreachable")
    monkeypatch.setattr(ift.socket, "create_connection", refuse)
    assert ift.wait_for_network(timeout=90) is False


def test_ask(ift, monkeypatch):
    assert ift.ask("Go?", ["y", "n"], "y", interactive=False) == "y"
    answers = iter(["maybe", " N ", ""])
    monkeypatch.setattr("builtins.input", lambda prompt: next(answers))
    assert ift.ask("Go?", ["y", "n"], "y", interactive=True) == "n"
    assert ift.ask("Go?", ["y", "n"], "y", interactive=True) == "y"

    def eof(prompt):
        raise EOFError
    monkeypatch.setattr("builtins.input", eof)
    assert ift.ask("Go?", ["y", "n"], "n", interactive=True) == "n"


def test_ask_shows_the_default_in_capitals(ift, monkeypatch):
    seen = []
    monkeypatch.setattr("builtins.input", lambda prompt: seen.append(prompt) or "s")
    ift.ask("Ready?", ["y", "s", "q"], "y", interactive=True)
    assert seen == ["Ready? [Y/s/q] "]


def test_default_name(ift, monkeypatch):
    monkeypatch.setattr(ift, "run", FakeRun(id=(0, "Test User", "")))
    assert ift.default_name() == "Test User"
    monkeypatch.setattr(ift, "run", FakeRun(id=(1, "", "id: illegal option -- F")))
    monkeypatch.setenv("USER", "tester")
    assert ift.default_name() == "tester"


# ---------------------------------------------------------------- timing estimate

def all_off(**kw):
    a = dict(rounds=4, seconds=3, port_count=4, port_reps=2, no_port_test=True, no_trace=True, no_pcap=True,
             pcap_flows=4, pcap_seconds=4, no_flowtrace=True, flowtrace_ports=4, no_mda=True, mda_max=4,
             no_long=True, long_count=1, long_seconds=10, no_iperf=True, iperf_max=1, iperf_seconds=5)
    a.update(kw)
    return argparse.Namespace(**a)


def test_phase_seconds_counts_each_enabled_test(ift, monkeypatch):
    ift.TARGETS[:] = [("a", "http://192.0.2.1/f", "http://[2001:db8::1]/f", "test", ""),
                      ("b", "http://192.0.2.2/f", None, "control", "")]
    monkeypatch.setattr(ift.shutil, "which", which_only("scamper"))
    base1 = 2 * 4 * 4.2 + 30
    assert ift.phase_seconds(all_off(), 1) == pytest.approx(base1)
    assert ift.phase_seconds(all_off(), 2) == pytest.approx(3 * 4 * 4.2 + 30)
    extras = {"no_port_test": 4 * 2 * 4.2, "no_trace": 60, "no_pcap": 4 * 7, "no_long": 12, "no_iperf": 2 * 10,
              "no_mda": 2 * 60}
    for flag, add in extras.items():
        assert ift.phase_seconds(all_off(**{flag: False}), 1) == pytest.approx(base1 + add), flag
    assert ift.phase_seconds(all_off(no_flowtrace=False, no_port_test=False), 1) == pytest.approx(
        base1 + 4 * 2 * 4.2 + 4 * 4 * 5)
    monkeypatch.setattr(ift.shutil, "which", which_only())
    assert ift.phase_seconds(all_off(no_mda=False), 1) == pytest.approx(base1)     # no scamper, no MDA


def test_now_iso_has_a_timezone(ift):
    s = ift.now_iso()
    assert ift.dt.datetime.fromisoformat(s).tzinfo is not None
    assert abs(ift.dt.datetime.fromisoformat(s).timestamp() - time.time()) < 5
