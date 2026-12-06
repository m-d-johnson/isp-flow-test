"""The tests that drive external tools (tcpdump, iperf3, scamper, tshark, the scapy probe child),
each with the tool faked: canned output through a fake run(), or a stand-in executable on PATH.
No network, no privileges."""
import argparse
import json
import os
import stat
import sys

import pytest

from conftest import FIXTURES, FakeRun


def which_only(*names):
    found = {n: f"/usr/bin/{n}" for n in names}
    return lambda name, *a, **kw: found.get(name)


class Cap:
    def __init__(self, prefix=(), reason=""):
        self.prefix = None if prefix is None else list(prefix)
        self.reason = reason

    @property
    def ok(self):
        return self.prefix is not None


@pytest.fixture()
def quiet(ift, monkeypatch):
    """Plain-text UI, so progress calls are cheap and output lands in capsys."""
    monkeypatch.setattr(ift.ui, "rich", False)
    monkeypatch.setattr(ift.ui, "progress", None)


TARGETS = [("web", "http://192.0.2.10/f", "http://[2001:db8::10]/f", "test", "test target"),
           ("other", "https://192.0.2.11/f", None, "probe", ""),
           ("same-host", "http://192.0.2.10/g", None, "test", "shares web's host"),
           ("ctl", "http://192.0.2.20/f", "http://[2001:db8::20]/f", "control", "")]


def use_targets(ift, port_target="web"):
    ift.TARGETS[:] = TARGETS
    ift.PORT_TEST_TARGET = port_target


def write_exe(path, body):
    path.write_text("#!/bin/bash\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


# ---------------------------------------------------------------- Capture permissions

def test_capture_disabled_or_without_tcpdump(ift, monkeypatch):
    c = ift.Capture(interactive=False, enabled=False)
    assert not c.ok and c.reason.startswith("disabled")
    monkeypatch.setattr(ift.shutil, "which", which_only())
    c = ift.Capture(interactive=False, enabled=True)
    assert not c.ok and c.reason == "tcpdump not found"


def test_capture_as_root_needs_no_prefix(ift, monkeypatch):
    monkeypatch.setattr(ift.shutil, "which", which_only("tcpdump"))
    monkeypatch.setattr(ift.os, "access", lambda p, m: False)
    monkeypatch.setattr(ift.os, "geteuid", lambda: 0)
    monkeypatch.setattr(ift, "run", FakeRun())
    c = ift.Capture(interactive=False, enabled=True)
    assert c.ok and c.prefix == [] and ift.run.calls == []


def test_capture_readable_bpf_needs_no_prefix(ift, monkeypatch):
    monkeypatch.setattr(ift.shutil, "which", which_only("tcpdump"))
    monkeypatch.setattr(ift.os.path, "exists", lambda p: p == "/dev/bpf0")
    monkeypatch.setattr(ift.os, "access", lambda p, m: p == "/dev/bpf0")
    monkeypatch.setattr(ift.os, "geteuid", lambda: 501)
    assert ift.Capture(interactive=False, enabled=True).prefix == []


@pytest.fixture()
def unprivileged(ift, monkeypatch):
    monkeypatch.setattr(ift.shutil, "which", which_only("tcpdump"))
    monkeypatch.setattr(ift.os, "access", lambda p, m: False)
    monkeypatch.setattr(ift.os, "geteuid", lambda: 501)
    started = []
    monkeypatch.setattr(ift.threading, "Thread", lambda target, daemon: type(
        "T", (), {"start": lambda self: started.append(target)})())
    return started


def test_capture_uses_cached_sudo_and_keeps_it_alive(ift, monkeypatch, unprivileged):
    fake = FakeRun(sudo=(0, "", ""))
    monkeypatch.setattr(ift, "run", fake)
    c = ift.Capture(interactive=False, enabled=True)
    assert c.ok and c.prefix == ["sudo", "-n"] and fake.calls == [["sudo", "-n", "true"]]
    assert len(unprivileged) == 1
    waits = iter([False, True])
    monkeypatch.setattr(c._stop, "wait", lambda t: next(waits))
    c._keepalive()                                       # one refresh, then stop() ends it
    assert fake.calls[-1] == ["sudo", "-n", "-v"]
    c.stop()
    assert c._stop.is_set()


def test_capture_asks_for_the_password_once_when_interactive(ift, monkeypatch, unprivileged):
    monkeypatch.setattr(ift, "run", FakeRun(sudo=(1, "", "a password is required")))
    monkeypatch.setattr(ift.ui, "rich", False)
    asked = []
    monkeypatch.setattr(ift.subprocess, "run", lambda cmd: asked.append(cmd) or argparse.Namespace(returncode=0))
    c = ift.Capture(interactive=True, enabled=True)
    assert asked == [["sudo", "-v"]] and c.prefix == ["sudo", "-n"]


def test_capture_without_sudo(ift, monkeypatch, unprivileged):
    monkeypatch.setattr(ift, "run", FakeRun(sudo=(1, "", "a password is required")))
    c = ift.Capture(interactive=False, enabled=True)
    assert not c.ok and c.reason == "no capture permission (sudo unavailable)" and unprivileged == []
    monkeypatch.setattr(ift.subprocess, "run", lambda cmd: argparse.Namespace(returncode=1))
    monkeypatch.setattr(ift.ui, "rich", False)
    assert not ift.Capture(interactive=True, enabled=True).ok


# ---------------------------------------------------------------- capture_flow with a stand-in tcpdump

FAKE_TCPDUMP = """echo "$@" > "$FAKE_TCPDUMP_ARGS"
echo "tcpdump: listening on $2, link-type EN10MB (Ethernet), snapshot length 128 bytes" >&2
trap 'echo "12 packets captured" >&2; echo "2 packets dropped by kernel" >&2; exit 0' INT
while true; do sleep 0.05; done
"""


def test_capture_flow_records_one_download(ift, monkeypatch, tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    write_exe(bindir / "tcpdump", FAKE_TCPDUMP)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("FAKE_TCPDUMP_ARGS", str(tmp_path / "args"))
    flows = []
    monkeypatch.setattr(ift, "one_flow", lambda url, fam, secs, local_port=None: flows.append(
        (url, fam, secs, local_port)) or {"mbps": 1.0})
    rec, info = ift.capture_flow(Cap(), "en7", "http://192.0.2.10/f", 4, 2, str(tmp_path / "c.pcap"))
    assert rec == {"mbps": 1.0} and info["kernel_drops"] == 2
    port = info["port"]
    assert 30000 <= port <= 41000 and flows == [("http://192.0.2.10/f", 4, 2, port)]
    args = (tmp_path / "args").read_text().split()
    assert args[:2] == ["-i", "en7"] and args[args.index("-w") + 1] == str(tmp_path / "c.pcap")
    assert args[-3:] == ["tcp", "port", str(port)] and "-Z" not in args


def test_capture_flow_with_a_prefix_drops_privileges_to_the_user(ift, monkeypatch, tmp_path):
    """Run through a prefix (sudo -n in real use; `env` here, so the stand-in tcpdump on PATH runs unprivileged),
    tcpdump must be told to write the capture as the invoking user."""
    import getpass
    bindir = tmp_path / "bin"
    bindir.mkdir()
    write_exe(bindir / "tcpdump", FAKE_TCPDUMP)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("FAKE_TCPDUMP_ARGS", str(tmp_path / "args"))
    monkeypatch.setattr(ift, "one_flow", lambda *a, **k: {"mbps": 1.0})
    rec, info = ift.capture_flow(Cap(prefix=["env"]), "en7", "http://192.0.2.10/f", 4, 2, str(tmp_path / "c.pcap"))
    args = (tmp_path / "args").read_text().split()
    assert rec == {"mbps": 1.0} and args[args.index("-Z") + 1] == getpass.getuser()
    assert args[-3:] == ["tcp", "port", str(info["port"])]


def test_capture_flow_reports_a_tcpdump_that_fails(ift, monkeypatch, tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    write_exe(bindir / "tcpdump", 'echo "tcpdump: en9: No such device exists" >&2; exit 1\n')
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setattr(ift, "one_flow", lambda *a, **k: pytest.fail("downloaded without a capture"))
    rec, info = ift.capture_flow(Cap(), "en9", "http://192.0.2.10/f", 4, 2, str(tmp_path / "c.pcap"))
    assert rec is None and info["error"] == "tcpdump did not start: tcpdump: en9: No such device exists"


def test_capture_flow_checks_the_budget_first(ift, monkeypatch, tmp_path):
    ift.BUDGET.limit, ift.BUDGET.used = 10, 10
    monkeypatch.setattr(ift.subprocess, "Popen", lambda *a, **k: pytest.fail("tcpdump started over budget"))
    with pytest.raises(ift.BudgetExceeded):
        ift.capture_flow(Cap(), "en7", "http://192.0.2.10/f", 4, 2, str(tmp_path / "c.pcap"))


# ---------------------------------------------------------------- pcap_test

def pcap_args(**kw):
    a = dict(pcap_flows=6, pcap_keep_slow=2, pcap_seconds=2, slow_mbps=3.0, no_tshark=False)
    a.update(kw)
    return argparse.Namespace(**a)


def test_pcap_test_keeps_slow_captures_and_one_fast(ift, monkeypatch, tmp_path, quiet):
    use_targets(ift)
    speeds = iter([900.0, 0.5, 950.0, 0.7, 800.0, 0.6])
    ports = iter(range(31000, 31010))

    def capture(cap, iface, url, fam, seconds, path):
        with open(path, "wb") as fh:
            fh.write(b"pcap")
        assert iface == "en7" and url == "http://192.0.2.10/f"
        return {"mbps": next(speeds), "remote_ip": "192.0.2.10", "error": ""}, {"port": next(ports), "kernel_drops": 0}
    monkeypatch.setattr(ift, "capture_flow", capture)
    monkeypatch.setattr(ift, "analyse_pcap", lambda path, port: {"retransmit_pct": 1.5, "holes": 2, "stalls_200ms": 0})
    monkeypatch.setattr(ift, "tshark_analyse", lambda path, port: {"data_segments": 10})
    out = ift.pcap_test(Cap(), "isp-wired", str(tmp_path), {"iface_v4": "en7"}, [4], pcap_args())
    flows = out["flows"]
    assert [f["class"] for f in flows] == ["fast", "slow", "fast", "slow"]       # stopped once 2 slow + 1 fast kept
    kept = sorted(os.listdir(tmp_path / "pcap"))
    assert kept == ["v4-port31000-fast.pcap", "v4-port31001-slow.pcap", "v4-port31003-slow.pcap"]
    assert flows[0]["file"] == os.path.join("pcap", "v4-port31000-fast.pcap") and flows[0]["tshark"]
    assert "file" not in flows[2] and "retransmit_pct" not in flows[2]
    assert ift.ui.plain_done == 6                       # the skipped captures still tick the progress


def test_pcap_test_without_permission_or_with_a_failing_capture(ift, monkeypatch, tmp_path, quiet):
    use_targets(ift)
    assert ift.pcap_test(Cap(None, "tcpdump not found"), "isp-wired", str(tmp_path), {}, [4], pcap_args()) == \
        {"skipped": "tcpdump not found"}
    monkeypatch.setattr(ift, "capture_flow", lambda *a: (None, {"error": "tcpdump did not start: denied"}))
    out = ift.pcap_test(Cap(), "isp-wired", str(tmp_path), {}, [4], pcap_args(no_tshark=True))
    assert out == {"error": "tcpdump did not start: denied", "flows": []}


# ---------------------------------------------------------------- long connections

def test_long_test(ift, monkeypatch, quiet):
    use_targets(ift)
    results = iter([{"mbps": 0.8, "series_mbps": [0.7, 0.9, 3.5], "error": ""},
                    {"mbps": 900.0, "series_mbps": [500.0, 950.0], "error": ""},
                    {"mbps": 0.0, "series_mbps": [], "error": "rc=7"}])
    calls = []
    monkeypatch.setattr(ift, "long_flow", lambda url, fam, secs: calls.append((url, fam, secs)) or next(results))
    args = argparse.Namespace(long_count=1, long_seconds=30, slow_mbps=3.0)
    out = ift.long_test([4, 6], args) + ift.long_test([4], args)
    assert calls == [("http://192.0.2.10/f", 4, 30), ("http://[2001:db8::10]/f", 6, 30), ("http://192.0.2.10/f", 4, 30)]
    assert [r["class"] for r in out] == ["slow", "fast", "error"]
    assert [r["seconds_above_threshold"] for r in out] == [1, 2, 0]
    assert out[0]["target"] == "web" and out[1]["family"] == 6


def test_long_flow_samples_every_second(ift, monkeypatch):
    monkeypatch.setattr(ift, "http_flow", lambda url, fam, secs, sample=False: {"sample": sample, "secs": secs})
    assert ift.long_flow("http://192.0.2.10/f", 4, 30) == {"sample": True, "secs": 30}


# ---------------------------------------------------------------- iperf3

def iperf_json(rates_bps, retrans=(3, -1), sent=4_000_000, received=5_000_000):
    return json.dumps({
        "start": {"version": "iperf 3.17", "connected": [{"remote_host": "192.0.2.30"}]},
        "end": {"streams": [{"receiver": {"bits_per_second": r}, "sender": {"retransmits": retrans[i % len(retrans)]}}
                            for i, r in enumerate(rates_bps)],
                "sum_received": {"bits_per_second": sum(rates_bps), "bytes": received},
                "sum_sent": {"bytes": sent}}})


def iperf_args(**kw):
    a = dict(iperf_streams=2, iperf_seconds=10, iperf_max=1, iperf_servers="", slow_mbps=3.0, no_trace=False)
    a.update(kw)
    return argparse.Namespace(**a)


def test_iperf_one_parses_streams_and_counts_bytes(ift, monkeypatch):
    fake = FakeRun(iperf3=(0, iperf_json([8e6, 8e9]), ""))
    monkeypatch.setattr(ift, "run", fake)
    r = ift.iperf_one("iperf.example.net", 5201, 6, True, iperf_args())
    assert r == {"streams": [{"mbps": 1.0, "retransmits": 3}, {"mbps": 1000.0, "retransmits": None}],
                 "total_mbps": 1001.0, "remote_ip": "192.0.2.30", "version": "iperf 3.17"}
    assert fake.calls[0] == ["iperf3", "-c", "iperf.example.net", "-p", "5201", "-6", "-P", "2", "-t", "10", "-J",
                             "--connect-timeout", "4000", "-R"]
    assert ift.BUDGET.used == 5_000_000
    ift.iperf_one("iperf.example.net", 5201, 4, False, iperf_args())
    assert "-R" not in fake.calls[1]


def test_iperf_one_keeps_zero_retransmits(ift, monkeypatch):
    """0 retransmits is a measurement (a clean stream); only a negative count means iperf3 had none to report."""
    monkeypatch.setattr(ift, "run", FakeRun(iperf3=(0, iperf_json([8e6, 8e6], retrans=(0, -1)), "")))
    r = ift.iperf_one("iperf.example.net", 5201, 4, False, iperf_args())
    assert [s["retransmits"] for s in r["streams"]] == [0, None]


def test_iperf_one_errors(ift, monkeypatch):
    monkeypatch.setattr(ift, "run", FakeRun(iperf3=(1, "", "iperf3: error - unable to connect to server")))
    assert ift.iperf_one("h", 5201, 4, True, iperf_args()) == {"error": "iperf3: error - unable to connect to server"}
    monkeypatch.setattr(ift, "run", FakeRun(iperf3=(1, json.dumps({"error": "the server is busy running a test"}), "")))
    assert ift.iperf_one("h", 5201, 4, True, iperf_args()) == {"error": "the server is busy running a test"}
    monkeypatch.setattr(ift, "run", FakeRun(iperf3=(124, "", "")))
    assert ift.iperf_one("h", 5201, 4, True, iperf_args()) == {"error": "rc=124"}
    ift.BUDGET.limit, ift.BUDGET.used = 1, 1
    with pytest.raises(ift.BudgetExceeded):
        ift.iperf_one("h", 5201, 4, True, iperf_args())


def test_iperf_servers(ift):
    assert ift.iperf_servers(iperf_args()) is ift.IPERF_SERVERS
    assert ift.iperf_servers(iperf_args(iperf_servers="a.example:5201-5203, b.example")) == [
        ("a.example", 5201, 5203, "a.example"), ("b.example", 5201, 5201, "b.example")]


def test_iperf_test_skips_without_iperf3(ift, monkeypatch, quiet):
    monkeypatch.setattr(ift.shutil, "which", which_only())
    assert ift.iperf_test([4], iperf_args(), {}) == {"skipped": "iperf3 not installed (brew install iperf3)"}


def test_iperf_test_tries_ports_and_servers(ift, monkeypatch, quiet):
    monkeypatch.setattr(ift.shutil, "which", which_only("iperf3"))
    monkeypatch.setattr(ift, "forward_dns", lambda h: {"A": [] if h == "v6only.example" else ["192.0.2.30"], "AAAA": []})
    traced = []
    monkeypatch.setattr(ift, "traceroute", lambda h, fam: traced.append(h) or {"hops": [{"hop": 1, "ip": "192.0.2.1"}]})
    tries = {}

    def one(host, port, fam, reverse, args):
        n = tries[(host, reverse)] = tries.get((host, reverse), 0) + 1
        if host == "down.example":
            return {"error": "unable to connect to server: Connection refused"}
        if n == 1:
            return {"error": "the server is busy running a test. try again later"}
        return {"streams": [{"mbps": 0.5, "retransmits": 40}, {"mbps": 500.0, "retransmits": 2}], "total_mbps": 500.5}
    monkeypatch.setattr(ift, "iperf_one", one)
    args = iperf_args(iperf_servers="v6only.example:5201,down.example:5201-5205,up.example:5201-5202,never.example:5201")
    res = ift.iperf_test([4], args, traces := {})
    assert traced == ["down.example", "up.example"] and set(traces) == {"iperf:down.example/v4", "iperf:up.example/v4"}
    assert tries[("down.example", True)] == 1 and ("down.example", False) not in tries   # given up after one refusal
    assert res[0] == {"host": "down.example", "note": "down.example", "family": 4, "direction": "download",
                      "error": "unable to connect to server: Connection refused"}
    assert [(r["host"], r["direction"]) for r in res[1:]] == [("up.example", "download"), ("up.example", "upload")]
    up = res[1]
    assert up["port"] in (5201, 5202) and [s["class"] for s in up["streams"]] == ["slow", "fast"]
    assert up["path"] == "no known exchange hop seen"
    assert ("never.example", True) not in tries                    # --iperf-max 1 reached


def test_iperf_test_records_a_server_that_stays_busy(ift, monkeypatch, quiet):
    monkeypatch.setattr(ift.shutil, "which", which_only("iperf3"))
    monkeypatch.setattr(ift, "forward_dns", lambda h: {"A": ["192.0.2.30"], "AAAA": []})
    monkeypatch.setattr(ift, "iperf_one", lambda *a: {"error": "the server is busy running a test"})
    res = ift.iperf_test([4], iperf_args(iperf_servers="busy.example:5201-5210", no_trace=True), {})
    assert [r["direction"] for r in res] == ["download", "upload"] and all("busy" in r["error"] for r in res)


# ---------------------------------------------------------------- tshark

def test_tshark_analyse(ift, monkeypatch):
    monkeypatch.setattr(ift.shutil, "which", which_only())
    assert ift.tshark_analyse("x.pcap", 41000) == {}
    monkeypatch.setattr(ift.shutil, "which", which_only("tshark"))
    fake = FakeRun(tshark=(0, "41000,1000,,,,,,\n41000,1000,1,,,1,,\n80,0,,,,,,1", ""))
    monkeypatch.setattr(ift, "run", fake)
    r = ift.tshark_analyse("x.pcap", 41000)
    assert r["data_segments"] == 2 and r["retransmission"] == 1 and r["out_of_order"] == 1 and r["dup_acks"] == 1
    cmd = fake.calls[0]
    assert cmd[:3] == ["tshark", "-r", "x.pcap"] and "tcp.analysis.lost_segment" in cmd
    monkeypatch.setattr(ift, "run", FakeRun(tshark=(2, "", "tshark: The file \"x.pcap\" isn't a capture file")))
    assert ift.tshark_analyse("x.pcap", 41000) == {"error": "tshark: The file \"x.pcap\" isn't a capture file"}
    monkeypatch.setattr(ift, "run", FakeRun(tshark=(2, "", "")))
    assert ift.tshark_analyse("x.pcap", 41000) == {"error": "tshark rc=2"}


# ---------------------------------------------------------------- MDA (scamper tracelb)

def lab_tracelb():
    with open(os.path.join(FIXTURES, "tracelb-tcp-sport.json")) as fh:
        return json.load(fh)


def mda_args(**kw):
    a = dict(mda_max=1, mda_method="tcp-sport", mda_timeout=30)
    a.update(kw)
    return argparse.Namespace(**a)


def test_mda_test_skips(ift, monkeypatch, quiet, tmp_path):
    monkeypatch.setattr(ift.shutil, "which", which_only())
    assert "scamper not installed" in ift.mda_test(Cap(), [], [4], mda_args(), {}, str(tmp_path))["skipped"]
    monkeypatch.setattr(ift.shutil, "which", which_only("scamper"))
    assert ift.mda_test(Cap(None, "no sudo"), [], [4], mda_args(), {}, str(tmp_path)) == {"skipped": "no sudo"}


def test_mda_test_picks_controls_and_the_worst_targets(ift, monkeypatch, quiet, tmp_path):
    use_targets(ift)
    monkeypatch.setattr(ift.shutil, "which", which_only("scamper"))
    meta = {"dns": {"192.0.2.10": {"A": ["192.0.2.10"]}, "192.0.2.11": {"A": ["192.0.2.11"]},
                    "192.0.2.20": {"A": ["192.0.2.20"]}, "[2001:db8::10]": {"AAAA": ["2001:db8::10"]},
                    "[2001:db8::20]": {"AAAA": []}}}
    rows = ([{"target": "same-host", "family": 4, "class": "slow"}] * 3       # counts towards web (same host)
            + [{"target": "other", "family": 4, "class": "slow"}, {"target": "other", "family": 4, "class": "fast"}]
            + [{"target": "web", "family": 6, "class": "error"}])
    good = lab_tracelb()

    def scamper(cmd):
        ip = cmd[-1]
        opts = cmd[cmd.index("-c") + 1]
        if ip == "2001:db8::10" and "tcp-sport" in opts:
            return 0, json.dumps({"type": "tracelb", "probec": 0, "errmsg": "dlhdr_ethcb: did not get mac address"}), ""
        if ip == "192.0.2.11":
            return 1, "", "scamper: could not connect"
        return 0, json.dumps({"type": "cycle-start"}) + "\n" + json.dumps(dict(good, method=opts.split()[2])), ""
    fake = FakeRun(scamper=scamper)
    monkeypatch.setattr(ift, "run", fake)
    out = ift.mda_test(Cap(["sudo", "-n"]), rows, [4, 6], mda_args(mda_max=2), meta, str(tmp_path))
    res = out["results"]
    # controls first (ctl v4 only: no AAAA), then by slow share: web v4 (3/3), other v4 (1/2), web v6 (no data)
    assert [(r["target"], r["family"]) for r in res] == [("ctl", 4), ("web", 4), ("other", 4), ("web", 6)]
    assert out["method"] == "tcp-sport" and all(c[:2] == ["sudo", "-n"] for c in fake.calls)
    ctl, web4, other, web6 = res
    assert ctl["lb_hops"] == [2, 3] and ctl["file"] == os.path.join("mda", "ctl-v4.json")
    assert json.loads((tmp_path / "mda" / "ctl-v4.json").read_text()) == good
    assert other["error"] == "scamper: could not connect; udp-dport fallback: scamper: could not connect"
    assert web6["method"] == "udp-dport" and web6["fallback_from"]["method"] == "tcp-sport"
    assert "did not get mac address" in web6["fallback_from"]["error"] and web6["hops"]
    assert not any(r["target"] == "same-host" for r in res)            # traced as part of web


# ---------------------------------------------------------------- per-flow probes: the parent side

def ft_args(**kw):
    a = dict(flowtrace_ports=2)
    a.update(kw)
    return argparse.Namespace(**a)


def port_rows():
    rows = []
    for rep in (1, 2):
        for port, cls in ((50001, "slow"), (50002, "fast"), (50003, "slow"), (50004, "fast"), (50005, "slow")):
            rows.append({"family": 4, "requested_port": port, "class": cls, "remote_ip": "192.0.2.10"})
        rows.append({"family": 4, "requested_port": 50006, "class": "slow" if rep == 1 else "fast",
                     "remote_ip": "192.0.2.10"})
        rows.append({"family": 6, "requested_port": 50007, "class": "slow", "remote_ip": "2001:db8::10"})
    return rows


def test_flowtrace_test_probes_steady_ports_through_a_child(ift, monkeypatch, quiet):
    use_targets(ift)
    monkeypatch.setattr(ift, "scapy_available", lambda: True)
    specs = []

    def child(cmd):
        assert cmd[:4] == ["sudo", "-n", sys.executable, os.path.abspath(ift.__file__)] and cmd[4] == "--_flowtrace"
        with open(cmd[5]) as fh:
            spec = json.load(fh)
        specs.append((cmd[5], spec))
        pr = spec["probes"][0]
        if pr["sport"] == 50003 and pr["rep"] == 2:
            return 1, "Traceback ...", "PermissionError: [Errno 1] Operation not permitted"
        hop = "203.0.113.9" if pr["class"] == "slow" else "203.0.113.50"
        return 0, "noise\n" + json.dumps([dict(pr, hops=[{"ip": "192.0.2.1"}, {"ip": hop}, None])]), ""
    monkeypatch.setattr(ift, "run", FakeRun(sudo=child))
    out = ift.flowtrace_test(Cap(["sudo", "-n"]), port_rows(), [4, 6], ft_args())
    assert out["chosen"][4] == {"slow": [50001, 50003], "fast": [50002, 50004], "dst": "192.0.2.10"}
    assert "no ports" in out["chosen"][6]["skipped"]
    probes = out["probes"]
    assert [(p["sport"], p["rep"]) for p in probes] == [(p, r) for r in (1, 2) for p in (50001, 50003, 50002, 50004)]
    assert all(p["dport"] == 80 and p["dst"] == "192.0.2.10" for p in probes)
    assert specs[0][1]["max_ttl"] == 20 and all(not os.path.exists(f) for f, _ in specs)
    failed = [p for p in probes if p.get("error")]
    assert len(failed) == 1 and failed[0]["error"].endswith("Operation not permitted") and failed[0]["hops"] == []
    fa = ift.flowtrace_analysis(out)[4]
    assert fa["diverge"] == {"hop": 2, "slow": ["203.0.113.9"], "fast": ["203.0.113.50"]}


def test_flowtrace_test_skips(ift, monkeypatch, quiet):
    use_targets(ift)
    monkeypatch.setattr(ift, "scapy_available", lambda: False)
    assert "scapy not installed" in ift.flowtrace_test(Cap(), [], [4], ft_args())["skipped"]
    monkeypatch.setattr(ift, "scapy_available", lambda: True)
    assert ift.flowtrace_test(Cap(None, "no sudo"), [], [4], ft_args()) == {"skipped": "no sudo"}
    assert ift.flowtrace_test(Cap(), [], [4], ft_args())["probes"] == []


def test_scapy_available(ift, monkeypatch):
    assert ift.scapy_available() is True
    monkeypatch.setitem(sys.modules, "scapy", None)
    assert ift.scapy_available() is False


# ---------------------------------------------------------------- per-flow probes: the root child

def test_flowtrace_worker_decodes_ttls_from_replies(ift, monkeypatch):
    scapy_all = pytest.importorskip("scapy.all")
    from scapy.layers.inet import ICMP, IP, TCP, UDP, IPerror, TCPerror
    from scapy.layers.inet6 import IPv6
    base, calls = ift.FT_BASE_SEQ, []

    def sr(pkts, timeout, inter, multi, verbose):
        calls.append(pkts)
        first = pkts[0]
        if first.haslayer(IPv6):
            raise OSError("Operation not permitted")
        dst, sport, dport = first[IP].dst, first[TCP].sport, first[TCP].dport
        ans = []
        for snd in pkts:
            snd.sent_time = 100.0 + snd.ttl
        for ttl, router in ((1, "192.0.2.1"), (2, "203.0.113.9")):
            rcv = (IP(src=router, dst="192.0.2.99") / ICMP(type=11)
                   / IPerror(src="192.0.2.99", dst=dst, ttl=1) / TCPerror(sport=sport, dport=dport, seq=base + ttl))
            rcv.time = 100.0 + ttl + 0.005
            ans.append((pkts[ttl - 1], rcv))
        dup = IP(src="203.0.113.10") / ICMP(type=11) / IPerror(dst=dst) / TCPerror(seq=base + 2)
        dup.time = 103.0
        ans.append((pkts[1], dup))                                   # a second answer for TTL 2 is ignored
        noise = IP(src="198.51.100.1") / UDP(sport=53, dport=33434)
        noise.time = 103.0
        ans.append((pkts[2], noise))
        for ttl in (4, 5):                                           # destination answers from TTL 4 on
            rcv = IP(src=dst) / TCP(sport=dport, dport=sport, flags="SA", ack=base + ttl + 1)
            rcv.time = 100.0 + ttl + 0.01
            ans.append((pkts[ttl - 1], rcv))
        bogus = IP(src=dst) / TCP(sport=dport, dport=sport, flags="SA", ack=base + 99)
        bogus.time = 110.0
        ans.append((pkts[0], bogus))
        return ans, []
    monkeypatch.setattr(scapy_all, "sr", sr)
    spec = {"max_ttl": 8, "timeout": 1, "probes": [
        {"family": 4, "dst": "192.0.2.10", "dport": 80, "sport": 50001, "class": "slow", "rep": 1},
        {"family": 6, "dst": "2001:db8::10", "dport": 80, "sport": 50001, "class": "slow", "rep": 1}]}
    v4, v6 = ift.flowtrace_worker(spec)
    assert [len(p) for p in calls] == [8, 8]
    sent = calls[0]
    assert [p.ttl for p in sent] == list(range(1, 9)) and [p[TCP].seq for p in sent] == [base + t for t in range(1, 9)]
    assert {p[TCP].sport for p in sent} == {50001} and {str(p[TCP].flags) for p in sent} == {"S"}
    assert [(h or {}).get("ip") for h in v4["hops"]] == ["192.0.2.1", "203.0.113.9", None, "192.0.2.10"]
    assert v4["hops"][3]["reached"] and not v4["hops"][0]["reached"]
    assert v4["hops"][0]["rtt_ms"] == pytest.approx(5.0) and v4["hops"][3]["rtt_ms"] == pytest.approx(10.0)
    assert v4["sport"] == 50001 and v4["class"] == "slow"
    assert v6["hops"] == [] and v6["error"] == "Operation not permitted"


def test_flowtrace_worker_trims_unanswered_tail(ift, monkeypatch):
    scapy_all = pytest.importorskip("scapy.all")
    from scapy.layers.inet import ICMP, IP, IPerror, TCPerror

    def sr(pkts, **kw):
        rcv = IP(src="192.0.2.1") / ICMP(type=11) / IPerror() / TCPerror(seq=ift.FT_BASE_SEQ + 1)
        rcv.time = 1.0
        return [(pkts[0], rcv)], []
    monkeypatch.setattr(scapy_all, "sr", sr)
    (res,) = ift.flowtrace_worker({"max_ttl": 5, "timeout": 1, "probes": [
        {"family": 4, "dst": "192.0.2.10", "dport": 443, "sport": 50002, "class": "fast", "rep": 2}]})
    assert res["hops"] == [{"ip": "192.0.2.1", "reached": False, "rtt_ms": None}]
