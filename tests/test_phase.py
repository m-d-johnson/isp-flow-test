"""One vantage point end to end (run_phase), the command line (main), the phase menu and the
terminal UI, with the network, the environment and the external tools all faked. No network."""
import argparse
import csv
import io
import json
import os
import sys

import pytest

TARGETS = [("web", "http://192.0.2.10/f", "http://[2001:db8::10]/f", "test", "test target"),
           ("mirror", "http://192.0.2.10/g", None, "test", "same host as web"),
           ("ctl", "http://192.0.2.20/f", None, "control", "control")]


class Cap:
    prefix, reason = [], ""
    ok = True
    stopped = False

    def __init__(self, interactive=False, enabled=True):
        self.enabled = enabled

    def stop(self):
        Cap.stopped = True


def phase_args(**kw):
    a = dict(rounds=2, seconds=1, slow_mbps=3.0, family="both", port_count=3, port_reps=2, no_port_test=False,
             no_flowtrace=False, flowtrace_ports=2, no_trace=False, no_pcap=False, no_tshark=False, no_mda=False,
             mda_max=2, mda_method="tcp-sport", mda_timeout=30, pcap_flows=2, pcap_keep_slow=1, pcap_seconds=1,
             no_long=False, long_count=1, long_seconds=2, no_iperf=False, iperf_streams=2, iperf_seconds=2,
             iperf_max=1, iperf_servers="", own_gateway=None, isp_gateway=None, expect_isp=None, expect_link=None,
             force=False, ref="T-1", name="Tester", _seen={"gateway": {}, "org": ""})
    a.update(kw)
    return argparse.Namespace(**a)


def an_env(**kw):
    env = {"time": "t", "host": "test-host", "os": "TestOS", "gateway_v4": "192.0.2.1", "iface_v4": "en7",
           "gateway_v6": "fe80::1", "iface_v6": "en7", "iface_port_name": "USB 10G LAN", "iface_media": "10Gbase-T",
           "public_v4": {"ip": "198.51.100.7", "org": "AS64500 Example ISP"}, "public_v6": {"ip": "2001:db8::7"},
           "is_wifi": False, "wifi": {}}
    env.update(kw)
    return env


@pytest.fixture()
def fake_world(ift, monkeypatch):
    """Everything run_phase touches outside this process, faked. Returns a record of the calls."""
    ift.TARGETS[:] = TARGETS
    ift.PORT_TEST_TARGET = "web"
    monkeypatch.setattr(ift.ui, "rich", False)
    monkeypatch.setattr(ift.ui, "progress", None)
    world = {"flows": [], "env": an_env(), "network": True, "calls": []}
    monkeypatch.setattr(ift, "wait_for_network", lambda: world["network"])
    monkeypatch.setattr(ift, "detect_env", lambda args: dict(world["env"]))
    monkeypatch.setattr(ift, "forward_dns", lambda host: {"A": [host], "AAAA": []})
    monkeypatch.setattr(ift, "traceroute", lambda host, fam: {"hops": [{"hop": 1, "ip": "192.0.2.1"},
                                                                      {"hop": 2, "ip": host.strip("[]")}]})
    monkeypatch.setattr(ift, "ping", lambda host, fam: {"sent": 20, "received": 20, "loss_pct": 0.0, "rtt_avg": 1.0})

    def one_flow(url, fam, secs, local_port=None):
        ift.BUDGET.check()                                   # as http_flow does before each transfer
        world["flows"].append((url, fam, local_port))
        slow = (local_port or len(world["flows"])) % 2 == 0
        ift.BUDGET.add(1_000_000)
        return {"curl_rc": 28, "error": "", "requested_port": local_port or "", "http_code": "200",
                "remote_ip": url.split("/")[2].strip("[]"), "local_port": local_port or 55000, "bytes": 1_000_000,
                "mbps": 0.8 if slow else 900.0, "tcp_rtt_ms": 14.0 if slow else 1.0}
    monkeypatch.setattr(ift, "one_flow", one_flow)

    def stub(name, result):
        def f(*a):
            world["calls"].append((name, a))
            return result
        monkeypatch.setattr(ift, name, f)
    stub("flowtrace_test", {"chosen": {}, "probes": []})
    stub("mda_test", {"skipped": "scamper not installed"})
    stub("pcap_test", {"skipped": "tcpdump not found"})
    stub("long_test", [])
    stub("iperf_test", {"skipped": "iperf3 not installed"})
    monkeypatch.setattr(ift.shutil, "which", lambda name, *a, **k: None)
    return world


def read_flows(pdir):
    with open(os.path.join(pdir, "flows.csv")) as fh:
        return list(csv.DictReader(fh))


def test_run_phase_writes_the_phase_folder(ift, fake_world, tmp_path):
    args = phase_args()
    assert ift.run_phase("isp-wired", str(tmp_path), args, interactive=False, cap=Cap()) is True
    pdir = tmp_path / "isp-wired"
    meta = json.loads((pdir / "meta.json").read_text())
    assert meta["families"] == [4, 6] and meta["finished"] and meta["script_version"] == ift.VERSION
    assert meta["targets"] == [list(t) for t in TARGETS] and meta["port_test_target"] == "web"
    assert set(meta["dns"]) == {"192.0.2.10", "[2001:db8::10]", "192.0.2.20"}
    assert meta["bytes_moved"] == len(fake_world["flows"]) * 1_000_000
    rows = read_flows(pdir)
    thr = [r for r in rows if r["test"] == "throughput"]
    port = [r for r in rows if r["test"] == "fixed-port"]
    assert len(thr) == 2 * 4 and len(port) == 2 * 3 * 2              # (web v4, web v6, mirror, ctl) x 2 rounds
    assert {r["class"] for r in thr} == {"slow", "fast"} and all(r["phase"] == "isp-wired" for r in rows)
    ports = meta["port_test_ports"]
    assert set(ports) == {"4", "6"} and all(42000 <= p < 60000 for p in ports["4"]) and len(ports["4"]) == 3
    assert sorted({int(r["requested_port"]) for r in port if r["family"] == "4"}) == sorted(ports["4"])
    traces = json.loads((pdir / "traceroutes.json").read_text())
    assert set(traces) == {"web/v4", "web/v6", "ctl/v4"}              # mirror shares web's host
    assert set(json.loads((pdir / "pings.json").read_text())) == set(traces)
    for f in ("flowtrace.json", "mda.json", "pcap.json", "long.json", "iperf.json"):
        assert (pdir / f).exists(), f
    called = dict(fake_world["calls"])
    assert len(called["flowtrace_test"][1]) == 12 and called["flowtrace_test"][2] == [4, 6]   # the fixed-port rows
    assert len(called["mda_test"][1]) == 8                                                  # the throughput rows
    assert args._seen == {"gateway": {"isp": "192.0.2.1"}, "org": "AS64500 Example ISP"}


def test_run_phase_resume_reuses_the_same_ports(ift, fake_world, tmp_path):
    ift.run_phase("isp-wired", str(tmp_path), phase_args(family="4"), False, Cap())
    first = json.loads((tmp_path / "isp-wired" / "meta.json").read_text())["port_test_ports"]
    ift.run_phase("isp-wired", str(tmp_path), phase_args(family="4"), False, Cap())
    assert json.loads((tmp_path / "isp-wired" / "meta.json").read_text())["port_test_ports"] == first


def test_run_phase_without_ipv6_and_with_tests_switched_off(ift, fake_world, tmp_path):
    fake_world["env"] = an_env(public_v6=None)
    args = phase_args(no_trace=True, no_port_test=True, no_mda=True, no_pcap=True, no_long=True, no_iperf=True)
    assert ift.run_phase("isp-wired", str(tmp_path), args, False, Cap())
    pdir = tmp_path / "isp-wired"
    assert json.loads((pdir / "meta.json").read_text())["families"] == [4]
    assert json.loads((pdir / "traceroutes.json").read_text()) == {}
    assert fake_world["calls"] == [] and not (pdir / "mda.json").exists()
    assert {r["test"] for r in read_flows(pdir)} == {"throughput"}
    fake_world["env"] = an_env(public_v6=None)
    assert ift.run_phase("isp-wifi", str(tmp_path), phase_args(family="6", force=True, **{
        k: True for k in ("no_trace", "no_port_test", "no_mda", "no_pcap", "no_long", "no_iperf")}), False, Cap())
    assert read_flows(tmp_path / "isp-wifi") == []                    # IPv6 only, and no IPv6


def test_run_phase_non_interactive_refusals(ift, fake_world, tmp_path, capsys):
    fake_world["network"] = False
    assert ift.run_phase("isp-wired", str(tmp_path), phase_args(), False, Cap()) is False
    assert "no internet connectivity" in capsys.readouterr().out
    fake_world["network"] = True
    fake_world["env"] = an_env(is_wifi=True, wifi={"phy_mode": "802.11ax", "channel": "36"})
    assert ift.run_phase("isp-wired", str(tmp_path), phase_args(), False, Cap()) is False
    out = capsys.readouterr().out
    assert "PROBLEM: traffic is going out via Wi-Fi" in out and "use --force" in out and "Wi-Fi: 802.11ax ch 36" in out
    assert not (tmp_path / "isp-wired").exists()
    assert ift.run_phase("isp-wired", str(tmp_path), phase_args(force=True), False, Cap()) is True


def interactive(monkeypatch, *answers):
    it = iter(answers)
    monkeypatch.setattr("builtins.input", lambda prompt: next(it))


def test_run_phase_interactive_choices(ift, fake_world, tmp_path, monkeypatch):
    interactive(monkeypatch, "s")
    assert ift.run_phase("isp-wired", str(tmp_path), phase_args(), True, Cap()) is False
    interactive(monkeypatch, "q")
    with pytest.raises(KeyboardInterrupt):
        ift.run_phase("isp-wired", str(tmp_path), phase_args(), True, Cap())
    fake_world["env"] = an_env(iface_v4="utun3")
    interactive(monkeypatch, "y", "s")                       # go, then skip on the problem
    assert ift.run_phase("isp-wired", str(tmp_path), phase_args(), True, Cap()) is False
    interactive(monkeypatch, "y", "a")                       # go, then run anyway
    assert ift.run_phase("isp-wired", str(tmp_path), phase_args(no_port_test=True), True, Cap()) is True


def test_run_phase_interactive_retry_until_fixed(ift, fake_world, tmp_path, monkeypatch):
    envs = iter([an_env(gateway_v4=None), an_env()])
    monkeypatch.setattr(ift, "detect_env", lambda args: next(envs))
    nets = iter([False, True, True])
    monkeypatch.setattr(ift, "wait_for_network", lambda: next(nets))
    interactive(monkeypatch, "y", "y", "r", "y")             # go (no network), go, retry, go
    assert ift.run_phase("isp-wired", str(tmp_path), phase_args(no_port_test=True), True, Cap()) is True


def test_run_phase_stops_on_the_data_budget(ift, fake_world, tmp_path):
    ift.BUDGET.limit = 3_000_000
    with pytest.raises(ift.BudgetExceeded):
        ift.run_phase("isp-wired", str(tmp_path), phase_args(), False, Cap())
    meta = json.loads((tmp_path / "isp-wired" / "meta.json").read_text())
    assert "data budget of 0.003 GB reached" in meta["stopped"] and meta["finished"]
    assert meta["bytes_moved"] == 3_000_000 and len(read_flows(tmp_path / "isp-wired")) == 3
    with pytest.raises(ift.BudgetExceeded):                  # spent: don't even ask to move cables
        ift.run_phase("own-wired", str(tmp_path), phase_args(), True, Cap())
    assert not (tmp_path / "own-wired").exists()


def test_phase_folder_builds_a_report(ift, fake_world, tmp_path):
    out = tmp_path / "flow-report-x"
    ift.run_phase("isp-wired", str(out), phase_args(), False, Cap())
    zpath = ift.build_report(str(out), argparse.Namespace(ref="T-1", name="Tester"))
    assert os.path.exists(zpath)
    summary = (out / "summary.txt").read_text()
    assert "ISP wired" in summary and "web" in summary and "Fixed-source-port test (ISP wired, IPv4)" in summary


# ---------------------------------------------------------------- main()

@pytest.fixture()
def main_world(ift, monkeypatch, tmp_path):
    """main() with phases, the report and every system tool faked. Records what main asked for."""
    rec = {"phases": [], "report": [], "ix": []}
    monkeypatch.setattr(ift.ui, "rich", False)
    monkeypatch.setattr(ift.shutil, "which", lambda name, *a, **k: "/usr/bin/curl" if name == "curl" else None)
    monkeypatch.setattr(ift, "default_name", lambda: "Default Name")
    monkeypatch.setattr(ift, "load_ix_table", lambda use_pdb=True: rec["ix"].append(use_pdb))
    monkeypatch.setattr(ift, "Capture", Cap)
    Cap.stopped = False

    def run_phase(pid, outdir, args, interactive, cap):
        rec["phases"].append(pid)
        rec["args"], rec["outdir"], rec["interactive"] = args, outdir, interactive
        if rec.get("raise"):
            raise rec["raise"]
        return True
    monkeypatch.setattr(ift, "run_phase", run_phase)
    monkeypatch.setattr(ift, "build_report", lambda outdir, args: rec["report"].append(outdir))
    monkeypatch.chdir(tmp_path)
    return rec


def run_main(ift, monkeypatch, *argv):
    monkeypatch.setattr(sys, "argv", ["isp-flow-test.py", *argv])
    return ift.main()


def test_main_runs_the_chosen_phases_in_order(ift, monkeypatch, main_world, tmp_path, capsys):
    run_main(ift, monkeypatch, "--phases", "isp-wired,own", "--targets", "hetzner-fsn", "--quick", "--max-gb", "2.5",
             "--out-dir", str(tmp_path / "runs"), "--no-peeringdb", "--yes")
    assert main_world["phases"] == ["own-wired", "own-wifi", "isp-wired"]
    args = main_world["args"]
    assert (args.rounds, args.seconds, args.port_count, args.port_reps, args.pcap_flows, args.long_count,
            args.long_seconds, args.iperf_seconds, args.iperf_max) == (4, 3, 4, 2, 4, 1, 10, 5, 1)
    assert args.name == "Default Name" and ift.BUDGET.limit == 2_500_000_000
    assert [t[0] for t in ift.TARGETS] == ["hetzner-ash-http", "thinkbroadband", "hetzner-fsn"]   # + port target, control
    assert main_world["ix"] == [False] and main_world["interactive"] is False and Cap.stopped
    outdir = main_world["outdir"]
    assert os.path.dirname(outdir) == str(tmp_path / "runs") and os.path.basename(outdir).startswith("flow-report-")
    assert os.path.isdir(outdir) and main_world["report"] == [outdir]
    out = capsys.readouterr().out
    assert "stops cleanly after 2.5 GB" in out and "Optional tools: tshark: no, scamper: no, iperf3: no" in out
    assert "iperf3 not found" in out and "raw-packet access unavailable" not in out


def test_main_defaults_to_isp_wired_and_reports_after_an_interrupt(ift, monkeypatch, main_world, tmp_path, capsys):
    main_world["raise"] = KeyboardInterrupt()
    run_main(ift, monkeypatch, "--resume", str(tmp_path / "old"), "--name", "Me", "--no-iperf")
    assert main_world["phases"] == ["isp-wired"] and main_world["report"] == [str(tmp_path / "old")]
    assert main_world["args"].name == "Me" and ift.BUDGET.limit is None
    out = capsys.readouterr().out
    assert "interrupted" in out and "no limit set" in out and "iperf3 not found" not in out


def test_main_reports_after_the_budget_runs_out(ift, monkeypatch, main_world, capsys):
    ift.BUDGET.used = 2_000_000_000
    main_world["raise"] = ift.BudgetExceeded("data budget of 1 GB reached (2.0 GB moved)")
    run_main(ift, monkeypatch, "--phases", "isp", "--max-gb", "1")
    assert main_world["phases"] == ["isp-wifi"] and len(main_world["report"]) == 1
    out = capsys.readouterr().out
    assert "data budget of 1 GB reached (2.0 GB moved) — stopping" in out and "Data moved in this run: 2.0 GB" in out


def test_main_report_only(ift, monkeypatch, main_world, tmp_path):
    run_main(ift, monkeypatch, "--report-only", str(tmp_path / "old"))
    assert main_world["report"] == [str(tmp_path / "old")] and main_world["phases"] == []


def test_main_targets_file(ift, monkeypatch, main_world, tmp_path):
    f = tmp_path / "t.json"
    f.write_text(json.dumps({"targets": [{"name": "a", "url4": "http://192.0.2.10/f", "role": "test"},
                                         {"name": "c", "url4": "http://192.0.2.20/f", "role": "control"}]}))
    run_main(ift, monkeypatch, "--targets-file", str(f), "--phases", "isp-wired")
    assert [t[0] for t in ift.TARGETS] == ["a", "c"] and ift.PORT_TEST_TARGET == "a"


@pytest.mark.parametrize("argv, message", [
    (["--max-gb", "0"], "--max-gb must be more than 0"),
    (["--targets", "nope,hetzner-fsn"], "unknown target(s): nope. Choose from: github-fastly"),
    (["--phases", "isp-wired,lab"], "unknown phase(s): lab. Choose from: own-wired"),
    (["--targets-file", "/nonexistent/targets.json"], "--targets-file: "),
])
def test_main_rejects_bad_arguments(ift, monkeypatch, main_world, argv, message):
    with pytest.raises(SystemExit) as e:
        run_main(ift, monkeypatch, *argv)
    assert str(e.value).startswith(message) and main_world["phases"] == []


def test_main_needs_curl(ift, monkeypatch, main_world):
    monkeypatch.setattr(ift.shutil, "which", lambda name, *a, **k: None)
    with pytest.raises(SystemExit, match="curl not found"):
        run_main(ift, monkeypatch, "--phases", "isp-wired")


def test_main_says_when_raw_access_is_missing(ift, monkeypatch, main_world, capsys):
    class NoCap(Cap):
        ok, reason = False, "tcpdump not found"
    monkeypatch.setattr(ift, "Capture", NoCap)
    monkeypatch.setattr(ift.platform, "system", lambda: "Linux")
    run_main(ift, monkeypatch, "--phases", "isp-wired")
    out = capsys.readouterr().out
    assert "raw-packet access unavailable: tcpdump not found" in out and "written for macOS" in out


def test_main_flowtrace_child_mode(ift, monkeypatch, tmp_path, capsys):
    spec = {"max_ttl": 3, "timeout": 1, "probes": [{"family": 4, "sport": 50001}]}
    (tmp_path / "spec.json").write_text(json.dumps(spec))
    monkeypatch.setattr(ift, "flowtrace_worker", lambda s: [dict(s["probes"][0], hops=[], seen=s["max_ttl"])])
    run_main(ift, monkeypatch, "--_flowtrace", str(tmp_path / "spec.json"))
    assert json.loads(capsys.readouterr().out) == [{"family": 4, "sport": 50001, "hops": [], "seen": 3}]


# ---------------------------------------------------------------- the phase menu

def test_choose_phases(ift, monkeypatch):
    monkeypatch.setattr(ift.ui, "rich", False)
    args = phase_args(no_mda=True)
    assert ift.choose_phases(args, interactive=False) == "isp-wired"
    for answer, want in (("", "isp-wired"), ("2", "isp-wifi,isp-wired"), ("3", "own-wired,isp-wired"),
                         ("4", "own-wired,own-wifi,isp-wifi,isp-wired")):
        interactive(monkeypatch, answer)
        assert ift.choose_phases(args, interactive=True) == want
    interactive(monkeypatch, "5", "y", "", "y", "n")             # own-wired yes, own-wifi default (no), isp-wifi yes
    assert ift.choose_phases(args, interactive=True) == "own-wired,isp-wifi"
    interactive(monkeypatch, "5", "n", "n", "n", "n")
    assert ift.choose_phases(args, interactive=True) == "isp-wired"


# ---------------------------------------------------------------- terminal UI

def test_ui_styles(ift):
    s = ift.UI._style
    assert s("PROBLEM: x") == "bold red" and s("   r1 web  0.5 MB/s  <-- SLOW") == "red" and s("ABORT") == "red"
    assert s("  WARNING: x") == "yellow" and s("x <-- ERROR rc=7") == "yellow" and s("-- traceroute skipped") == "yellow"
    assert s("  -- traceroutes") == "bold cyan" and s("OK phase done") == "green" and s("✓ fine") == "green"
    assert s("plain") is None


def an_result():
    st = {"n": 4, "fast": 2, "slow": 2, "err": 0, "valid": 4, "slow_pct": 50.0, "med_fast": 900.0, "med_slow": 0.8}
    ok = dict(st, slow=0, fast=4, slow_pct=0.0, med_slow=None)
    return {"phases": [{"P": {"meta": {"short": "ISP wired"}}, "per": {("web", 4): st, ("ctl", 4): ok}}],
            "lines": ["first finding", "second finding"]}


def test_ui_plain_text(ift, monkeypatch, capsys):
    ui = ift.UI()
    ui.rich = False
    ui.rule("Phase")
    ui.phase_start("ISP wired", 25)
    ui.section("Throughput", 12)
    for _ in range(10):
        ui.tick("slow")
    ui.section("Next", 5)                    # closes Throughput: its 2 missing steps count as done
    ui.tick()
    ui.phase_end()                           # and closing Next counts its 4 missing steps
    ui.results(an_result(), [("Zip", "/tmp/x.zip")])
    out = capsys.readouterr().out
    assert "  Phase\n" in out and "[10/25 steps done in this phase · 0.0 GB]" in out
    assert ui.plain_done == 10 + 2 + 1 + 4 and ui.counts == {"fast": 0, "slow": 0, "error": 0}
    assert "ISP wired       web" in out and "2/4 (50%)" in out and "  - second finding" in out and "Zip:      /tmp/x.zip" in out


def test_ui_rich(ift):
    from rich.console import Console
    buf = io.StringIO()
    ui = ift.UI()
    ui.console = Console(file=buf, width=120, force_terminal=False, color_system=None)
    ui.rule("Phase")
    ui.phase_start("ISP wired", 6)
    ui.section("Throughput", 3)
    ui.tick("slow", "round 1/2")
    ui.tick("fast", "round 1/2")
    ui.tick("error")
    ui.print("     r1 web <-- SLOW")
    ui.section("Long", 2)
    ui.tick()
    ui.phase_end()
    assert ui.progress is None and ui.counts == {"fast": 0, "slow": 0, "error": 0}
    ui.print("after the phase")
    ui.results(an_result(), [("Zip", "/tmp/x.zip")])
    out = buf.getvalue()
    for text in ("Phase", "r1 web <-- SLOW", "after the phase", "Results by vantage point", "first finding",
                 "Support package", "/tmp/x.zip", "2/4 (50%)"):
        assert text in out, text


def test_ui_restores_the_terminal(ift, monkeypatch):
    termios = pytest.importorskip("termios")
    state = {"attrs": ["raw"], "set": []}
    monkeypatch.setattr(termios, "tcgetattr", lambda fd: list(state["attrs"]))
    monkeypatch.setattr(termios, "tcsetattr", lambda fd, when, attrs: state["set"].append(attrs))
    monkeypatch.setattr(ift.sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(ift.sys.stdin, "fileno", lambda: 0, raising=False)
    ui = ift.UI()
    ui.tty_save()
    assert ift.UI._tty_saved == ["raw"]
    ui.tty_restore()
    assert state["set"] == []                       # unchanged: nothing to do
    state["attrs"] = ["cooked by sudo"]
    ui.tty_restore()
    assert state["set"] == [["raw"]]
    ift.UI._tty_saved = None
    ui.tty_restore()
    assert len(state["set"]) == 1


def test_say_and_hr_go_through_the_ui(ift, monkeypatch, capsys):
    monkeypatch.setattr(ift.ui, "rich", False)
    ift.say("hello")
    ift.hr("Title")
    out = capsys.readouterr().out
    assert out.startswith("hello\n") and "=" * 78 + "\n  Title\n" in out
    assert ift.num(None, ".1f") == "-" and ift.num(2.345, ".1f") == "2.3"
