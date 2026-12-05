"""The analysis and report over saved results folders: all four vantage points with every test's
output present, so each conclusion the analysis can draw is checked against data that supports
it (and only then). Results folders are synthesised; addresses are from documentation ranges."""
import argparse
import csv
import json
import os

import pytest

TARGETS = [["slowa", "http://192.0.2.10/f", "http://[2001:db8::10]/f", "test", "behind the split"],
           ["slowb", "http://192.0.2.11/f", None, "test", "also behind it"],
           ["good", "http://192.0.2.12/f", None, "probe", "healthy route"],
           ["ctl", "http://192.0.2.20/f", "http://[2001:db8::20]/f", "control", "via the exchange"]]

WIFI = {"phy_mode": "802.11ax", "channel": "36", "tx_rate_mbps": 1200, "signal_noise": "-50 dBm / -94 dBm"}


def hop(n, ip, **kw):
    return dict({"hop": n, "ip": ip, "ips": [ip] if ip else [], "rtt_ms": float(n) if ip else None}, **kw)


def routes(variant):
    """Traceroutes for a phase. 'common': both bad routes cross 203.0.113.9; 'split': each bad route
    has its own router; 'shared': every router is also on a good route."""
    first = hop(1, "192.0.2.1", rdns="gw.example.net")
    a = {"common": "203.0.113.9", "split": "203.0.113.9", "shared": "203.0.113.1"}[variant]
    b = {"common": "203.0.113.9", "split": "203.0.113.8", "shared": "203.0.113.1"}[variant]
    edge = hop(2, "203.0.113.1", asn="64501", as_name="TRANSIT-NET Example Transit, GB",
               alts=[{"ip": "203.0.113.2", "rdns": "core2.transit.example"}])
    return {
        "slowa/v4": {"hops": [first, edge, hop(3, a, rdns="ae1.r9.transit.example.net", asn="64501", as_name="TRANSIT-NET Example Transit, GB"),
                              hop(4, None), hop(5, "192.0.2.10")]},
        "slowb/v4": {"hops": [first, edge, hop(3, b, asn="64501", as_name="TRANSIT-NET Example Transit, GB"), hop(4, "192.0.2.11")]},
        "good/v4": {"hops": [first, edge, hop(3, "203.0.113.50", asn="64510", as_name="GOOD-NET"), hop(4, "192.0.2.12")]},
        "ctl/v4": {"hops": [first, hop(2, "198.18.0.5", ix="Example-IX", ix_member_asn=64520, ix_member="Peer Net"),
                            hop(3, "192.0.2.20")], "via_ix": "Example-IX", "via_ix_member": "AS64520 Peer Net"},
        "slowa/v6": {"hops": [hop(1, "2001:db8::1"), hop(2, "2001:db8:9::9"), hop(3, "2001:db8::10")]},
        "ctl/v6": {"hops": [hop(1, "2001:db8::1"), hop(2, "2001:db8:5::5"), hop(3, "2001:db8::20")]},
        "iperf:iperf.example.net/v4": {"hops": [first, hop(2, "203.0.113.60")]},
    }


def flow(pid, test, rnd, target, role, fam, cls, mbps, rtt=None, ooo=None, port=""):
    return {"phase": pid, "test": test, "round": rnd, "target": target, "role": role, "family": fam,
            "requested_port": port, "class": cls, "mbps": mbps, "bytes": 1, "http_code": "200" if cls != "error" else "000",
            "remote_ip": "192.0.2.10" if fam == 4 else "2001:db8::10", "local_port": 50000 + rnd,
            "curl_rc": 28 if cls != "error" else 7, "error": "" if cls != "error" else "connect: refused",
            "time": f"2026-01-01T00:{rnd:02d}:00+00:00", "tcp_rtt_ms": rtt, "tcp_ooo_pct": ooo}


def throughput(pid, test_slow=True, rtt_slow=14.0, ctl_slow=False):
    rows = []
    for r in range(1, 9):
        slow = test_slow and r % 2 == 0
        for name, fam in (("slowa", 4), ("slowb", 4), ("slowa", 6)):
            rows.append(flow(pid, "throughput", r, name, "test", fam, "slow" if slow else "fast",
                             0.5 + r / 100 if slow else 900.0 + r, rtt_slow if slow else 1.0, 2.5 if slow else 0.1))
        rows.append(flow(pid, "throughput", r, "good", "probe", 4, "fast", 950.0, 1.0))
        cs = ctl_slow and r % 2 == 1
        for fam in (4, 6):
            rows.append(flow(pid, "throughput", r, "ctl", "control", fam, "slow" if cs else "fast", 0.7 if cs else 940.0, 1.0))
    rows.append(flow(pid, "throughput", 9, "slowb", "test", 4, "error", 0.0))
    return rows


def fixed_ports(pid, fam):
    return [flow(pid, "fixed-port", rep, "slowa", "test", fam, cls, 0.6 if cls == "slow" else 900.0, port=port)
            for rep in (1, 2, 3)
            for port, cls in ((50001, "slow"), (50002, "fast"), (50003, "slow"), (50004, "fast"), (50005, "slow"),
                              (50006, "fast"), (50007, "slow"), (50008, "fast"))]


def write_phase(root, pid, rows, title, short, env=None, **files):
    pdir = root / pid
    pdir.mkdir(parents=True)
    meta = {"phase": pid, "title": title, "short": short, "started": "2026-01-01T00:00:00+00:00",
            "finished": "2026-01-01T00:30:00+00:00", "families": [4, 6], "rounds": 8, "seconds": 2, "slow_mbps": 3.0,
            "script_version": "test", "targets": TARGETS, "port_test_target": "slowa", "ix_source": "PeeringDB, test",
            "env": dict({"gateway_v4": "192.0.2.1", "iface_v4": "en7", "iface_port_name": "USB 10G LAN",
                         "iface_media": "10Gbase-T", "public_v4": {"ip": "198.51.100.7", "org": "AS64500 Example ISP"},
                         "public_v6": {"ip": "2001:db8::7"}}, **(env or {}))}
    meta.update(files.pop("meta", {}))
    (pdir / "meta.json").write_text(json.dumps(meta))
    with open(pdir / "flows.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["phase", "test", "round", "target", "role", "family", "requested_port",
                                           "class", "mbps", "bytes", "http_code", "remote_ip", "local_port",
                                           "t_connect", "t_tls", "t_ttfb", "t_total", "curl_rc", "error", "time",
                                           "tcp_rtt_ms", "tcp_rttvar_ms", "tcp_min_rtt_ms", "tcp_ooo_pct",
                                           "tcp_rx_packets", "tcp_mss"])
        w.writeheader()
        for r in rows:
            w.writerow({k: ("" if v is None else v) for k, v in r.items()})
    for name, obj in files.items():
        if name == "mda_raw":
            (pdir / "mda").mkdir()
            for fname, raw in obj.items():
                (pdir / "mda" / fname).write_text(raw)
            continue
        (pdir / f"{name}.json").write_text(json.dumps(obj))
    return pdir


def probe(fam, sport, cls, rep, path, reached=True, error=None):
    hops = [None if ip is None else {"ip": ip, "reached": False, "rtt_ms": 1.0} for ip in path]
    if reached and hops:
        hops[-1]["reached"] = True
    p = {"family": fam, "dst": path[-1] if fam == 4 else "2001:db8::10", "dport": 80, "sport": sport, "class": cls,
         "rep": rep, "hops": [] if error else hops}
    if error:
        p["error"] = error
    return p


@pytest.fixture()
def full_run(ift, tmp_path):
    root = tmp_path / "flow-report-full"
    slow_path = ["192.0.2.1", "203.0.113.1", "203.0.113.9", "192.0.2.10"]
    fast_path = ["192.0.2.1", "203.0.113.1", "203.0.113.50", "192.0.2.10"]
    write_phase(root, "own-wired", throughput("own-wired", rtt_slow=1.0) + fixed_ports("own-wired", 4),
                "Via your own router, wired", "Own wired", traceroutes=routes("shared"),
                mda={"skipped": "scamper not installed (brew install scamper)"},
                iperf={"skipped": "iperf3 not installed (brew install iperf3)"})
    write_phase(root, "own-wifi", throughput("own-wifi", test_slow=False), "Via your own router, over its Wi-Fi",
                "Own Wi-Fi", env={"wifi": WIFI}, meta={"stopped": "data budget of 50 GB reached (50.2 GB moved)"},
                pings={"slowa/v4": {"sent": 20, "received": 20, "loss_pct": 0.0, "rtt_avg": 9.0}})
    write_phase(root, "isp-wifi", throughput("isp-wifi"), "Directly on the ISP router, over its own Wi-Fi", "ISP Wi-Fi",
                env={"wifi": WIFI}, traceroutes=routes("split"),
                flowtrace={"probes": [probe(4, 50001, "slow", 1, fast_path), probe(4, 50002, "fast", 1, fast_path)]},
                mda={"method": "tcp-sport", "results": [
                    {"target": "slowa", "family": 4, "ip": "192.0.2.10", "dport": 80, "method": "tcp-sport",
                     "hops": [{"ttl": 1, "addrs": [{"addr": "192.0.2.1", "flows": 6}]}], "lb_hops": [], "width": 1}]})
    write_phase(
        root, "isp-wired", throughput("isp-wired") + fixed_ports("isp-wired", 6), "Directly on the ISP router, wired",
        "ISP wired", traceroutes=routes("common"),
        pings={"slowa/v4": {"sent": 20, "received": 19, "loss_pct": 5.0, "rtt_avg": 9.5}, "ctl/v4": {"error": "x"}},
        pcap={"flows": [
            {"family": 4, "class": "slow", "mbps": 0.6, "local_port": 31001, "server_segments": 400, "retransmits": 20,
             "retransmit_pct": 5.0, "holes": 9, "dup_acks": 30, "sack_acks": 25, "stalls_200ms": 4,
             "longest_gap_ms": 450.0, "kernel_drops": 3, "file": "pcap/v4-port31001-slow.pcap",
             "tshark": {"data_segments": 400, "retransmission": 18, "spurious_retransmission": 1, "out_of_order": 4,
                        "lost_segment": 2, "fast_retransmission": 5}},
            {"family": 4, "class": "fast", "mbps": 900.0, "local_port": 31002, "server_segments": 9000, "retransmits": 9,
             "retransmit_pct": 0.1, "holes": 1, "dup_acks": 2, "sack_acks": 1, "stalls_200ms": 0, "longest_gap_ms": 12.0,
             "file": "pcap/v4-port31002-fast.pcap", "tshark": {"data_segments": 9000, "retransmission": 9,
                                                               "spurious_retransmission": 0, "out_of_order": 250,
                                                               "lost_segment": 40}},
            {"family": 4, "class": "fast", "mbps": 910.0, "local_port": 31003}]},
        long=[{"family": 4, "class": "slow", "mbps": 0.6, "series_mbps": [0.5, 0.7, 0.6, 0.6], "seconds_above_threshold": 0},
              {"family": 4, "class": "fast", "mbps": 800.0, "series_mbps": [80.0, 900.0, 950.0, 300.0]}],
        iperf=[{"host": "iperf.example.net", "note": "Example, London", "family": 4, "direction": "download",
                "total_mbps": 1500.5, "remote_ip": "192.0.2.30", "path": "no known exchange hop seen",
                "streams": [{"mbps": 0.5, "retransmits": 40, "class": "slow"}, {"mbps": 750.0, "retransmits": 2, "class": "fast"},
                            {"mbps": 750.0, "retransmits": None, "class": "fast"}]},
               {"host": "busy.example.net", "note": "", "family": 4, "direction": "upload",
                "error": "the server is busy running a test"}],
        flowtrace={"chosen": {}, "probes": [
            probe(4, 50001, "slow", 1, slow_path), probe(4, 50001, "slow", 2, slow_path),
            probe(4, 50002, "fast", 1, fast_path), probe(4, 50002, "fast", 2, fast_path[:2] + [None, "192.0.2.10"]),
            probe(4, 50003, "slow", 1, slow_path, error="PermissionError: Operation not permitted"),
            probe(6, 50007, "slow", 1, ["2001:db8::1", "2001:db8:9::9", None], reached=False)]},
        mda={"method": "tcp-sport", "results": [
            {"target": "slowa", "family": 4, "ip": "192.0.2.10", "dport": 80, "method": "udp-dport",
             "fallback_from": {"method": "tcp-sport", "error": "dlhdr_ethcb: did not get mac address"},
             "hops": [{"ttl": 1, "addrs": [{"addr": "192.0.2.1", "flows": 6}]},
                      {"ttl": 3, "addrs": [{"addr": "203.0.113.8", "flows": 3}, {"addr": "203.0.113.9", "flows": 3}]}],
             "lb_hops": [3], "width": 2, "file": "mda/slowa-v4.json"},
            {"target": "ctl", "family": 4, "ip": "192.0.2.20", "dport": 80, "error": "scamper rc=1, no tracelb result"},
            {"target": "slowb", "family": 4, "ip": "192.0.2.11", "dport": 80, "hops": [], "lb_hops": [], "width": 1,
             "file": "mda/broken.json"}]},
        mda_raw={"broken.json": "{not json"})
    zpath = ift.build_report(str(root), argparse.Namespace(ref="T-42", name="Tester"))
    return root, zpath


def summary(root):
    return (root / "summary.txt").read_text()


def test_full_run_summary(ift, full_run):
    root, zpath = full_run
    s = summary(root)
    for line in (
        "Connections fall into two clearly separate modes, more than an order of magnitude apart",
        "It reproduces with the test machine connected directly to the ISP router (ISP Wi-Fi, ISP wired)",
        "Wi-Fi vs wired on the ISP router makes little difference (IPv4 transit slow share 50% vs 50%)",
        "Wi-Fi vs wired through the customer's own network: IPv4 transit slow share 0% vs 50%.",
        "Through the customer's own network the IPv4 transit slow share was 25%, against 50% directly on the ISP "
        "router. The difference is worth noting.",
        "Own Wi-Fi was cut short: data budget of 50 GB reached (50.2 GB moved).",
        "Round trips are about the same for slow and fast connections",
        "Slow connections consistently see a longer round trip than fast ones",
        "slowa v4 14 vs 1.0 ms",
        "Out-of-order share of received data, slow vs fast (kernel counters): slowa v4 2.5% vs 0.1%",
        "IPv6 is affected as well as IPv4",
        "The control destination was slow in 0 of 64 connections across all vantage points",
        "The fault looks specific to the transit path.",
        "Fixed-source-port test (Own wired, IPv4): 8 of 8 ports gave the same outcome every time",
        "IPv4 here may cross two NATs",
        "Fixed-source-port test (ISP wired, IPv6)",
        "routes crossing an internet exchange (ctl v4): 0/24 slow",
        "Route map (ISP wired, IPv4): 2 bad and 2 good destinations. Routers on EVERY bad route and on no good route: "
        "203.0.113.9 (ae1.r9.transit.example.net) AS64501",
        "Route map (ISP Wi-Fi, IPv4): 2 bad and 2 good destinations. Routers seen only on bad routes (none is on all of them)",
        "Route map (Own wired, IPv4): every router on a bad route is also used by a good route",
        "Caveat for the route map",
        "Per-flow path probes (ISP wired, IPv4): connections from consistently SLOW source ports leave via 203.0.113.9 at "
        "hop 3, while consistently FAST ones leave via 203.0.113.50.",
        "(Paths changed between repeats for port(s) 50002",
        "Per-flow path probes (ISP Wi-Fi, IPv4): slow and fast source ports passed the same routers",
        "MDA traceroute (ISP wired): 2 of 3 trace(s) failed, e.g. ctl v4: scamper rc=1, no tracelb result.",
        "MDA traceroute (ISP wired): tcp-sport probes failed (dlhdr_ethcb: did not get mac address), so 1 trace(s) used "
        "udp-dport probes",
        "MDA traceroute (ISP wired, scamper) found load balancing towards: slowa v4 at hop(s) 3 (2 paths).",
        "Suspect router(s) from the route map or the per-flow probes sit inside a load-balanced group: 203.0.113.9 is one "
        "of 2 parallel paths at hop 3 towards slowa",
        "MDA traceroute (ISP Wi-Fi, scamper): no load balancing visible on the 1 route(s)",
        "Paths seen from Own wired (traceroute): slowa v4: no known exchange hop seen; first external network TRANSIT-NET",
        "ctl v4: public peering at Example-IX, handed to AS64520 Peer Net",
        "1 slow connection(s): median 5.0% of server segments retransmitted, 9 holes",
        "The slow connections are losing packets heavily",
        "slow (1 capture(s)): 4.5% of data segments retransmitted (1 spurious), 1.0% out of order",
        "Note: 1 capture(s) reported packets dropped by the kernel",
        "Long connections (~4 s, sampled every second): 1 of 2 were slow. The slow ones never exceeded 0.70 MB/s in any "
        "second and never recovered. The fast ones stayed above 900.0 MB/s throughout.",
        "iperf.example.net download IPv4 (no known exchange hop seen): 1/3 streams slow",
        "some streams crawled while others to the same server ran at full speed",
        "median 40 on slow streams vs 2 on fast streams",
        "ICMP ping loss to the targets: ISP wired slowa/v4 5.0%.",
        "Interpretation (inferred from outside, not proven)",
    ):
        assert line in s, line
    assert "slowa v4 1.0 vs 1.0 ms" in s                   # own-wired: same RTTs
    assert "Kernel TCP statistics (Own Wi-Fi)" not in s     # no slow connections there to compare


def test_full_run_mda_repair_of_unreadable_raw_file(ift, full_run):
    root, _ = full_run
    P = ift.load_phase(str(root / "isp-wired"))
    broken = [m for m in P["mda"]["results"] if m["target"] == "slowb"][0]
    assert broken["error"] == "no hops recorded"


def test_full_run_html(ift, full_run):
    root, _ = full_run
    h = (root / "report.html").read_text()
    for text in (
        "<title>Per-connection throughput report — 198.51.100.7</title>",
        "<h2>Kernel TCP statistics</h2>",
        "<code>isp-wired/pcap/v4-port31001-slow.pcap</code>",
        "18 / 4 / 2",                                              # tshark: resent / out of order / missed
        "max 0.7 · min 0.50 MB/s",                                 # the slow long connection's spark line
        "busy.example.net", "the server is busy running a test",
        "aria-label=\"Route map, IPv4\"", "aria-label=\"Route map, IPv6\"",
        "<b class='bad'>suspect</b>",
        "(via udp-dport: tcp-sport failed)",
        "Own wired: not run — scamper not installed (brew install scamper).",
        "scamper rc=1, no tracelb result",
        "paths part at hop 3", "no visible difference", "PermissionError: Operation not permitted",
        "[Example-IX → AS64520 Peer Net]", "core2.transit.example",
        "ping 19/20 received, loss 5.0%",
        "802.11ax",
    ):
        assert text in h, text
    assert h.count("<svg") >= 8


def test_full_run_message_and_zip(ift, full_run):
    root, zpath = full_run
    msg = (root / "message.txt").read_text()
    assert "T-42" in msg and "Tester" in msg and os.path.basename(zpath) in msg
    import zipfile
    with zipfile.ZipFile(zpath) as z:
        names = z.namelist()
    assert "flow-report-full/isp-wired/mda/broken.json" in names and "flow-report-full/README.txt" in names


def test_control_also_slow_does_not_isolate_transit(ift, tmp_path):
    root = tmp_path / "flow-report-ctl"
    write_phase(root, "isp-wired", throughput("isp-wired", ctl_slow=True), "Directly on the ISP router, wired", "ISP wired",
                pcap={"flows": [{"family": 4, "class": "slow", "mbps": 0.6, "local_port": 1, "server_segments": 100,
                                 "retransmits": 0, "retransmit_pct": 0.2, "holes": 0, "dup_acks": 0, "sack_acks": 0,
                                 "stalls_200ms": 6, "longest_gap_ms": 900.0}]},
                flowtrace={"chosen": {"4": {"skipped": "no ports that were consistently slow and consistently fast"}},
                           "probes": []},
                iperf={"skipped": "iperf3 not installed"}, mda={})
    ift.build_report(str(root), argparse.Namespace(ref="", name="Tester"))
    s = summary(root)
    assert "The control destination was also slow in 8 of 16 connections (transit targets 12 of 24)" in s
    assert "Something broader may be involved." in s
    assert "looks more like queueing or rate-limiting than packet loss" in s
    assert "Interpretation" not in s and "Route map (" not in s
    h = (root / "report.html").read_text()
    assert "Not run: no ports that were consistently slow and consistently fast." in h
    assert "No traceroutes in this run." in h and "<h2>Load-balanced paths (MDA)</h2><p class='muted'>" in h


def test_quiet_line_says_so(ift, tmp_path):
    root = tmp_path / "flow-report-quiet"
    write_phase(root, "isp-wired", throughput("isp-wired", test_slow=False), "Directly on the ISP router, wired", "ISP wired",
                pcap={"skipped": "tcpdump not found"})
    ift.build_report(str(root), argparse.Namespace(ref="", name="Tester"))
    s = summary(root)
    assert "No slow connections were seen in this run." in s and "two clearly separate modes" not in s
    h = (root / "report.html").read_text()
    assert "Not run: tcpdump not found." in h


def test_build_report_ignores_incomplete_phase_folders(ift, tmp_path, monkeypatch):
    monkeypatch.setattr(ift.ui, "rich", False)
    root = tmp_path / "flow-report-partial"
    (root / "own-wired").mkdir(parents=True)
    (root / "own-wired" / "meta.json").write_text("{}")         # no flows.csv: interrupted before any download
    assert ift.build_report(str(root), argparse.Namespace(ref="", name="")) is None


# ---------------------------------------------------------------- small pure helpers

def test_badness_colour_scale(ift):
    assert ift._badness_colour(0) == "#1a7f37" and ift._badness_colour(0.25) == "#d97706"
    assert ift._badness_colour(0.5) == "#dc2626" and ift._badness_colour(1) == "#991b1b"
    assert ift._badness_colour(1.5) == "#991b1b"
    assert ift._badness_colour(0.125) == "#7a7b1e"                     # halfway green -> amber


def test_short_name(ift):
    assert ift.short_name({"rdns": "ae1.r9.lon.transit.example.net.", "ip": "x"}) == "ae1.r9.lon"
    assert ift.short_name({"rdns": "gw.example.net"}) == "gw.example.net"
    assert ift.short_name({"ip": "192.0.2.1"}) == "192.0.2.1" and ift.short_name({}) == "?"


def test_svg_spark(ift):
    assert "no samples" in ift.svg_spark([], 3.0)
    s = ift.svg_spark([0.5, 0.6], 3.0)
    assert "class=\"line slow\"" in s and "2s: 0.60 MB/s" in s and "max 0.6 · min 0.50 MB/s" in s
    assert "class=\"line fast\"" in ift.svg_spark([500.0], 3.0)


def test_fmt_helpers(ift):
    assert ift.fmt_ms(2.345) == "2.3" and ift.fmt_ms(14.0) == "14"
    assert ift.fmt_pct(None) == "-" and ift.fmt_pct({"slow_pct": None}) == "-"
    assert ift.fmt_pct({"slow": 1, "valid": 3, "slow_pct": 100 / 3}) == "1/3 (33%)"
    assert ift.median_ooo([{"tcp_ooo_pct": None}]) == 0.0
    assert ift.median_ooo([{"tcp_ooo_pct": 1.0}, {"tcp_ooo_pct": 3.0}, {}]) == 2.0


def test_load_phase_tolerates_unreadable_numbers(ift, tmp_path):
    rows = [flow("isp-wired", "throughput", 1, "slowa", "test", 4, "fast", 900.0, rtt="n/a", ooo=0.5),
            flow("isp-wired", "fixed-port", 1, "slowa", "test", 4, "error", 0.0, port=50001)]
    rows[0]["mbps"] = ""
    pdir = write_phase(tmp_path, "isp-wired", rows, "Directly on the ISP router, wired", "ISP wired")
    P = ift.load_phase(str(pdir))
    r = P["rows"][0]
    assert r["mbps"] == 0.0 and r["tcp_rtt_ms"] is None and r["tcp_ooo_pct"] == 0.5 and r["family"] == 4
    assert P["traces"] == {} and P["long"] == [] and P["mda"] == {}
    assert ift.port_test_analysis([P["rows"][1]]) == {}           # only errors: nothing to judge
