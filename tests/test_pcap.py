"""The stdlib pcap reader and the per-capture analysis, on captures built byte by byte here: every
link type the reader knows, both byte orders, nanosecond timestamps, and the client-side ACK
signals (duplicate ACKs, SACK, zero window, window scale)."""
import socket
import struct

import pytest

CLIENT, SERVER, CPORT, SPORT = "192.0.2.2", "198.51.100.2", 41000, 80
F_SYN, F_ACK, F_PSH = 0x02, 0x10, 0x08


def tcp(sport, dport, seq, ack, flags, win=65535, opts=b"", payload=b""):
    opts += b"\x00" * (-len(opts) % 4)
    return struct.pack("!HHIIBBHHH", sport, dport, seq, ack, (5 + len(opts) // 4) << 4, flags, win, 0, 0) + opts + payload


def ipv4(src, dst, seg, proto=6):
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(seg), 1, 0, 64, proto, 0,
                       socket.inet_pton(socket.AF_INET, src), socket.inet_pton(socket.AF_INET, dst)) + seg


def ipv6(src, dst, seg, nxt=6):
    return struct.pack("!IHBB16s16s", 6 << 28, len(seg), nxt, 64,
                       socket.inet_pton(socket.AF_INET6, src), socket.inet_pton(socket.AF_INET6, dst)) + seg


def ether(l3, etype=0x0800, vlan=False):
    head = b"\x02" * 6 + b"\x04" * 6
    if vlan:
        head += struct.pack("!HH", 0x8100, 7)
    return head + struct.pack("!H", etype) + l3


def pcap_bytes(frames, link=1, endian="<", nsec=False):
    out = struct.pack(endian + "IHHiIII", 0xA1B23C4D if nsec else 0xA1B2C3D4, 2, 4, 0, 0, 65535, link)
    for ts, frame in frames:
        sec = int(ts)
        frac = round((ts - sec) * (1e9 if nsec else 1e6))
        out += struct.pack(endian + "IIII", sec, frac, len(frame), len(frame)) + frame
    return out


def write(tmp_path, frames, **kw):
    p = tmp_path / "c.pcap"
    p.write_bytes(pcap_bytes(frames, **kw))
    return str(p)


WSCALE7 = b"\x01\x03\x03\x07"                        # NOP, window scale 7
SACK1 = b"\x01\x01\x05\x0a" + b"\x00" * 8             # NOP NOP SACK with one block


def test_read_pcap_ethernet_ipv4_fields(ift, tmp_path):
    frames = [(1.5, ether(ipv4(CLIENT, SERVER, tcp(CPORT, SPORT, 100, 0, F_SYN, opts=WSCALE7)))),
              (1.75, ether(ipv4(SERVER, CLIENT, tcp(SPORT, CPORT, 5000, 101, F_ACK | F_PSH, payload=b"x" * 100)),
                           vlan=True))]
    pkts = list(ift.read_pcap(write(tmp_path, frames)))
    assert len(pkts) == 2
    ts, ver, src, dst, sport, dport, seq, ack, flags, win, plen, opt = pkts[0]
    assert (ts, ver, src, dst, sport, dport, seq, flags, plen) == (1.5, 4, CLIENT, SERVER, CPORT, SPORT, 100, F_SYN, 0)
    assert ift.tcp_options(opt) == {"wscale": 7}
    assert pkts[1][1:4] == (4, SERVER, CLIENT) and pkts[1][10] == 100 and pkts[1][0] == pytest.approx(1.75)


@pytest.mark.parametrize("link, head", [(0, b"\x02\x00\x00\x00"), (113, b"\x00" * 16), (276, b"\x00" * 20),
                                        (101, b""), (12, b"")])
def test_read_pcap_other_link_types_with_ipv6(ift, tmp_path, link, head):
    seg = tcp(SPORT, CPORT, 7, 8, F_ACK, payload=b"y" * 40)
    frames = [(2.0, head + ipv6("2001:db8::2", "2001:db8::1", seg))]
    (pkt,) = ift.read_pcap(write(tmp_path, frames, link=link))
    assert pkt[1:6] == (6, "2001:db8::2", "2001:db8::1", SPORT, CPORT) and pkt[10] == 40


def test_read_pcap_skips_stacked_vlan_tags(ift, tmp_path):
    """802.1ad (QinQ) outer tag, then an 802.1Q tag, then IPv4: both tags are stepped over."""
    seg = tcp(SPORT, CPORT, 9, 10, F_ACK, payload=b"z" * 30)
    frame = (b"\x02" * 6 + b"\x04" * 6 + struct.pack("!HHHH", 0x88A8, 5, 0x8100, 7)
             + struct.pack("!H", 0x0800) + ipv4(SERVER, CLIENT, seg))
    (pkt,) = ift.read_pcap(write(tmp_path, [(3.0, frame)]))
    assert pkt[1:6] == (4, SERVER, CLIENT, SPORT, CPORT) and pkt[10] == 30


def test_read_pcap_big_endian_nanosecond_file(ift, tmp_path):
    frames = [(3.000000123, ether(ipv4(SERVER, CLIENT, tcp(SPORT, CPORT, 1, 1, F_ACK))))]
    (pkt,) = ift.read_pcap(write(tmp_path, frames, endian=">", nsec=True))
    assert pkt[0] == pytest.approx(3.000000123, abs=1e-9)


def test_read_pcap_skips_what_it_cannot_use(ift, tmp_path):
    good = ether(ipv4(SERVER, CLIENT, tcp(SPORT, CPORT, 1, 1, F_ACK)))
    frames = [(1.0, ether(ipv4(SERVER, CLIENT, b"\x00" * 8, proto=17))),       # UDP
              (1.1, ether(ipv6("2001:db8::2", "2001:db8::1", b"\x00" * 8, nxt=58))),   # ICMPv6
              (1.2, ether(ipv4(SERVER, CLIENT, b"\x00" * 10))),               # TCP header cut short
              (1.3, ether(b"")),                                              # no network layer
              (1.4, ether(b"\x10" * 30)),                                     # not IPv4 or IPv6
              (1.5, good)]
    assert [p[0] for p in ift.read_pcap(write(tmp_path, frames))] == [1.5]
    assert list(ift.read_pcap(write(tmp_path, [(1.0, good)], link=105))) == []     # 802.11: unknown link type


def test_read_pcap_rejects_pcapng_and_ignores_empty_files(ift, tmp_path):
    p = tmp_path / "ng.pcap"
    p.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 40)
    with pytest.raises(ValueError, match="pcapng"):
        list(ift.read_pcap(str(p)))
    p.write_bytes(b"\xd4\xc3\xb2\xa1")
    assert list(ift.read_pcap(str(p))) == []
    a = ift.analyse_pcap(str(tmp_path / "ng.pcap"), CPORT)
    assert a["packets"] == 0 and a["retransmit_pct"] is None
    (tmp_path / "ng.pcap").write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 40)
    assert "pcapng" in ift.analyse_pcap(str(tmp_path / "ng.pcap"), CPORT)["error"]
    assert "No such file" in ift.analyse_pcap(str(tmp_path / "missing.pcap"), CPORT)["error"]


@pytest.mark.parametrize("raw, want", [
    (b"", {}),
    (b"\x00\x03\x03\x07", {}),                         # end of options first
    (b"\x01\x01\x03\x03\x0e", {"wscale": 14}),
    (b"\x05\x12" + b"\x00" * 16, {"sack_blocks": 2}),
    (b"\x02\x04\x05\xb4\x04\x02\x08\x0a" + b"\x00" * 8, {}),   # MSS, SACK-permitted, timestamps
    (b"\x02\x01\x03\x03\x07", {}),                     # a length below 2 stops parsing
    (b"\x01\x03", {}),                                 # kind without a length byte
])
def test_tcp_options(ift, raw, want):
    assert ift.tcp_options(raw) == want


def test_analyse_pcap_client_side_signals(ift, tmp_path):
    L, isn = 1000, 9000
    frames, t = [], [10.0]

    def add(l3, dt=0.01):
        t[0] += dt
        frames.append((t[0], ether(l3)))

    def srv(seq, payload=L):
        add(ipv4(SERVER, CLIENT, tcp(SPORT, CPORT, seq, 101, F_ACK, payload=b"d" * payload)))

    def cli(ack, win=65535, opts=b"", flags=F_ACK):
        add(ipv4(CLIENT, SERVER, tcp(CPORT, SPORT, 101, ack, flags, win=win, opts=opts)))

    cli(0, opts=WSCALE7, flags=F_SYN)
    add(ipv4(SERVER, CLIENT, tcp(SPORT, CPORT, isn, 101, F_SYN | F_ACK)))
    cli(isn + 1)
    srv(isn + 1)                                    # rel 0..1000
    cli(isn + 1 + L)
    srv(isn + 1 + 2 * L)                            # a hole: 1000..2000 missing
    cli(isn + 1 + L, opts=SACK1)                    # duplicate ACK carrying SACK
    cli(isn + 1 + L, opts=SACK1)
    srv(isn + 1 + L, payload=L)                     # the missing segment arrives late: retransmit/reorder
    cli(isn + 1 + 3 * L, win=0)                     # zero window
    srv(isn + 1 + 3 * L, payload=0)                 # pure ACK from the server: ignored
    srv(isn + 1 + 3 * L)
    t[0] += 0.5
    srv(isn + 1 + 4 * L)                            # after a 500 ms stall
    a = ift.analyse_pcap(write(tmp_path, frames), CPORT)
    assert a["server_segments"] == 5 and a["server_bytes"] == 5 * L
    assert a["holes"] == 1 and a["retransmits"] == 1 and a["retransmit_pct"] == 20.0
    assert a["client_acks"] == 5 and a["dup_acks"] == 2 and a["sack_acks"] == 2 and a["zero_window"] == 1
    assert a["client_wscale"] == 7 and a["stalls_200ms"] == 1 and a["longest_gap_ms"] == pytest.approx(510, abs=1)
    assert a["packets"] == len(frames) and a["duration_s"] == pytest.approx(frames[-1][0] - frames[0][0], abs=1e-3)


def test_analyse_pcap_without_handshake_uses_first_segment(ift, tmp_path):
    frames = [(1.0, ether(ipv4(SERVER, CLIENT, tcp(SPORT, CPORT, 0xFFFFFF00, 1, F_ACK, payload=b"d" * 512)))),
              (1.1, ether(ipv4(SERVER, CLIENT, tcp(SPORT, CPORT, 0x00000100, 1, F_ACK, payload=b"d" * 512))))]
    a = ift.analyse_pcap(write(tmp_path, frames), CPORT)
    assert a["server_segments"] == 2 and a["retransmits"] == 0 and a["holes"] == 0     # sequence wraps cleanly
