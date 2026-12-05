"""http_flow's failure paths and curl-compatible exit codes, against misbehaving local servers.
Loopback only."""
import errno
import socket
import threading

import pytest


class RawServer:
    """A loopback TCP server whose every connection is handled by `handler(conn)`."""

    def __init__(self, handler):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.handler, self.conns = handler, []
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            self.conns.append(conn)
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        try:
            conn.recv(65536)
            self.handler(conn)
        except OSError:
            pass

    def url(self, path="/f", scheme="http"):
        return f"{scheme}://127.0.0.1:{self.port}{path}"

    def close(self):
        self.sock.close()
        for c in self.conns:
            c.close()


@pytest.fixture()
def serve():
    servers = []

    def make(handler):
        s = RawServer(handler)
        servers.append(s)
        return s
    yield make
    for s in servers:
        s.close()


def reply(text):
    return lambda conn: conn.sendall(text.encode("iso-8859-1"))


def test_redirect_loop_gives_up_after_five(ift, serve):
    srv = serve(reply("HTTP/1.1 302 Found\r\nLocation: /again\r\nContent-Length: 0\r\n\r\n"))
    r = ift.http_flow(srv.url(), 4, 5)
    assert r["curl_rc"] == 47 and r["error"] == "too many redirects" and len(srv.conns) == 6


def test_connection_closed_before_headers(ift, serve):
    srv = serve(lambda conn: conn.close())
    r = ift.http_flow(srv.url(), 4, 5)
    assert r["curl_rc"] == 56 and r["error"] == "response: connection closed before the response headers"


def test_oversized_headers(ift, serve):
    srv = serve(reply("HTTP/1.1 200 OK\r\n" + "X-Pad: " + "a" * 300_000))
    r = ift.http_flow(srv.url(), 4, 5)
    assert r["curl_rc"] == 56 and r["error"] == "response: response headers too large"


def test_no_response_before_the_time_limit(ift, serve):
    srv = serve(lambda conn: threading.Event().wait(3))
    r = ift.http_flow(srv.url(), 4, 0.5)
    assert r["curl_rc"] == 28 and r["error"] == "no response before the time limit"


def test_body_shorter_than_promised_is_complete_but_flagged(ift, serve):
    def handler(conn):
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n" + b"z" * 1000)
        conn.close()
    srv = serve(handler)
    r = ift.http_flow(srv.url(), 4, 5)
    assert r["curl_rc"] == 0 and r["bytes"] == 1000 and r["http_code"] == "200" and r["error"] == ""


def test_stalled_body_reaches_the_time_limit(ift, serve):
    def handler(conn):
        conn.sendall(b"HTTP/1.1 200 OK\r\n\r\n" + b"z" * 2000)       # no length, then nothing more
        threading.Event().wait(3)
    srv = serve(handler)
    r = ift.http_flow(srv.url(), 4, 0.6, sample=True)
    assert r["curl_rc"] == 28 and r["bytes"] == 2000 and r["error"] == "" and r["series_mbps"] == []


def test_reset_during_the_body_is_a_receive_error(ift, serve):
    def handler(conn):
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 10000000\r\n\r\n" + b"z" * 1000)
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00")
        threading.Event().wait(0.2)
        conn.close()                                             # linger 0: sends RST
    srv = serve(handler)
    r = ift.http_flow(srv.url(), 4, 5)
    assert r["curl_rc"] in (0, 56)                               # RST, or FIN on platforms that ignore linger
    if r["curl_rc"] == 56:
        assert r["error"].startswith("receive:")
    else:
        assert r["bytes"] == 1000


def test_empty_response_is_an_error(ift, serve):
    srv = serve(reply("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"))
    r = ift.http_flow(srv.url(), 4, 5)
    assert r["curl_rc"] == 0 and r["http_code"] == "204" and r["error"] == "rc=0 http=204 bytes=0"
    assert ift.classify(r, 3.0) == "error"


def test_garbled_status_line(ift, serve):
    srv = serve(reply("ICY OK\r\n\r\nzzz"))
    r = ift.http_flow(srv.url(), 4, 0.5)
    assert r["http_code"] == "0" and r["error"]


def test_tls_handshake_failure(ift, serve):
    srv = serve(reply("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"))     # not TLS at all
    r = ift.http_flow(srv.url(scheme="https"), 4, 5)
    assert r["curl_rc"] == 35 and r["error"].startswith("TLS:") and r["t_connect"] > 0


def test_dns_failure(ift):
    r = ift.http_flow("http://speed.example.invalid/1GB.bin", 4, 2)
    assert r["curl_rc"] == 6 and r["error"].startswith("DNS:") and r["remote_ip"] == ""


def test_bind_failure(ift, serve):
    srv = serve(reply("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nz"))
    holder = socket.socket()
    holder.bind(("0.0.0.0", 0))
    holder.listen(1)
    port = holder.getsockname()[1]
    try:
        r = ift.http_flow(srv.url(), 4, 2, local_port=port)
    finally:
        holder.close()
    assert r["curl_rc"] == 45 and r["error"].startswith(f"bind to port {port}:")


def test_connect_errors_map_to_curl_codes(ift, monkeypatch, serve):
    srv = serve(reply(""))

    def refuse(code):
        def connect(self, addr):
            if code == "timeout":
                raise socket.timeout("timed out")
            raise OSError(code, "test")
        return connect
    for code, rc in (("timeout", 28), (errno.EADDRNOTAVAIL, 45), (errno.EHOSTUNREACH, 7)):
        monkeypatch.setattr(socket.socket, "connect", refuse(code))
        assert ift.http_flow(srv.url(), 4, 2)["curl_rc"] == rc


def test_one_flow_waits_out_time_wait_on_a_fixed_port(ift, monkeypatch):
    results = iter([{"curl_rc": 45}, {"curl_rc": 45}, {"curl_rc": 0}])
    calls, slept = [], []
    monkeypatch.setattr(ift, "http_flow", lambda url, fam, secs, port: calls.append(port) or next(results))
    monkeypatch.setattr(ift.time, "sleep", slept.append)
    assert ift.one_flow("http://192.0.2.10/f", 4, 5, local_port=50001) == {"curl_rc": 0}
    assert calls == [50001] * 3 and slept == [15, 15]


def test_one_flow_gives_up_after_three_tries_and_never_retries_ephemeral_ports(ift, monkeypatch):
    calls = []
    monkeypatch.setattr(ift, "http_flow", lambda url, fam, secs, port: calls.append(port) or {"curl_rc": 45})
    monkeypatch.setattr(ift.time, "sleep", lambda s: None)
    assert ift.one_flow("http://192.0.2.10/f", 4, 5, local_port=50001)["curl_rc"] == 45 and len(calls) == 3
    calls.clear()
    ift.one_flow("http://192.0.2.10/f", 4, 5)
    assert calls == [None]


def test_tcp_stats_on_an_unsupported_platform_or_error(ift, monkeypatch):
    s = socket.socket()
    try:
        monkeypatch.setattr(ift.sys, "platform", "sunos5")
        assert ift.tcp_stats(s) == {}
        monkeypatch.setattr(ift.sys, "platform", "linux")

        class Broken:
            def getsockopt(self, *a):
                raise OSError("not connected")
        assert ift.tcp_stats(Broken()) == {}
    finally:
        s.close()
