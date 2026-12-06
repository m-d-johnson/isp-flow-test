"""PeeringDB exchange table and member lookups, the JSON fetcher and TLS context. The fetcher is
exercised against a local HTTP server; PeeringDB itself is faked."""
import json
import os
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest


def fake_pdb(n_prefixes=150, fail=None):
    """http_get_json stand-in serving ix, ixlan and ixpfx tables; records each URL and its headers."""
    calls = []

    def get(url, timeout=30, headers=None):
        calls.append((url, headers))
        if fail:
            raise fail
        if "/ix?" in url:
            return {"data": [{"id": 1, "name": "Example-IX"}, {"id": 2, "name": "Other-IX"}]}
        if "/ixlan?" in url:
            return {"data": [{"id": 10, "ix_id": 1}, {"id": 20, "ix_id": 2}]}
        if "/ixpfx?" in url:
            pfx = [{"ixlan_id": 10, "prefix": f"198.18.{i}.0/24"} for i in range(n_prefixes)]
            pfx += [{"ixlan_id": 99, "prefix": "2001:db8:99::/64"}, {"ixlan_id": 20, "prefix": "not a prefix"}]
            return {"data": pfx}
        raise AssertionError(url)
    get.calls = calls
    return get


@pytest.fixture()
def cache(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    monkeypatch.delenv("PEERINGDB_API_KEY", raising=False)
    return tmp_path / "isp-flow-test" / "peeringdb-ix.json"


def test_cache_dir_respects_xdg(ift, monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    assert ift.cache_dir() == os.path.join(str(tmp_path), "isp-flow-test")
    monkeypatch.delenv("XDG_CACHE_HOME")
    assert ift.cache_dir() == os.path.expanduser("~/.cache/isp-flow-test")


def test_load_ix_table_fetches_joins_and_caches(ift, monkeypatch, cache):
    get = fake_pdb()
    monkeypatch.setattr(ift, "http_get_json", get)
    ift.load_ix_table()
    assert ift.IX_TABLE["pdb"] and ift.IX_TABLE["source"].startswith("PeeringDB, 151 prefixes, fetched ")
    assert ift.ix_name("198.18.7.9") == "Example-IX"
    assert ift.ix_name("2001:db8:99::5") == "IX LAN 99"        # ixlan unknown to the ixlan table
    assert ift.ix_name("195.66.224.1") is None                # the built-in list is replaced
    assert [u.split("?")[0].rsplit("/", 1)[1] for u, _ in get.calls] == ["ix", "ixlan", "ixpfx"]
    assert all(h == {} for _, h in get.calls)
    saved = json.loads(cache.read_text())
    assert len(saved["prefixes"]) == 152 and not os.path.exists(str(cache) + ".tmp")


def test_load_ix_table_uses_a_fresh_cache_without_fetching(ift, monkeypatch, cache):
    cache.parent.mkdir(parents=True)
    cache.write_text(json.dumps({"fetched": time.time() - 60, "prefixes": [["Cached-IX", "198.18.0.0/24"]]}))
    monkeypatch.setattr(ift, "http_get_json", fake_pdb(fail=AssertionError("fetched despite a fresh cache")))
    ift.load_ix_table()
    assert ift.ix_name("198.18.0.1") == "Cached-IX" and "1 prefixes" in ift.IX_TABLE["source"]


def test_load_ix_table_falls_back_to_a_stale_cache(ift, monkeypatch, cache, capsys):
    cache.parent.mkdir(parents=True)
    cache.write_text(json.dumps({"fetched": 31579200, "prefixes": [["Old-IX", "198.18.0.0/24"]]}))   # 1971-01-01 noon UTC
    monkeypatch.setattr(ift, "http_get_json", fake_pdb(fail=OSError("connection refused")))
    monkeypatch.setattr(ift.ui, "rich", False)
    ift.load_ix_table()
    assert "PeeringDB unavailable (connection refused); using cached exchange list." in capsys.readouterr().out
    assert ift.ix_name("198.18.0.1") == "Old-IX" and ift.IX_TABLE["source"].endswith("fetched 1971-01-01")


@pytest.mark.parametrize("get", [fake_pdb(n_prefixes=5), fake_pdb(fail=KeyError("data"))])
def test_load_ix_table_falls_back_to_the_built_in_list(ift, monkeypatch, cache, capsys, get):
    monkeypatch.setattr(ift, "http_get_json", get)
    monkeypatch.setattr(ift.ui, "rich", False)
    ift.load_ix_table()
    assert "using the built-in exchange list" in capsys.readouterr().out
    assert not ift.IX_TABLE["pdb"] and ift.ix_name("195.66.224.1") == "LINX"
    assert not cache.exists()


def test_load_ix_table_disabled_ignores_even_the_cache(ift, monkeypatch, cache):
    cache.parent.mkdir(parents=True)
    cache.write_text(json.dumps({"fetched": time.time(), "prefixes": [["Cached-IX", "198.18.0.0/24"]]}))
    monkeypatch.setattr(ift, "http_get_json", fake_pdb(fail=AssertionError("fetched with --no-peeringdb")))
    ift.load_ix_table(use_pdb=False)
    assert not ift.IX_TABLE["pdb"] and ift.ix_name("198.18.0.1") is None


def test_api_key_is_sent_when_set(ift, monkeypatch, cache):
    monkeypatch.setenv("PEERINGDB_API_KEY", "test-key")
    get = fake_pdb()
    monkeypatch.setattr(ift, "http_get_json", get)
    ift.load_ix_table()
    assert all(h == {"Authorization": "Api-Key test-key"} for _, h in get.calls)


def test_ix_member(ift, monkeypatch):
    calls = []

    def get(url, timeout=30, headers=None):
        calls.append(url)
        if "netixlan?ipaddr6=2001%3Adb8%3A1%3A%3A5" in url or "netixlan?ipaddr4=198.18.0.5" in url:
            return {"data": [{"asn": 64502, "net_id": 7, "name": "Example-IX: Main"}]}
        if "netixlan?" in url:
            return {"data": []}
        if "/net?id=7" in url:
            return {"data": [{"id": 7, "name": "Peer Networks"}]}
        raise AssertionError(url)
    monkeypatch.setattr(ift, "http_get_json", get)
    assert ift.ix_member("198.18.0.5") == {}                  # built-in table: no PeeringDB lookups
    assert calls == []
    ift.IX_TABLE["pdb"] = True
    ift._IXM.clear()
    want = {"ix_member_asn": 64502, "ix_lan": "Example-IX: Main", "ix_member": "Peer Networks"}
    assert ift.ix_member("198.18.0.5") == want
    assert ift.ix_member("2001:db8:1::5") == want
    assert ift.ix_member("198.18.0.6") == {}
    n = len(calls)
    assert ift.ix_member("198.18.0.5") == want and len(calls) == n     # cached per run
    assert ift.member_label(want) == "AS64502 Peer Networks"
    assert ift.member_label({"ix_member_asn": 64502}) == "AS64502"
    assert ift.member_label({}) == ""


def test_ix_member_tolerates_failures(ift, monkeypatch):
    ift.IX_TABLE["pdb"] = True

    def get(url, timeout=30, headers=None):
        raise OSError("timed out")
    monkeypatch.setattr(ift, "http_get_json", get)
    assert ift.ix_member("198.18.0.9") == {}


def test_ix_source(ift):
    an = {"phases": [{"P": {"meta": {}}}, {"P": {"meta": {"ix_source": "PeeringDB, 3 prefixes"}}}]}
    assert ift.ix_source(an) == "PeeringDB, 3 prefixes"
    assert ift.ix_source({"phases": [{"P": {"meta": {}}}]}) == "built-in list"


# ---------------------------------------------------------------- http_get_json + TLS

class JSONHandler(BaseHTTPRequestHandler):
    seen = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        JSONHandler.seen.append(dict(self.headers))
        body = json.dumps({"data": [{"path": self.path}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture()
def json_server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), JSONHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def test_http_get_json(ift, json_server):
    JSONHandler.seen.clear()
    assert ift.http_get_json(json_server + "/api/ix?depth=0", headers={"Authorization": "Api-Key k"}) == \
        {"data": [{"path": "/api/ix?depth=0"}]}
    h = JSONHandler.seen[0]
    assert h["User-Agent"] == f"isp-flow-test/{ift.VERSION}" and h["Accept"] == "application/json"
    assert h["Authorization"] == "Api-Key k"


def test_tls_context_is_built_once_and_verifies(ift):
    ctx = ift.tls_context()
    assert ctx is ift.tls_context()
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname


def test_tls_context_falls_back_to_certifi_then_the_default(ift, monkeypatch):
    import certifi
    real, cafiles = ssl.create_default_context, []

    def spy(*a, **kw):
        cafiles.append(kw.get("cafile"))
        return real(*a, **kw)
    monkeypatch.setattr(ssl, "create_default_context", spy)
    monkeypatch.setitem(sys.modules, "truststore", None)          # import fails
    ctx = ift.tls_context()
    assert isinstance(ctx, ssl.SSLContext) and ctx.verify_mode == ssl.CERT_REQUIRED
    assert cafiles == [certifi.where()]                           # certifi's bundle, not the OS default paths
    ift._TLS.clear()
    monkeypatch.setitem(sys.modules, "certifi", None)
    ctx = ift.tls_context()
    assert isinstance(ctx, ssl.SSLContext) and ctx.verify_mode == ssl.CERT_REQUIRED
    assert cafiles == [certifi.where(), None]
