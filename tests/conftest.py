import importlib.util
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "isp-flow-test.py")
FIXTURES = os.path.join(ROOT, "tests", "fixtures")


def load_script():
    """Import isp-flow-test.py as a module (its name has a hyphen, so plain import won't do)."""
    spec = importlib.util.spec_from_file_location("isp_flow_test", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["isp_flow_test"] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture()
def ift():
    """A fresh copy of the script per test, so module state (TARGETS, BUDGET, caches) can't leak."""
    return load_script()


_LOCAL_HOSTS = {None, "localhost", "127.0.0.1", "::1", "0.0.0.0", "::"}


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Unit tests never resolve names or look up reverse DNS: only loopback names and address
    literals resolve, and reverse lookups fail as they would offline. (The lab tests run the
    script as a subprocess.)"""
    import ipaddress
    import socket
    real_getaddrinfo = socket.getaddrinfo

    def is_literal(host):
        try:
            ipaddress.ip_address(host)
            return True
        except ValueError:
            return False

    def getaddrinfo(host, *a, **kw):
        if host not in _LOCAL_HOSTS and not is_literal(host):
            raise socket.gaierror(socket.EAI_NONAME, f"test: name resolution for {host!r} blocked")
        return real_getaddrinfo(host, *a, **kw)

    def gethostbyaddr(ip):
        raise socket.herror(1, "test: reverse DNS blocked")

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    monkeypatch.setattr(socket, "gethostbyaddr", gethostbyaddr)


class FakeRun:
    """Stands in for the script's run(): answers by the program name after any `sudo -n` prefix
    (else by the first word, so `sudo` itself can be answered) and records every command. `answers` maps a program name to (rc, stdout, stderr), a list of those
    (consumed in order, the last repeating), or a callable taking the command."""

    def __init__(self, **answers):
        self.answers, self.calls = answers, []

    def __call__(self, cmd, timeout=30):
        self.calls.append(list(cmd))
        args = list(cmd)
        while args and args[0] in ("sudo", "-n"):
            args.pop(0)
        a = self.answers.get(os.path.basename(args[0]) if args else "") or self.answers.get(cmd[0], (127, "", "not found"))
        if callable(a):
            return a(list(cmd))
        if isinstance(a, list):
            return a.pop(0) if len(a) > 1 else a[0]
        return a

    def progs(self):
        return [c[2] if c[:2] == ["sudo", "-n"] else c[0] for c in self.calls]
