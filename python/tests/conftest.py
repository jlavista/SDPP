"""Import the `sdpp` package from this checkout (never an installed copy) and the helpers in this directory, and
keep default test runs off the network (only tests/test_live.py uses it, with SDPP_LIVE=1)."""

import ipaddress
import os
from pathlib import Path
import socket
import sys

import pytest

HERE = Path(__file__).resolve().parent
for entry in (HERE, HERE.parent):
    if str(entry) in sys.path:
        sys.path.remove(str(entry))
    sys.path.insert(0, str(entry))

import sdpp  # noqa: E402

assert Path(sdpp.__file__).resolve().parent == HERE.parent / "sdpp", f"Testing the wrong sdpp: {sdpp.__file__}"


def _loopback(host) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except (TypeError, ValueError):
        return False


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Fail any test that tries to resolve or connect to a non-loopback host, even if the code under test treats
    the refusal as an unreachable server."""
    if os.environ.get("SDPP_LIVE") == "1":
        yield
        return
    attempts = []
    resolve, connect, connect_ex = socket.getaddrinfo, socket.socket.connect, socket.socket.connect_ex

    def guard(original, host, call):
        if _loopback(host):
            return call(original)
        attempts.append(host)
        raise OSError(f"network access to {host!r} in a default test run (set SDPP_LIVE=1 for tests/test_live.py)")

    monkeypatch.setattr(socket, "getaddrinfo", lambda host, *a, **k: guard(resolve, host, lambda f: f(host, *a, **k)))
    monkeypatch.setattr(socket.socket, "connect",
                        lambda self, address: guard(connect, address[0], lambda f: f(self, address)))
    monkeypatch.setattr(socket.socket, "connect_ex",
                        lambda self, address: guard(connect_ex, address[0], lambda f: f(self, address)))
    yield
    assert not attempts, f"network access attempted: {attempts}"