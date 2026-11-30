import asyncio
import socket

import pytest

from app.scanner import PinnedResolver, TargetRejected, resolve_public_target


def fake_dns(addresses):
    def getaddrinfo(host, port, type=socket.SOCK_STREAM):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port)) for address in addresses]
    return getaddrinfo


def test_rejects_localhost():
    with pytest.raises(TargetRejected):
        resolve_public_target("http://localhost")


def test_rejects_loopback_ip():
    with pytest.raises(TargetRejected):
        resolve_public_target("http://127.0.0.1")


def test_rejects_private_dns_result(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", fake_dns(["10.0.0.5"]))
    with pytest.raises(TargetRejected, match="non-public"):
        resolve_public_target("https://example.test")


def test_rejects_mixed_public_and_private_dns_results(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", fake_dns(["93.184.216.34", "192.168.1.20"]))
    with pytest.raises(TargetRejected, match="non-public"):
        resolve_public_target("https://example.test")


def test_allows_public_ip_literal():
    host, port, addresses = resolve_public_target("https://93.184.216.34/path")
    assert host == "93.184.216.34"
    assert port == 443
    assert addresses == ["93.184.216.34"]


def test_pinned_resolver_returns_only_validated_addresses():
    resolver = PinnedResolver(["93.184.216.34"])
    records = asyncio.run(resolver.resolve("example.test", 443))
    assert [record["host"] for record in records] == ["93.184.216.34"]
    assert records[0]["hostname"] == "example.test"


def test_rejects_unsupported_scheme():
    with pytest.raises(TargetRejected, match="Only http"):
        resolve_public_target("ftp://example.com")


def test_rejects_embedded_credentials():
    with pytest.raises(TargetRejected, match="without embedded credentials"):
        resolve_public_target("https://user:pass@example.com")


def test_rejects_invalid_port():
    with pytest.raises(TargetRejected, match="URL or port"):
        resolve_public_target("https://example.com:99999")
