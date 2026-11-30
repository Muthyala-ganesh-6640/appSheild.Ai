import socket

import httpx
import pytest

from app.core.ssrf import SSRFValidationError, is_ip_public_and_safe, normalize_website_input, validate_url_for_scan
from app.scanners.ssrf_client import fetch_url_safely
from tests.conftest import register_and_login


@pytest.mark.parametrize(
    "ip,expected",
    [
        ("127.0.0.1", False),
        ("10.0.0.5", False),
        ("172.16.0.1", False),
        ("192.168.1.10", False),
        ("169.254.169.254", False),
        ("100.64.0.1", False),
        ("0.0.0.0", False),
        ("::1", False),
        ("fe80::1", False),
        ("::ffff:127.0.0.1", False),
        ("93.184.216.34", True),
        ("2606:2800:220:1:248:1893:25c8:1946", True),
    ],
)
def test_ip_public_check(ip, expected):
    assert is_ip_public_and_safe(ip) is expected


@pytest.mark.parametrize(
    "bad_input",
    [
        "http://localhost",
        "https://127.0.0.1",
        "http://169.254.169.254/latest/meta-data",
        "https://metadata.google.internal",
        "ftp://example.com",
        "https://user:pass@example.com",
        "https://example.com:8080",
        "http://internal.local",
        "not_a_domain",
    ],
)
def test_normalize_website_rejects_dangerous_inputs(bad_input):
    with pytest.raises(SSRFValidationError):
        normalize_website_input(bad_input)


def test_normalize_website_accepts_valid_domain():
    domain, url = normalize_website_input("HTTPS://Example.COM/login?x=1")
    assert domain == "example.com"
    assert url == "https://example.com"


def test_ssrf_blocks_private_dns_resolution(monkeypatch):
    def fake_getaddrinfo(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.20.30.40", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(SSRFValidationError):
        validate_url_for_scan("https://evil-rebind.example.com", allow_private=False)


def test_ssrf_blocks_redirect_to_localhost(monkeypatch):
    def fake_getaddrinfo(host, port, *args, **kwargs):
        if host == "public.example.com":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "http://127.0.0.1/admin"})

    mock_client = httpx.Client(transport=httpx.MockTransport(handler))
    with pytest.raises(SSRFValidationError):
        fetch_url_safely("https://public.example.com/", allow_private=False, client_override=mock_client)


def test_api_rejects_malicious_website_url(client):
    _, headers = register_and_login(client, "sec@example.com")
    for bad in ["http://127.0.0.1", "http://localhost:8000", "http://169.254.169.254"]:
        res = client.post("/api/websites", json={"url": bad}, headers=headers)
        assert res.status_code == 400
