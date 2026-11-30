import socket
from datetime import datetime, timedelta, timezone

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from app.scanners import dns_checker, ssl_checker
from app.scanners.header_analyzer import analyze_security_headers
from app.scanners.http_config import analyze_cookies, analyze_http_configuration
from app.scanners.types import HttpFetchResult


def _make_self_signed_cert_der(domain: str, days_valid: int) -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domain)])
    now = datetime.now(timezone.utc)
    if days_valid >= 0:
        not_before = now - timedelta(days=1)
        not_after = now + timedelta(days=days_valid)
    else:
        not_before = now + timedelta(days=days_valid - 10)
        not_after = now + timedelta(days=days_valid)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(domain)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


def test_security_header_analyzer_all_present_vs_missing():
    full_headers = {
        "strict-transport-security": "max-age=31536000; includeSubDomains",
        "content-security-policy": "default-src 'self'",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "referrer-policy": "strict-origin-when-cross-origin",
        "permissions-policy": "camera=(), microphone=()",
    }
    res_good = analyze_security_headers(full_headers)
    assert all(c.status == "passed" for c in res_good["checks"])

    res_bad = analyze_security_headers({})
    assert all(c.status == "failed" for c in res_bad["checks"])
    assert len(res_bad["header_details"]) == 6

    res_unknown = analyze_security_headers(None, fetch_error="timeout")
    assert all(c.status == "unknown" for c in res_unknown["checks"])


def test_cookie_analyzer_no_cookies_not_reported_as_vulnerability():
    res = analyze_cookies([], fetch_succeeded=True)
    assert len(res["checks"]) == 1
    chk = res["checks"][0]
    assert chk.status == "skipped"
    assert chk.applicable is False
    assert chk.severity == "info"

    res_weak = analyze_cookies(["sessionid=abc123; Path=/"], fetch_succeeded=True)
    statuses = {c.check_key: c.status for c in res_weak["checks"]}
    assert statuses["cookie_secure_flag"] == "failed"
    assert statuses["cookie_httponly_flag"] == "warning"
    assert statuses["cookie_samesite_flag"] == "warning"


def test_http_configuration_checks_redirect_and_mixed_content(monkeypatch):
    def fake_getaddrinfo(host, port, *a, **kw):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.scheme == "http":
            return httpx.Response(301, headers={"Location": "https://demo.example/"})
        return httpx.Response(200, text="<html></html>")

    mock_client = httpx.Client(transport=httpx.MockTransport(handler))
    https_res = HttpFetchResult(
        url="https://demo.example/",
        final_url="https://demo.example/",
        status_code=200,
        headers={"content-type": "text/html", "x-powered-by": "PHP/8.1"},
        set_cookie_headers=[],
        body_text='<html><body><script src="http://cdn.demo.example/app.js"></script></body></html>',
        redirect_chain=[],
        scheme="https",
    )

    out = analyze_http_configuration("demo.example", https_res, allow_private=False, client_override=mock_client)
    by_key = {c.check_key: c for c in out["checks"]}
    assert by_key["http_to_https_redirect"].status == "passed"
    assert by_key["http_server_disclosure"].status == "warning"
    assert by_key["http_insecure_resources"].status == "failed"


def test_dns_checker_with_mocked_records(monkeypatch):
    def fake_query(domain: str, rtype: str, timeout: float = 5.0):
        if domain == "secure.example":
            return {
                "A": ["93.184.216.34"],
                "AAAA": [],
                "MX": ["10 mail.secure.example."],
                "NS": ["ns1.secure.example."],
                "TXT": ["v=spf1 include:_spf.secure.example -all"],
                "CAA": [],
            }.get(rtype, [])
        if domain == "_dmarc.secure.example" and rtype == "TXT":
            return ["v=DMARC1; p=reject; rua=mailto:dmarc@secure.example"]
        return []

    monkeypatch.setattr(dns_checker, "_query_dns", fake_query)
    out = dns_checker.run_dns_checks("secure.example")
    by_key = {c.check_key: c for c in out["checks"]}
    assert by_key["dns_resolution"].status == "passed"
    assert by_key["dns_spf"].status == "passed"
    assert by_key["dns_dmarc"].status == "passed"
    assert by_key["dns_dkim"].status == "skipped"


def test_ssl_checker_expired_cert_detected(monkeypatch):
    der_cert = _make_self_signed_cert_der("expired.example", days_valid=-5)

    class DummyTLSSock:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def getpeercert(self, binary_form=False):
            return der_cert

        def version(self):
            return "TLSv1.3"

        def cipher(self):
            return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

    class DummyRawSock:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(ssl_checker, "validate_url_for_scan", lambda *a, **kw: None)
    monkeypatch.setattr(socket, "create_connection", lambda *a, **kw: DummyRawSock())
    monkeypatch.setattr(ssl_checker.ssl.SSLContext, "wrap_socket", lambda *a, **kw: DummyTLSSock())

    out = ssl_checker.run_ssl_checks("expired.example", allow_private=True)
    by_key = {c.check_key: c for c in out["checks"]}
    assert by_key["ssl_expiration"].status == "failed"
    assert by_key["ssl_expiration"].severity == "critical"
    assert by_key["ssl_tls_version"].status == "passed"
